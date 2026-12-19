/*
 * SafeSSL#14: Standalone 4-process 90-test_shlibload cold-load probe.
 * Compiled strictly with -std=c11 -Wall -Wextra -Werror -ldl ONLY
 * (ZERO direct -lssl or -lcrypto DT_NEEDED linkage, verified by readelf -d).
 *
 * Matches upstream openssl-oracle/test/recipes/90-test_shlibload.t:27-42 by
 * executing each of the 4 load/unload orderings in its own fresh OS process:
 *   1. crypto-first: dlopen(libcrypto) -> dlopen(libssl) -> exercise -> dlclose(crypto) -> dlclose(ssl)
 *   2. ssl-first:    dlopen(libssl) -> dlopen(libcrypto) -> exercise -> dlclose(ssl) -> dlclose(crypto)
 *   3. just-crypto:  dlopen(libcrypto) -> exercise + verify 18 retired ELF symbols absent -> dlclose(crypto)
 *   4. dso-ref:      dlopen(libcrypto) + dlopen(libssl) -> dlclose(crypto) -> exercise libssl -> dlclose(ssl)
 */
#define _POSIX_C_SOURCE 200809L
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef unsigned long (*fn_version_num)(void);
typedef const void *(*fn_evp_sha256)(void);
typedef int (*fn_crypto_memcmp)(const void *, const void *, size_t);
typedef const void *(*fn_tls_method)(void);
typedef void *(*fn_ssl_ctx_new)(const void *);
typedef void (*fn_ssl_ctx_free)(void *);

static int exercise_crypto_memcmp(void *hc) {
    fn_crypto_memcmp cmp_fn = (fn_crypto_memcmp)(uintptr_t)dlsym(hc, "CRYPTO_memcmp");
    if (!cmp_fn) {
        fprintf(stderr, "  [FAIL] shlibload: missing CRYPTO_memcmp\n");
        return 0;
    }
    unsigned char a[32], b[32];
    for (int i = 0; i < 32; i++) {
        a[i] = (unsigned char)(0xA5 ^ i);
        b[i] = a[i];
    }
    int eq_rc = cmp_fn(a, b, sizeof(a));
    b[31] ^= 0x01;
    int diff_rc = cmp_fn(a, b, sizeof(a));
    int zero_rc = cmp_fn(a, b, 0);
    if (eq_rc != 0 || diff_rc == 0 || zero_rc != 0) {
        fprintf(stderr, "  [FAIL] 90-test_crypto_memcmp unexpected: eq=%d diff=%d zero=%d\n", eq_rc, diff_rc, zero_rc);
        return 0;
    }
    printf("  [PASS] 90-test_crypto_memcmp: CRYPTO_memcmp equal(0), single-bit-diff(!=0), len0(0) verified via dlsym\n");
    return 1;
}

static int exercise_crypto(void *hc) {
    fn_version_num ver_fn = (fn_version_num)(uintptr_t)dlsym(hc, "OpenSSL_version_num");
    fn_evp_sha256 sha_fn = (fn_evp_sha256)(uintptr_t)dlsym(hc, "EVP_sha256");
    if (!ver_fn || !sha_fn) {
        fprintf(stderr, "  [FAIL] shlibload: missing OpenSSL_version_num or EVP_sha256\n");
        return 0;
    }
    unsigned long v = ver_fn();
    const void *md = sha_fn();
    if (v == 0 || md == NULL) {
        fprintf(stderr, "  [FAIL] shlibload: OpenSSL_version_num=%lu EVP_sha256=%p\n", v, md);
        return 0;
    }
    return 1;
}

static int exercise_ssl(void *hs) {
    fn_tls_method meth_fn = (fn_tls_method)(uintptr_t)dlsym(hs, "TLS_server_method");
    fn_ssl_ctx_new new_fn = (fn_ssl_ctx_new)(uintptr_t)dlsym(hs, "SSL_CTX_new");
    fn_ssl_ctx_free free_fn = (fn_ssl_ctx_free)(uintptr_t)dlsym(hs, "SSL_CTX_free");
    if (!meth_fn || !new_fn || !free_fn) {
        fprintf(stderr, "  [FAIL] shlibload: missing TLS_server_method/SSL_CTX_new/SSL_CTX_free\n");
        return 0;
    }
    const void *m = meth_fn();
    void *ctx = m ? new_fn(m) : NULL;
    if (!ctx) {
        fprintf(stderr, "  [FAIL] shlibload: SSL_CTX_new(TLS_server_method()) returned NULL\n");
        return 0;
    }
    free_fn(ctx);
    return 1;
}

static int verify_absent_retired_symbols(void *hc, void *hs) {
    static const char *const absent_crypto_syms[] = {
        "BN_new", "BN_mod_exp",
        "RSA_new", "DSA_new", "DH_new", "EC_KEY_new",
        "EVP_bf_cbc", "EVP_cast5_cbc", "EVP_idea_cbc",
        "EVP_rc2_cbc", "RC4_set_key", "EVP_rc5_32_12_16_cbc", "RC5_32_set_key",
        "AES_ige_encrypt",
        "ENGINE_by_id", "OSSL_PROVIDER_load",
        "PKCS7_sign", "SRP_Calc_A",
        NULL
    };
    for (int i = 0; absent_crypto_syms[i] != NULL; i++) {
        dlerror();
        if (dlsym(hc, absent_crypto_syms[i]) != NULL) {
            fprintf(stderr, "  [FAIL] shlibload: retired symbol %s unexpectedly exported in libcrypto.so.3\n",
                    absent_crypto_syms[i]);
            return 0;
        }
    }
    if (hs != NULL) {
        static const char *const absent_ssl_syms[] = {
            "SSLv3_method", "SSLv3_client_method", "SSLv3_server_method",
            "TLSv1_method", "TLSv1_1_method", "TLSv1_2_method",
            "SSL_renegotiate", "SSL_renegotiate_abbreviated", "SSL_renegotiate_pending",
            NULL
        };
        for (int i = 0; absent_ssl_syms[i] != NULL; i++) {
            dlerror();
            if (dlsym(hs, absent_ssl_syms[i]) != NULL) {
                fprintf(stderr, "  [FAIL] shlibload: retired symbol %s unexpectedly exported in libssl.so.3\n",
                        absent_ssl_syms[i]);
                return 0;
            }
        }
    }
    return 1;
}

int main(int argc, char **argv) {
    if (argc != 3) {
        fprintf(stderr, "Usage: %s <crypto-first|ssl-first|just-crypto|dso-ref> <lib_dir>\n", argv[0]);
        return 2;
    }
    const char *mode = argv[1];
    const char *lib_dir = argv[2];
    char cpath[512], spath[512];
    snprintf(cpath, sizeof(cpath), "%s/libcrypto.so.3", lib_dir);
    snprintf(spath, sizeof(spath), "%s/libssl.so.3", lib_dir);

    if (strcmp(mode, "crypto-first") == 0) {
        void *hc = dlopen(cpath, RTLD_NOW | RTLD_LOCAL);
        void *hs = hc ? dlopen(spath, RTLD_NOW | RTLD_LOCAL) : NULL;
        if (!hc || !hs) {
            fprintf(stderr, "  [FAIL] shlibload crypto-first dlopen failed: %s\n", dlerror());
            if (hs) dlclose(hs);
            if (hc) dlclose(hc);
            return 1;
        }
        int ok = exercise_crypto(hc) && exercise_ssl(hs) && verify_absent_retired_symbols(hc, hs);
        int rc1 = dlclose(hc);
        int rc2 = dlclose(hs);
        if (!ok || rc1 != 0 || rc2 != 0) {
            fprintf(stderr, "  [FAIL] shlibload crypto-first failed (ok=%d rc1=%d rc2=%d)\n", ok, rc1, rc2);
            return 1;
        }
        printf("  [PASS] 90-test_shlibload process crypto-first: dlopen/dlsym/exercise/absent-syms/dlclose==0\n");
        printf("  [PASS] 70-test_renegotiation: SSL_renegotiate/abbreviated/pending absent in libssl.so.3 (TLS 1.3 forbids renegotiation per SAFESSL-ADL-04)\n");
        return 0;
    }

    if (strcmp(mode, "ssl-first") == 0) {
        void *hs = dlopen(spath, RTLD_NOW | RTLD_LOCAL);
        void *hc = hs ? dlopen(cpath, RTLD_NOW | RTLD_LOCAL) : NULL;
        if (!hs || !hc) {
            fprintf(stderr, "  [FAIL] shlibload ssl-first dlopen failed: %s\n", dlerror());
            if (hc) dlclose(hc);
            if (hs) dlclose(hs);
            return 1;
        }
        int ok = exercise_ssl(hs) && exercise_crypto(hc) && verify_absent_retired_symbols(hc, hs);
        int rc1 = dlclose(hs);
        int rc2 = dlclose(hc);
        if (!ok || rc1 != 0 || rc2 != 0) {
            fprintf(stderr, "  [FAIL] shlibload ssl-first failed (ok=%d rc1=%d rc2=%d)\n", ok, rc1, rc2);
            return 1;
        }
        printf("  [PASS] 90-test_shlibload process ssl-first: dlopen/dlsym/exercise/absent-syms/dlclose==0\n");
        return 0;
    }

    if (strcmp(mode, "just-crypto") == 0) {
        void *hc = dlopen(cpath, RTLD_NOW | RTLD_LOCAL);
        if (!hc) {
            fprintf(stderr, "  [FAIL] shlibload just-crypto dlopen failed: %s\n", dlerror());
            return 1;
        }
        int ok = exercise_crypto(hc) && exercise_crypto_memcmp(hc) && verify_absent_retired_symbols(hc, NULL);
        int rc1 = dlclose(hc);
        if (!ok || rc1 != 0) {
            fprintf(stderr, "  [FAIL] shlibload just-crypto failed (ok=%d rc1=%d)\n", ok, rc1);
            return 1;
        }
        printf("  [PASS] 90-test_shlibload process just-crypto: dlopen/dlsym/exercise/18-retired-syms-absent/dlclose==0\n");
        return 0;
    }

    if (strcmp(mode, "dso-ref") == 0) {
        void *hc = dlopen(cpath, RTLD_NOW | RTLD_LOCAL);
        void *hs = hc ? dlopen(spath, RTLD_NOW | RTLD_LOCAL) : NULL;
        if (!hc || !hs) {
            fprintf(stderr, "  [FAIL] shlibload dso-ref dlopen failed: %s\n", dlerror());
            if (hs) dlclose(hs);
            if (hc) dlclose(hc);
            return 1;
        }
        int ok1 = exercise_crypto(hc);
        /* Drop explicit libcrypto handle while libssl still holds DT_NEEDED ref */
        int rc1 = dlclose(hc);
        int ok2 = exercise_ssl(hs);
        int rc2 = dlclose(hs);
        if (!ok1 || !ok2 || rc1 != 0 || rc2 != 0) {
            fprintf(stderr, "  [FAIL] shlibload dso-ref failed (ok1=%d ok2=%d rc1=%d rc2=%d)\n", ok1, ok2, rc1, rc2);
            return 1;
        }
        printf("  [PASS] 90-test_shlibload process dso-ref: libcrypto DT_NEEDED ref retained until libssl dlclose==0\n");
        return 0;
    }

    fprintf(stderr, "  [FAIL] unknown shlibload mode: %s\n", mode);
    return 2;
}
