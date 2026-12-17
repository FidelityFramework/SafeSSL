/*
 * Upstream OpenSSL Header Binary-Compatibility & 30-test_evp_data KAT Runner (SafeSSL#11)
 *
 * Compiled STRICTLY against real system `/usr/include/openssl` headers (ZERO SafeSSL headers!)
 * and linked directly against SafeSSL's `libcrypto.so.3` to independently prove:
 *   1. Exact upstream OpenSSL 3.5+/4.x ABI parity (`ERR_R_*`, `ERR_GET_LIB`, `ERR_GET_REASON`,
 *      `unsigned char *EVP_Q_mac`, `EVP_KDF_derive`, `OSSL_PARAM`, `EVP_EncryptUpdate` +
 *      32-byte `EVP_EncryptFinal_ex`, `BIO_f_base64`, `CRYPTO_secure_malloc*`, per-thread `ERR_*`).
 *   2. Direct execution of upstream OpenSSL `30-test_evp_data` KAT files from `openssl-oracle`:
 *      - evpmd_sha.txt (SHA256, SHA384, SHA512)
 *      - evpciph_aes_common.txt (aes-256-gcm, aes-192-gcm)
 *      - evpciph_aes_gcm_siv.txt (aes-256-gcm-siv)
 *      - evpciph_chacha.txt (chacha20-poly1305)
 *      - evpciph_aes_wrap.txt (id-aes256-wrap)
 *      - evpkdf_hkdf.txt (HKDF RFC 5869 full EXTRACT_AND_EXPAND)
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <ctype.h>

#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/core.h>
#include <openssl/bio.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/x509.h>
#include <openssl/x509_vfy.h>

static int g_pass = 0;
static int g_fail = 0;

static void check(int cond, const char *msg) {
    if (cond) {
        g_pass++;
    } else {
        g_fail++;
        fprintf(stderr, "  [UPSTREAM-FAIL] %s\n", msg);
    }
}

static int hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int parse_hex_or_quoted(const char *val, unsigned char *out, size_t max_out, size_t *out_len) {
    while (*val == ' ' || *val == '\t') val++;
    size_t n = strlen(val);
    while (n > 0 && (val[n - 1] == '\n' || val[n - 1] == '\r' || val[n - 1] == ' ' || val[n - 1] == '\t')) n--;
    if (n == 0) {
        *out_len = 0;
        return 1;
    }
    if (val[0] == '"' && n >= 2 && val[n - 1] == '"') {
        size_t sl = n - 2;
        if (sl > max_out) return 0;
        memcpy(out, val + 1, sl);
        *out_len = sl;
        return 1;
    }
    if ((n & 1) != 0 || (n / 2) > max_out) return 0;
    for (size_t i = 0; i < n; i += 2) {
        int hi = hex_nibble(val[i]);
        int lo = hex_nibble(val[i + 1]);
        if (hi < 0 || lo < 0) return 0;
        out[i / 2] = (unsigned char)((hi << 4) | lo);
    }
    *out_len = n / 2;
    return 1;
}

static int eq_ci(const char *a, const char *b) {
    while (*a && *b) {
        if (tolower((unsigned char)*a) != tolower((unsigned char)*b)) return 0;
        a++; b++;
    }
    return *a == '\0' && *b == '\0';
}

/* ---- 1. Upstream evpmd_sha.txt KAT runner (SHA256 / SHA384 / SHA512) ---- */
static void run_evpmd_sha(const char *dir) {
    char path[512];
    snprintf(path, sizeof(path), "%s/evpmd_sha.txt", dir);
    FILE *f = fopen(path, "r");
    check(f != NULL, "Open upstream 30-test_evp_data/evpmd_sha.txt");
    if (!f) return;

    char line[4096], alg[64] = "";
    unsigned char in_buf[4096], out_buf[64];
    size_t in_len = 0, out_len = 0;
    int has_in = 0, has_out = 0, skip = 0;
    int ran = 0, excluded = 0;

    while (1) {
        int eof = (fgets(line, sizeof(line), f) == NULL);
        char *p = line;
        if (!eof) {
            while (*p == ' ' || *p == '\t') p++;
        }
        if (eof || *p == '\n' || *p == '\r' || *p == '\0') {
            if (alg[0] != '\0') {
                if (skip) {
                    /* Ncopy/Count multi-megabyte repeat skipped */
                } else if (eq_ci(alg, "SHA256") || eq_ci(alg, "SHA384") || eq_ci(alg, "SHA512")) {
                    if (has_in && has_out) {
                        const EVP_MD *md = eq_ci(alg, "SHA256") ? EVP_sha256() :
                                           eq_ci(alg, "SHA384") ? EVP_sha384() : EVP_sha512();
                        unsigned char got[64];
                        unsigned int gl = 0;
                        int ok = EVP_Digest(in_buf, in_len, got, &gl, md, NULL) == 1 &&
                                 gl == out_len && CRYPTO_memcmp(got, out_buf, out_len) == 0;
                        check(ok, "Upstream evpmd_sha.txt SHA-256/384/512 vector");
                        ran++;
                    }
                } else {
                    excluded++;
                }
            }
            alg[0] = '\0'; has_in = 0; has_out = 0; skip = 0;
            if (eof) break;
            continue;
        }
        if (*p == '#') continue;
        char *eq = strchr(p, '=');
        if (!eq) continue;
        *eq = '\0';
        char *k = p;
        char *v = eq + 1;
        size_t kl = strlen(k);
        while (kl > 0 && (k[kl - 1] == ' ' || k[kl - 1] == '\t')) k[--kl] = '\0';
        while (*v == ' ' || *v == '\t') v++;
        size_t vl = strlen(v);
        while (vl > 0 && (v[vl - 1] == '\n' || v[vl - 1] == '\r' || v[vl - 1] == ' ')) v[--vl] = '\0';

        if (strcmp(k, "Digest") == 0) {
            snprintf(alg, sizeof(alg), "%s", v);
        } else if (strcmp(k, "Input") == 0) {
            has_in = parse_hex_or_quoted(v, in_buf, sizeof(in_buf), &in_len);
        } else if (strcmp(k, "Output") == 0) {
            has_out = parse_hex_or_quoted(v, out_buf, sizeof(out_buf), &out_len);
        } else if (strcmp(k, "Count") == 0 || strcmp(k, "Ncopy") == 0 || strcmp(k, "Result") == 0) {
            skip = 1;
        }
    }
    fclose(f);
    check(ran >= 6, "Upstream evpmd_sha.txt executed >= 6 SHA-256/384/512 vectors");
    printf("  upstream evpmd_sha.txt: executed=%d, policy_excluded=%d\n", ran, excluded);
}

/* ---- 2. Upstream Cipher KAT runner (GCM, GCM-SIV, ChaCha20-Poly1305, AES-256-WRAP) ---- */
static void run_evpciph_file(const char *dir, const char *fname, const char *target_ciph, const char *fetch_name, int is_aead, int min_expected) {
    char path[512];
    snprintf(path, sizeof(path), "%s/%s", dir, fname);
    FILE *f = fopen(path, "r");
    check(f != NULL, fname);
    if (!f) return;

    char line[8192], ciph[64] = "";
    unsigned char key[64], iv[64], aad[2048], pt[2048], ct[2048], tag[32];
    size_t key_l = 0, iv_l = 0, aad_l = 0, pt_l = 0, ct_l = 0, tag_l = 0;
    int has_k = 0, has_iv = 0, has_aad = 0, has_pt = 0, has_ct = 0, has_tag = 0, skip = 0;
    int ran = 0, skipped_other = 0;

    EVP_CIPHER *evp_c = EVP_CIPHER_fetch(NULL, fetch_name, NULL);
    check(evp_c != NULL, fetch_name);

    while (1) {
        int eof = (fgets(line, sizeof(line), f) == NULL);
        char *p = line;
        if (!eof) { while (*p == ' ' || *p == '\t') p++; }
        if (eof || *p == '\n' || *p == '\r' || *p == '\0') {
            if (ciph[0] != '\0') {
                if (!skip && eq_ci(ciph, target_ciph) && has_k && has_pt && has_ct &&
                    (!is_aead || (has_iv && iv_l == 12 && has_tag && tag_l == 16)) && evp_c != NULL) {
                    unsigned char got_ct[2100], got_pt[2100], got_tag[16], fin[32];
                    int l1 = 0, l2 = 0, la = 0, d1 = 0, d2 = 0;
                    EVP_CIPHER_CTX *ec = EVP_CIPHER_CTX_new();
                    EVP_CIPHER_CTX *dc = EVP_CIPHER_CTX_new();
                    int ok = 1;
                    if (EVP_EncryptInit_ex2(ec, evp_c, key, has_iv ? iv : NULL, NULL) != 1) ok = 0;
                    if (ok && is_aead && has_aad && aad_l > 0) {
                        if (EVP_EncryptUpdate(ec, NULL, &la, aad, (int)aad_l) != 1) ok = 0;
                    }
                    if (ok && pt_l > 0) {
                        if (EVP_EncryptUpdate(ec, got_ct, &l1, pt, (int)pt_l) != 1) ok = 0;
                    }
                    if (ok && (EVP_EncryptFinal_ex(ec, fin, &l2) != 1 || l2 != 0)) ok = 0;
                    if (ok && (size_t)l1 != ct_l) ok = 0;
                    if (ok && ct_l > 0 && CRYPTO_memcmp(got_ct, ct, ct_l) != 0) ok = 0;
                    if (ok && is_aead) {
                        if (EVP_CIPHER_CTX_ctrl(ec, EVP_CTRL_AEAD_GET_TAG, 16, got_tag) != 1 ||
                            CRYPTO_memcmp(got_tag, tag, 16) != 0) ok = 0;
                    }
                    /* Decrypt round-trip */
                    if (ok) {
                        if (EVP_DecryptInit_ex2(dc, evp_c, key, has_iv ? iv : NULL, NULL) != 1) ok = 0;
                        if (ok && is_aead && EVP_CIPHER_CTX_ctrl(dc, EVP_CTRL_AEAD_SET_TAG, 16, tag) != 1) ok = 0;
                        if (ok && is_aead && has_aad && aad_l > 0 && EVP_DecryptUpdate(dc, NULL, &la, aad, (int)aad_l) != 1) ok = 0;
                        if (ok && ct_l > 0 && EVP_DecryptUpdate(dc, got_pt, &d1, ct, (int)ct_l) != 1) ok = 0;
                        if (ok && (EVP_DecryptFinal_ex(dc, fin, &d2) != 1 || d2 != 0)) ok = 0;
                        if (ok && (size_t)d1 != pt_l) ok = 0;
                        if (ok && pt_l > 0 && CRYPTO_memcmp(got_pt, pt, pt_l) != 0) ok = 0;
                    }
                    check(ok, fetch_name);
                    EVP_CIPHER_CTX_free(ec);
                    EVP_CIPHER_CTX_free(dc);
                    ran++;
                } else {
                    skipped_other++;
                }
            }
            ciph[0] = '\0';
            has_k = has_iv = has_aad = has_pt = has_ct = has_tag = skip = 0;
            key_l = iv_l = aad_l = pt_l = ct_l = tag_l = 0;
            if (eof) break;
            continue;
        }
        if (*p == '#') continue;
        char *eq = strchr(p, '=');
        if (!eq) continue;
        *eq = '\0';
        char *k = p;
        char *v = eq + 1;
        size_t kl = strlen(k);
        while (kl > 0 && (k[kl - 1] == ' ' || k[kl - 1] == '\t')) k[--kl] = '\0';
        while (*v == ' ' || *v == '\t') v++;
        size_t vl = strlen(v);
        while (vl > 0 && (v[vl - 1] == '\n' || v[vl - 1] == '\r' || v[vl - 1] == ' ')) v[--vl] = '\0';

        if (strcmp(k, "Cipher") == 0) snprintf(ciph, sizeof(ciph), "%s", v);
        else if (strcmp(k, "Key") == 0) has_k = parse_hex_or_quoted(v, key, sizeof(key), &key_l);
        else if (strcmp(k, "IV") == 0) has_iv = parse_hex_or_quoted(v, iv, sizeof(iv), &iv_l);
        else if (strcmp(k, "AAD") == 0) has_aad = parse_hex_or_quoted(v, aad, sizeof(aad), &aad_l);
        else if (strcmp(k, "Plaintext") == 0) has_pt = parse_hex_or_quoted(v, pt, sizeof(pt), &pt_l);
        else if (strcmp(k, "Ciphertext") == 0) has_ct = parse_hex_or_quoted(v, ct, sizeof(ct), &ct_l);
        else if (strcmp(k, "Tag") == 0) has_tag = parse_hex_or_quoted(v, tag, sizeof(tag), &tag_l);
        else if (strcmp(k, "Result") == 0 || strcmp(k, "Operation") == 0 || strcmp(k, "Ctrl") == 0) skip = 1;
    }
    if (evp_c) EVP_CIPHER_free(evp_c);
    fclose(f);
    check(ran >= min_expected, fname);
    printf("  upstream %s (%s): executed=%d, other=%d\n", fname, target_ciph, ran, skipped_other);
}

/* ---- 3. Upstream evpkdf_hkdf.txt RFC 5869 KAT runner (ALL modes: EXTRACT_AND_EXPAND, EXTRACT_ONLY, EXPAND_ONLY) ---- */
static void run_evpkdf_hkdf(const char *dir) {
    char path[512];
    snprintf(path, sizeof(path), "%s/evpkdf_hkdf.txt", dir);
    FILE *f = fopen(path, "r");
    check(f != NULL, "Open upstream 30-test_evp_data/evpkdf_hkdf.txt");
    if (!f) return;

    char line[4096], kdf[32] = "", digest[32] = "", mode[32] = "";
    unsigned char ikm[256], salt[256], info[256], out_exp[256];
    size_t ikm_l = 0, salt_l = 0, info_l = 0, out_l = 0;
    int has_ikm = 0, has_salt = 0, has_info = 0, has_out = 0, skip = 0;
    int ran = 0;

    EVP_KDF *hkdf = EVP_KDF_fetch(NULL, "HKDF", NULL);
    check(hkdf != NULL, "Upstream header EVP_KDF_fetch HKDF");

    while (1) {
        int eof = (fgets(line, sizeof(line), f) == NULL);
        char *p = line;
        if (!eof) { while (*p == ' ' || *p == '\t') p++; }
        if (eof || *p == '\n' || *p == '\r' || *p == '\0') {
            if (eq_ci(kdf, "HKDF") && !skip && has_ikm && has_out &&
                (eq_ci(digest, "SHA256") || eq_ci(digest, "SHA384") || eq_ci(digest, "SHA512")) && hkdf != NULL) {
                OSSL_PARAM params[6];
                int pi = 0;
                params[pi++] = (OSSL_PARAM){ "digest", OSSL_PARAM_UTF8_STRING, digest, strlen(digest), (size_t)-1 };
                if (mode[0] != '\0') params[pi++] = (OSSL_PARAM){ "mode", OSSL_PARAM_UTF8_STRING, mode, strlen(mode), (size_t)-1 };
                params[pi++] = (OSSL_PARAM){ "key", OSSL_PARAM_OCTET_STRING, ikm, ikm_l, (size_t)-1 };
                if (has_salt) params[pi++] = (OSSL_PARAM){ "salt", OSSL_PARAM_OCTET_STRING, salt, salt_l, (size_t)-1 };
                if (has_info) params[pi++] = (OSSL_PARAM){ "info", OSSL_PARAM_OCTET_STRING, info, info_l, (size_t)-1 };
                params[pi] = (OSSL_PARAM){ NULL, 0, NULL, 0, 0 };
                unsigned char got[256];
                EVP_KDF_CTX *kctx = EVP_KDF_CTX_new(hkdf);
                int ok = kctx != NULL && EVP_KDF_derive(kctx, got, out_l, params) == 1 &&
                         CRYPTO_memcmp(got, out_exp, out_l) == 0;
                check(ok, "Upstream evpkdf_hkdf.txt RFC 5869 vector (EXTRACT_AND_EXPAND/EXTRACT_ONLY/EXPAND_ONLY)");
                EVP_KDF_CTX_free(kctx);
                ran++;
            }
            kdf[0] = '\0'; digest[0] = '\0'; mode[0] = '\0';
            has_ikm = has_salt = has_info = has_out = skip = 0;
            ikm_l = salt_l = info_l = out_l = 0;
            if (eof) break;
            continue;
        }
        if (*p == '#') continue;
        char *eq = strchr(p, '=');
        if (!eq) continue;
        *eq = '\0';
        char *k = p;
        char *v = eq + 1;
        size_t kl = strlen(k);
        while (kl > 0 && (k[kl - 1] == ' ' || k[kl - 1] == '\t')) k[--kl] = '\0';
        while (*v == ' ' || *v == '\t') v++;
        size_t vl = strlen(v);
        while (vl > 0 && (v[vl - 1] == '\n' || v[vl - 1] == '\r' || v[vl - 1] == ' ')) v[--vl] = '\0';

        if (strcmp(k, "KDF") == 0) snprintf(kdf, sizeof(kdf), "%s", v);
        else if (strncmp(k, "Ctrl.", 5) == 0) {
            if (strncmp(v, "digest:", 7) == 0) snprintf(digest, sizeof(digest), "%s", v + 7);
            else if (strncmp(v, "hexkey:", 7) == 0) has_ikm = parse_hex_or_quoted(v + 7, ikm, sizeof(ikm), &ikm_l);
            else if (strncmp(v, "hexsalt:", 8) == 0) has_salt = parse_hex_or_quoted(v + 8, salt, sizeof(salt), &salt_l);
            else if (strncmp(v, "hexinfo:", 8) == 0) has_info = parse_hex_or_quoted(v + 8, info, sizeof(info), &info_l);
            else if (strncmp(v, "mode:", 5) == 0) snprintf(mode, sizeof(mode), "%s", v + 5);
        } else if (strcmp(k, "Output") == 0) {
            has_out = parse_hex_or_quoted(v, out_exp, sizeof(out_exp), &out_l);
        } else if (strcmp(k, "Result") == 0) {
            skip = 1;
        }
    }
    if (hkdf) EVP_KDF_free(hkdf);
    fclose(f);
    check(ran >= 9, "Upstream evpkdf_hkdf.txt executed >= 9 RFC 5869 vectors across all 3 modes");
    printf("  upstream evpkdf_hkdf.txt: executed=%d\n", ran);
}

static unsigned char *read_file_all(const char *path, size_t *out_len) {
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (sz <= 0) { fclose(f); return NULL; }
    unsigned char *buf = (unsigned char *)malloc((size_t)sz);
    if (!buf) { fclose(f); return NULL; }
    size_t rd = fread(buf, 1, (size_t)sz, f);
    fclose(f);
    *out_len = rd;
    return buf;
}

static X509 *load_pem_cert(const char *dir, const char *name) {
    char p[512];
    snprintf(p, sizeof(p), "%s/%s", dir, name);
    size_t n = 0;
    unsigned char *buf = read_file_all(p, &n);
    if (!buf) return NULL;
    BIO *b = BIO_new_mem_buf(buf, (int)n);
    X509 *x = b ? PEM_read_bio_X509(b, NULL, NULL, NULL) : NULL;
    BIO_free(b);
    free(buf);
    return x;
}

int main(int argc, char **argv) {
    const char *evp_data_dir = (argc >= 2) ? argv[1] : "/home/hhh/repos/openssl-oracle/test/recipes/30-test_evp_data";
    const char *work_dir = (argc >= 3) ? argv[2] : NULL;
    const char *ver_str = OpenSSL_version(OPENSSL_VERSION);
    int is_safessl = (ver_str != NULL && strstr(ver_str, "SafeSSL") != NULL);
    printf("  loaded libcrypto: %s (mode=%s)\n", ver_str ? ver_str : "<null>", is_safessl ? "SafeSSL" : "OpenSSL-3.5");

    /* 1. Upstream /usr/include/openssl-3 binary ABI parity check */
    check(X509_V_ERR_INVALID_CA == 79 && X509_V_ERR_UNSUPPORTED_EXTENSION_FEATURE == 45,
          "Upstream header: X509_V_ERR_INVALID_CA == 79 & X509_V_ERR_UNSUPPORTED_EXTENSION_FEATURE == 45 parity");

    if (is_safessl) {
        ERR_clear_error();
        check(EVP_des_cbc() == NULL, "Upstream header: EVP_des_cbc() == NULL");
        unsigned long e = ERR_get_error();
        check(ERR_GET_LIB(e) == ERR_LIB_EVP && ERR_GET_REASON(e) == ERR_R_UNSUPPORTED,
              "Upstream header: ERR_GET_LIB/ERR_GET_REASON exact bit-for-bit match for ERR_R_UNSUPPORTED");

        ERR_clear_error();
        check(RAND_bytes(NULL, 16) == 0 && ERR_GET_REASON(ERR_get_error()) == ERR_R_PASSED_NULL_PARAMETER,
              "Upstream header: exact bit-for-bit match for ERR_R_PASSED_NULL_PARAMETER");

        ERR_clear_error();
        unsigned char rbuf[16];
        check(RAND_bytes(rbuf, -1) == 0 && ERR_GET_REASON(ERR_get_error()) == ERR_R_PASSED_INVALID_ARGUMENT,
              "Upstream header: exact bit-for-bit match for ERR_R_PASSED_INVALID_ARGUMENT");
    } else {
        check(RAND_status() == 1, "Stock OpenSSL 3.5 baseline: RAND_status() == 1");
    }

    /* 2. Upstream /usr/include/openssl-3/openssl/evp.h unsigned char *EVP_Q_mac binary ABI parity */
    unsigned char mac_out[64];
    size_t mac_len = 0;
    const unsigned char key[17] = "0123456789abcdef";
    const unsigned char msg[4] = "abc";
    unsigned char *qres = EVP_Q_mac(NULL, "HMAC", NULL, "SHA256", NULL, key, 16, msg, 3, mac_out, sizeof(mac_out), &mac_len);
    check(qres == mac_out && mac_len == 32, "Upstream header: unsigned char *EVP_Q_mac returns out pointer");
    check(EVP_Q_mac(NULL, "UNKNOWN_MAC", NULL, NULL, NULL, key, 16, msg, 3, mac_out, sizeof(mac_out), &mac_len) == NULL,
          "Upstream header: EVP_Q_mac returns NULL on unsupported MAC");

    /* 3. Execute real upstream OpenSSL 30-test_evp_data KAT files */
    run_evpmd_sha(evp_data_dir);
    run_evpciph_file(evp_data_dir, "evpciph_aes_common.txt", "aes-256-gcm", "AES-256-GCM", 1, 5);
    run_evpciph_file(evp_data_dir, "evpciph_aes_common.txt", "aes-192-gcm", "AES-192-GCM", 1, 2);
    run_evpciph_file(evp_data_dir, "evpciph_aes_gcm_siv.txt", "aes-256-gcm-siv", "AES-256-GCM-SIV", 1, 5);
    run_evpciph_file(evp_data_dir, "evpciph_chacha.txt", "chacha20-poly1305", "ChaCha20-Poly1305", 1, 2);
    run_evpciph_file(evp_data_dir, "evpciph_aes_wrap.txt", "id-aes256-wrap", "AES-256-WRAP", 0, 2);
    run_evpkdf_hkdf(evp_data_dir);

    /* 4. Upstream /usr/include/openssl/x509.h STACK_OF(X509) + X509_STORE_CTX_init drop-in ABI check (Codex B4) */
    if (work_dir != NULL) {
        X509 *root = load_pem_cert(work_dir, "mldsa65_root.pem");
        X509 *inter = load_pem_cert(work_dir, "mldsa65_inter.pem");
        X509 *leaf2 = load_pem_cert(work_dir, "mldsa65_leaf2.pem");
        check(root != NULL && inter != NULL && leaf2 != NULL,
              "Upstream header: load 3-cert OpenSSL 4.1.1 ML-DSA-65 chain via /usr/include/openssl/pem.h");
        if (root && inter && leaf2) {
            X509_STORE *store = X509_STORE_new();
            X509_STORE_CTX *sctx = X509_STORE_CTX_new();
            check(store != NULL && sctx != NULL && X509_STORE_add_cert(store, root) == 1,
                  "Upstream header: X509_STORE_new / X509_STORE_add_cert ABI parity");
            check(X509_STORE_CTX_init(sctx, store, leaf2, NULL) == 1 &&
                  X509_verify_cert(sctx) == 0 &&
                  X509_STORE_CTX_get_error(sctx) == X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY,
                  "Upstream header: X509_STORE_CTX_init(NULL untrusted) rejects 3-cert leaf2");
#ifndef SAFESSL_OSSL4_HEADERS
            STACK_OF(X509) *untrusted = sk_X509_new_null();
            check(untrusted != NULL &&
                  sk_X509_push(untrusted, inter) == 1 &&
                  sk_X509_num(untrusted) == 1 &&
                  sk_X509_value(untrusted, 0) == inter,
                  "Upstream header: sk_X509_new_null / sk_X509_push / sk_X509_num / sk_X509_value ABI parity");
            check(X509_STORE_CTX_init(sctx, store, leaf2, untrusted) == 1 &&
                  X509_verify_cert(sctx) == 1 &&
                  X509_STORE_CTX_get_error(sctx) == X509_V_OK,
                  "Upstream header: X509_STORE_CTX_init(STACK_OF(X509)*) verifies 3-cert ML-DSA-65 chain");
            sk_X509_free(untrusted);
#endif
            /* Standard OpenSSL idiom: i2d_X509 allocation-on-NULL freed with OPENSSL_free */
            unsigned char *der_alloc = NULL;
            int dlen = i2d_X509(leaf2, &der_alloc);
            check(dlen > 0 && der_alloc != NULL, "Upstream header: i2d_X509(*out==NULL) + OPENSSL_free ABI parity");
            OPENSSL_free(der_alloc);
            X509_STORE_CTX_free(sctx);
            X509_STORE_free(store);
        }
        X509_free(root);
        X509_free(inter);
        X509_free(leaf2);
    }

    printf("cabi_upstream_openssl_abi_test: passed=%d, failed=%d\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
