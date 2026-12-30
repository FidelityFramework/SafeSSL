/*
 * SafrSSL#12 C11 libssl C-ABI Consumer & Adversarial Test Suite
 * Compiled with: cc -std=c11 -Wall -Wextra -Werror
 * Executed dynamically (-lssl -lcrypto), statically (libssl.a + libcrypto.a),
 * and under AddressSanitizer + LeakSanitizer (-fsanitize=address,leak),
 * plus live TCP interop modes (--client / --server) against stock OpenSSL 4.1.1.
 */
#define _POSIX_C_SOURCE 200809L
#include <openssl/ssl.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/bio.h>
#include <openssl/evp.h>
#include <openssl/x509.h>
#include <openssl/safrssl.h>

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <malloc.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

/* Exact OpenSSL 3.5.10 TLSEXT_nid_unknown | wire_group_id values */
#define EXPECTED_NID_X25519MLKEM768  0x010011ecL
#define EXPECTED_NID_MLKEM768        0x01000201L
#define EXPECTED_NID_MLKEM1024       0x01000202L

static int g_pass = 0;
static int g_fail = 0;

static void check(int cond, const char *desc) {
    if (cond) {
        g_pass++;
        printf("  [PASS] %s\n", desc);
    } else {
        g_fail++;
        fprintf(stderr, "  [FAIL] %s\n", desc);
    }
}

static void drain_errors(void) {
    while (ERR_get_error() != 0) {}
}

/* Independent 4-BIO transport forwarding (strict single-owner BIO lifetime per SSL*) */
static void forward_bio(BIO *src, BIO *dst) {
    unsigned char tmp[4096];
    for (;;) {
        size_t pend = BIO_ctrl_pending(src);
        if (pend == 0) break;
        int want = pend > sizeof(tmp) ? (int)sizeof(tmp) : (int)pend;
        int n = BIO_read(src, tmp, want);
        if (n <= 0) break;
        BIO_write(dst, tmp, n);
    }
}

static int pump_bio_handshake(SSL *cli, SSL *srv, BIO *cli_w, BIO *srv_r, BIO *srv_w, BIO *cli_r,
                              int *cli_ret_out, int *srv_ret_out) {
    int cr = -1, sr = -1;
    for (int iter = 0; iter < 64; iter++) {
        if (!SSL_is_init_finished(cli)) {
            cr = SSL_connect(cli);
            forward_bio(cli_w, srv_r);
            if (cr <= 0) {
                int ce = SSL_get_error(cli, cr);
                if (ce != SSL_ERROR_WANT_READ && ce != SSL_ERROR_WANT_WRITE) {
                    if (cli_ret_out) *cli_ret_out = cr;
                    if (srv_ret_out) *srv_ret_out = sr;
                    return 0;
                }
            }
        } else {
            cr = 1;
        }
        if (!SSL_is_init_finished(srv)) {
            sr = SSL_accept(srv);
            forward_bio(srv_w, cli_r);
            if (sr <= 0) {
                int se = SSL_get_error(srv, sr);
                if (se != SSL_ERROR_WANT_READ && se != SSL_ERROR_WANT_WRITE) {
                    if (cli_ret_out) *cli_ret_out = cr;
                    if (srv_ret_out) *srv_ret_out = sr;
                    return 0;
                }
            }
        } else {
            sr = 1;
        }
        if (SSL_is_init_finished(cli) && SSL_is_init_finished(srv)) {
            if (cli_ret_out) *cli_ret_out = 1;
            if (srv_ret_out) *srv_ret_out = 1;
            return 1;
        }
    }
    if (cli_ret_out) *cli_ret_out = cr;
    if (srv_ret_out) *srv_ret_out = sr;
    return 0;
}

static int dummy_verify_cb(int preverify_ok, X509_STORE_CTX *ctx) {
    (void)ctx;
    return preverify_ok;
}

/* =========================================================================
 * Test 0: SafrSSL#55 pre/post-SSL_CTX_new SSL_R_UNKNOWN_COMMAND loading
 * ========================================================================= */
static void test_ssl_errstr_loading(void) {
    printf("=== Test 0: SafrSSL#55 SSL_R_UNKNOWN_COMMAND pre/post-SSL_CTX_new ===\n");
    unsigned long e_ssl = (((unsigned long)ERR_LIB_SSL & (unsigned long)ERR_LIB_MASK) << ERR_LIB_OFFSET) | 139UL;
    unsigned long e_ssl_flag = e_ssl | (unsigned long)ERR_RFLAG_FATAL;
    char pre41[41], pre42[42];
    ERR_error_string_n(e_ssl, pre41, sizeof(pre41));
    ERR_error_string_n(e_ssl, pre42, sizeof(pre42));
    check(ERR_reason_error_string(e_ssl) == NULL &&
          strcmp(pre41, "err:a00008b:14:0:8b") == 0 &&
          strcmp(pre42, "error:0A00008B:SSL routines::reason(139)") == 0,
          "SafrSSL#55: pre-SSL_CTX_new 0x0A00008B returns NULL / reason(139) (41B/42B)");

    SSL_CTX *bad = SSL_CTX_new(NULL);
    char null42[42];
    ERR_error_string_n(e_ssl, null42, sizeof(null42));
    check(bad == NULL &&
          ERR_reason_error_string(e_ssl) == NULL &&
          strcmp(null42, "error:0A00008B:SSL routines::reason(139)") == 0,
          "SafrSSL#55: failed SSL_CTX_new(NULL) leaves SSL error strings unloaded (NULL / reason(139))");
    drain_errors();

    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    char post45[45], post46[46];
    ERR_error_string_n(e_ssl, post45, sizeof(post45));
    ERR_error_string_n(e_ssl, post46, sizeof(post46));
    const char *post_rsn = ERR_reason_error_string(e_ssl);
    check(ctx != NULL &&
          post_rsn != NULL && strcmp(post_rsn, "unknown command") == 0 &&
          strcmp(post45, "err:a00008b:14:0:8b") == 0 &&
          strcmp(post46, "error:0A00008B:SSL routines::unknown command") == 0,
          "SafrSSL#55: post-SSL_CTX_new 0x0A00008B loads unknown command (45B/46B exact-fit)");

    char fl41[41], fl42[42];
    ERR_error_string_n(e_ssl_flag, fl41, sizeof(fl41));
    ERR_error_string_n(e_ssl_flag, fl42, sizeof(fl42));
    check(ERR_reason_error_string(e_ssl_flag) == NULL &&
          strcmp(fl41, "err:a04008b:14:0:4008b") == 0 &&
          strcmp(fl42, "error:0A04008B:SSL routines::reason(139)") == 0,
          "SafrSSL#55: post-SSL_CTX_new flagged 0x0A04008B stays NULL / reason(139) (41B/42B)");

    if (ctx) SSL_CTX_free(ctx);
}

/* =========================================================================
 * Test 1: Policy, TLS 1.3-Only Enforcement & Classical Downgrade Refusal
 * ========================================================================= */
static void test_policy_and_downgrade_refusal(const char *p256_cert, const char *srv_cert, const char *srv_key, const char *other_key) {
    printf("=== Test 1: Policy, TLS 1.3-only & classical refusal ===\n");
    drain_errors();

    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    check(ctx != NULL, "SSL_CTX_new(TLS_client_method()) succeeds");
    check(SSL_CTX_get_min_proto_version(ctx) == TLS1_3_VERSION, "default min proto == TLS1_3_VERSION (0x0304)");
    check(SSL_CTX_get_max_proto_version(ctx) == TLS1_3_VERSION, "default max proto == TLS1_3_VERSION (0x0304)");
    check(SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION) == 1, "min proto TLS1_3_VERSION accepted");
    check(SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION) == 1, "max proto TLS1_3_VERSION accepted");

    drain_errors();
    check(SSL_CTX_set_max_proto_version(ctx, TLS1_2_VERSION) == 0, "SSL_CTX_set_max_proto_version(TLS1_2_VERSION) refused");
    unsigned long e = ERR_get_error();
    check(ERR_GET_LIB(e) == ERR_LIB_SSL && ERR_GET_REASON(e) == ERR_R_UNSUPPORTED,
          "TLS 1.2 max version refusal pushes ERR_LIB_SSL/ERR_R_UNSUPPORTED");
    const char *lib_str = ERR_lib_error_string(e);
    check(lib_str != NULL && strcmp(lib_str, "SSL routines") == 0,
          "ERR_lib_error_string(ERR_LIB_SSL) == 'SSL routines'");

    drain_errors();
    check(SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION) == 0, "SSL_CTX_set_min_proto_version(TLS1_2_VERSION) refused");
    check(ERR_GET_REASON(ERR_get_error()) == ERR_R_UNSUPPORTED, "TLS 1.2 min version refusal reason == ERR_R_UNSUPPORTED");

    drain_errors();
    check(SSL_CTX_set_options(ctx, SSL_OP_NO_TLSv1_3) == 0, "SSL_OP_NO_TLSv1_3 refused");
    check(ERR_GET_REASON(ERR_get_error()) == ERR_R_UNSUPPORTED, "SSL_OP_NO_TLSv1_3 reason == ERR_R_UNSUPPORTED");
    uint64_t opts = SSL_CTX_set_options(ctx, SSL_OP_NO_TLSv1_2);
    check((opts & SSL_OP_NO_TLSv1_2) != 0 && (opts & SSL_OP_NO_TLSv1_3) == 0,
          "SSL_CTX_set_options(SSL_OP_NO_TLSv1_2) preserves legacy-disable mask");
    check(SSL_CTX_get_options(ctx) == opts, "SSL_CTX_get_options matches");

    drain_errors();
    check(SSL_CTX_set_cipher_list(ctx, "ECDHE-RSA-AES256-GCM-SHA384") == 0, "SSL_CTX_set_cipher_list(classical) refused");
    check(ERR_GET_REASON(ERR_get_error()) == ERR_R_UNSUPPORTED, "classical cipher_list reason == ERR_R_UNSUPPORTED");

    drain_errors();
    check(SSL_CTX_set1_groups_list(ctx, "P-256:X25519") == 0, "SSL_CTX_set1_groups_list(P-256:X25519) refused");
    check(ERR_GET_REASON(ERR_get_error()) == ERR_R_UNSUPPORTED, "classical groups_list reason == ERR_R_UNSUPPORTED");

    check(SSL_CTX_set1_groups_list(ctx, "X25519MLKEM768:MLKEM1024:MLKEM768") == 1,
          "SSL_CTX_set1_groups_list(PQ groups) accepted");

    drain_errors();
    check(SSL_CTX_set_ciphersuites(ctx, "TLS_AES_128_GCM_SHA256") == 0,
          "TLS_AES_128_GCM_SHA256 refused without Tier Amber opt-in");
    check(ERR_GET_REASON(ERR_get_error()) == SAFRSSL_ERR_R_AMBER_OPT_IN_REQUIRED,
          "AES-128-GCM refusal reason == SAFRSSL_ERR_R_AMBER_OPT_IN_REQUIRED");
    check(SAFRSSL_SSL_CTX_set_amber_opt_in(ctx, SAFRSSL_OPT_ALLOW_AES_128_GCM) == 1,
          "SAFRSSL_SSL_CTX_set_amber_opt_in(AES_128_GCM) succeeds");
    check(SSL_CTX_set_ciphersuites(ctx, "TLS_AES_128_GCM_SHA256") == 1,
          "TLS_AES_128_GCM_SHA256 admitted after Tier Amber opt-in");
    check(SAFRSSL_SSL_CTX_get_last_warning(ctx) == SAFRSSL_WARN_GROVER_128_MARGIN,
          "Tier Amber Grover warning recorded on SSL_CTX");

    check(SAFRSSL_SSL_CTX_set_security_profile(ctx, SAFRSSL_PROFILE_CNSA_2_0) == 1,
          "SAFRSSL_SSL_CTX_set_security_profile(CNSA_2_0) succeeds");
    check(SSL_CTX_set1_groups_list(ctx, "X25519MLKEM768") == 0,
          "CNSA-2.0 profile rejects hybrid X25519MLKEM768");
    check(SSL_CTX_set1_groups_list(ctx, "MLKEM1024") == 1,
          "CNSA-2.0 profile accepts pure MLKEM1024");

    /* ALPN negative: 9-entry wire list exceeds bounded 8-entry cap -> explicit refusal (zero silent truncation) */
    const unsigned char alpn_9[] = {
        1,'a', 1,'b', 1,'c', 1,'d', 1,'e', 1,'f', 1,'g', 1,'h', 1,'i'
    };
    drain_errors();
    check(SSL_CTX_set_alpn_protos(ctx, alpn_9, sizeof(alpn_9)) == 1 &&
          ERR_GET_REASON(ERR_get_error()) == ERR_R_PASSED_INVALID_ARGUMENT,
          "ALPN 9-entry list refused with ERR_R_PASSED_INVALID_ARGUMENT (zero silent truncation)");

    drain_errors();
    check(SSL_CTX_use_certificate_file(ctx, p256_cert, SSL_FILETYPE_PEM) == 0,
          "SSL_CTX_use_certificate_file rejects classical P-256 certificate");
    check(ERR_GET_REASON(ERR_get_error()) == SAFRSSL_ERR_R_LEGACY_KEY_RETIRED,
          "P-256 certificate refusal reason == SAFRSSL_ERR_R_LEGACY_KEY_RETIRED");

    SSL_CTX *kctx = SSL_CTX_new(TLS_server_method());
    check(kctx != NULL, "SSL_CTX_new(TLS_server_method()) succeeds");
    check(SSL_CTX_use_certificate_file(kctx, srv_cert, SSL_FILETYPE_PEM) == 1,
          "SSL_CTX_use_certificate_file(ML-DSA-65) succeeds");
    check(SSL_CTX_use_PrivateKey_file(kctx, other_key, SSL_FILETYPE_PEM) == 1,
          "SSL_CTX_use_PrivateKey_file(mismatched ML-DSA-65 key) loads");
    check(SSL_CTX_check_private_key(kctx) == 0,
          "SSL_CTX_check_private_key detects mismatched ML-DSA-65 key");
    check(SSL_CTX_use_PrivateKey_file(kctx, srv_key, SSL_FILETYPE_PEM) == 1,
          "SSL_CTX_use_PrivateKey_file(matching ML-DSA-65 key) loads");
    check(SSL_CTX_check_private_key(kctx) == 1,
          "SSL_CTX_check_private_key proves matching ML-DSA-65 key");

    /* Cross-library X509* & EVP_PKEY* handoff from libcrypto into libssl */
    FILE *fc = fopen(srv_cert, "rb");
    FILE *fk = fopen(srv_key, "rb");
    unsigned char cbuf[16384], kbuf[16384];
    size_t clen = fc ? fread(cbuf, 1, sizeof(cbuf), fc) : 0;
    size_t klen = fk ? fread(kbuf, 1, sizeof(kbuf), fk) : 0;
    if (fc) fclose(fc);
    if (fk) fclose(fk);
    BIO *cbio = BIO_new_mem_buf(cbuf, (int)clen);
    BIO *kbio = BIO_new_mem_buf(kbuf, (int)klen);
    X509 *x509 = PEM_read_bio_X509(cbio, NULL, NULL, NULL);
    EVP_PKEY *pkey = PEM_read_bio_PrivateKey(kbio, NULL, NULL, NULL);
    SSL_CTX *hctx = SSL_CTX_new(TLS_server_method());
    check(x509 != NULL && pkey != NULL && hctx != NULL, "libcrypto PEM_read_bio_X509/PrivateKey materialize handles");
    check(SSL_CTX_use_certificate(hctx, x509) == 1, "SSL_CTX_use_certificate accepts live libcrypto X509*");
    check(SSL_CTX_use_PrivateKey(hctx, pkey) == 1, "SSL_CTX_use_PrivateKey accepts live libcrypto EVP_PKEY*");
    check(SSL_CTX_check_private_key(hctx) == 1, "SSL_CTX_check_private_key succeeds after X509*/EVP_PKEY* handoff");
    SSL_CTX_free(hctx);
    X509_free(x509);
    EVP_PKEY_free(pkey);
    BIO_free_all(cbio);
    BIO_free_all(kbio);

    SSL_CTX_free(kctx);
    SSL_CTX_free(ctx);
}

/* =========================================================================
 * Test 2: Layer-2 Handle Safety, Fail-Closed Callback Poisoning & SNI Stress
 * ========================================================================= */
static void test_handle_safety_and_callback_poison(const char *ca_pem, const char *srv_cert, const char *srv_key, const char *p256_cert) {
    printf("=== Test 2: Layer-2 handle safety, callback poisoning & SNI stress ===\n");
    drain_errors();

    SSL *forged = (SSL *)(uintptr_t)0x00000000deadbeefULL;
    unsigned char tmp[16];
    check(SSL_read(forged, tmp, 16) == -1, "forged SSL* rejected by SSL_read in Layer 2");
    check(ERR_GET_REASON(ERR_get_error()) == SAFRSSL_ERR_R_HANDLE_INVALID,
          "forged SSL* reason == SAFRSSL_ERR_R_HANDLE_INVALID");
    check(SSL_get_error(forged, -1) == SSL_ERROR_SSL, "SSL_get_error(forged) == SSL_ERROR_SSL");
    check(SSL_get_verify_result(forged) != X509_V_OK, "SSL_get_verify_result(forged) != X509_V_OK");
    check(SSL_get_verify_result(NULL) != X509_V_OK, "SSL_get_verify_result(NULL) != X509_V_OK");
    check(strcmp(SSL_CIPHER_get_name(NULL), "(NONE)") == 0, "SSL_CIPHER_get_name(NULL) == '(NONE)'");

    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    SSL *ssl = SSL_new(ctx);
    check(SSL_get_SSL_CTX(ssl) == ctx, "SSL_get_SSL_CTX returns parent SSL_CTX*");
    check(SSL_is_quic(ssl) == 0, "SSL_is_quic == 0 on TLS 1.3 connection");
    /* Codex B6 + SafrSSL#44: uninitialized SSL_shutdown fails closed (-1 / SSL_ERROR_SSL / SSL_R_UNINITIALIZED=276) without fabricating shutdown flags */
    drain_errors();
    int uninit_sd = SSL_shutdown(ssl);
    unsigned long uninit_err = ERR_get_error();
    check(uninit_sd == -1 && SSL_get_error(ssl, uninit_sd) == SSL_ERROR_SSL &&
          ERR_GET_REASON(uninit_err) == 276 &&
          SSL_get_shutdown(ssl) == 0,
          "SSL_shutdown prior to handshake initialization fails closed (-1 / SSL_ERROR_SSL / SSL_R_UNINITIALIZED=276, flags==0)");
    /* Codex B8: live non-NULL OSSL_LIB_CTX* positive control on SSL_CTX_new_ex */
    OSSL_LIB_CTX *live_lctx = OSSL_LIB_CTX_new();
    SSL_CTX *live_ex_ctx = SSL_CTX_new_ex(live_lctx, NULL, TLS_client_method());
    check(live_lctx != NULL && live_ex_ctx != NULL,
          "SSL_CTX_new_ex accepts live non-NULL OSSL_LIB_CTX* positive control");
    SSL_CTX_free(live_ex_ctx);
    OSSL_LIB_CTX_free(live_lctx);

    drain_errors();
    check(SSL_version((const SSL *)ctx) == 0, "type-confused SSL_CTX* rejected by SSL_version");
    check(ERR_GET_REASON(ERR_get_error()) == SAFRSSL_ERR_R_HANDLE_TYPE_MISMATCH,
          "cross-family handle reason == SAFRSSL_ERR_R_HANDLE_TYPE_MISMATCH");

    drain_errors();
    check(SSL_CTX_new_ex((OSSL_LIB_CTX *)(uintptr_t)0xdeadbeefULL, NULL, TLS_client_method()) == NULL &&
          ERR_GET_REASON(ERR_get_error()) == SAFRSSL_ERR_R_HANDLE_INVALID,
          "forged OSSL_LIB_CTX* rejected in Layer 2 by SSL_CTX_new_ex");
    drain_errors();
    check(SSL_CTX_use_certificate(ctx, (X509 *)ssl) == 0 &&
          ERR_GET_REASON(ERR_peek_last_error()) == SAFRSSL_ERR_R_HANDLE_TYPE_MISMATCH &&
          ERR_GET_REASON(ERR_get_error()) == SAFRSSL_ERR_R_HANDLE_TYPE_MISMATCH,
          "type-confused SSL* passed to SSL_CTX_use_certificate rejected in Layer 2");
    drain_errors();
    check(SSL_CTX_use_PrivateKey(ctx, (EVP_PKEY *)ctx) == 0 &&
          ERR_GET_REASON(ERR_peek_last_error()) == SAFRSSL_ERR_R_HANDLE_TYPE_MISMATCH &&
          ERR_GET_REASON(ERR_get_error()) == SAFRSSL_ERR_R_HANDLE_TYPE_MISMATCH,
          "type-confused SSL_CTX* passed to SSL_CTX_use_PrivateKey rejected in Layer 2");

    drain_errors();
    check(SSL_set_max_proto_version(ssl, TLS1_2_VERSION) == 0 &&
          ERR_GET_REASON(ERR_get_error()) == ERR_R_UNSUPPORTED,
          "per-SSL SSL_set_max_proto_version(TLS1_2_VERSION) refused with ERR_R_UNSUPPORTED");
    drain_errors();
    check(SSL_set_min_proto_version(ssl, TLS1_2_VERSION) == 0 &&
          ERR_GET_REASON(ERR_get_error()) == ERR_R_UNSUPPORTED,
          "per-SSL SSL_set_min_proto_version(TLS1_2_VERSION) refused with ERR_R_UNSUPPORTED");
    drain_errors();
    check(SSL_set_cipher_list(ssl, "HIGH") == 0 &&
          ERR_GET_REASON(ERR_get_error()) == ERR_R_UNSUPPORTED,
          "per-SSL SSL_set_cipher_list refused with ERR_R_UNSUPPORTED");
    drain_errors();
    check(SSL_set1_groups_list(ssl, "X25519") == 0 &&
          ERR_GET_REASON(ERR_get_error()) == ERR_R_UNSUPPORTED,
          "per-SSL SSL_set1_groups_list(X25519) refused with ERR_R_UNSUPPORTED");
    /* B6: SSL_CTX_set_default_verify_paths fails closed when SSL_CERT_FILE points to nonexistent or classical P-256 cert */
    setenv("SSL_CERT_FILE", "/nonexistent/safrssl_missing_ca.pem", 1);
    drain_errors();
    check(SSL_CTX_set_default_verify_paths(ctx) == 0 &&
          ERR_GET_REASON(ERR_get_error()) == ERR_R_OPERATION_FAIL,
          "SSL_CTX_set_default_verify_paths fails closed on missing SSL_CERT_FILE");
    setenv("SSL_CERT_FILE", p256_cert, 1);
    drain_errors();
    check(SSL_CTX_set_default_verify_paths(ctx) == 0 &&
          ERR_GET_REASON(ERR_get_error()) == SAFRSSL_ERR_R_LEGACY_KEY_RETIRED,
          "SSL_CTX_set_default_verify_paths rejects classical P-256 SSL_CERT_FILE with SAFRSSL_ERR_R_LEGACY_KEY_RETIRED");
    /* Codex B2: oversize (>4096 B) SSL_CERT_FILE MUST fail closed instead of falling through to a valid SSL_CERT_DIR */
    {
        char big_env[4200];
        memset(big_env, 'A', sizeof(big_env) - 1);
        big_env[sizeof(big_env) - 1] = '\0';
        char ca_dir_buf[128] = "/tmp/safrssl_b2_dir_XXXXXX";
        if (mkdtemp(ca_dir_buf) != NULL) {
            char dst_pem[256];
            snprintf(dst_pem, sizeof(dst_pem), "%s/ca.pem", ca_dir_buf);
            FILE *src_f = fopen(ca_pem, "rb");
            FILE *dst_f = fopen(dst_pem, "wb");
            if (src_f && dst_f) {
                unsigned char cpbuf[4096];
                size_t rn;
                while ((rn = fread(cpbuf, 1, sizeof(cpbuf), src_f)) > 0) fwrite(cpbuf, 1, rn, dst_f);
            }
            if (src_f) fclose(src_f);
            if (dst_f) fclose(dst_f);
            unsetenv("SSL_CERT_FILE");
            setenv("SSL_CERT_DIR", ca_dir_buf, 1);
            SSL_CTX *dir_ok_ctx = SSL_CTX_new(TLS_client_method());
            check(dir_ok_ctx != NULL && SSL_CTX_set_default_verify_paths(dir_ok_ctx) == 1,
                  "SSL_CTX_set_default_verify_paths positive control succeeds on valid SSL_CERT_DIR");
            if (dir_ok_ctx) SSL_CTX_free(dir_ok_ctx);
            setenv("SSL_CERT_FILE", big_env, 1);
            drain_errors();
            check(SSL_CTX_set_default_verify_paths(ctx) == 0 &&
                  ERR_GET_REASON(ERR_get_error()) == ERR_R_OPERATION_FAIL,
                  "SSL_CTX_set_default_verify_paths fails closed on oversize (>4096 B) SSL_CERT_FILE without falling back to valid SSL_CERT_DIR");
            unsetenv("SSL_CERT_DIR");
            remove(dst_pem);
            rmdir(ca_dir_buf);
        }
    }
    unsetenv("SSL_CERT_FILE");

    const unsigned char *no_alpn = (const unsigned char *)(uintptr_t)0x1;
    unsigned int no_alpn_len = 99;
    SSL_get0_alpn_selected(ssl, &no_alpn, &no_alpn_len);
    check(no_alpn == NULL && no_alpn_len == 0,
          "SSL_get0_alpn_selected yields NULL/0 when no ALPN negotiated");

    SSL_CTX *mctx = SSL_CTX_new(TLS_method());
    SSL *ms = SSL_new(mctx);
    SSL_set_connect_state(ms);
    SSL_set_accept_state(ms);
    check(mctx != NULL && ms != NULL, "TLS_method() + SSL_set_connect_state/SSL_set_accept_state succeed");
    SSL_free(ms);
    SSL_CTX_free(mctx);

    /* Non-NULL verify callback MUST push ERR_R_UNSUPPORTED AND poison SSL_CTX/SSL fail-closed */
    drain_errors();
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, dummy_verify_cb);
    check(ERR_GET_REASON(ERR_get_error()) == ERR_R_UNSUPPORTED,
          "non-NULL SSL_verify_cb pushes ERR_R_UNSUPPORTED");
    drain_errors();
    SSL_set_verify(ssl, SSL_VERIFY_PEER, dummy_verify_cb);
    check(ERR_GET_REASON(ERR_get_error()) == ERR_R_UNSUPPORTED,
          "non-NULL SSL_set_verify callback pushes ERR_R_UNSUPPORTED");

    /* Security outcome check (Claude B3): poisoned server MUST fail closed even with optional SSL_VERIFY_PEER, never silently accept unauthenticated client! */
    SSL_CTX *pcctx = SSL_CTX_new(TLS_client_method());
    SSL_CTX *psctx = SSL_CTX_new(TLS_server_method());
    SSL_CTX_load_verify_locations(pcctx, ca_pem, NULL);
    SSL_CTX_use_certificate_file(psctx, srv_cert, SSL_FILETYPE_PEM);
    SSL_CTX_use_PrivateKey_file(psctx, srv_key, SSL_FILETYPE_PEM);
    SSL_CTX_set_verify(psctx, SSL_VERIFY_PEER, dummy_verify_cb);
    /* Codex B3: subsequent NULL-callback set_verify MUST NOT clear VerifyCallbackPoisoned! */
    SSL_CTX_set_verify(psctx, SSL_VERIFY_NONE, NULL);
    SSL *pcli = SSL_new(pcctx);
    SSL *psrv = SSL_new(psctx);
    SSL_set_tlsext_host_name(pcli, "server.safrssl.test");
    BIO *pcr = BIO_new(BIO_s_mem()), *pcw = BIO_new(BIO_s_mem());
    BIO *psr = BIO_new(BIO_s_mem()), *psw = BIO_new(BIO_s_mem());
    SSL_set_bio(pcli, pcr, pcw);
    SSL_set_bio(psrv, psr, psw);
    int pcr_ret = 0, psr_ret = 0;
    check(pump_bio_handshake(pcli, psrv, pcw, psr, psw, pcr, &pcr_ret, &psr_ret) == 0 && psr_ret == -1 &&
          SSL_get_error(psrv, psr_ret) == SSL_ERROR_SSL,
          "poisoned non-NULL SSL_verify_cb server FAILS CLOSED on handshake even after later NULL set_verify");
    SSL_free(psrv);
    SSL_free(pcli);
    SSL_CTX_free(psctx);
    SSL_CTX_free(pcctx);

    /* Claude B1 / Codex B4: equal SNI on two live connections MUST return distinct owner-scoped buffers (zero UAF) */
    SSL_CTX *eq_ctx = SSL_CTX_new(TLS_client_method());
    SSL *sni_a = SSL_new(eq_ctx);
    SSL *sni_b = SSL_new(eq_ctx);
    SSL_set_tlsext_host_name(sni_a, "shared.safrssl.test");
    SSL_set_tlsext_host_name(sni_b, "shared.safrssl.test");
    const char *pa = SSL_get_servername(sni_a, TLSEXT_NAMETYPE_host_name);
    const char *pb = SSL_get_servername(sni_b, TLSEXT_NAMETYPE_host_name);
    check(pa != NULL && pb != NULL && pa != pb && strcmp(pa, "shared.safrssl.test") == 0,
          "equal SNI across two live SSL handles returns distinct per-owner C buffers");
    SSL_free(sni_a);
    check(pb != NULL && strcmp(pb, "shared.safrssl.test") == 0,
          "freeing first equal-SNI SSL leaves second SSL borrowed SNI pointer valid (zero UAF)");
    SSL_free(sni_b);
    SSL_CTX_free(eq_ctx);

    /* Codex B6a: SSL_CTX_new_ex rejects stale freed OSSL_LIB_CTX* (generation check in libcrypto) and unsupported propq */
    OSSL_LIB_CTX *lc = OSSL_LIB_CTX_new();
    OSSL_LIB_CTX_free(lc);
    drain_errors();
    check(SSL_CTX_new_ex(lc, NULL, TLS_client_method()) == NULL,
          "stale freed OSSL_LIB_CTX* rejected by SSL_CTX_new_ex in Layer 2");
    check(ERR_GET_REASON(ERR_get_error()) == SAFRSSL_ERR_R_HANDLE_STALE,
          "stale OSSL_LIB_CTX* reason == SAFRSSL_ERR_R_HANDLE_STALE");
    drain_errors();
    check(SSL_CTX_new_ex(NULL, "fips=yes", TLS_client_method()) == NULL &&
          ERR_GET_REASON(ERR_get_error()) == ERR_R_UNSUPPORTED,
          "unsupported SSL_CTX_new_ex propq rejected fail-closed with ERR_R_UNSUPPORTED");

    /* Codex B6b: parent SSL_CTX refcount retained while child SSL is live */
    SSL_CTX *rc_ctx = SSL_CTX_new(TLS_client_method());
    SSL *rc_ssl = SSL_new(rc_ctx);
    SSL_CTX_free(rc_ctx);
    check(SSL_get_SSL_CTX(rc_ssl) == rc_ctx && SSL_CTX_get_options(rc_ctx) != 0,
          "parent SSL_CTX stays alive via refcount while child SSL is live");
    SSL_free(rc_ssl);
    drain_errors();
    check(SSL_new(rc_ctx) == NULL && ERR_GET_REASON(ERR_get_error()) == SAFRSSL_ERR_R_HANDLE_STALE,
          "parent SSL_CTX retires cleanly once last child SSL is freed");

    /* Codex B6c: per-SSL SSL_set_ciphersuites preserves structured Tier Amber warning */
    SSL_CTX *aw_ctx = SSL_CTX_new(TLS_client_method());
    SAFRSSL_SSL_CTX_set_amber_opt_in(aw_ctx, SAFRSSL_OPT_ALLOW_AES_128_GCM);
    SSL *aw_ssl = SSL_new(aw_ctx);
    check(SSL_set_ciphersuites(aw_ssl, "TLS_AES_128_GCM_SHA256") == 1 &&
          SAFRSSL_SSL_get_last_warning(aw_ssl) == SAFRSSL_WARN_GROVER_128_MARGIN,
          "per-SSL SSL_set_ciphersuites(AES-128-GCM) records SAFRSSL_WARN_GROVER_128_MARGIN");
    SSL_free(aw_ssl);
    SSL_CTX_free(aw_ctx);

    /* Codex B4: stale freed BIO* rejected in Layer 2 before SSL_set_bio ownership transfer */
    SSL_CTX *bio_ctx = SSL_CTX_new(TLS_client_method());
    SSL *bio_ssl = SSL_new(bio_ctx);
    BIO *rb0 = BIO_new(BIO_s_mem()), *wb0 = BIO_new(BIO_s_mem());
    SSL_set_bio(bio_ssl, rb0, wb0);
    BIO *stale_bio = BIO_new(BIO_s_mem());
    BIO_free_all(stale_bio);
    drain_errors();
    SSL_set_bio(bio_ssl, stale_bio, wb0);
    check(ERR_GET_REASON(ERR_get_error()) == SAFRSSL_ERR_R_HANDLE_STALE,
          "SSL_set_bio rejects stale freed BIO* with SAFRSSL_ERR_R_HANDLE_STALE");
    check(SSL_get_rbio(bio_ssl) == rb0 && SSL_get_wbio(bio_ssl) == wb0,
          "SSL_set_bio preserves existing live BIO bindings on stale-handle rejection");
    SSL_free(bio_ssl);
    SSL_CTX_free(bio_ctx);

    /* Codex B5: stale freed X509* and EVP_PKEY* rejected in Layer 2 before core credential entry */
    {
        SSL_CTX *cred_ctx = SSL_CTX_new(TLS_server_method());
        /* Materialize a real live X509* and EVP_PKEY* via libcrypto, then free them */
        FILE *cf = fopen(srv_cert, "rb");
        unsigned char pem_tmp[16384];
        size_t pem_n = cf ? fread(pem_tmp, 1, sizeof(pem_tmp), cf) : 0;
        if (cf) fclose(cf);
        BIO *cbio = BIO_new_mem_buf(pem_tmp, (int)pem_n);
        X509 *tmp_x = PEM_read_bio_X509(cbio, NULL, NULL, NULL);
        BIO_free_all(cbio);
        check(tmp_x != NULL, "materialized live X509* for stale-handle Layer-2 test");
        X509_free(tmp_x);
        drain_errors();
        check(SSL_CTX_use_certificate(cred_ctx, tmp_x) == 0 &&
              ERR_GET_REASON(ERR_peek_last_error()) == SAFRSSL_ERR_R_HANDLE_STALE &&
              ERR_GET_REASON(ERR_get_error()) == SAFRSSL_ERR_R_HANDLE_STALE,
              "SSL_CTX_use_certificate rejects stale freed X509* in Layer 2 with SAFRSSL_ERR_R_HANDLE_STALE");

        EVP_PKEY_CTX *kctx = EVP_PKEY_CTX_new_from_name(NULL, "ML-DSA-65", NULL);
        EVP_PKEY *tmp_pk = NULL;
        int kg_ok = (kctx != NULL && EVP_PKEY_keygen_init(kctx) == 1 && EVP_PKEY_keygen(kctx, &tmp_pk) == 1 && tmp_pk != NULL);
        if (kctx) EVP_PKEY_CTX_free(kctx);
        check(kg_ok == 1, "generated live ML-DSA-65 EVP_PKEY* for stale-handle Layer-2 test");
        EVP_PKEY_free(tmp_pk);
        drain_errors();
        check(SSL_CTX_use_PrivateKey(cred_ctx, tmp_pk) == 0 &&
              ERR_GET_REASON(ERR_peek_last_error()) == SAFRSSL_ERR_R_HANDLE_STALE &&
              ERR_GET_REASON(ERR_get_error()) == SAFRSSL_ERR_R_HANDLE_STALE,
              "SSL_CTX_use_PrivateKey rejects stale freed EVP_PKEY* in Layer 2 with SAFRSSL_ERR_R_HANDLE_STALE");
        SSL_CTX_free(cred_ctx);
    }

    /* SNI DoS resistance (Claude B5): 1,100 distinct sequential SNIs never exhaust per-slot storage */
    SSL_CTX *sni_ctx = SSL_CTX_new(TLS_client_method());
    int sni_all_ok = 1;
    for (int i = 0; i < 1100; i++) {
        char host[64];
        snprintf(host, sizeof(host), "host-%04d.safrssl.test", i);
        SSL *ts = SSL_new(sni_ctx);
        if (!ts || SSL_set_tlsext_host_name(ts, host) != 1) { sni_all_ok = 0; break; }
        const char *got = SSL_get_servername(ts, TLSEXT_NAMETYPE_host_name);
        if (!got || strcmp(got, host) != 0) { sni_all_ok = 0; SSL_free(ts); break; }
        SSL_free(ts);
    }
    SSL_CTX_free(sni_ctx);
    check(sni_all_ok == 1, "1,100 distinct sequential SNIs never exhaust SSL_get_servername storage");

    /* Stale/freed handles */
    SSL_free(ssl);
    drain_errors();
    check(SSL_do_handshake(ssl) == -1, "stale freed SSL* rejected by SSL_do_handshake");
    check(ERR_GET_REASON(ERR_get_error()) == SAFRSSL_ERR_R_HANDLE_STALE,
          "stale SSL* reason == SAFRSSL_ERR_R_HANDLE_STALE");

    SSL_CTX_free(ctx);
    drain_errors();
    check(SSL_new(ctx) == NULL, "stale freed SSL_CTX* rejected by SSL_new");
    check(ERR_GET_REASON(ERR_get_error()) == SAFRSSL_ERR_R_HANDLE_STALE,
          "stale SSL_CTX* reason == SAFRSSL_ERR_R_HANDLE_STALE");

    SSL_free(NULL);
    SSL_CTX_free(NULL);
    check(1, "SSL_free(NULL) and SSL_CTX_free(NULL) are safe no-ops");
}

/* =========================================================================
 * Test 3: Mutual PQ TLS 1.3 over Independent 4-BIO Pair
 *         (mTLS + SNI + Multi-Entry ALPN + EKM + KeyUpdate + PeerCert + Bidirectional Shutdown)
 * ========================================================================= */
static void test_mutual_bio_handshake(const char *ca_pem, const char *srv_chain_pem, const char *srv_key,
                                      const char *cli_cert, const char *cli_key) {
    printf("=== Test 3: Mutual PQ TLS 1.3 over independent 4-BIO pair ===\n");
    drain_errors();

    SSL_CTX *cctx = SSL_CTX_new_ex(NULL, NULL, TLS_client_method());
    SSL_CTX *sctx = SSL_CTX_new(TLS_server_method());
    check(cctx != NULL && sctx != NULL, "client & server SSL_CTX created");

    check(SSL_CTX_load_verify_locations(cctx, ca_pem, NULL) == 1, "client CAfile loaded");
    check(SSL_CTX_use_certificate_file(cctx, cli_cert, SSL_FILETYPE_PEM) == 1, "client mTLS cert loaded");
    check(SSL_CTX_use_PrivateKey_file(cctx, cli_key, SSL_FILETYPE_PEM) == 1, "client mTLS key loaded");
    SSL_CTX_set_verify(cctx, SSL_VERIFY_PEER, NULL);

    check(SSL_CTX_load_verify_locations(sctx, ca_pem, NULL) == 1, "server CAfile loaded for mTLS");
    check(SSL_CTX_use_certificate_chain_file(sctx, srv_chain_pem) == 1, "server cert chain loaded");
    check(SSL_CTX_use_PrivateKey_file(sctx, srv_key, SSL_FILETYPE_PEM) == 1, "server key loaded");
    SSL_CTX_set_verify(sctx, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);

    /* Multi-entry ALPN list negotiation (Codex B6 / Claude B6):
       Client offers ["spdy/3", "http/1.1", "h2"]; server prefers ["h2", "http/1.1"] -> MUST select "h2"! */
    const unsigned char cli_alpn[] = {
        6, 's','p','d','y','/','3',
        8, 'h','t','t','p','/','1','.','1',
        2, 'h','2'
    };
    const unsigned char srv_alpn[] = {
        2, 'h','2',
        8, 'h','t','t','p','/','1','.','1'
    };
    check(SSL_CTX_set_alpn_protos(cctx, cli_alpn, sizeof(cli_alpn)) == 0, "client multi-entry ALPN set (returns 0)");
    check(SSL_CTX_set_alpn_protos(sctx, srv_alpn, sizeof(srv_alpn)) == 0, "server multi-entry ALPN set (returns 0)");
    check(SSL_CTX_set1_groups_list(cctx, "X25519MLKEM768:MLKEM1024") == 1, "client PQ groups set");
    check(SSL_CTX_set_ciphersuites(cctx, "TLS_AES_256_GCM_SHA384") == 1, "client TLS 1.3 suite set");

    SSL *cli = SSL_new(cctx);
    SSL *srv = SSL_new(sctx);
    check(SSL_set_tlsext_host_name(cli, "server.safrssl.test") == 1, "SNI set on client");
    check(SSL_in_init(cli) == 1 && SSL_is_init_finished(cli) == 0, "pre-handshake SSL_in_init==1");

    BIO *cli_r = BIO_new(BIO_s_mem());
    BIO *cli_w = BIO_new(BIO_s_mem());
    BIO *srv_r = BIO_new(BIO_s_mem());
    BIO *srv_w = BIO_new(BIO_s_mem());
    SSL_set_bio(cli, cli_r, cli_w);
    SSL_set_bio(srv, srv_r, srv_w);
    check(SSL_get_rbio(cli) == cli_r && SSL_get_wbio(cli) == cli_w, "SSL_get_rbio/SSL_get_wbio exact");

    int cr = 0, sr = 0;
    check(pump_bio_handshake(cli, srv, cli_w, srv_r, srv_w, cli_r, &cr, &sr) == 1,
          "mTLS PQ TLS 1.3 BIO handshake completes");
    check(SSL_version(cli) == TLS1_3_VERSION && SSL_version(srv) == TLS1_3_VERSION, "SSL_version == TLS1_3_VERSION");
    check(strcmp(SSL_get_version(cli), "TLSv1.3") == 0, "SSL_get_version == 'TLSv1.3'");
    check(strcmp(SSL_get_cipher(cli), "TLS_AES_256_GCM_SHA384") == 0, "negotiated cipher == TLS_AES_256_GCM_SHA384");
    check(SSL_get_negotiated_group(cli) == EXPECTED_NID_X25519MLKEM768 &&
          SSL_get_negotiated_group(srv) == EXPECTED_NID_X25519MLKEM768,
          "negotiated group == OpenSSL 3.5 NID 0x010011ec (X25519MLKEM768)");
    check(SSL_get_verify_result(cli) == X509_V_OK && SSL_get_verify_result(srv) == X509_V_OK,
          "mTLS SSL_get_verify_result == X509_V_OK on both endpoints");

    const char *srv_sni = SSL_get_servername(srv, TLSEXT_NAMETYPE_host_name);
    check(srv_sni != NULL && strcmp(srv_sni, "server.safrssl.test") == 0,
          "server received SNI == 'server.safrssl.test'");

    const unsigned char *calpn = NULL, *salpn = NULL;
    unsigned int calpn_len = 0, salpn_len = 0;
    SSL_get0_alpn_selected(cli, &calpn, &calpn_len);
    SSL_get0_alpn_selected(srv, &salpn, &salpn_len);
    check(calpn != NULL && calpn_len == 2 && memcmp(calpn, "h2", 2) == 0 &&
          salpn != NULL && salpn_len == 2 && memcmp(salpn, "h2", 2) == 0,
          "multi-entry ALPN negotiated 'h2' (3rd client entry matching 1st server preference)");

    X509 *peer_srv_cert = SSL_get1_peer_certificate(cli);
    X509 *peer_cli_cert = SSL_get1_peer_certificate(srv);
    check(peer_srv_cert != NULL && peer_cli_cert != NULL, "SSL_get1_peer_certificate returns live X509* on both ends");
    if (peer_srv_cert) {
        check(i2d_X509(peer_srv_cert, NULL) > 500, "peer server X509* serializes via libcrypto i2d_X509");
        X509_free(peer_srv_cert);
    }
    if (peer_cli_cert) {
        check(i2d_X509(peer_cli_cert, NULL) > 500, "peer client X509* serializes via libcrypto i2d_X509");
        X509_free(peer_cli_cert);
    }

    const char *msg = "Hello PQ-TLS 1.3 via SafrSSL!";
    size_t msg_len = strlen(msg);
    size_t written = 0;
    check(SSL_write_ex(cli, msg, msg_len, &written) == 1 && written == msg_len, "SSL_write_ex sends message");
    forward_bio(cli_w, srv_r);
    unsigned char rbuf[64];
    memset(rbuf, 0xA5, sizeof(rbuf));
    int r1 = SSL_read(srv, rbuf, 5);
    check(r1 == 5 && memcmp(rbuf, "Hello", 5) == 0 && rbuf[5] == 0xA5 && rbuf[63] == 0xA5,
          "SSL_read partial read writes exact 5 bytes without clobbering canary tail");
    check(SSL_pending(srv) == (int)(msg_len - 5), "SSL_pending reports exact remaining plaintext bytes");
    size_t r2 = 0;
    check(SSL_read_ex(srv, rbuf + 5, sizeof(rbuf) - 5, &r2) == 1 && r2 == msg_len - 5 &&
          memcmp(rbuf, msg, msg_len) == 0 && rbuf[msg_len] == 0xA5,
          "SSL_read_ex drains remaining plaintext without clobbering canary tail");

    unsigned char ekm_c[32], ekm_s[32], ekm_diff[32];
    const char *ekm_lbl = "EXPERIMENTAL-safrssl-ekm";
    const unsigned char ekm_ctx[] = "ctx-12";
    const unsigned char ekm_ctx2[] = "ctx-99";
    check(SSL_export_keying_material(cli, ekm_c, sizeof(ekm_c), ekm_lbl, strlen(ekm_lbl), ekm_ctx, 6, 1) == 1 &&
          SSL_export_keying_material(srv, ekm_s, sizeof(ekm_s), ekm_lbl, strlen(ekm_lbl), ekm_ctx, 6, 1) == 1 &&
          memcmp(ekm_c, ekm_s, sizeof(ekm_c)) == 0,
          "RFC 8446 §7.5 SSL_export_keying_material matches across client & server");
    check(SSL_export_keying_material(cli, ekm_diff, sizeof(ekm_diff), ekm_lbl, strlen(ekm_lbl), ekm_ctx2, 6, 1) == 1 &&
          memcmp(ekm_c, ekm_diff, sizeof(ekm_c)) != 0,
          "SSL_export_keying_material domain-separates distinct contexts");

    check(SSL_key_update(cli, SSL_KEY_UPDATE_REQUESTED) == 1, "SSL_key_update(UPDATE_REQUESTED) queued & flushed");
    const char *ku_msg = "Post-KeyUpdate-Client-To-Server";
    check(SSL_write(cli, ku_msg, (int)strlen(ku_msg)) == (int)strlen(ku_msg), "client writes post-KeyUpdate record");
    forward_bio(cli_w, srv_r);
    unsigned char ku_rx[64];
    int ku_n = SSL_read(srv, ku_rx, (int)sizeof(ku_rx));
    forward_bio(srv_w, cli_r);
    check(ku_n == (int)strlen(ku_msg) && memcmp(ku_rx, ku_msg, (size_t)ku_n) == 0,
          "server processes KeyUpdate, sends KeyUpdate reply, and decrypts post-KeyUpdate data");
    const char *ku_rep = "Post-KeyUpdate-Server-To-Client";
    check(SSL_write(srv, ku_rep, (int)strlen(ku_rep)) == (int)strlen(ku_rep), "server writes post-KeyUpdate reply");
    forward_bio(srv_w, cli_r);
    int ku_n2 = SSL_read(cli, ku_rx, (int)sizeof(ku_rx));
    check(ku_n2 == (int)strlen(ku_rep) && memcmp(ku_rx, ku_rep, (size_t)ku_n2) == 0,
          "client processes server KeyUpdate reply and decrypts post-KeyUpdate reply");

    /* Genuine RFC 8446 §6.1 bidirectional close_notify shutdown (Claude B4):
       1. cli SSL_shutdown -> returns 0 (SSL_SENT_SHUTDOWN only); premature 2nd SSL_shutdown MUST return WANT_READ!
       2. srv SSL_read -> returns 0 (SSL_ERROR_ZERO_RETURN, SSL_RECEIVED_SHUTDOWN); srv SSL_shutdown -> sends reply close_notify & returns 1!
       3. cli 2nd SSL_shutdown -> reads & decrypts srv's reply close_notify & returns 1 (SSL_SENT_SHUTDOWN | SSL_RECEIVED_SHUTDOWN)! */
    check(SSL_shutdown(cli) == 0, "client 1st SSL_shutdown sends close_notify (returns 0)");
    check(SSL_get_shutdown(cli) == SSL_SENT_SHUTDOWN, "client has SSL_SENT_SHUTDOWN only before peer close_notify");
    int premature = SSL_shutdown(cli);
    check(premature == -1 && SSL_get_error(cli, premature) == SSL_ERROR_WANT_READ &&
          (SSL_get_shutdown(cli) & SSL_RECEIVED_SHUTDOWN) == 0,
          "client 2nd SSL_shutdown before peer close_notify returns WANT_READ (never fabricates SSL_RECEIVED_SHUTDOWN)");
    forward_bio(cli_w, srv_r);
    int eof_r = SSL_read(srv, ku_rx, (int)sizeof(ku_rx));
    check(eof_r == 0 && SSL_get_error(srv, eof_r) == SSL_ERROR_ZERO_RETURN &&
          (SSL_get_shutdown(srv) & SSL_RECEIVED_SHUTDOWN) != 0,
          "server observes clean close_notify (0 / SSL_ERROR_ZERO_RETURN)");
    check(SSL_shutdown(srv) == 1, "server SSL_shutdown sends reply close_notify & completes (returns 1)");
    forward_bio(srv_w, cli_r);
    check(SSL_shutdown(cli) == 1 &&
          SSL_get_shutdown(cli) == (SSL_SENT_SHUTDOWN | SSL_RECEIVED_SHUTDOWN),
          "client 2nd SSL_shutdown decrypts peer close_notify & completes cleanly (returns 1)");

    SSL_free(srv);
    SSL_free(cli);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
}

/* =========================================================================
 * Test 3b: Server-Side Group & Ciphersuite Enforcement (Codex B7)
 * ========================================================================= */
static void test_server_side_policy_enforcement(const char *ca_pem, const char *srv_cert, const char *srv_key) {
    printf("=== Test 3b: Server-side group & ciphersuite enforcement ===\n");
    /* 1. Server forces MLKEM1024 + ChaCha20 while client offers X25519MLKEM768:MLKEM1024 + AES256:ChaCha20 */
    SSL_CTX *cctx = SSL_CTX_new(TLS_client_method());
    SSL_CTX *sctx = SSL_CTX_new(TLS_server_method());
    SSL_CTX_load_verify_locations(cctx, ca_pem, NULL);
    SSL_CTX_set1_groups_list(cctx, "X25519MLKEM768:MLKEM1024");
    SSL_CTX_set_ciphersuites(cctx, "TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256");

    SSL_CTX_use_certificate_file(sctx, srv_cert, SSL_FILETYPE_PEM);
    SSL_CTX_use_PrivateKey_file(sctx, srv_key, SSL_FILETYPE_PEM);
    check(SSL_CTX_set1_groups_list(sctx, "MLKEM1024") == 1, "server restricts groups to MLKEM1024");
    check(SSL_CTX_set_ciphersuites(sctx, "TLS_CHACHA20_POLY1305_SHA256") == 1,
          "server restricts ciphersuites to TLS_CHACHA20_POLY1305_SHA256");

    SSL *cli = SSL_new(cctx);
    SSL *srv = SSL_new(sctx);
    SSL_set_tlsext_host_name(cli, "server.safrssl.test");
    BIO *cr = BIO_new(BIO_s_mem()), *cw = BIO_new(BIO_s_mem());
    BIO *sr = BIO_new(BIO_s_mem()), *sw = BIO_new(BIO_s_mem());
    SSL_set_bio(cli, cr, cw);
    SSL_set_bio(srv, sr, sw);
    check(pump_bio_handshake(cli, srv, cw, sr, sw, cr, NULL, NULL) == 1,
          "server-restricted MLKEM1024 (via HRR) + ChaCha20 handshake completes");
    check(SSL_get_negotiated_group(cli) == EXPECTED_NID_MLKEM1024 &&
          SSL_get_negotiated_group(srv) == EXPECTED_NID_MLKEM1024,
          "server group restriction enforced MLKEM1024 (NID 0x01000202)");
    check(strcmp(SSL_get_cipher(cli), "TLS_CHACHA20_POLY1305_SHA256") == 0 &&
          strcmp(SSL_get_cipher(srv), "TLS_CHACHA20_POLY1305_SHA256") == 0,
          "server ciphersuite restriction enforced TLS_CHACHA20_POLY1305_SHA256");
    SSL_free(srv);
    SSL_free(cli);

    /* 2. Disjoint group: server only allows MLKEM1024, client only offers X25519MLKEM768 -> MUST FAIL! */
    SSL *cli2 = SSL_new(cctx);
    SSL *srv2 = SSL_new(sctx);
    SSL_set_tlsext_host_name(cli2, "server.safrssl.test");
    SSL_set1_groups_list(cli2, "X25519MLKEM768");
    BIO *cr2 = BIO_new(BIO_s_mem()), *cw2 = BIO_new(BIO_s_mem());
    BIO *sr2 = BIO_new(BIO_s_mem()), *sw2 = BIO_new(BIO_s_mem());
    SSL_set_bio(cli2, cr2, cw2);
    SSL_set_bio(srv2, sr2, sw2);
    int c_err2 = 0, s_err2 = 0;
    drain_errors();
    int p2 = pump_bio_handshake(cli2, srv2, cw2, sr2, sw2, cr2, &c_err2, &s_err2);
    check(p2 == 0 && SSL_get_error(srv2, s_err2) == SSL_ERROR_SSL &&
          SAFRSSL_SSL_get_quic_alert(srv2) == (0x0100 | 40),
          "disjoint server/client PQ group fails handshake closed with exact handshake_failure alert (0x0128)");
    SSL_free(srv2);
    SSL_free(cli2);

    /* 3. Disjoint ciphersuite: server only allows ChaCha20, client only offers AES256 -> MUST FAIL! */
    SSL *cli3 = SSL_new(cctx);
    SSL *srv3 = SSL_new(sctx);
    SSL_set_tlsext_host_name(cli3, "server.safrssl.test");
    SSL_set1_groups_list(cli3, "MLKEM1024");
    SSL_set_ciphersuites(cli3, "TLS_AES_256_GCM_SHA384");
    BIO *cr3 = BIO_new(BIO_s_mem()), *cw3 = BIO_new(BIO_s_mem());
    BIO *sr3 = BIO_new(BIO_s_mem()), *sw3 = BIO_new(BIO_s_mem());
    SSL_set_bio(cli3, cr3, cw3);
    SSL_set_bio(srv3, sr3, sw3);
    int c_err3 = 0, s_err3 = 0;
    drain_errors();
    int p3 = pump_bio_handshake(cli3, srv3, cw3, sr3, sw3, cr3, &c_err3, &s_err3);
    check(p3 == 0 && SSL_get_error(srv3, s_err3) == SSL_ERROR_SSL &&
          SAFRSSL_SSL_get_quic_alert(srv3) == (0x0100 | 40),
          "disjoint server/client TLS 1.3 ciphersuite fails handshake closed with exact handshake_failure alert (0x0128)");
    SSL_free(srv3);
    SSL_free(cli3);

    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
}

/* =========================================================================
 * Test 4: Fatal-Alert Permanent Retirement, Truncated TCP EOF & SNI Mismatch
 * ========================================================================= */
static void test_fatal_alert_and_truncation(const char *ca_pem, const char *srv_cert, const char *srv_key) {
    printf("=== Test 4: Fatal-alert retirement, truncation EOF & SNI mismatch ===\n");
    drain_errors();

    SSL_CTX *cctx = SSL_CTX_new(TLS_client_method());
    SSL_CTX *sctx = SSL_CTX_new(TLS_server_method());
    SSL_CTX_load_verify_locations(cctx, ca_pem, NULL);
    SSL_CTX_use_certificate_file(sctx, srv_cert, SSL_FILETYPE_PEM);
    SSL_CTX_use_PrivateKey_file(sctx, srv_key, SSL_FILETYPE_PEM);

    /* 4a. Tampered record -> bad_record_mac fatal alert + permanent retirement */
    SSL *cli = SSL_new(cctx);
    SSL *srv = SSL_new(sctx);
    SSL_set_tlsext_host_name(cli, "server.safrssl.test");
    BIO *cr = BIO_new(BIO_s_mem()), *cw = BIO_new(BIO_s_mem());
    BIO *sr = BIO_new(BIO_s_mem()), *sw = BIO_new(BIO_s_mem());
    SSL_set_bio(cli, cr, cw);
    SSL_set_bio(srv, sr, sw);
    check(pump_bio_handshake(cli, srv, cw, sr, sw, cr, NULL, NULL) == 1, "pre-tamper PQ TLS 1.3 handshake succeeds");

    const char *secret = "integrity-protected-payload";
    check(SSL_write(cli, secret, (int)strlen(secret)) == (int)strlen(secret), "client writes encrypted record");
    unsigned char wire[4096];
    int wlen = BIO_read(cw, wire, (int)sizeof(wire));
    check(wlen > 20, "intercepted TLS 1.3 ciphertext record");
    wire[wlen - 3] ^= 0x01;
    BIO_write(sr, wire, wlen);

    drain_errors();
    unsigned char out[64];
    int bad_r = SSL_read(srv, out, (int)sizeof(out));
    check(bad_r == -1 && SSL_get_error(srv, bad_r) == SSL_ERROR_SSL,
          "tampered record fails SSL_read with SSL_ERROR_SSL");
    check(ERR_GET_REASON(ERR_get_error()) == SAFRSSL_ERR_R_AUTH_TAG_FAILED,
          "tampered record pushes SAFRSSL_ERR_R_AUTH_TAG_FAILED");
    check(BIO_ctrl_pending(sw) > 0, "server flushed fatal alert record to peer BIO");

    drain_errors();
    check(SSL_read(srv, out, (int)sizeof(out)) == -1 && SSL_get_error(srv, -1) == SSL_ERROR_SSL &&
          ERR_GET_REASON(ERR_get_error()) == SAFRSSL_ERR_R_HANDLE_RETIRED,
          "post-fatal SSL_read permanently refused (SAFRSSL_ERR_R_HANDLE_RETIRED)");
    drain_errors();
    check(SSL_write(srv, "nope", 4) == -1 && SSL_get_error(srv, -1) == SSL_ERROR_SSL &&
          ERR_GET_REASON(ERR_get_error()) == SAFRSSL_ERR_R_HANDLE_RETIRED,
          "post-fatal SSL_write permanently refused");
    drain_errors();
    check(SSL_do_handshake(srv) == -1 && SSL_get_error(srv, -1) == SSL_ERROR_SSL,
          "post-fatal SSL_do_handshake permanently refused");
    drain_errors();
    check(SSL_shutdown(srv) == -1 && SSL_get_error(srv, -1) == SSL_ERROR_SSL,
          "post-fatal SSL_shutdown permanently refused");
    drain_errors();
    unsigned char ekm[32];
    check(SSL_export_keying_material(srv, ekm, 32, "lbl", 3, NULL, 0, 0) == 0 &&
          SSL_key_update(srv, SSL_KEY_UPDATE_NOT_REQUESTED) == 0,
          "post-fatal EKM & KeyUpdate permanently refused");

    SSL_free(srv);
    SSL_free(cli);

    /* 4b. Hostname mismatch fails closed with X509_V_ERR_HOSTNAME_MISMATCH (62) */
    SSL *cli2 = SSL_new(cctx);
    SSL *srv2 = SSL_new(sctx);
    SSL_set_tlsext_host_name(cli2, "wrong-host.example");
    BIO *cr2 = BIO_new(BIO_s_mem()), *cw2 = BIO_new(BIO_s_mem());
    BIO *sr2 = BIO_new(BIO_s_mem()), *sw2 = BIO_new(BIO_s_mem());
    SSL_set_bio(cli2, cr2, cw2);
    SSL_set_bio(srv2, sr2, sw2);
    int cr2_ret = 0, sr2_ret = 0;
    check(pump_bio_handshake(cli2, srv2, cw2, sr2, sw2, cr2, &cr2_ret, &sr2_ret) == 0,
          "wrong SNI hostname handshake fails closed");
    check(SSL_get_verify_result(cli2) == X509_V_ERR_HOSTNAME_MISMATCH,
          "SSL_get_verify_result == X509_V_ERR_HOSTNAME_MISMATCH (62)");
    check(SSL_read(cli2, out, 16) == -1 && SSL_get_error(cli2, -1) == SSL_ERROR_SSL,
          "client retired after hostname-mismatch fatal alert");
    SSL_free(srv2);
    SSL_free(cli2);

    /* 4c. SafrSSL#58: RecInvalidRecordVersion -> ERR_R_UNSUPPORTED & RecRecordOverflow -> ERR_R_OPERATION_FAIL */
    {
        const unsigned char ch_ssl3[] = {
            0x16, 0x03, 0x00, 0x00, 0x2d,
            0x01, 0x00, 0x00, 0x29,
            0x03, 0x00,
            0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,
            16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31,
            0x00,
            0x00, 0x02, 0xc0, 0x2f,
            0x01, 0x00,
            0x00, 0x00
        };
        SSL *srv3 = SSL_new(sctx);
        BIO *sr3 = BIO_new(BIO_s_mem()), *sw3 = BIO_new(BIO_s_mem());
        SSL_set_bio(srv3, sr3, sw3);
        BIO_write(sr3, ch_ssl3, (int)sizeof(ch_ssl3));
        drain_errors();
        int r3 = SSL_accept(srv3);
        unsigned long e3 = ERR_get_error();
        unsigned char al3[32];
        int al3_len = BIO_read(sw3, al3, (int)sizeof(al3));
        check(r3 <= 0 && SSL_get_error(srv3, r3) == SSL_ERROR_SSL &&
              ERR_GET_LIB(e3) == ERR_LIB_SSL && ERR_GET_REASON(e3) == ERR_R_UNSUPPORTED,
              "SafrSSL#58: SSLv3 0x0300 ClientHello (RecInvalidRecordVersion) pushes ERR_LIB_SSL/ERR_R_UNSUPPORTED");
        check(al3_len == 7 && al3[0] == 0x15 && al3[5] == 0x02 && al3[6] == 0x46,
              "SafrSSL#58: SSLv3 0x0300 ClientHello emits fatal protocol_version alert (0x46)");
        drain_errors();
        int r3b = SSL_accept(srv3);
        check(r3b <= 0 && SSL_get_error(srv3, r3b) == SSL_ERROR_SSL &&
              ERR_GET_REASON(ERR_get_error()) == SAFRSSL_ERR_R_HANDLE_RETIRED,
              "SafrSSL#58: post-SSLv3 handle permanently retired (SAFRSSL_ERR_R_HANDLE_RETIRED)");
        SSL_free(srv3);

        /* Non-MAC / non-version RecordError (Heartbeat content type 0x18 -> RecUnexpectedMessage)
         * MUST map to ERR_LIB_SSL/ERR_R_OPERATION_FAIL, never SAFRSSL_ERR_R_AUTH_TAG_FAILED */
        const unsigned char hb_rec[6] = { 0x18, 0x03, 0x03, 0x00, 0x01, 0x00 };
        SSL *srv4 = SSL_new(sctx);
        BIO *sr4 = BIO_new(BIO_s_mem()), *sw4 = BIO_new(BIO_s_mem());
        SSL_set_bio(srv4, sr4, sw4);
        BIO_write(sr4, hb_rec, 6);
        drain_errors();
        int r4 = SSL_accept(srv4);
        unsigned long e4 = ERR_get_error();
        check(r4 <= 0 && SSL_get_error(srv4, r4) == SSL_ERROR_SSL &&
              ERR_GET_LIB(e4) == ERR_LIB_SSL && ERR_GET_REASON(e4) == ERR_R_OPERATION_FAIL,
              "SafrSSL#58: RecUnexpectedMessage maps to ERR_LIB_SSL/ERR_R_OPERATION_FAIL (not SAFRSSL_ERR_R_AUTH_TAG_FAILED)");
        SSL_free(srv4);
    }

    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
}

/* =========================================================================
 * Test 5: POSIX TCP Loopback (SSL_set_fd + MLKEM1024 + ChaCha20) + Truncation EOF Test
 * ========================================================================= */
typedef struct {
    int listen_fd;
    const char *cert_pem;
    const char *key_pem;
    int abrupt_close;
    int ok;
} tcp_srv_arg_t;

static void *tcp_server_thread(void *arg) {
    tcp_srv_arg_t *a = (tcp_srv_arg_t *)arg;
    a->ok = 0;
    int cfd = accept(a->listen_fd, NULL, NULL);
    if (cfd < 0) return NULL;
    SSL_CTX *sctx = SSL_CTX_new(TLS_server_method());
    if (sctx &&
        SSL_CTX_use_certificate_file(sctx, a->cert_pem, SSL_FILETYPE_PEM) == 1 &&
        SSL_CTX_use_PrivateKey_file(sctx, a->key_pem, SSL_FILETYPE_PEM) == 1) {
        SSL *srv = SSL_new(sctx);
        if (srv && SSL_set_fd(srv, cfd) == 1 && SSL_get_fd(srv) == cfd && SSL_accept(srv) == 1) {
            if (a->abrupt_close) {
                /* Deliberately close TCP socket WITHOUT sending close_notify! */
                a->ok = 1;
            } else {
                unsigned char buf[64];
                int n = SSL_read(srv, buf, (int)sizeof(buf));
                if (n == 12 && memcmp(buf, "TCP-PQ-PING!", 12) == 0) {
                    if (SSL_write(srv, "TCP-PQ-PONG!", 12) == 12) {
                        /* Wait for client close_notify, then send reply close_notify */
                        int eof_n = SSL_read(srv, buf, (int)sizeof(buf));
                        if (eof_n == 0 && SSL_shutdown(srv) == 1) a->ok = 1;
                    }
                }
            }
        }
        SSL_free(srv);
    }
    SSL_CTX_free(sctx);
    close(cfd);
    return NULL;
}

static void test_tcp_fd_loopback_and_truncation(const char *ca_pem, const char *srv_cert, const char *srv_key) {
    printf("=== Test 5: POSIX TCP loopback (SSL_set_fd) & truncated EOF rejection ===\n");
    int lfd = socket(AF_INET, SOCK_STREAM, 0);
    int yes = 1;
    setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
    struct sockaddr_in sin;
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sin.sin_port = 0;
    check(lfd >= 0 && bind(lfd, (struct sockaddr *)&sin, sizeof(sin)) == 0 && listen(lfd, 4) == 0,
          "loopback TCP listener bound");
    socklen_t slen = sizeof(sin);
    getsockname(lfd, (struct sockaddr *)&sin, &slen);

    /* 5a. Clean bidirectional TCP PQ handshake + echo + bidirectional close_notify */
    tcp_srv_arg_t sarg = { lfd, srv_cert, srv_key, 0, 0 };
    pthread_t th;
    pthread_create(&th, NULL, tcp_server_thread, &sarg);

    int cfd = socket(AF_INET, SOCK_STREAM, 0);
    check(cfd >= 0 && connect(cfd, (struct sockaddr *)&sin, sizeof(sin)) == 0, "TCP client connected");

    SSL_CTX *cctx = SSL_CTX_new(TLS_client_method());
    SSL_CTX_load_verify_locations(cctx, ca_pem, NULL);
    SSL_CTX_set1_groups_list(cctx, "MLKEM1024");
    SSL_CTX_set_ciphersuites(cctx, "TLS_CHACHA20_POLY1305_SHA256");
    SSL *cli = SSL_new(cctx);
    SSL_set_tlsext_host_name(cli, "server.safrssl.test");
    check(SSL_set_fd(cli, cfd) == 1 && SSL_get_fd(cli) == cfd, "SSL_set_fd/SSL_get_fd succeed");
    check(SSL_connect(cli) == 1, "TCP SSL_connect succeeds with MLKEM1024 + ChaCha20-Poly1305");
    check(SSL_get_negotiated_group(cli) == EXPECTED_NID_MLKEM1024, "negotiated group == MLKEM1024 (NID 0x01000202)");
    check(strcmp(SSL_get_cipher(cli), "TLS_CHACHA20_POLY1305_SHA256") == 0,
          "negotiated cipher == TLS_CHACHA20_POLY1305_SHA256");
    check(SSL_write(cli, "TCP-PQ-PING!", 12) == 12, "TCP SSL_write succeeds");
    unsigned char rep[32];
    int rn = SSL_read(cli, rep, (int)sizeof(rep));
    check(rn == 12 && memcmp(rep, "TCP-PQ-PONG!", 12) == 0, "TCP SSL_read receives exact server echo");
    check(SSL_shutdown(cli) == 0, "TCP client 1st SSL_shutdown sends close_notify");
    check(SSL_shutdown(cli) == 1, "TCP client 2nd SSL_shutdown receives server close_notify (bidirectional)");
    SSL_free(cli);
    close(cfd);
    pthread_join(th, NULL);
    check(sarg.ok == 1, "TCP server thread completed handshake, echo & bidirectional close_notify cleanly");

    /* 5b. Truncated TCP EOF WITHOUT close_notify MUST fail closed (-1 / SSL_ERROR_SSL, NOT ZERO_RETURN)! */
    tcp_srv_arg_t targ = { lfd, srv_cert, srv_key, 1, 0 };
    pthread_create(&th, NULL, tcp_server_thread, &targ);
    int cfd2 = socket(AF_INET, SOCK_STREAM, 0);
    check(cfd2 >= 0 && connect(cfd2, (struct sockaddr *)&sin, sizeof(sin)) == 0, "TCP truncation client connected");
    SSL *cli2 = SSL_new(cctx);
    SSL_set_tlsext_host_name(cli2, "server.safrssl.test");
    SSL_set_fd(cli2, cfd2);
    check(SSL_connect(cli2) == 1, "TCP truncation pre-EOF handshake succeeded");
    int trunc_r = SSL_read(cli2, rep, (int)sizeof(rep));
    check(trunc_r == -1 && SSL_get_error(cli2, trunc_r) == SSL_ERROR_SSL &&
          (SSL_get_shutdown(cli2) & SSL_RECEIVED_SHUTDOWN) == 0,
          "truncated TCP EOF without close_notify FAILS CLOSED (-1 / SSL_ERROR_SSL, SSL_RECEIVED_SHUTDOWN==0)");
    SSL_free(cli2);
    close(cfd2);
    pthread_join(th, NULL);
    check(targ.ok == 1, "TCP truncation server exited after abrupt close");

    /* Codex B5: broken transport on SSL_write and SSL_shutdown MUST propagate SSL_ERROR_SYSCALL (never mask as success) */
    int sp[2];
    check(socketpair(AF_UNIX, SOCK_STREAM, 0, sp) == 0, "socketpair for transport failure propagation test");
    SSL_CTX *b_sctx = SSL_CTX_new(TLS_server_method());
    SSL_CTX_set_options(b_sctx, SSL_OP_NO_TICKET);
    SSL_CTX_use_certificate_file(b_sctx, srv_cert, SSL_FILETYPE_PEM);
    SSL_CTX_use_PrivateKey_file(b_sctx, srv_key, SSL_FILETYPE_PEM);
    SSL *bcli = SSL_new(cctx);
    SSL *bsrv = SSL_new(b_sctx);
    SSL_set_tlsext_host_name(bcli, "server.safrssl.test");
    BIO *bcr = BIO_new(BIO_s_mem()), *bcw = BIO_new(BIO_s_mem());
    BIO *bsr = BIO_new(BIO_s_mem()), *bsw = BIO_new(BIO_s_mem());
    SSL_set_bio(bcli, bcr, bcw);
    SSL_set_bio(bsrv, bsr, bsw);
    check(pump_bio_handshake(bcli, bsrv, bcw, bsr, bsw, bcr, NULL, NULL) == 1,
          "handshake completes before transport-failure injection");
    /* Switch bcli to an already-closed socketpair fd so SSL_write fails with SSL_ERROR_SYSCALL and permanently retires bcli */
    SSL_set_fd(bcli, sp[0]);
    close(sp[0]);
    close(sp[1]);
    int wr_bad = SSL_write(bcli, "fail-closed", 11);
    check(wr_bad == -1 && SSL_get_error(bcli, wr_bad) == SSL_ERROR_SYSCALL,
          "SSL_write on broken transport returns -1 with SSL_ERROR_SYSCALL (never masks error)");
    drain_errors();
    unsigned char dead_b[8] = { 0 };
    check(SSL_read(bcli, dead_b, 8) == -1 && ERR_GET_REASON(ERR_get_error()) == SAFRSSL_ERR_R_HANDLE_RETIRED &&
          SSL_write(bcli, dead_b, 1) == -1 && ERR_GET_REASON(ERR_get_error()) == SAFRSSL_ERR_R_HANDLE_RETIRED &&
          SSL_shutdown(bcli) == -1 && ERR_GET_REASON(ERR_get_error()) == SAFRSSL_ERR_R_HANDLE_RETIRED,
          "SSL_ERROR_SYSCALL permanently retires SSL handle against subsequent read/write/shutdown (SAFRSSL-ADL-07)");

    /* Switch bsrv (still live!) to a closed socketpair fd so SSL_shutdown hits SSL_ERROR_SYSCALL with SSL_SENT_SHUTDOWN set and retires bsrv */
    int sp2[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sp2) == 0) {
        SSL_set_fd(bsrv, sp2[0]);
        close(sp2[0]);
        close(sp2[1]);
    }
    int sd_bad = SSL_shutdown(bsrv);
    check(sd_bad == -1 && SSL_get_error(bsrv, sd_bad) == SSL_ERROR_SYSCALL &&
          (SSL_get_shutdown(bsrv) & SSL_SENT_SHUTDOWN) == SSL_SENT_SHUTDOWN,
          "SSL_shutdown on broken transport returns -1/SSL_ERROR_SYSCALL with SSL_SENT_SHUTDOWN set per OpenSSL 3.5");
    SSL_free(bcli);
    SSL_free(bsrv);

    /* Codex B3/B1/B7: real O_NONBLOCK socketpair backpressure (WANT_WRITE), socket-BIO coherence, multi-record SSL_write & OpenSSL 3.5 SSL_shutdown */
    {
        int nb[2];
        check(socketpair(AF_UNIX, SOCK_STREAM, 0, nb) == 0, "socketpair for nonblocking WANT_WRITE retry test");
        int sndbuf = 4096;
        setsockopt(nb[0], SOL_SOCKET, SO_SNDBUF, &sndbuf, sizeof(sndbuf));
        setsockopt(nb[1], SOL_SOCKET, SO_RCVBUF, &sndbuf, sizeof(sndbuf));
        SSL *ncli = SSL_new(cctx);
        SSL *nsrv = SSL_new(b_sctx);
        SSL_set_tlsext_host_name(ncli, "server.safrssl.test");
        BIO *ncr = BIO_new(BIO_s_mem()), *ncw = BIO_new(BIO_s_mem());
        BIO *nsr = BIO_new(BIO_s_mem()), *nsw = BIO_new(BIO_s_mem());
        SSL_set_bio(ncli, ncr, ncw);
        SSL_set_bio(nsrv, nsr, nsw);
        check(pump_bio_handshake(ncli, nsrv, ncw, nsr, nsw, ncr, NULL, NULL) == 1,
              "handshake completes before nonblocking backpressure test");
        fcntl(nb[0], F_SETFL, fcntl(nb[0], F_GETFL, 0) | O_NONBLOCK);
        fcntl(nb[1], F_SETFL, fcntl(nb[1], F_GETFL, 0) | O_NONBLOCK);
        check(SSL_set_fd(ncli, nb[0]) == 1 && SSL_set_fd(nsrv, nb[1]) == 1, "SSL_set_fd succeeds on nonblocking socketpair");
        /* Codex B7: SSL_set_fd exposes coherent owned socket BIO via SSL_get_rbio / SSL_get_wbio / BIO_get_fd */
        BIO *sock_rb = SSL_get_rbio(ncli);
        BIO *sock_wb = SSL_get_wbio(ncli);
        check(sock_rb != NULL && sock_wb == sock_rb && SSL_get_fd(ncli) == nb[0] &&
              BIO_get_fd(sock_rb, NULL) == nb[0],
              "SSL_set_fd binds coherent socket BIO visible via SSL_get_rbio/SSL_get_wbio/BIO_get_fd");

        unsigned char blk[16384];
        memset(blk, 0x5A, sizeof(blk));
        int ok_writes = 0;
        int hit_want_write = 0;
        for (int iter = 0; iter < 64; iter++) {
            int w = SSL_write(ncli, blk, (int)sizeof(blk));
            if (w == (int)sizeof(blk)) {
                ok_writes++;
            } else if (w == -1 && SSL_get_error(ncli, w) == SSL_ERROR_WANT_WRITE) {
                hit_want_write = 1;
                break;
            } else {
                break;
            }
        }
        check(hit_want_write == 1, "SSL_write on full nonblocking socket returns -1 with SSL_ERROR_WANT_WRITE");

        /* Drain peer while retrying the blocked SSL_write -> must complete once with zero duplicate records */
        int retry_done = 0;
        size_t total_rx = 0;
        unsigned char rxbuf[16384];
        for (int step = 0; step < 512 && (!retry_done || total_rx < (size_t)(ok_writes + 1) * sizeof(blk)); step++) {
            int r = SSL_read(nsrv, rxbuf, (int)sizeof(rxbuf));
            if (r > 0) total_rx += (size_t)r;
            if (!retry_done) {
                int w2 = SSL_write(ncli, blk, (int)sizeof(blk));
                if (w2 == (int)sizeof(blk)) retry_done = 1;
            }
        }
        check(retry_done == 1 && total_rx == (size_t)(ok_writes + 1) * sizeof(blk),
              "nonblocking SSL_write retry flushes exact pending record with zero duplicates");

        /* Multi-record >16 KiB (40,000-byte) nonblocking SSL_write completes cleanly across WANT_WRITE retries */
        unsigned char big_tx[40000];
        unsigned char big_rx[40000];
        for (size_t i = 0; i < sizeof(big_tx); i++) big_tx[i] = (unsigned char)((i * 31 + 7) & 0xFF);
        int big_want_write = 0;
        int big_done = 0;
        size_t big_rx_len = 0;
        for (int step = 0; step < 512 && (!big_done || big_rx_len < sizeof(big_tx)); step++) {
            if (!big_done) {
                int bw = SSL_write(ncli, big_tx, (int)sizeof(big_tx));
                if (bw == (int)sizeof(big_tx)) {
                    big_done = 1;
                } else if (bw == -1 && SSL_get_error(ncli, bw) == SSL_ERROR_WANT_WRITE) {
                    big_want_write = 1;
                } else {
                    break;
                }
            }
            while (big_rx_len < sizeof(big_rx)) {
                int br = SSL_read(nsrv, big_rx + big_rx_len, (int)(sizeof(big_rx) - big_rx_len));
                if (br > 0) big_rx_len += (size_t)br;
                else break;
            }
        }
        check(big_want_write == 1 && big_done == 1 && big_rx_len == sizeof(big_tx) &&
              memcmp(big_tx, big_rx, sizeof(big_tx)) == 0,
              "multi-record 40000-byte nonblocking SSL_write completes full payload across WANT_WRITE retries byte-for-byte");

        /* Multi-record 24,000-byte SSL_write_ex completes full payload */
        unsigned char ex_tx[24000], ex_rx[24000];
        for (size_t i = 0; i < sizeof(ex_tx); i++) ex_tx[i] = (unsigned char)((i * 17 + 3) & 0xFF);
        int ex_done = 0;
        size_t ex_written = 0, ex_rx_len = 0;
        for (int step = 0; step < 512 && (!ex_done || ex_rx_len < sizeof(ex_tx)); step++) {
            if (!ex_done) {
                int ew = SSL_write_ex(ncli, ex_tx, sizeof(ex_tx), &ex_written);
                if (ew == 1 && ex_written == sizeof(ex_tx)) ex_done = 1;
            }
            while (ex_rx_len < sizeof(ex_rx)) {
                int er = SSL_read(nsrv, ex_rx + ex_rx_len, (int)(sizeof(ex_rx) - ex_rx_len));
                if (er > 0) ex_rx_len += (size_t)er;
                else break;
            }
        }
        check(ex_done == 1 && ex_written == sizeof(ex_tx) && ex_rx_len == sizeof(ex_tx) &&
              memcmp(ex_tx, ex_rx, sizeof(ex_tx)) == 0,
              "multi-record 24000-byte SSL_write_ex writes full payload with exact peer verification");

        /* Codex B1: fill nb[0] until WANT_WRITE, then SSL_shutdown returns -1/WANT_WRITE with SSL_SENT_SHUTDOWN set per OpenSSL 3.5.10 ssl3_shutdown, then completes cleanly on retry */
        int sd_writes = 0;
        int sd_filled = 0;
        unsigned char small_msg[1] = { 0x42 };
        for (int iter = 0; iter < 4096; iter++) {
            int w = SSL_write(ncli, small_msg, 1);
            if (w == 1) sd_writes++;
            else if (w == -1 && SSL_get_error(ncli, w) == SSL_ERROR_WANT_WRITE) { sd_filled = 1; break; }
            else break;
        }
        int sd1 = SSL_shutdown(ncli);
        check(sd_filled == 1 && sd1 == -1 && SSL_get_error(ncli, sd1) == SSL_ERROR_WANT_WRITE &&
              (SSL_get_shutdown(ncli) & SSL_SENT_SHUTDOWN) == SSL_SENT_SHUTDOWN,
              "SSL_shutdown under backpressure returns -1/SSL_ERROR_WANT_WRITE with SSL_SENT_SHUTDOWN set per OpenSSL 3.5.10");

        int sd_cli_sent = 0, sd_srv_eof = 0, sd_srv_done = 0, sd_cli_done = 0;
        size_t sd_rx = 0;
        for (int step = 0; step < 2048 && !(sd_srv_done && sd_cli_done); step++) {
            if (!sd_srv_eof) {
                int r = SSL_read(nsrv, rxbuf, (int)sizeof(rxbuf));
                if (r > 0) sd_rx += (size_t)r;
                else if (r == 0 && SSL_get_error(nsrv, r) == SSL_ERROR_ZERO_RETURN) sd_srv_eof = 1;
            } else if (!sd_srv_done) {
                int srs = SSL_shutdown(nsrv);
                if (srs == 1) sd_srv_done = 1;
            }
            if (!sd_cli_sent) {
                int s2 = SSL_shutdown(ncli);
                if (s2 == 0 || s2 == 1) { sd_cli_sent = 1; if (s2 == 1) sd_cli_done = 1; }
            } else if (!sd_cli_done) {
                int s3 = SSL_shutdown(ncli);
                if (s3 == 1) sd_cli_done = 1;
            }
        }
        check(sd_cli_sent == 1 && sd_srv_eof == 1 && sd_srv_done == 1 && sd_cli_done == 1 &&
              sd_rx == (size_t)(sd_writes + 1),
              "nonblocking SSL_shutdown retry flushes single close_notify and completes bidirectional shutdown");

        SSL_free(ncli);
        SSL_free(nsrv);
        close(nb[0]);
        close(nb[1]);

        /* Codex B1: full BIO_s_socket / BIO_new_socket contract (BIO_get_fd output arg, BIO_write/BIO_read, BIO_CLOSE on BIO_free) */
        {
            int sb[2];
            check(socketpair(AF_UNIX, SOCK_STREAM, 0, sb) == 0, "socketpair for BIO_new_socket full contract test");
            BIO *sbio = BIO_new_socket(sb[0], BIO_CLOSE);
            int got_fd = -99;
            long fd_ret = BIO_get_fd(sbio, &got_fd);
            check(sbio != NULL && fd_ret == sb[0] && got_fd == sb[0],
                  "BIO_new_socket + BIO_get_fd(b, &fd) returns and writes exact descriptor");
            unsigned char sbuf[16] = { 0 };
            int bw = BIO_write(sbio, "SOCKBIO!", 8);
            ssize_t pr = read(sb[1], sbuf, 8);
            int pw = (int)write(sb[1], "REPLY123", 8);
            unsigned char rbuf[16] = { 0 };
            int br = BIO_read(sbio, rbuf, 8);
            check(bw == 8 && pr == 8 && memcmp(sbuf, "SOCKBIO!", 8) == 0 &&
                  pw == 8 && br == 8 && memcmp(rbuf, "REPLY123", 8) == 0,
                  "BIO_new_socket performs real bidirectional BIO_write/BIO_read over descriptor");
            BIO_free(sbio);
            errno = 0;
            int fd_after = fcntl(sb[0], F_GETFD);
            check(fd_after == -1 && errno == EBADF,
                  "BIO_free on BIO_new_socket(fd, BIO_CLOSE) actually closes underlying descriptor");
            close(sb[1]);

            /* Codex B3 + B4: BIO_new(BIO_s_socket()) constructor, BIO_CTRL_EOF, and O_NONBLOCK retry flags */
            int sb2[2];
            if (socketpair(AF_UNIX, SOCK_STREAM, 0, sb2) == 0) {
                fcntl(sb2[0], F_SETFL, O_NONBLOCK);
                BIO *msbio = BIO_new(BIO_s_socket());
                check(msbio != NULL, "BIO_new(BIO_s_socket()) accepts public socket BIO_METHOD*");
                int set_fd_arg = sb2[0];
                long set_ok = BIO_ctrl(msbio, BIO_C_SET_FD, BIO_CLOSE, &set_fd_arg);
                check(set_ok == 1 && BIO_eof(msbio) == 0,
                      "BIO_s_socket BIO_C_SET_FD succeeds and fresh connected socket reports BIO_eof==0");
                unsigned char ebuf[8] = { 0 };
                int nr = BIO_read(msbio, ebuf, 8);
                check(nr == -1 &&
                      BIO_test_flags(msbio, BIO_FLAGS_READ | BIO_FLAGS_SHOULD_RETRY) == (BIO_FLAGS_READ | BIO_FLAGS_SHOULD_RETRY) &&
                      BIO_eof(msbio) == 0,
                      "nonblocking socket BIO_read on empty socket sets BIO_FLAGS_READ|BIO_FLAGS_SHOULD_RETRY and BIO_eof==0");
                int pw2 = (int)write(sb2[1], "PING", 4);
                int r2 = BIO_read(msbio, ebuf, 8);
                int eof_mid = BIO_eof(msbio);
                close(sb2[1]);
                int r3 = BIO_read(msbio, ebuf, 8);
                int eof_end = BIO_eof(msbio);
                check(pw2 == 4 && r2 == 4 && memcmp(ebuf, "PING", 4) == 0 && eof_mid == 0 &&
                      r3 == 0 && eof_end == 1,
                      "socket BIO maintains BIO_eof==0 across live reads and transitions to BIO_eof==1 only on peer EOF");
                BIO_free(msbio);
            }
        }

        /* Claude B1: SSL_set_bio(ssl, NULL, NULL) detaches socket fd cleanly (zero stale-fd use) */
        {
            int dp[2];
            if (socketpair(AF_UNIX, SOCK_STREAM, 0, dp) == 0) {
                SSL *dcli = SSL_new(cctx);
                SSL *dsrv = SSL_new(b_sctx);
                SSL_set_tlsext_host_name(dcli, "server.safrssl.test");
                BIO *dcr = BIO_new(BIO_s_mem()), *dcw = BIO_new(BIO_s_mem());
                BIO *dsr = BIO_new(BIO_s_mem()), *dsw = BIO_new(BIO_s_mem());
                SSL_set_bio(dcli, dcr, dcw);
                SSL_set_bio(dsrv, dsr, dsw);
                pump_bio_handshake(dcli, dsrv, dcw, dsr, dsw, dcr, NULL, NULL);
                SSL_set_fd(dcli, dp[0]);
                SSL_set_bio(dcli, NULL, NULL);
                check(SSL_get_fd(dcli) == -1 && SSL_get_rbio(dcli) == NULL && SSL_get_wbio(dcli) == NULL,
                      "SSL_set_bio(ssl, NULL, NULL) detaches previous socket fd and clears BIO getters");
                int dw = SSL_write(dcli, "MUST-NOT-SEND", 13);
                fcntl(dp[1], F_SETFL, O_NONBLOCK);
                unsigned char probe[32];
                ssize_t leaked = read(dp[1], probe, sizeof(probe));
                check(dw == -1 && leaked == -1 && (errno == EAGAIN || errno == EWOULDBLOCK),
                      "SSL_write after SSL_set_bio(ssl, NULL, NULL) fails closed without writing to detached fd");
                SSL_free(dcli);
                SSL_free(dsrv);
                close(dp[0]);
                close(dp[1]);
            }
        }

        /* Codex B2: independent read and write BIOs (read socket BIO + write memory BIO) operate independently */
        {
            int sp_r[2];
            if (socketpair(AF_UNIX, SOCK_STREAM, 0, sp_r) == 0) {
                SSL *icli = SSL_new(cctx);
                SSL *isrv = SSL_new(b_sctx);
                SSL_set_tlsext_host_name(icli, "server.safrssl.test");
                BIO *icr = BIO_new(BIO_s_mem()), *icw = BIO_new(BIO_s_mem());
                BIO *isr = BIO_new(BIO_s_mem()), *isw = BIO_new(BIO_s_mem());
                SSL_set_bio(icli, icr, icw);
                SSL_set_bio(isrv, isr, isw);
                check(pump_bio_handshake(icli, isrv, icw, isr, isw, icr, NULL, NULL) == 1,
                      "handshake completes before independent split-BIO transport test");
                /* Rebind icli: reads from socket sp_r[0], writes to memory BIO split_wbio */
                BIO *split_rbio = BIO_new_socket(sp_r[0], BIO_NOCLOSE);
                BIO *split_wbio = BIO_new(BIO_s_mem());
                SSL_set_bio(icli, split_rbio, split_wbio);
                /* Client writes to split_wbio (NOT sp_r[0]), pump into isrv's memory BIO */
                int iw = SSL_write(icli, "SPLIT_C2S", 9);
                unsigned char wire_tmp[4096];
                int pend_w = BIO_read(split_wbio, wire_tmp, (int)sizeof(wire_tmp));
                BIO_write(isr, wire_tmp, pend_w);
                unsigned char srv_got[32] = { 0 };
                int sr_got = SSL_read(isrv, srv_got, 32);
                /* Server writes to isw, pump into sp_r[1] so icli reads strictly from socket sp_r[0] */
                int sw_ok = SSL_write(isrv, "SPLIT_S2C", 9);
                int pend_s = BIO_read(isw, wire_tmp, (int)sizeof(wire_tmp));
                ssize_t wr_sock = write(sp_r[1], wire_tmp, (size_t)pend_s);
                unsigned char cli_got[32] = { 0 };
                int cr_got = SSL_read(icli, cli_got, 32);
                check(iw == 9 && pend_w > 0 && sr_got == 9 && memcmp(srv_got, "SPLIT_C2S", 9) == 0 &&
                      sw_ok == 9 && wr_sock == pend_s && cr_got == 9 && memcmp(cli_got, "SPLIT_S2C", 9) == 0,
                      "independent read socket BIO and write memory BIO transfer records across distinct channels");
                SSL_free(icli);
                SSL_free(isrv);
                close(sp_r[0]);
                close(sp_r[1]);
            }

            /* Codex B5 + Claude B2: opposite split (mem_rbio, sock_wbio), one-sided detach, and live BIO_C_SET_FD coherence */
            int sp_w[2], sp_w2[2];
            if (socketpair(AF_UNIX, SOCK_STREAM, 0, sp_w) == 0 &&
                socketpair(AF_UNIX, SOCK_STREAM, 0, sp_w2) == 0) {
                SSL *ocli = SSL_new(cctx);
                SSL *osrv = SSL_new(b_sctx);
                SSL_set_tlsext_host_name(ocli, "server.safrssl.test");
                BIO *ocr = BIO_new(BIO_s_mem()), *ocw = BIO_new(BIO_s_mem());
                BIO *osr = BIO_new(BIO_s_mem()), *osw = BIO_new(BIO_s_mem());
                SSL_set_bio(ocli, ocr, ocw);
                SSL_set_bio(osrv, osr, osw);
                pump_bio_handshake(ocli, osrv, ocw, osr, osw, ocr, NULL, NULL);
                /* Opposite split: memory RBio + socket WBio -> SSL_get_fd MUST return -1 (strictly read-channel per OpenSSL 3.5) */
                BIO *mem_rb = BIO_new(BIO_s_mem());
                BIO *sock_wb = BIO_new_socket(sp_w[0], BIO_NOCLOSE);
                SSL_set_bio(ocli, mem_rb, sock_wb);
                check(SSL_get_fd(ocli) == -1,
                      "SSL_get_fd returns -1 for (memory RBio, socket WBio) strictly honoring OpenSSL 3.5 read-channel semantics");
                int ow = SSL_write(ocli, "OPP_SPLIT", 9);
                unsigned char wire_opp[4096];
                ssize_t got_sock = read(sp_w[1], wire_opp, sizeof(wire_opp));
                BIO_write(osr, wire_opp, (int)got_sock);
                unsigned char osrv_got[32] = { 0 };
                int or_got = SSL_read(osrv, osrv_got, 32);
                int osw_ok = SSL_write(osrv, "OPP_BACK!", 9);
                int opend = BIO_read(osw, wire_opp, (int)sizeof(wire_opp));
                BIO_write(mem_rb, wire_opp, opend);
                unsigned char ocli_got[32] = { 0 };
                int ocr_got = SSL_read(ocli, ocli_got, 32);
                check(ow == 9 && got_sock > 0 && or_got == 9 && memcmp(osrv_got, "OPP_SPLIT", 9) == 0 &&
                      osw_ok == 9 && ocr_got == 9 && memcmp(ocli_got, "OPP_BACK!", 9) == 0,
                      "opposite split (memory RBio, socket WBio) transfers records independently across both channels");

                /* One-sided detach (NULL, sock_wb) -> SSL_get_fd == -1 */
                SSL_set_bio(ocli, NULL, sock_wb);
                check(SSL_get_fd(ocli) == -1 && SSL_get_rbio(ocli) == NULL && SSL_get_wbio(ocli) == sock_wb,
                      "one-sided detach SSL_set_bio(ssl, NULL, wbio) preserves wbio and reports SSL_get_fd==-1");

                /* Live BIO_C_SET_FD replacement on attached socket BIO (Claude B2): SSL_write immediately targets fd2, never closed fd1 */
                BIO *mut_sb = BIO_new_socket(sp_w[0], BIO_CLOSE);
                SSL_set_bio(ocli, mut_sb, mut_sb);
                int new_fd_arg = sp_w2[0];
                long repl_ok = BIO_ctrl(mut_sb, BIO_C_SET_FD, BIO_NOCLOSE, &new_fd_arg);
                errno = 0;
                int old_closed = (fcntl(sp_w[0], F_GETFD) == -1 && errno == EBADF);
                check(repl_ok == 1 && old_closed == 1 && SSL_get_fd(ocli) == sp_w2[0],
                      "BIO_C_SET_FD on attached socket BIO closes old fd1 and updates SSL_get_fd dynamically to fd2");
                int mw = SSL_write(ocli, "MOVED_FD2", 9);
                ssize_t got_fd2 = read(sp_w2[1], wire_opp, sizeof(wire_opp));
                BIO_write(osr, wire_opp, (int)got_fd2);
                unsigned char osrv_got2[32] = { 0 };
                int or_got2 = SSL_read(osrv, osrv_got2, 32);
                check(mw == 9 && got_fd2 > 0 && or_got2 == 9 && memcmp(osrv_got2, "MOVED_FD2", 9) == 0,
                      "SSL_write after BIO_C_SET_FD dynamically sends TLS record over replacement fd2 without stale fd1 I/O");

                SSL_free(ocli);
                SSL_free(osrv);
                close(sp_w[1]);
                close(sp_w2[0]);
                close(sp_w2[1]);
            }
        }

        /* Codex B3: peer-initiated shutdown under nonblocking WANT_WRITE backpressure must NOT falsely return 1 before reply flush */
        {
            int pb[2];
            if (socketpair(AF_UNIX, SOCK_STREAM, 0, pb) == 0) {
                setsockopt(pb[0], SOL_SOCKET, SO_SNDBUF, &sndbuf, sizeof(sndbuf));
                setsockopt(pb[1], SOL_SOCKET, SO_RCVBUF, &sndbuf, sizeof(sndbuf));
                SSL *pcli = SSL_new(cctx);
                SSL *psrv = SSL_new(b_sctx);
                SSL_set_tlsext_host_name(pcli, "server.safrssl.test");
                BIO *pcr = BIO_new(BIO_s_mem()), *pcw = BIO_new(BIO_s_mem());
                BIO *psr = BIO_new(BIO_s_mem()), *psw = BIO_new(BIO_s_mem());
                SSL_set_bio(pcli, pcr, pcw);
                SSL_set_bio(psrv, psr, psw);
                pump_bio_handshake(pcli, psrv, pcw, psr, psw, pcr, NULL, NULL);
                fcntl(pb[0], F_SETFL, fcntl(pb[0], F_GETFL, 0) | O_NONBLOCK);
                fcntl(pb[1], F_SETFL, fcntl(pb[1], F_GETFL, 0) | O_NONBLOCK);
                SSL_set_fd(pcli, pb[0]);
                SSL_set_fd(psrv, pb[1]);
                /* Peer (psrv) initiates close_notify; pcli reads ZERO_RETURN so SSL_RECEIVED_SHUTDOWN is set */
                int ps0 = SSL_shutdown(psrv);
                unsigned char tmp_r[64];
                int pr0 = SSL_read(pcli, tmp_r, (int)sizeof(tmp_r));
                check(ps0 == 0 && pr0 == 0 && SSL_get_error(pcli, pr0) == SSL_ERROR_ZERO_RETURN &&
                      (SSL_get_shutdown(pcli) & SSL_RECEIVED_SHUTDOWN) == SSL_RECEIVED_SHUTDOWN,
                      "peer-initiated close_notify sets SSL_RECEIVED_SHUTDOWN before local reply");
                /* Now fill pcli's send buffer until WANT_WRITE, then invoke SSL_shutdown twice while still blocked */
                int p_filled = 0;
                for (int iter = 0; iter < 4096; iter++) {
                    int w = SSL_write(pcli, small_msg, 1);
                    if (w == -1 && SSL_get_error(pcli, w) == SSL_ERROR_WANT_WRITE) { p_filled = 1; break; }
                    else if (w <= 0) break;
                }
                int psd1 = SSL_shutdown(pcli);
                int psd2 = SSL_shutdown(pcli);
                check(p_filled == 1 && psd1 == -1 && SSL_get_error(pcli, psd1) == SSL_ERROR_WANT_WRITE &&
                      psd2 == -1 && SSL_get_error(pcli, psd2) == SSL_ERROR_WANT_WRITE &&
                      (SSL_get_shutdown(pcli) & (SSL_SENT_SHUTDOWN | SSL_RECEIVED_SHUTDOWN)) == (SSL_SENT_SHUTDOWN | SSL_RECEIVED_SHUTDOWN),
                      "peer-initiated shutdown reply under backpressure keeps returning -1/WANT_WRITE (never false 1) until flushed");
                /* Drain psrv and retry pcli SSL_shutdown -> now completes cleanly with 1 on both endpoints */
                int pcli_fin = 0, psrv_fin = 0;
                for (int step = 0; step < 2048 && !(pcli_fin && psrv_fin); step++) {
                    if (!pcli_fin) {
                        int s = SSL_shutdown(pcli);
                        if (s == 1) pcli_fin = 1;
                    }
                    if (!psrv_fin) {
                        int r = SSL_read(psrv, rxbuf, (int)sizeof(rxbuf));
                        if (r == 0 && SSL_get_error(psrv, r) == SSL_ERROR_ZERO_RETURN) psrv_fin = 1;
                        else if (SSL_shutdown(psrv) == 1) psrv_fin = 1;
                    }
                }
                check(pcli_fin == 1 && psrv_fin == 1,
                      "peer-initiated shutdown reply completes cleanly (rc=1) once send buffer drains");
                SSL_free(pcli);
                SSL_free(psrv);
                close(pb[0]);
                close(pb[1]);
            }
        }

        /* Codex B3 + Claude m-5: dedicated connection verifies shorter SSL_write retry triggers fatal SSL_ERROR_SSL AND permanently retires connection */
        int nb2[2];
        check(socketpair(AF_UNIX, SOCK_STREAM, 0, nb2) == 0, "socketpair for fatal short-retry retirement test");
        setsockopt(nb2[0], SOL_SOCKET, SO_SNDBUF, &sndbuf, sizeof(sndbuf));
        setsockopt(nb2[1], SOL_SOCKET, SO_RCVBUF, &sndbuf, sizeof(sndbuf));
        SSL *scli = SSL_new(cctx);
        SSL *ssrv = SSL_new(b_sctx);
        SSL_set_tlsext_host_name(scli, "server.safrssl.test");
        BIO *scr = BIO_new(BIO_s_mem()), *scw = BIO_new(BIO_s_mem());
        BIO *ssr = BIO_new(BIO_s_mem()), *ssw = BIO_new(BIO_s_mem());
        SSL_set_bio(scli, scr, scw);
        SSL_set_bio(ssrv, ssr, ssw);
        check(pump_bio_handshake(scli, ssrv, scw, ssr, ssw, scr, NULL, NULL) == 1,
              "handshake completes before fatal short-retry retirement test");
        fcntl(nb2[0], F_SETFL, fcntl(nb2[0], F_GETFL, 0) | O_NONBLOCK);
        fcntl(nb2[1], F_SETFL, fcntl(nb2[1], F_GETFL, 0) | O_NONBLOCK);
        SSL_set_fd(scli, nb2[0]);
        SSL_set_fd(ssrv, nb2[1]);
        int s2_ww = 0;
        for (int iter = 0; iter < 64; iter++) {
            int w = SSL_write(scli, big_tx, (int)sizeof(big_tx));
            if (w == -1 && SSL_get_error(scli, w) == SSL_ERROR_WANT_WRITE) { s2_ww = 1; break; }
            else if (w <= 0) break;
        }
        drain_errors();
        int bad_short = SSL_write(scli, big_tx, 100);
        check(s2_ww == 1 && bad_short == -1 && SSL_get_error(scli, bad_short) == SSL_ERROR_SSL,
              "shorter SSL_write retry during pending WANT_WRITE rejected fail-closed with SSL_ERROR_SSL");
        drain_errors();
        check(SSL_write(scli, big_tx, (int)sizeof(big_tx)) == -1 &&
              ERR_GET_REASON(ERR_get_error()) == SAFRSSL_ERR_R_HANDLE_RETIRED,
              "fatal SSL_ERROR_SSL short-retry permanently retires handle (cannot resume original write)");
        drain_errors();
        check(SSL_get1_peer_certificate(scli) == NULL &&
              ERR_GET_REASON(ERR_get_error()) == SAFRSSL_ERR_R_HANDLE_RETIRED,
              "SSL_get1_peer_certificate refuses permanently retired handle with SAFRSSL_ERR_R_HANDLE_RETIRED");
        SSL_free(scli);
        SSL_free(ssrv);
        close(nb2[0]);
        close(nb2[1]);

        /* SafrSSL#79 T5: 32 consecutive post-handshake KeyUpdates succeed and app data resets counter; 33rd fails closed (TooManyKeyUpdates DoS cap) */
        SSL *kcli = SSL_new(cctx);
        SSL *ksrv = SSL_new(b_sctx);
        SSL_set_tlsext_host_name(kcli, "server.safrssl.test");
        BIO *kcr = BIO_new(BIO_s_mem()), *kcw = BIO_new(BIO_s_mem());
        BIO *ksr = BIO_new(BIO_s_mem()), *ksw = BIO_new(BIO_s_mem());
        SSL_set_bio(kcli, kcr, kcw);
        SSL_set_bio(ksrv, ksr, ksw);
        check(pump_bio_handshake(kcli, ksrv, kcw, ksr, ksw, kcr, NULL, NULL) == 1,
              "handshake completes before KeyUpdate DoS-cap boundary test");
        int ku_all_ok = 1;
        for (int ki = 0; ki < 32; ki++) {
            if (SSL_key_update(ksrv, SSL_KEY_UPDATE_NOT_REQUESTED) != 1) { ku_all_ok = 0; break; }
        }
        const char *after_msg1 = "AFTER_32_BATCH1";
        check(ku_all_ok == 1 && SSL_write(ksrv, after_msg1, 15) == 15,
              "server queues 32 legal KeyUpdate records followed by application payload");
        /* Transfer all queued server wire records into client's read BIO */
        unsigned char ku_wire[16384];
        for (;;) {
            int n = BIO_read(ksw, ku_wire, (int)sizeof(ku_wire));
            if (n <= 0) break;
            BIO_write(kcr, ku_wire, n);
        }
        unsigned char ku_out[64] = { 0 };
        int r_ok1 = SSL_read(kcli, ku_out, (int)sizeof(ku_out));
        /* Queue a SECOND batch of 32 legal KeyUpdates + payload to prove AppData reset ConsecutiveKeyUpdateCount on flat SSL_read path */
        int ku_batch2_ok = 1;
        for (int ki = 0; ki < 32; ki++) {
            if (SSL_key_update(ksrv, SSL_KEY_UPDATE_NOT_REQUESTED) != 1) { ku_batch2_ok = 0; break; }
        }
        const char *after_msg2 = "AFTER_32_BATCH2";
        if (ku_batch2_ok) {
            if (SSL_write(ksrv, after_msg2, 15) != 15) ku_batch2_ok = 0;
        }
        for (;;) {
            int n = BIO_read(ksw, ku_wire, (int)sizeof(ku_wire));
            if (n <= 0) break;
            BIO_write(kcr, ku_wire, n);
        }
        unsigned char ku_out2[64] = { 0 };
        int r_ok2 = SSL_read(kcli, ku_out2, (int)sizeof(ku_out2));
        check(r_ok1 == 15 && memcmp(ku_out, after_msg1, 15) == 0 &&
              ku_batch2_ok == 1 && r_ok2 == 15 && memcmp(ku_out2, after_msg2, 15) == 0 &&
              SSL_get_shutdown(kcli) == 0,
              "SSL_read drains two 32-KeyUpdate batches separated by app data (flat-path counter reset)");
        int ku33_ok = 1;
        for (int ki = 0; ki < 33; ki++) {
            if (SSL_key_update(ksrv, SSL_KEY_UPDATE_NOT_REQUESTED) != 1) { ku33_ok = 0; break; }
        }
        for (;;) {
            int n = BIO_read(ksw, ku_wire, (int)sizeof(ku_wire));
            if (n <= 0) break;
            BIO_write(kcr, ku_wire, n);
        }
        drain_errors();
        int r_cap = SSL_read(kcli, ku_out, (int)sizeof(ku_out));
        int cap_ssl_err = SSL_get_error(kcli, r_cap);
        drain_errors();
        int r_after_retire = SSL_read(kcli, ku_out, (int)sizeof(ku_out));
        check(ku33_ok == 1 && r_cap == -1 && cap_ssl_err == SSL_ERROR_SSL &&
              SSL_get_shutdown(kcli) == 0 && r_after_retire == -1 &&
              ERR_GET_REASON(ERR_get_error()) == SAFRSSL_ERR_R_HANDLE_RETIRED,
              "33rd consecutive KeyUpdate fails closed with SSL_ERROR_SSL and permanently retires handle");
        SSL_free(kcli);
        SSL_free(ksrv);
    }

    SSL_CTX_free(b_sctx);

    SSL_CTX_free(cctx);
    close(lfd);
}

/* =========================================================================
 * Test 6: RFC 9001 QUIC Pure-Buffer Flight & Traffic-Secret Handshake
 * ========================================================================= */
static void test_quic_flights(const char *ca_pem, const char *srv_cert, const char *srv_key) {
    printf("=== Test 6: RFC 9001 QUIC pure-buffer flight & traffic-secret API ===\n");
    drain_errors();

    SSL_CTX *cctx = SSL_CTX_new(TLS_client_method());
    SSL_CTX *sctx = SSL_CTX_new(TLS_server_method());
    SSL_CTX_load_verify_locations(cctx, ca_pem, NULL);
    SSL_CTX_use_certificate_file(sctx, srv_cert, SSL_FILETYPE_PEM);
    SSL_CTX_use_PrivateKey_file(sctx, srv_key, SSL_FILETYPE_PEM);
    check(SAFRSSL_SSL_CTX_set_quic_mode(cctx, 1) == 1 && SAFRSSL_SSL_CTX_set_quic_mode(sctx, 1) == 1,
          "SAFRSSL_SSL_CTX_set_quic_mode(1) enabled on client & server");
    const unsigned char alpn_h3[] = { 2, 'h', '3' };
    SSL_CTX_set_alpn_protos(cctx, alpn_h3, sizeof(alpn_h3));
    SSL_CTX_set_alpn_protos(sctx, alpn_h3, sizeof(alpn_h3));

    SSL *cli = SSL_new(cctx);
    SSL *srv = SSL_new(sctx);
    check(SSL_is_quic(cli) == 1 && SSL_is_quic(srv) == 1, "SSL_is_quic == 1 on QUIC-mode connections");
    SSL_set_tlsext_host_name(cli, "server.safrssl.test");
    const unsigned char cli_tp[] = { 0x04, 0x02, 0x40, 0x64 };
    const unsigned char srv_tp[] = { 0x05, 0x02, 0x40, 0xc8 };
    check(SAFRSSL_SSL_set_quic_transport_params(cli, cli_tp, sizeof(cli_tp)) == 1 &&
          SAFRSSL_SSL_set_quic_transport_params(srv, srv_tp, sizeof(srv_tp)) == 1,
          "QUIC transport parameters configured on both endpoints");
    check(SAFRSSL_SSL_quic_read_level(cli) == SAFRSSL_QUIC_LEVEL_INITIAL &&
          SAFRSSL_SSL_quic_write_level(cli) == SAFRSSL_QUIC_LEVEL_INITIAL,
          "initial QUIC levels == INITIAL (0)");

    unsigned char fbuf[65536];
    int lvl = -1;
    size_t flen = 0;

    check(SAFRSSL_SSL_provide_quic_flight(cli, SAFRSSL_QUIC_LEVEL_INITIAL, NULL, 0) == 1,
          "QUIC client initiates ClientHello flight");
    check(SAFRSSL_SSL_pop_quic_flight(cli, &lvl, fbuf, sizeof(fbuf), &flen) == 1 &&
          lvl == SAFRSSL_QUIC_LEVEL_INITIAL && flen > 0,
          "QUIC client popped Initial ClientHello flight");

    check(SAFRSSL_SSL_provide_quic_flight(srv, SAFRSSL_QUIC_LEVEL_INITIAL, fbuf, flen) == 1,
          "QUIC server processed Initial ClientHello");
    unsigned char srv_init[16384], srv_hs[65536];
    int slvl1 = -1, slvl2 = -1;
    size_t slen1 = 0, slen2 = 0;
    check(SAFRSSL_SSL_pop_quic_flight(srv, &slvl1, srv_init, sizeof(srv_init), &slen1) == 1 &&
          slvl1 == SAFRSSL_QUIC_LEVEL_INITIAL && slen1 > 0,
          "QUIC server popped Initial ServerHello flight");
    check(SAFRSSL_SSL_pop_quic_flight(srv, &slvl2, srv_hs, sizeof(srv_hs), &slen2) == 1 &&
          slvl2 == SAFRSSL_QUIC_LEVEL_HANDSHAKE && slen2 > 0,
          "QUIC server popped Handshake EE+Cert+CV+Finished flight");

    check(SAFRSSL_SSL_provide_quic_flight(cli, SAFRSSL_QUIC_LEVEL_INITIAL, srv_init, slen1) == 1,
          "QUIC client processed Initial ServerHello");
    unsigned char c_hs_c[64], s_hs_c[64], c_hs_s[64], s_hs_s[64];
    size_t l1 = 0, l2 = 0, l3 = 0, l4 = 0;
    check(SAFRSSL_SSL_export_quic_traffic_secret(cli, SAFRSSL_QUIC_LEVEL_HANDSHAKE, 0, c_hs_c, 64, &l1) == 1 &&
          SAFRSSL_SSL_export_quic_traffic_secret(srv, SAFRSSL_QUIC_LEVEL_HANDSHAKE, 0, s_hs_c, 64, &l2) == 1 &&
          l1 == 48 && l2 == 48 && memcmp(c_hs_c, s_hs_c, 48) == 0 &&
          SAFRSSL_SSL_export_quic_traffic_secret(cli, SAFRSSL_QUIC_LEVEL_HANDSHAKE, 1, c_hs_s, 64, &l3) == 1 &&
          SAFRSSL_SSL_export_quic_traffic_secret(srv, SAFRSSL_QUIC_LEVEL_HANDSHAKE, 1, s_hs_s, 64, &l4) == 1 &&
          l3 == 48 && l4 == 48 && memcmp(c_hs_s, s_hs_s, 48) == 0,
          "QUIC Handshake client & server traffic secrets match byte-for-byte (48 B)");

    check(SAFRSSL_SSL_provide_quic_flight(cli, SAFRSSL_QUIC_LEVEL_HANDSHAKE, srv_hs, slen2) == 1,
          "QUIC client processed Handshake flight");
    check(SAFRSSL_SSL_pop_quic_flight(cli, &lvl, fbuf, sizeof(fbuf), &flen) == 1 &&
          lvl == SAFRSSL_QUIC_LEVEL_HANDSHAKE && flen > 0,
          "QUIC client popped Handshake ClientFinished flight");

    check(SAFRSSL_SSL_provide_quic_flight(srv, SAFRSSL_QUIC_LEVEL_HANDSHAKE, fbuf, flen) == 1,
          "QUIC server processed Handshake ClientFinished");
    check(SSL_is_init_finished(cli) == 1 && SSL_is_init_finished(srv) == 1 &&
          SAFRSSL_SSL_quic_read_level(cli) == SAFRSSL_QUIC_LEVEL_APPLICATION &&
          SAFRSSL_SSL_quic_write_level(cli) == SAFRSSL_QUIC_LEVEL_APPLICATION &&
          SAFRSSL_SSL_quic_read_level(srv) == SAFRSSL_QUIC_LEVEL_APPLICATION &&
          SAFRSSL_SSL_quic_write_level(srv) == SAFRSSL_QUIC_LEVEL_APPLICATION,
          "both QUIC endpoints reached APPLICATION encryption level (2)");

    unsigned char peer_tp_c[64], peer_tp_s[64];
    size_t ptl_c = 0, ptl_s = 0;
    check(SAFRSSL_SSL_get_peer_quic_transport_params(cli, peer_tp_c, sizeof(peer_tp_c), &ptl_c) == 1 &&
          ptl_c == sizeof(srv_tp) && memcmp(peer_tp_c, srv_tp, sizeof(srv_tp)) == 0 &&
          SAFRSSL_SSL_get_peer_quic_transport_params(srv, peer_tp_s, sizeof(peer_tp_s), &ptl_s) == 1 &&
          ptl_s == sizeof(cli_tp) && memcmp(peer_tp_s, cli_tp, sizeof(cli_tp)) == 0,
          "QUIC peer transport parameters match exactly on both endpoints");

    unsigned char c_ap_c[64], s_ap_c[64], c_ap_s[64], s_ap_s[64];
    size_t l5 = 0, l6 = 0, l7 = 0, l8 = 0;
    check(SAFRSSL_SSL_export_quic_traffic_secret(cli, SAFRSSL_QUIC_LEVEL_APPLICATION, 0, c_ap_c, 64, &l5) == 1 &&
          SAFRSSL_SSL_export_quic_traffic_secret(srv, SAFRSSL_QUIC_LEVEL_APPLICATION, 0, s_ap_c, 64, &l6) == 1 &&
          l5 == 48 && l6 == 48 && memcmp(c_ap_c, s_ap_c, 48) == 0 &&
          SAFRSSL_SSL_export_quic_traffic_secret(cli, SAFRSSL_QUIC_LEVEL_APPLICATION, 1, c_ap_s, 64, &l7) == 1 &&
          SAFRSSL_SSL_export_quic_traffic_secret(srv, SAFRSSL_QUIC_LEVEL_APPLICATION, 1, s_ap_s, 64, &l8) == 1 &&
          l7 == 48 && l8 == 48 && memcmp(c_ap_s, s_ap_s, 48) == 0,
          "QUIC Application client & server traffic secrets match byte-for-byte (48 B)");
    check(SAFRSSL_SSL_export_quic_traffic_secret(cli, SAFRSSL_QUIC_LEVEL_HANDSHAKE, 0, c_hs_c, 64, &l1) == 0 &&
          SAFRSSL_SSL_export_quic_traffic_secret(srv, SAFRSSL_QUIC_LEVEL_HANDSHAKE, 1, s_hs_s, 64, &l4) == 0,
          "QUIC Handshake secrets deterministically erased after advancing to EpochMaster");

    /* RFC 9001 §6.1 QUIC key update ("quic ku"): independent HKDF-Expand-Label(HMAC-SHA384) oracle verification */
    unsigned char c_ap1_c[64], s_ap1_c[64];
    size_t l9 = 0, l10 = 0;
    check(SAFRSSL_SSL_quic_key_update(cli, 1) == 1 && SAFRSSL_SSL_quic_key_update(srv, 0) == 1,
          "SAFRSSL_SSL_quic_key_update succeeds on both QUIC endpoints (RFC 9001 §6.1)");
    const unsigned char quic_ku_info[18] = {
        0x00, 0x30, 0x0d,
        't', 'l', 's', '1', '3', ' ', 'q', 'u', 'i', 'c', ' ', 'k', 'u',
        0x00, 0x01
    };
    unsigned char expected_ku[64];
    size_t expected_ku_len = 0;
    unsigned char *mac_ok = EVP_Q_mac(NULL, "HMAC", NULL, "SHA384", NULL,
                                      c_ap_c, 48, quic_ku_info, sizeof(quic_ku_info),
                                      expected_ku, sizeof(expected_ku), &expected_ku_len);
    unsigned char c_ap1_s_check[64];
    size_t l11 = 0;
    check(mac_ok != NULL && expected_ku_len == 48 &&
          SAFRSSL_SSL_export_quic_traffic_secret(cli, SAFRSSL_QUIC_LEVEL_APPLICATION, 0, c_ap1_c, 64, &l9) == 1 &&
          SAFRSSL_SSL_export_quic_traffic_secret(srv, SAFRSSL_QUIC_LEVEL_APPLICATION, 0, s_ap1_c, 64, &l10) == 1 &&
          l9 == 48 && l10 == 48 &&
          memcmp(c_ap1_c, expected_ku, 48) == 0 &&
          memcmp(s_ap1_c, expected_ku, 48) == 0 &&
          memcmp(c_ap1_c, c_ap_c, 48) != 0 &&
          SAFRSSL_SSL_export_quic_traffic_secret(cli, SAFRSSL_QUIC_LEVEL_APPLICATION, 1, c_ap1_s_check, 64, &l11) == 1 &&
          l11 == 48 && memcmp(c_ap1_s_check, c_ap_s, 48) == 0,
          "QUIC phase-1 key update matches independent RFC 9001 §6.1 HKDF-Expand-Label('quic ku') oracle and leaves opposite direction unchanged (48 B)");

    SSL *bad_srv = SSL_new(sctx);
    SAFRSSL_SSL_set_quic_transport_params(bad_srv, srv_tp, sizeof(srv_tp));
    unsigned char junk[8] = { 1, 0, 0, 4, 0x03, 0x03, 0, 0 };
    check(SAFRSSL_SSL_provide_quic_flight(bad_srv, SAFRSSL_QUIC_LEVEL_HANDSHAKE, junk, sizeof(junk)) == 0,
          "QUIC wrong encryption level fails closed");
    check(SAFRSSL_SSL_quic_read_level(bad_srv) == -1, "QUIC connection retired after level violation");
    /* Codex B4: RFC 9001 §4.8 CRYPTO_ERROR (0x0100 | 10 unexpected_message) preserved across retirement */
    check(SAFRSSL_SSL_get_quic_alert(bad_srv) == (0x0100 | 10),
          "SAFRSSL_SSL_get_quic_alert preserves RFC 9001 §4.8 CRYPTO_ERROR (0x010a unexpected_message) across retirement");
    SSL_free(bad_srv);

    /* Codex B4: RFC 9001 §8.1 disjoint QUIC ALPN fails with CRYPTO_ERROR 0x0178 (no_application_protocol = 120) */
    {
        SSL_CTX *qc2 = SSL_CTX_new(TLS_client_method());
        SSL_CTX *qs2 = SSL_CTX_new(TLS_server_method());
        SAFRSSL_SSL_CTX_set_quic_mode(qc2, 1);
        SAFRSSL_SSL_CTX_set_quic_mode(qs2, 1);
        SSL_CTX_load_verify_locations(qc2, ca_pem, NULL);
        SSL_CTX_use_certificate_chain_file(qs2, srv_cert);
        SSL_CTX_use_PrivateKey_file(qs2, srv_key, SSL_FILETYPE_PEM);
        const unsigned char alpn_a[3] = { 2, 'h', '3' };
        const unsigned char alpn_b[5] = { 4, 'h', 'q', '-', '1' };
        SSL_CTX_set_alpn_protos(qc2, alpn_a, sizeof(alpn_a));
        SSL_CTX_set_alpn_protos(qs2, alpn_b, sizeof(alpn_b));
        SSL *q2c = SSL_new(qc2);
        SSL *q2s = SSL_new(qs2);
        SSL_set_tlsext_host_name(q2c, "server.safrssl.test");
        SAFRSSL_SSL_set_quic_transport_params(q2c, cli_tp, sizeof(cli_tp));
        SAFRSSL_SSL_set_quic_transport_params(q2s, srv_tp, sizeof(srv_tp));
        unsigned char qch[8192];
        int qlvl = -1;
        size_t qlen = 0;
        int start_ok = (SAFRSSL_SSL_provide_quic_flight(q2c, SAFRSSL_QUIC_LEVEL_INITIAL, NULL, 0) == 1 &&
                        SAFRSSL_SSL_pop_quic_flight(q2c, &qlvl, qch, sizeof(qch), &qlen) == 1 && qlen > 0);
        int srv_rej = (start_ok && SAFRSSL_SSL_provide_quic_flight(q2s, SAFRSSL_QUIC_LEVEL_INITIAL, qch, qlen) == 0);
        check(srv_rej == 1 && SAFRSSL_SSL_get_quic_alert(q2s) == (0x0100 | 120),
              "QUIC disjoint ALPN fails closed with RFC 9001 §8.1 CRYPTO_ERROR 0x0178 (no_application_protocol) across retirement");
        SSL_free(q2c);
        SSL_free(q2s);
        SSL_CTX_free(qc2);
        SSL_CTX_free(qs2);

        /* Codex B4: RFC 9001 §8.1 client-side QUIC ALPN mismatch (rogue server selects unoffered ALPN "h4" in EE) fails with CRYPTO_ERROR 0x0178 */
        SSL_CTX *qc3 = SSL_CTX_new(TLS_client_method());
        SSL_CTX *qs3 = SSL_CTX_new(TLS_server_method());
        SAFRSSL_SSL_CTX_set_quic_mode(qc3, 1);
        SAFRSSL_SSL_CTX_set_quic_mode(qs3, 1);
        SSL_CTX_load_verify_locations(qc3, ca_pem, NULL);
        SSL_CTX_use_certificate_chain_file(qs3, srv_cert);
        SSL_CTX_use_PrivateKey_file(qs3, srv_key, SSL_FILETYPE_PEM);
        SSL_CTX_set_alpn_protos(qc3, alpn_a, sizeof(alpn_a));
        SSL_CTX_set_alpn_protos(qs3, alpn_a, sizeof(alpn_a));
        SSL *q3c = SSL_new(qc3);
        SSL *q3s = SSL_new(qs3);
        SSL_set_tlsext_host_name(q3c, "server.safrssl.test");
        SAFRSSL_SSL_set_quic_transport_params(q3c, cli_tp, sizeof(cli_tp));
        SAFRSSL_SSL_set_quic_transport_params(q3s, srv_tp, sizeof(srv_tp));
        unsigned char q3buf[32768];
        int q3lvl = -1;
        size_t q3len = 0;
        int q3_cli_rej = 0;
        if (SAFRSSL_SSL_provide_quic_flight(q3c, SAFRSSL_QUIC_LEVEL_INITIAL, NULL, 0) == 1 &&
            SAFRSSL_SSL_pop_quic_flight(q3c, &q3lvl, q3buf, sizeof(q3buf), &q3len) == 1 &&
            SAFRSSL_SSL_provide_quic_flight(q3s, q3lvl, q3buf, q3len) == 1) {
            /* Feed server Initial (SH) cleanly, then tamper ALPN "h3" -> "h4" inside server Handshake EncryptedExtensions */
            while (SAFRSSL_SSL_pop_quic_flight(q3s, &q3lvl, q3buf, sizeof(q3buf), &q3len) == 1) {
                if (q3lvl == SAFRSSL_QUIC_LEVEL_HANDSHAKE && q3len > 8 && q3buf[0] == 0x08) {
                    size_t ee_len = ((size_t)q3buf[1] << 16) | ((size_t)q3buf[2] << 8) | (size_t)q3buf[3];
                    for (size_t k = 4; k + 3 < 4 + ee_len && k + 3 < q3len; k++) {
                        if (q3buf[k] == 0x02 && q3buf[k + 1] == 'h' && q3buf[k + 2] == '3') {
                            q3buf[k + 2] = '4';
                            break;
                        }
                    }
                }
                if (SAFRSSL_SSL_provide_quic_flight(q3c, q3lvl, q3buf, q3len) == 0) {
                    q3_cli_rej = 1;
                    break;
                }
            }
        }
        check(q3_cli_rej == 1 && SAFRSSL_SSL_get_quic_alert(q3c) == (0x0100 | 120),
              "QUIC client rejects unoffered server ALPN with RFC 9001 §8.1 CRYPTO_ERROR 0x0178 (no_application_protocol) across retirement");
        SSL_free(q3c);
        SSL_free(q3s);
        SSL_CTX_free(qc3);
        SSL_CTX_free(qs3);
    }

    SSL_free(srv);
    SSL_free(cli);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
}

/* =========================================================================
 * Test 7: 4-Thread Concurrent PQ TLS 1.3 Handshakes (Independent 4-BIOs)
 * ========================================================================= */
typedef struct {
    SSL_CTX *cctx;
    SSL_CTX *sctx;
    int tid;
    int ok;
} thr_arg_t;

static void *concurrent_handshake_worker(void *arg) {
    thr_arg_t *a = (thr_arg_t *)arg;
    a->ok = 0;
    SSL *cli = SSL_new(a->cctx);
    SSL *srv = SSL_new(a->sctx);
    if (!cli || !srv) return NULL;
    SSL_set_tlsext_host_name(cli, "server.safrssl.test");
    BIO *cr = BIO_new(BIO_s_mem()), *cw = BIO_new(BIO_s_mem());
    BIO *sr = BIO_new(BIO_s_mem()), *sw = BIO_new(BIO_s_mem());
    SSL_set_bio(cli, cr, cw);
    SSL_set_bio(srv, sr, sw);
    if (pump_bio_handshake(cli, srv, cw, sr, sw, cr, NULL, NULL) == 1) {
        char msg[32];
        snprintf(msg, sizeof(msg), "thread-%d-pq-tls13", a->tid);
        int mlen = (int)strlen(msg);
        unsigned char rx[32];
        unsigned char ekm_c[32], ekm_s[32];
        if (SSL_write(cli, msg, mlen) == mlen) {
            forward_bio(cw, sr);
            if (SSL_read(srv, rx, (int)sizeof(rx)) == mlen &&
                memcmp(rx, msg, (size_t)mlen) == 0 &&
                SSL_export_keying_material(cli, ekm_c, 32, "thr", 3, NULL, 0, 0) == 1 &&
                SSL_export_keying_material(srv, ekm_s, 32, "thr", 3, NULL, 0, 0) == 1 &&
                memcmp(ekm_c, ekm_s, 32) == 0) {
                a->ok = 1;
            }
        }
        SSL_shutdown(cli);
    }
    SSL_free(srv);
    SSL_free(cli);
    return NULL;
}

static void test_concurrent_threads(const char *ca_pem, const char *srv_cert, const char *srv_key) {
    printf("=== Test 7: 4-thread concurrent PQ TLS 1.3 handshakes ===\n");
    SSL_CTX *cctx = SSL_CTX_new(TLS_client_method());
    SSL_CTX *sctx = SSL_CTX_new(TLS_server_method());
    SSL_CTX_load_verify_locations(cctx, ca_pem, NULL);
    SSL_CTX_use_certificate_file(sctx, srv_cert, SSL_FILETYPE_PEM);
    SSL_CTX_use_PrivateKey_file(sctx, srv_key, SSL_FILETYPE_PEM);

    pthread_t th[4];
    thr_arg_t args[4];
    for (int i = 0; i < 4; i++) {
        args[i].cctx = cctx;
        args[i].sctx = sctx;
        args[i].tid = i;
        args[i].ok = 0;
        pthread_create(&th[i], NULL, concurrent_handshake_worker, &args[i]);
    }
    int all_ok = 1;
    for (int i = 0; i < 4; i++) {
        pthread_join(th[i], NULL);
        if (!args[i].ok) all_ok = 0;
    }
    check(all_ok == 1, "all 4 concurrent pthread PQ TLS 1.3 handshakes + echo + EKM succeeded");
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
}

/* =========================================================================
 * Live TCP Interop Helpers (--client / --server against OpenSSL 4.1.1)
 * ========================================================================= */
static int run_interop_client(int port, const char *ca_pem, const char *sni, const char *group,
                              const char *cli_cert, const char *cli_key) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return 2;
    struct sockaddr_in sin;
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sin.sin_port = htons((uint16_t)port);
    int connected = 0;
    for (int attempt = 0; attempt < 50; attempt++) {
        if (connect(fd, (struct sockaddr *)&sin, sizeof(sin)) == 0) {
            connected = 1;
            break;
        }
        struct timespec ts = { 0, 50000000L };
        nanosleep(&ts, NULL);
    }
    if (!connected) { close(fd); return 3; }

    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    if (!ctx || SSL_CTX_load_verify_locations(ctx, ca_pem, NULL) != 1 ||
        SSL_CTX_set1_groups_list(ctx, group) != 1) {
        close(fd);
        return 4;
    }
    if (cli_cert && cli_key) {
        if (SSL_CTX_use_certificate_file(ctx, cli_cert, SSL_FILETYPE_PEM) != 1 ||
            SSL_CTX_use_PrivateKey_file(ctx, cli_key, SSL_FILETYPE_PEM) != 1) {
            SSL_CTX_free(ctx);
            close(fd);
            return 4;
        }
    }
    SSL *ssl = SSL_new(ctx);
    SSL_set_tlsext_host_name(ssl, sni);
    SSL_set_fd(ssl, fd);
    if (SSL_connect(ssl) != 1) {
        fprintf(stderr, "interop client SSL_connect failed (verify=%ld, err=0x%lx)\n",
                SSL_get_verify_result(ssl), ERR_get_error());
        SSL_free(ssl);
        SSL_CTX_free(ctx);
        close(fd);
        return 5;
    }
    const char *req = "GET / HTTP/1.0\r\nHost: server.safrssl.test\r\n\r\n";
    if (SSL_write(ssl, req, (int)strlen(req)) != (int)strlen(req)) {
        SSL_free(ssl);
        SSL_CTX_free(ctx);
        close(fd);
        return 6;
    }
    unsigned char buf[1024];
    int n = SSL_read(ssl, buf, (int)sizeof(buf) - 1);
    if (n <= 0) {
        fprintf(stderr, "interop client SSL_read failed (%d, ssl_err=%d)\n", n, SSL_get_error(ssl, n));
        SSL_free(ssl);
        SSL_CTX_free(ctx);
        close(fd);
        return 7;
    }
    buf[n] = '\0';
    printf("INTEROP_CLIENT_OK group=0x%lx cipher=%s bytes=%d\n",
           SSL_get_negotiated_group(ssl), SSL_get_cipher(ssl), n);
    SSL_shutdown(ssl);
    SSL_free(ssl);
    SSL_CTX_free(ctx);
    close(fd);
    return 0;
}

static int run_interop_server(int port, const char *cert_pem, const char *key_pem, const char *mtls_ca) {
    int lfd = socket(AF_INET, SOCK_STREAM, 0);
    if (lfd < 0) return 2;
    int yes = 1;
    setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
    struct sockaddr_in sin;
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sin.sin_port = htons((uint16_t)port);
    if (bind(lfd, (struct sockaddr *)&sin, sizeof(sin)) != 0 || listen(lfd, 4) != 0) {
        close(lfd);
        return 3;
    }
    printf("INTEROP_SERVER_READY port=%d\n", port);
    fflush(stdout);
    int cfd = accept(lfd, NULL, NULL);
    close(lfd);
    if (cfd < 0) return 4;

    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    if (!ctx || SSL_CTX_use_certificate_file(ctx, cert_pem, SSL_FILETYPE_PEM) != 1 ||
        SSL_CTX_use_PrivateKey_file(ctx, key_pem, SSL_FILETYPE_PEM) != 1) {
        close(cfd);
        return 5;
    }
    if (mtls_ca) {
        if (SSL_CTX_load_verify_locations(ctx, mtls_ca, NULL) != 1) {
            SSL_CTX_free(ctx);
            close(cfd);
            return 5;
        }
        SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);
    }
    SSL *ssl = SSL_new(ctx);
    SSL_set_fd(ssl, cfd);
    if (SSL_accept(ssl) != 1) {
        fprintf(stderr, "interop server SSL_accept failed (err=0x%lx)\n", ERR_get_error());
        SSL_free(ssl);
        SSL_CTX_free(ctx);
        close(cfd);
        return 6;
    }
    unsigned char buf[256];
    int n = SSL_read(ssl, buf, (int)sizeof(buf) - 1);
    if (n > 0) {
        const char *rep = "SAFRSSL_LIBSSL_SERVER_OK\n";
        SSL_write(ssl, rep, (int)strlen(rep));
    }
    printf("INTEROP_SERVER_OK group=0x%lx cipher=%s sni=%s\n",
           SSL_get_negotiated_group(ssl), SSL_get_cipher(ssl),
           SSL_get_servername(ssl, TLSEXT_NAMETYPE_host_name) ? SSL_get_servername(ssl, TLSEXT_NAMETYPE_host_name) : "(none)");
    fflush(stdout);
    SSL_shutdown(ssl);
    SSL_free(ssl);
    SSL_CTX_free(ctx);
    close(cfd);
    return (n > 0) ? 0 : 7;
}

static void test_large_slhdsa_peer_cert(const char *ca_pem, const char *slh_ca, const char *slh_srv_cert, const char *slh_srv_key,
                                        const char *rogue_cli_cert, const char *rogue_cli_key) {
    printf("=== Test 8: Large (>16 KiB DER) SLH-DSA-SHA2-256f peer cert + B6 CAfile+CApath & SSL_CERT_FILE default paths ===\n");
    drain_errors();
    /* Codex B6: SSL_CTX_set_default_verify_paths succeeds when SSL_CERT_FILE points to PQ root CA */
    {
        setenv("SSL_CERT_FILE", ca_pem, 1);
        SSL_CTX *dctx = SSL_CTX_new(TLS_client_method());
        check(SSL_CTX_set_default_verify_paths(dctx) == 1,
              "SSL_CTX_set_default_verify_paths loads PQ root from SSL_CERT_FILE");
        unsetenv("SSL_CERT_FILE");
        SSL_CTX_free(dctx);
    }
    /* Codex B6: SSL_CTX_load_verify_locations fails closed on invalid CApath even when CAfile is valid, and merges BOTH CAfile + CApath when both are valid */
    char capath_dir[128];
    char capath_file[192];
    snprintf(capath_dir, sizeof(capath_dir), "/tmp/safrssl-capath-%ld", (long)getpid());
    snprintf(capath_file, sizeof(capath_file), "%s/slh_ca.pem", capath_dir);
    mkdir(capath_dir, 0700);
    FILE *src_f = fopen(slh_ca, "rb");
    FILE *dst_f = fopen(capath_file, "wb");
    if (src_f && dst_f) {
        unsigned char cpbuf[4096];
        size_t rn;
        while ((rn = fread(cpbuf, 1, sizeof(cpbuf), src_f)) > 0) fwrite(cpbuf, 1, rn, dst_f);
    }
    if (src_f) fclose(src_f);
    if (dst_f) fclose(dst_f);

    SSL_CTX *bad_loc_ctx = SSL_CTX_new(TLS_client_method());
    drain_errors();
    check(SSL_CTX_load_verify_locations(bad_loc_ctx, ca_pem, "/nonexistent/safrssl_capath_dir") == 0,
          "SSL_CTX_load_verify_locations fails closed when CApath is invalid even with valid CAfile");
    SSL_CTX_free(bad_loc_ctx);

    SSL_CTX *cctx = SSL_CTX_new(TLS_client_method());
    SSL_CTX *sctx = SSL_CTX_new(TLS_server_method());
    /* Load ML-DSA CA via CAfile AND SLH-DSA-256f CA via CApath simultaneously; handshake must verify server leaf signed by SLH-DSA-256f CApath root! */
    check(SSL_CTX_load_verify_locations(cctx, ca_pem, capath_dir) == 1,
          "SSL_CTX_load_verify_locations merges both CAfile and CApath trust anchors");
    unlink(capath_file);
    rmdir(capath_dir);
    check(SSL_CTX_use_certificate_file(sctx, slh_srv_cert, SSL_FILETYPE_PEM) == 1 &&
          SSL_CTX_use_PrivateKey_file(sctx, slh_srv_key, SSL_FILETYPE_PEM) == 1,
          "large (>16 KiB) SLH-DSA-256f-signed server cert & key loaded");
    SSL *cli = SSL_new(cctx);
    SSL *srv = SSL_new(sctx);
    SSL_set_tlsext_host_name(cli, "server.safrssl.test");
    BIO *cr = BIO_new(BIO_s_mem()), *cw = BIO_new(BIO_s_mem());
    BIO *sr = BIO_new(BIO_s_mem()), *sw = BIO_new(BIO_s_mem());
    SSL_set_bio(cli, cr, cw);
    SSL_set_bio(srv, sr, sw);
    check(pump_bio_handshake(cli, srv, cw, sr, sw, cr, NULL, NULL) == 1 &&
          SSL_get_verify_result(cli) == X509_V_OK,
          "PQ TLS 1.3 handshake verifies large SLH-DSA-256f-signed server certificate");
    X509 *peer = SSL_get1_peer_certificate(cli);
    int peer_der_len = peer ? i2d_X509(peer, NULL) : 0;
    check(peer != NULL && peer_der_len > 16384 && peer_der_len <= 65536,
          "SSL_get1_peer_certificate retrieves full >16 KiB SLH-DSA-256f leaf certificate");
    if (peer) X509_free(peer);
    SSL_free(srv);
    SSL_free(cli);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);

    /* Claude B2: SafrSSL C-ABI mTLS server negative controls (SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT) */
    {
        SSL_CTX *m_sctx = SSL_CTX_new(TLS_server_method());
        SSL_CTX_use_certificate_file(m_sctx, slh_srv_cert, SSL_FILETYPE_PEM);
        SSL_CTX_use_PrivateKey_file(m_sctx, slh_srv_key, SSL_FILETYPE_PEM);
        /* Trust ONLY ca_pem (ML-DSA-65 root); NOT slh_ca! */
        SSL_CTX_load_verify_locations(m_sctx, ca_pem, NULL);
        SSL_CTX_set_verify(m_sctx, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);

        /* Negative 1: Anonymous client (no client cert) MUST be rejected by SafrSSL mTLS server with certificate_required (116) */
        SSL_CTX *anon_cctx = SSL_CTX_new(TLS_client_method());
        SSL_CTX_load_verify_locations(anon_cctx, slh_ca, NULL);
        SSL *acli = SSL_new(anon_cctx);
        SSL *asrv = SSL_new(m_sctx);
        SSL_set_tlsext_host_name(acli, "server.safrssl.test");
        BIO *acr = BIO_new(BIO_s_mem()), *acw = BIO_new(BIO_s_mem());
        BIO *asr = BIO_new(BIO_s_mem()), *asw = BIO_new(BIO_s_mem());
        SSL_set_bio(acli, acr, acw);
        SSL_set_bio(asrv, asr, asw);
        int ace = 0, ase = 0;
        int ap = pump_bio_handshake(acli, asrv, acw, asr, asw, acr, &ace, &ase);
        check(ap == 0 && SSL_get_error(asrv, ase) == SSL_ERROR_SSL &&
              SAFRSSL_SSL_get_quic_alert(asrv) == (0x0100 | 116),
              "SafrSSL mTLS server (FAIL_IF_NO_PEER_CERT) rejects anonymous client with certificate_required (0x0174)");
        drain_errors();
        unsigned char abuf[4] = { 0 };
        check(SSL_read(asrv, abuf, 4) == -1 && ERR_GET_REASON(ERR_get_error()) == SAFRSSL_ERR_R_HANDLE_RETIRED,
              "SafrSSL mTLS server permanently retires after rejecting anonymous client");
        SSL_free(asrv);
        SSL_free(acli);
        SSL_CTX_free(anon_cctx);

        /* Negative 2 (Codex B8): Client presenting clientAuth cert signed by untrusted rogue CA MUST fail with exact X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY (20) */
        SSL_CTX *rogue_cctx = SSL_CTX_new(TLS_client_method());
        SSL_CTX_load_verify_locations(rogue_cctx, slh_ca, NULL);
        SSL_CTX_use_certificate_file(rogue_cctx, rogue_cli_cert ? rogue_cli_cert : slh_srv_cert, SSL_FILETYPE_PEM);
        SSL_CTX_use_PrivateKey_file(rogue_cctx, rogue_cli_key ? rogue_cli_key : slh_srv_key, SSL_FILETYPE_PEM);
        SSL *rcli = SSL_new(rogue_cctx);
        SSL *rsrv = SSL_new(m_sctx);
        SSL_set_tlsext_host_name(rcli, "server.safrssl.test");
        BIO *rcr = BIO_new(BIO_s_mem()), *rcw = BIO_new(BIO_s_mem());
        BIO *rsr = BIO_new(BIO_s_mem()), *rsw = BIO_new(BIO_s_mem());
        SSL_set_bio(rcli, rcr, rcw);
        SSL_set_bio(rsrv, rsr, rsw);
        int rce = 0, rse = 0;
        int rp = pump_bio_handshake(rcli, rsrv, rcw, rsr, rsw, rcr, &rce, &rse);
        check(rp == 0 && SSL_get_error(rsrv, rse) == SSL_ERROR_SSL &&
              SSL_get_verify_result(rsrv) == X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY,
              "SafrSSL mTLS server rejects untrusted-CA clientAuth cert with exact X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY");
        drain_errors();
        check(SSL_read(rsrv, abuf, 4) == -1 && ERR_GET_REASON(ERR_get_error()) == SAFRSSL_ERR_R_HANDLE_RETIRED,
              "SafrSSL mTLS server permanently retires after rejecting untrusted client certificate");
        SSL_free(rsrv);
        SSL_free(rcli);
        SSL_CTX_free(rogue_cctx);
        SSL_CTX_free(m_sctx);
    }

    /* SafrSSL#44 item 2c: Encrypted record_overflow alert controls over live C-ABI (RFC 8446 §6) */
    {
        SSL_CTX *ov_cctx = SSL_CTX_new(TLS_client_method());
        SSL_CTX *ov_sctx = SSL_CTX_new(TLS_server_method());
        SSL_CTX_load_verify_locations(ov_cctx, slh_ca, NULL);
        SSL_CTX_use_certificate_file(ov_sctx, slh_srv_cert, SSL_FILETYPE_PEM);
        SSL_CTX_use_PrivateKey_file(ov_sctx, slh_srv_key, SSL_FILETYPE_PEM);

        /* Control 1 & 2: After handshake completes (WriteEncrypted=true), oversize record header triggers
           an ENCRYPTED TLS 1.3 alert (outer ContentType 0x17, len >= 24, NEVER plaintext 0x15), and peer
           SSL_read decrypts exact fatal alert 22 (record_overflow). */
        SSL *ocli = SSL_new(ov_cctx);
        SSL *osrv = SSL_new(ov_sctx);
        SSL_set_tlsext_host_name(ocli, "server.safrssl.test");
        BIO *ocr = BIO_new(BIO_s_mem()), *ocw = BIO_new(BIO_s_mem());
        BIO *osr = BIO_new(BIO_s_mem()), *osw = BIO_new(BIO_s_mem());
        SSL_set_bio(ocli, ocr, ocw);
        SSL_set_bio(osrv, osr, osw);
        int oce = 0, ose = 0;
        int oh = pump_bio_handshake(ocli, osrv, ocw, osr, osw, ocr, &oce, &ose);
        const unsigned char oversize_hdr[5] = { 0x17, 0x03, 0x03, 0x48, 0x01 }; /* len=18433 -> needTotal=18438 > MAX_TLS_RECORD_WIRE(18437) */
        BIO_write(osr, oversize_hdr, (int)sizeof(oversize_hdr));
        unsigned char obuf[16] = { 0 };
        int orr = SSL_read(osrv, obuf, (int)sizeof(obuf));
        unsigned char alert_wire[256] = { 0 };
        int alen = BIO_read(osw, alert_wire, (int)sizeof(alert_wire));
        check(oh == 1 && orr == -1 && SSL_get_error(osrv, orr) == SSL_ERROR_SSL &&
              SAFRSSL_SSL_get_quic_alert(osrv) == (0x0100 | 22) &&
              alen >= 24 && alert_wire[0] == 0x17,
              "SafrSSL#44: post-handshake record_overflow emits encrypted TLS 1.3 alert (outer 0x17, len>=24, not plaintext 0x15)");
        drain_errors();
        if (alen > 0) BIO_write(ocr, alert_wire, alen);
        int crr = SSL_read(ocli, obuf, (int)sizeof(obuf));
        check(crr == -1 && SSL_get_error(ocli, crr) == SSL_ERROR_SSL &&
              SAFRSSL_SSL_get_quic_alert(ocli) == (0x0100 | 22),
              "SafrSSL#44: peer client decrypts encrypted record_overflow alert as exact fatal alert 22 (0x0116)");
        drain_errors();
        SSL_free(osrv);
        SSL_free(ocli);

        /* Control 3 & 4: After write half-close (SSL_shutdown retires WriteRecOpt while WriteEncrypted=true),
           oversize record header MUST emit 0 alert bytes (NEVER downgrade to plaintext 0x15), and subsequent
           calls on the retired slot MUST also emit 0 alert bytes. */
        SSL *hcli = SSL_new(ov_cctx);
        SSL *hsrv = SSL_new(ov_sctx);
        SSL_set_tlsext_host_name(hcli, "server.safrssl.test");
        BIO *hcr = BIO_new(BIO_s_mem()), *hcw = BIO_new(BIO_s_mem());
        BIO *hsr = BIO_new(BIO_s_mem()), *hsw = BIO_new(BIO_s_mem());
        SSL_set_bio(hcli, hcr, hcw);
        SSL_set_bio(hsrv, hsr, hsw);
        int hce = 0, hse = 0;
        int hh = pump_bio_handshake(hcli, hsrv, hcw, hsr, hsw, hcr, &hce, &hse);
        int sd0 = SSL_shutdown(hsrv);
        unsigned char drain_cn[256] = { 0 };
        int cn_len = BIO_read(hsw, drain_cn, (int)sizeof(drain_cn));
        BIO_write(hsr, oversize_hdr, (int)sizeof(oversize_hdr));
        int sd1 = SSL_shutdown(hsrv);
        size_t pend_after_halfclose = BIO_ctrl_pending(hsw);
        check(hh == 1 && sd0 == 0 && cn_len >= 24 && sd1 == -1 &&
              SAFRSSL_SSL_get_quic_alert(hsrv) == (0x0100 | 22) && pend_after_halfclose == 0,
              "SafrSSL#44: record_overflow after write half-close (WriteRecOpt retired) emits 0 bytes (no plaintext 0x15 downgrade)");
        drain_errors();
        BIO_write(hsr, oversize_hdr, (int)sizeof(oversize_hdr));
        int post_ret = SSL_read(hsrv, obuf, (int)sizeof(obuf));
        size_t pend_after_retired = BIO_ctrl_pending(hsw);
        check(post_ret == -1 && ERR_GET_REASON(ERR_get_error()) == SAFRSSL_ERR_R_HANDLE_RETIRED &&
              pend_after_retired == 0,
              "SafrSSL#44: retired encrypted slot emits 0 bytes on subsequent oversize input");
        drain_errors();
        SSL_free(hsrv);
        SSL_free(hcli);

        SSL_CTX_free(ov_sctx);
        SSL_CTX_free(ov_cctx);
    }
}

static int run_steady_loop(int iters, const char *ca_pem, const char *srv_chain, const char *srv_key) {
    if (iters <= 0) return 2;
    SSL_CTX *cctx = SSL_CTX_new(TLS_client_method());
    SSL_CTX *sctx = SSL_CTX_new(TLS_server_method());
    if (!cctx || !sctx) return 1;
    if (SSL_CTX_load_verify_locations(cctx, ca_pem, NULL) != 1) return 1;
    if (SSL_CTX_use_certificate_chain_file(sctx, srv_chain) != 1) return 1;
    if (SSL_CTX_use_PrivateKey_file(sctx, srv_key, SSL_FILETYPE_PEM) != 1) return 1;

    SSL *cli = SSL_new(cctx);
    SSL *srv = SSL_new(sctx);
    SSL_set_tlsext_host_name(cli, "server.safrssl.test");
    BIO *cr = BIO_new(BIO_s_mem()), *cw = BIO_new(BIO_s_mem());
    BIO *sr = BIO_new(BIO_s_mem()), *sw = BIO_new(BIO_s_mem());
    SSL_set_bio(cli, cr, cw);
    SSL_set_bio(srv, sr, sw);
    int ce = 0, se = 0;
    if (pump_bio_handshake(cli, srv, cw, sr, sw, cr, &ce, &se) != 1) return 1;

    /* Warmup 2 iterations before measuring steady-state uordblks */
    const unsigned char msg[32] = "STEADY-STATE-DMM-LOOP-PAYLOAD!!";
    unsigned char rbuf[64], ekm_c[32], ekm_s[32];
    const char *ekm_lbl = "EXPORTER-SafrSSL-Steady";
    const unsigned char ekm_ctx[4] = { 1, 2, 3, 4 };
    for (int i = 0; i < 2; i++) {
        if (SSL_write(cli, msg, (int)sizeof(msg)) != (int)sizeof(msg)) return 1;
        forward_bio(cw, sr);
        if (SSL_read(srv, rbuf, (int)sizeof(rbuf)) != (int)sizeof(msg)) return 1;
        if (SSL_write(srv, rbuf, (int)sizeof(msg)) != (int)sizeof(msg)) return 1;
        forward_bio(sw, cr);
        if (SSL_read(cli, rbuf, (int)sizeof(rbuf)) != (int)sizeof(msg)) return 1;
        const char *sni = SSL_get_servername(srv, TLSEXT_NAMETYPE_host_name);
        if (!sni || strcmp(sni, "server.safrssl.test") != 0) return 1;
        if (SSL_export_keying_material(cli, ekm_c, sizeof(ekm_c), ekm_lbl, strlen(ekm_lbl), ekm_ctx, sizeof(ekm_ctx), 1) != 1) return 1;
        if (SSL_export_keying_material(srv, ekm_s, sizeof(ekm_s), ekm_lbl, strlen(ekm_lbl), ekm_ctx, sizeof(ekm_ctx), 1) != 1) return 1;
        if (memcmp(ekm_c, ekm_s, sizeof(ekm_c)) != 0) return 1;
    }

    struct mallinfo2 mi0 = mallinfo2();
    for (int i = 0; i < iters; i++) {
        if (SSL_write(cli, msg, (int)sizeof(msg)) != (int)sizeof(msg)) return 1;
        forward_bio(cw, sr);
        if (SSL_read(srv, rbuf, (int)sizeof(rbuf)) != (int)sizeof(msg)) return 1;
        if (memcmp(rbuf, msg, sizeof(msg)) != 0) return 1;
        if (SSL_write(srv, rbuf, (int)sizeof(msg)) != (int)sizeof(msg)) return 1;
        forward_bio(sw, cr);
        if (SSL_read(cli, rbuf, (int)sizeof(rbuf)) != (int)sizeof(msg)) return 1;
        if (memcmp(rbuf, msg, sizeof(msg)) != 0) return 1;
        const char *sni = SSL_get_servername(srv, TLSEXT_NAMETYPE_host_name);
        if (!sni || strcmp(sni, "server.safrssl.test") != 0) return 1;
        if (SSL_export_keying_material(cli, ekm_c, sizeof(ekm_c), ekm_lbl, strlen(ekm_lbl), ekm_ctx, sizeof(ekm_ctx), 1) != 1) return 1;
        if (SSL_export_keying_material(srv, ekm_s, sizeof(ekm_s), ekm_lbl, strlen(ekm_lbl), ekm_ctx, sizeof(ekm_ctx), 1) != 1) return 1;
        if (memcmp(ekm_c, ekm_s, sizeof(ekm_c)) != 0) return 1;
    }
    struct mallinfo2 mi1 = mallinfo2();
    long long delta = (long long)mi1.uordblks - (long long)mi0.uordblks;

    SSL_shutdown(cli);
    forward_bio(cw, sr);
    unsigned char dummy[8];
    SSL_read(srv, dummy, sizeof(dummy));
    SSL_shutdown(srv);
    forward_bio(sw, cr);
    SSL_shutdown(cli);
    SSL_free(cli);
    SSL_free(srv);
    SSL_CTX_free(cctx);
    SSL_CTX_free(sctx);

    printf("STEADY_LOOP_OK iters=%d uordblks_before=%zu uordblks_after=%zu delta=%lld\n",
           iters, mi0.uordblks, mi1.uordblks, delta);
    fflush(stdout);
    return 0;
}

static void test_client_session_resumption(const char *ca_pem, const char *srv_chain, const char *srv_key) {
    SSL_CTX *sctx = SSL_CTX_new(TLS_server_method());
    SSL_CTX *dctx = SSL_CTX_new(TLS_client_method());
    SSL_CTX *cctx = SSL_CTX_new(TLS_client_method());
    check(sctx && dctx && cctx, "session resumption: create SSL_CTX");
    check(SSL_CTX_use_certificate_chain_file(sctx, srv_chain) == 1 &&
          SSL_CTX_use_PrivateKey_file(sctx, srv_key, SSL_FILETYPE_PEM) == 1 &&
          SSL_CTX_load_verify_locations(dctx, ca_pem, NULL) == 1 &&
          SSL_CTX_load_verify_locations(cctx, ca_pem, NULL) == 1,
          "session resumption: load creds and trust anchors");
    SSL_CTX_set_verify(dctx, SSL_VERIFY_PEER, NULL);
    SSL_CTX_set_verify(cctx, SSL_VERIFY_PEER, NULL);
    check(SSL_CTX_get_session_cache_mode(dctx) == SSL_SESS_CACHE_SERVER,
          "session resumption: default cache mode is SSL_SESS_CACHE_SERVER (zero client ticket retention)");
    check(SSL_CTX_set_session_cache_mode(cctx, SSL_SESS_CACHE_CLIENT) == SSL_SESS_CACHE_SERVER &&
          SSL_CTX_get_session_cache_mode(cctx) == SSL_SESS_CACHE_CLIENT,
          "session resumption: SSL_CTX_set_session_cache_mode(SSL_SESS_CACHE_CLIENT) returns previous mode");

    /* Default client discards tickets even after successful handshake and ticket-carrying read */
    {
        SSL *dc = SSL_new(dctx), *ds = SSL_new(sctx);
        BIO *cw = BIO_new(BIO_s_mem()), *cr = BIO_new(BIO_s_mem());
        BIO *sw = BIO_new(BIO_s_mem()), *sr = BIO_new(BIO_s_mem());
        SSL_set_bio(dc, cr, cw); SSL_set_bio(ds, sr, sw);
        SSL_set_tlsext_host_name(dc, "server.safrssl.test");
        int ce = 0, se = 0;
        int okd = pump_bio_handshake(dc, ds, cw, sr, sw, cr, &ce, &se);
        int wd = SSL_write(ds, "hi", 2);
        forward_bio(sw, cr);
        unsigned char b[8];
        int rd = SSL_read(dc, b, 2);
        check(okd == 1 && wd == 2 && rd == 2 && SSL_get1_session(dc) == NULL,
              "session resumption: default client returns NULL session after valid handshake+read");
        SSL_free(dc); SSL_free(ds);
    }

    /* Opt-in client captures ticket, enforces destination eligibility, clears populated destination, refuses replay/stale with exact reason */
    SSL_SESSION *sess = NULL;
    SSL_SESSION *sess_clr = NULL;
    {
        SSL *c1 = SSL_new(cctx), *s1 = SSL_new(sctx);
        BIO *cw = BIO_new(BIO_s_mem()), *cr = BIO_new(BIO_s_mem());
        BIO *sw = BIO_new(BIO_s_mem()), *sr = BIO_new(BIO_s_mem());
        SSL_set_bio(c1, cr, cw); SSL_set_bio(s1, sr, sw);
        SSL_set_tlsext_host_name(c1, "server.safrssl.test");
        int ce = 0, se = 0;
        int ok1 = pump_bio_handshake(c1, s1, cw, sr, sw, cr, &ce, &se);
        SSL_write(s1, "t1", 2); forward_bio(sw, cr);
        unsigned char b[8]; int r1 = SSL_read(c1, b, 2);
        sess = SSL_get1_session(c1);
        check(ok1 == 1 && r1 == 2 && SSL_session_reused(c1) == 0 && sess != NULL,
              "session resumption: initial client handshake captures SSL_SESSION");
        SSL_free(c1); SSL_free(s1);
    }
    {
        SSL *c1b = SSL_new(cctx), *s1b = SSL_new(sctx);
        BIO *cw = BIO_new(BIO_s_mem()), *cr = BIO_new(BIO_s_mem());
        BIO *sw = BIO_new(BIO_s_mem()), *sr = BIO_new(BIO_s_mem());
        SSL_set_bio(c1b, cr, cw); SSL_set_bio(s1b, sr, sw);
        SSL_set_tlsext_host_name(c1b, "server.safrssl.test");
        int ce = 0, se = 0;
        int ok1b = pump_bio_handshake(c1b, s1b, cw, sr, sw, cr, &ce, &se);
        SSL_write(s1b, "t2", 2); forward_bio(sw, cr);
        unsigned char b[8]; int r1b = SSL_read(c1b, b, 2);
        sess_clr = SSL_get1_session(c1b);
        check(ok1b == 1 && r1b == 2 && sess_clr != NULL,
              "session resumption: second initial client handshake captures SSL_SESSION for clear test");
        SSL_free(c1b); SSL_free(s1b);
    }
    if (sess && sess_clr) {
        SSL_CTX *sboth = SSL_CTX_new(TLS_server_method());
        check(sboth != NULL && SSL_CTX_set_session_cache_mode(sboth, SSL_SESS_CACHE_BOTH) == SSL_SESS_CACHE_SERVER &&
              SSL_CTX_get_session_cache_mode(sboth) == SSL_SESS_CACHE_BOTH,
              "session resumption: server SSL_CTX accepts SSL_SESS_CACHE_BOTH for role-only guard control");
        SSL *c_def = SSL_new(dctx), *s_bad = SSL_new(sboth);
        SSL *c2 = SSL_new(cctx), *c_dup = SSL_new(cctx), *s2 = SSL_new(sctx);
        ERR_clear_error();
        int bad_def = SSL_set_session(c_def, sess);
        unsigned long e_def = ERR_get_error();
        ERR_clear_error();
        int bad_srv = SSL_set_session(s_bad, sess);
        unsigned long e_srv = ERR_get_error();
        check(bad_def == 0 && ERR_GET_REASON(e_def) == ERR_R_OPERATION_FAIL &&
              bad_srv == 0 && ERR_GET_REASON(e_srv) == ERR_R_OPERATION_FAIL,
              "session resumption: ineligible default/server destinations refused with ERR_R_OPERATION_FAIL preserving ticket");
        SSL_free(c_def); SSL_free(s_bad); SSL_CTX_free(sboth);

        int ok_tx = SSL_set_session(c2, sess);
        ERR_clear_error();
        int bad_replay = SSL_set_session(c_dup, sess);
        unsigned long e_replay = ERR_get_error();
        check(ok_tx == 1 && bad_replay == 0 && ERR_GET_REASON(e_replay) == ERR_R_OPERATION_FAIL,
              "session resumption: single-use transfer succeeds once and refuses replay with ERR_R_OPERATION_FAIL");

        /* Populate c_clr, then clear it via SSL_set_session(c_clr, NULL) and confirm full handshake (reused==0) */
        SSL *c_clr = SSL_new(cctx), *s_clr = SSL_new(sctx);
        BIO *clw = BIO_new(BIO_s_mem()), *clr = BIO_new(BIO_s_mem());
        BIO *slw = BIO_new(BIO_s_mem()), *slr = BIO_new(BIO_s_mem());
        int ok_pop = SSL_set_session(c_clr, sess_clr);
        int ok_clr = SSL_set_session(c_clr, NULL);
        SSL_SESSION_free(sess_clr);
        SSL_set_bio(c_clr, clr, clw); SSL_set_bio(s_clr, slr, slw);
        SSL_set_tlsext_host_name(c_clr, "server.safrssl.test");
        int cce = 0, sce = 0;
        int ok_clr_hs = pump_bio_handshake(c_clr, s_clr, clw, slr, slw, clr, &cce, &sce);
        check(ok_pop == 1 && ok_clr == 1 && ok_clr_hs == 1 && SSL_session_reused(c_clr) == 0,
              "session resumption: SSL_set_session(ssl, NULL) clears populated pending ticket");
        SSL_free(c_clr); SSL_free(s_clr);

        SSL_SESSION_free(sess);
        ERR_clear_error();
        int bad_stale = SSL_set_session(c_dup, sess);
        unsigned long e_stale = ERR_get_error();
        check(bad_stale == 0 && ERR_GET_REASON(e_stale) == SAFRSSL_ERR_R_HANDLE_STALE,
              "session resumption: stale SSL_SESSION rejected after SSL_SESSION_free with SAFRSSL_ERR_R_HANDLE_STALE");

        BIO *cw = BIO_new(BIO_s_mem()), *cr = BIO_new(BIO_s_mem());
        BIO *sw = BIO_new(BIO_s_mem()), *sr = BIO_new(BIO_s_mem());
        SSL_set_bio(c2, cr, cw); SSL_set_bio(s2, sr, sw);
        SSL_set_tlsext_host_name(c2, "server.safrssl.test");
        int ce = 0, se = 0;
        int ok2 = pump_bio_handshake(c2, s2, cw, sr, sw, cr, &ce, &se);
        X509 *rcert = SSL_get1_peer_certificate(c2);
        check(ok2 == 1 && SSL_session_reused(c2) == 1 && rcert != NULL,
              "session resumption: resumed client reports SSL_session_reused==1 and restores peer cert");
        if (rcert) X509_free(rcert);
        SSL_free(c2); SSL_free(c_dup); SSL_free(s2);
    }
    SSL_CTX_free(sctx);
    SSL_CTX_free(dctx);
    SSL_CTX_free(cctx);
}

int main(int argc, char **argv) {
    if (argc >= 6 && strcmp(argv[1], "--steady-loop") == 0) {
        return run_steady_loop(atoi(argv[2]), argv[3], argv[4], argv[5]);
    }
    if (argc >= 6 && strcmp(argv[1], "--client") == 0) {
        const char *cc = argc >= 8 ? argv[6] : NULL;
        const char *ck = argc >= 8 ? argv[7] : NULL;
        return run_interop_client(atoi(argv[2]), argv[3], argv[4], argv[5], cc, ck);
    }
    if (argc >= 5 && strcmp(argv[1], "--server") == 0) {
        const char *mca = argc >= 6 ? argv[5] : NULL;
        return run_interop_server(atoi(argv[2]), argv[3], argv[4], mca);
    }
    if (argc < 7) {
        fprintf(stderr, "Usage: %s <ca.pem> <srv_chain.pem> <srv.key> <cli.pem> <cli.key> <p256.pem>\n", argv[0]);
        return 2;
    }
    const char *ca_pem = argv[1];
    const char *srv_chain = argv[2];
    const char *srv_key = argv[3];
    const char *cli_cert = argv[4];
    const char *cli_key = argv[5];
    const char *p256_cert = argv[6];

    test_ssl_errstr_loading();
    test_policy_and_downgrade_refusal(p256_cert, srv_chain, srv_key, cli_key);
    test_handle_safety_and_callback_poison(ca_pem, srv_chain, srv_key, p256_cert);
    test_mutual_bio_handshake(ca_pem, srv_chain, srv_key, cli_cert, cli_key);
    test_client_session_resumption(ca_pem, srv_chain, srv_key);
    test_server_side_policy_enforcement(ca_pem, srv_chain, srv_key);
    test_fatal_alert_and_truncation(ca_pem, srv_chain, srv_key);
    test_tcp_fd_loopback_and_truncation(ca_pem, srv_chain, srv_key);
    test_quic_flights(ca_pem, srv_chain, srv_key);
    test_concurrent_threads(ca_pem, srv_chain, srv_key);
    if (argc >= 10) {
        const char *rogue_cc = argc >= 12 ? argv[10] : NULL;
        const char *rogue_ck = argc >= 12 ? argv[11] : NULL;
        test_large_slhdsa_peer_cert(ca_pem, argv[7], argv[8], argv[9], rogue_cc, rogue_ck);
    }

    printf("\nSUMMARY: %d passed, %d failed\n", g_pass, g_fail);
    fflush(stdout);
    return g_fail == 0 ? 0 : 1;
}
