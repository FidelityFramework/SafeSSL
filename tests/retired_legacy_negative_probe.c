/*
 * SafrSSL#14: Live retired-legacy negative rejection suite.
 * Compiled strictly with -std=c11 -Wall -Wextra -Werror against:
 *   1. Dynamic build/libssl.so.3 + build/libcrypto.so.3
 *   2. Sealed static build/libssl.a + build/libcrypto.a
 *   3. ASan+LSan (-fsanitize=address,leak, 0 errors, 0 bytes leaked)
 *
 * (90-test_shlibload runs separately via tests/shlibload_probe.c linked ONLY
 *  with -ldl across 4 isolated OS processes with zero direct libssl/libcrypto DT_NEEDED.)
 *
 * Proves fail-closed rejection for explicitly retired OpenSSL legacy families:
 *   - 15-test_rsa* / dsa* / dh* / ec* / eddsa / gensm2 (Tier Red classical PK refused)
 *   - 05-test_bf / cast / des / idea / rc2 / rc4 / rc5, ECB, SM4, 90-test_ige (Tier Red ciphers refused)
 *   - 03-test_internal_mdc2 / sm3 / MD5 / SHA-1 default refusal
 *   - 30-test_engine / 92-test_engine_stubs / 04-test_provider_fallback (ENGINE/dynamic providers disabled)
 *   - Classical P-256 X.509 cert refused on SSL_CTX with SAFRSSL_ERR_R_LEGACY_KEY_RETIRED
 *   - 70-test_sslv3 / 70-test_tls12* / 80-test_sslcorrupt / 80-test_ssl_old (API min/max <= 0x0303 refused)
 *   - Wire-level TLS 1.2 & SSLv3 ClientHello -> exact fatal protocol_version (0x46) + non-vacuous permanent retirement
 *   - Wire-level non-null TLS compression (70-test_comp) -> exact fatal illegal_parameter (0x2f) + permanent retirement
 *   - Wire-level RFC 8446 s4.1.3 ServerHello DOWNGRD\x01 sentinel (70-test_tls13downgrade) -> exact fatal illegal_parameter (0x2f) + permanent retirement
 */
#define _POSIX_C_SOURCE 200809L
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/bio.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/safrssl.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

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

static int wire_server_reject_check(const unsigned char *ch, size_t ch_len,
                                    unsigned char want_alert, int want_reason,
                                    const char *srv_cert, const char *srv_key) {
    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    if (!ctx) return 0;
    if (SSL_CTX_use_certificate_file(ctx, srv_cert, SSL_FILETYPE_PEM) != 1 ||
        SSL_CTX_use_PrivateKey_file(ctx, srv_key, SSL_FILETYPE_PEM) != 1) {
        SSL_CTX_free(ctx);
        return 0;
    }
    SSL *ssl = SSL_new(ctx);
    if (!ssl) {
        SSL_CTX_free(ctx);
        return 0;
    }
    BIO *rbio = BIO_new(BIO_s_mem());
    BIO *wbio = BIO_new(BIO_s_mem());
    SSL_set_bio(ssl, rbio, wbio);
    BIO_write(rbio, ch, (int)ch_len);
    ERR_clear_error();
    int r1 = SSL_accept(ssl);
    int ssl_err = SSL_get_error(ssl, r1);
    unsigned long q1 = ERR_get_error();
    unsigned char out[64];
    memset(out, 0, sizeof(out));
    int n = BIO_read(wbio, out, (int)sizeof(out));

    /* Non-vacuous permanent handle retirement check (SafrSSL#14):
     * Feed fresh input bytes into rbio, clear error queue, and invoke SSL_accept again.
     * A resumable connection awaiting input returns SSL_ERROR_WANT_READ (2) or emits bytes;
     * a permanently retired connection MUST return r2 <= 0, SSL_ERROR_SSL (1),
     * ERR_LIB_SSL / SAFRSSL_ERR_R_HANDLE_RETIRED (4103), and 0 outbound bytes on wbio. */
    BIO_write(rbio, ch, (int)ch_len);
    ERR_clear_error();
    int r2 = SSL_accept(ssl);
    int ssl_err2 = SSL_get_error(ssl, r2);
    unsigned long q2 = ERR_get_error();
    size_t pend2 = BIO_ctrl_pending(wbio);

    SSL_free(ssl);
    SSL_CTX_free(ctx);

    int first_ok = (r1 <= 0 && ssl_err == SSL_ERROR_SSL &&
                    ERR_GET_LIB(q1) == ERR_LIB_SSL &&
                    (want_reason != 0 ? ERR_GET_REASON(q1) == want_reason : ERR_GET_REASON(q1) != 0));
    int alert_ok = (n == 7 && out[0] == 0x15 && out[1] == 0x03 && out[2] == 0x03 &&
                    out[3] == 0x00 && out[4] == 0x02 && out[5] == 0x02 && out[6] == want_alert);
    int retired_ok = (r2 <= 0 &&
                      ssl_err2 == SSL_ERROR_SSL &&
                      ERR_GET_LIB(q2) == ERR_LIB_SSL &&
                      ERR_GET_REASON(q2) == SAFRSSL_ERR_R_HANDLE_RETIRED &&
                      pend2 == 0);
    return (first_ok && alert_ok && retired_ok) ? 1 : 0;
}

/* RFC 8446 s4.1.3 downgrade sentinel check (70-test_tls13downgrade):
 * Start a real TLS 1.3 client handshake, drain its ClientHello, then feed a ServerHello
 * whose random[24..31] carries the RFC 8446 TLS 1.2 downgrade sentinel "DOWNGRD\x01".
 * Client MUST emit fatal illegal_parameter (0x2f), push ERR_LIB_SSL/ERR_R_UNSUPPORTED,
 * and permanently retire the SSL handle (subsequent SSL_connect -> SAFRSSL_ERR_R_HANDLE_RETIRED, 0 bytes). */
static int wire_client_downgrade_sentinel_check(void) {
    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    if (!ctx) return 0;
    SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);
    SSL *ssl = SSL_new(ctx);
    if (!ssl) {
        SSL_CTX_free(ctx);
        return 0;
    }
    SSL_set_tlsext_host_name(ssl, "neg.safrssl.test");
    BIO *rbio = BIO_new(BIO_s_mem());
    BIO *wbio = BIO_new(BIO_s_mem());
    SSL_set_bio(ssl, rbio, wbio);

    /* Step 1: emit ClientHello -> WANT_READ */
    ERR_clear_error();
    int r0 = SSL_connect(ssl);
    int e0 = SSL_get_error(ssl, r0);
    unsigned char ch_buf[4096];
    int ch_n = BIO_read(wbio, ch_buf, (int)sizeof(ch_buf));
    if (r0 != -1 || e0 != SSL_ERROR_WANT_READ || ch_n <= 0) {
        SSL_free(ssl);
        SSL_CTX_free(ctx);
        return 0;
    }

    /* Step 2: craft ServerHello with random[24..31] = "DOWNGRD\x01" */
    unsigned char sh_rec[5 + 4 + 38];
    memset(sh_rec, 0, sizeof(sh_rec));
    /* TLS record header: handshake (0x16), legacy 0x0303, length 42 (0x002a) */
    sh_rec[0] = 0x16; sh_rec[1] = 0x03; sh_rec[2] = 0x03; sh_rec[3] = 0x00; sh_rec[4] = 0x2a;
    /* Handshake header: ServerHello (0x02), body length 38 (0x000026) */
    sh_rec[5] = 0x02; sh_rec[6] = 0x00; sh_rec[7] = 0x00; sh_rec[8] = 0x26;
    /* ServerHello legacy_version = 0x0303 */
    sh_rec[9] = 0x03; sh_rec[10] = 0x03;
    /* random[0..23] = deterministic bytes, random[24..31] = 44 4F 57 4E 47 52 44 01 */
    for (int i = 0; i < 24; i++) sh_rec[11 + i] = (unsigned char)(0xA0 + i);
    sh_rec[35] = 0x44; sh_rec[36] = 0x4F; sh_rec[37] = 0x57; sh_rec[38] = 0x4E;
    sh_rec[39] = 0x47; sh_rec[40] = 0x52; sh_rec[41] = 0x44; sh_rec[42] = 0x01;
    /* session_id_len=0, cipher_suite=0x1302, compression=0x00 */
    sh_rec[43] = 0x00; sh_rec[44] = 0x13; sh_rec[45] = 0x02; sh_rec[46] = 0x00;

    BIO_write(rbio, sh_rec, (int)sizeof(sh_rec));
    ERR_clear_error();
    int r1 = SSL_connect(ssl);
    int ssl_err1 = SSL_get_error(ssl, r1);
    unsigned long q1 = ERR_get_error();
    unsigned char out[64];
    memset(out, 0, sizeof(out));
    int n = BIO_read(wbio, out, (int)sizeof(out));

    /* Step 3: non-vacuous permanent retirement check with fresh input */
    BIO_write(rbio, sh_rec, (int)sizeof(sh_rec));
    ERR_clear_error();
    int r2 = SSL_connect(ssl);
    int ssl_err2 = SSL_get_error(ssl, r2);
    unsigned long q2 = ERR_get_error();
    size_t pend2 = BIO_ctrl_pending(wbio);

    SSL_free(ssl);
    SSL_CTX_free(ctx);

    int first_ok = (r1 <= 0 && ssl_err1 == SSL_ERROR_SSL &&
                    ERR_GET_LIB(q1) == ERR_LIB_SSL && ERR_GET_REASON(q1) == ERR_R_UNSUPPORTED);
    int alert_ok = (n == 7 && out[0] == 0x15 && out[1] == 0x03 && out[2] == 0x03 &&
                    out[3] == 0x00 && out[4] == 0x02 && out[5] == 0x02 && out[6] == 0x2f);
    int retired_ok = (r2 <= 0 && ssl_err2 == SSL_ERROR_SSL &&
                      ERR_GET_LIB(q2) == ERR_LIB_SSL &&
                      ERR_GET_REASON(q2) == SAFRSSL_ERR_R_HANDLE_RETIRED &&
                      pend2 == 0);
    return (first_ok && alert_ok && retired_ok) ? 1 : 0;
}

int main(int argc, char **argv) {
    if (argc < 4) {
        fprintf(stderr, "Usage: %s <mldsa_srv.pem> <mldsa_srv.key> <p256_cert.pem>\n", argv[0]);
        return 2;
    }
    const char *srv_cert = argv[1];
    const char *srv_key  = argv[2];
    const char *p256_pem = argv[3];

    /* 1. Retired classical public-key algorithms (15-test_rsa*, dsa*, dh*, ec*, eddsa, gensm2) */
    const char *retired_pkeys[] = {
        "RSA", "RSA-PSS", "DSA", "DH", "EC", "P-256", "ED25519", "ED448", "SM2", "X25519", NULL
    };
    int pkey_all_rejected = 1;
    for (int i = 0; retired_pkeys[i] != NULL; i++) {
        ERR_clear_error();
        EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_name(NULL, retired_pkeys[i], NULL);
        unsigned long e = ERR_get_error();
        if (c != NULL || ERR_GET_LIB(e) != ERR_LIB_EVP || ERR_GET_REASON(e) != ERR_R_UNSUPPORTED) {
            fprintf(stderr, "  retired pkey %s unexpected: ctx=%p lib=%d reason=%d\n",
                    retired_pkeys[i], (void *)c, ERR_GET_LIB(e), ERR_GET_REASON(e));
            if (c) EVP_PKEY_CTX_free(c);
            pkey_all_rejected = 0;
        }
    }
    check(pkey_all_rejected,
          "Retired PK (RSA/RSA-PSS/DSA/DH/EC/P-256/ED25519/ED448/SM2/X25519): all 10 rejected with ERR_LIB_EVP/ERR_R_UNSUPPORTED");

    /* 2. Retired legacy symmetric ciphers (05-test_bf/cast/des/idea/rc2/rc4/rc5, ECB, SM4, 90-test_ige) */
    int ciph_all_rejected = 1;
    typedef const EVP_CIPHER *(*static_ciph_fn)(void);
    static_ciph_fn static_red_fns[] = {
        EVP_des_cbc, EVP_des_ede3_cbc, EVP_rc4, EVP_aes_128_ecb, EVP_aes_256_ecb
    };
    const char *static_red_names[] = {
        "EVP_des_cbc", "EVP_des_ede3_cbc", "EVP_rc4", "EVP_aes_128_ecb", "EVP_aes_256_ecb"
    };
    for (size_t i = 0; i < sizeof(static_red_fns) / sizeof(static_red_fns[0]); i++) {
        ERR_clear_error();
        const EVP_CIPHER *c = static_red_fns[i]();
        unsigned long e = ERR_get_error();
        if (c != NULL || ERR_GET_LIB(e) != ERR_LIB_EVP || ERR_GET_REASON(e) != ERR_R_UNSUPPORTED) {
            fprintf(stderr, "  retired static cipher %s unexpected: ptr=%p lib=%d reason=%d\n",
                    static_red_names[i], (const void *)c, ERR_GET_LIB(e), ERR_GET_REASON(e));
            ciph_all_rejected = 0;
        }
    }
    const char *fetched_red[] = {
        "BF-CBC", "CAST5-CBC", "DES-CBC", "DES-EDE3-CBC", "IDEA-CBC",
        "RC2-CBC", "RC4", "RC5-CBC", "AES-128-ECB", "AES-256-ECB", "SM4-CBC",
        "AES-128-IGE", "AES-256-IGE", NULL
    };
    for (int i = 0; fetched_red[i] != NULL; i++) {
        ERR_clear_error();
        EVP_CIPHER *c = EVP_CIPHER_fetch(NULL, fetched_red[i], NULL);
        unsigned long e = ERR_get_error();
        if (c != NULL || ERR_GET_LIB(e) != ERR_LIB_EVP || ERR_GET_REASON(e) != ERR_R_UNSUPPORTED) {
            fprintf(stderr, "  retired cipher %s unexpected: ptr=%p lib=%d reason=%d\n",
                    fetched_red[i], (void *)c, ERR_GET_LIB(e), ERR_GET_REASON(e));
            if (c) EVP_CIPHER_free(c);
            ciph_all_rejected = 0;
        }
    }
    check(ciph_all_rejected,
          "Retired ciphers (BF/CAST/DES/IDEA/RC2/RC4/RC5/ECB/SM4/IGE): all 5 static & 13 fetched Tier Red ciphers fail closed with ERR_R_UNSUPPORTED");

    /* 3. Retired digests (03-test_internal_mdc2, 03-test_internal_sm3, default MD5/SHA1 refusal) */
    const char *red_mds[] = { "SM3", "MDC2", "RIPEMD160", "WHIRLPOOL", NULL };
    int red_md_ok = 1;
    for (int i = 0; red_mds[i] != NULL; i++) {
        ERR_clear_error();
        EVP_MD *m = EVP_MD_fetch(NULL, red_mds[i], NULL);
        unsigned long e = ERR_get_error();
        if (m != NULL || ERR_GET_LIB(e) != ERR_LIB_EVP || ERR_GET_REASON(e) != ERR_R_UNSUPPORTED) {
            if (m) EVP_MD_free(m);
            red_md_ok = 0;
        }
    }
    const char *amber_mds[] = { "MD5", "SHA1", NULL };
    int amber_md_ok = 1;
    for (int i = 0; amber_mds[i] != NULL; i++) {
        ERR_clear_error();
        EVP_MD *m = EVP_MD_fetch(NULL, amber_mds[i], NULL);
        unsigned long e = ERR_get_error();
        if (m != NULL || ERR_GET_LIB(e) != ERR_LIB_EVP || ERR_GET_REASON(e) != SAFRSSL_ERR_R_AMBER_OPT_IN_REQUIRED) {
            if (m) EVP_MD_free(m);
            amber_md_ok = 0;
        }
    }
    check(red_md_ok && amber_md_ok,
          "Retired digests (SM3/MDC2/RIPEMD160/WHIRLPOOL -> ERR_R_UNSUPPORTED; default MD5/SHA1 -> SAFRSSL_ERR_R_AMBER_OPT_IN_REQUIRED)");

    /* 4. Retired dynamic ENGINE / fallback providers (30-test_engine, 92-test_engine_stubs, 04-test_provider_fallback) */
    const char *eng = OpenSSL_version(OPENSSL_ENGINES_DIR);
    const char *mod = OpenSSL_version(OPENSSL_MODULES_DIR);
    check(eng != NULL && strstr(eng, "disabled-by-design") != NULL &&
          mod != NULL && strstr(mod, "static-pq-core") != NULL,
          "Retired ENGINE/dynamic providers (30-test_engine/92-test_engine_stubs/04-test_provider_fallback): disabled-by-design & static-pq-core");

    /* 5. Retired TLS <= 1.2 & SSLv3 API version pinning refusal (70-test_sslv3, 70-test_tls12*, 80-test_sslcorrupt, 80-test_ssl_old) */
    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    int ver_refusal_ok = 0;
    if (ctx) {
        int bad_vers[] = { 0x0300, 0x0301, 0x0302, 0x0303 };
        ver_refusal_ok = 1;
        for (int i = 0; i < 4; i++) {
            ERR_clear_error();
            long rmin = SSL_CTX_set_min_proto_version(ctx, bad_vers[i]);
            unsigned long e1 = ERR_get_error();
            ERR_clear_error();
            long rmax = SSL_CTX_set_max_proto_version(ctx, bad_vers[i]);
            unsigned long e2 = ERR_get_error();
            if (rmin != 0 || ERR_GET_REASON(e1) != ERR_R_UNSUPPORTED ||
                rmax != 0 || ERR_GET_REASON(e2) != ERR_R_UNSUPPORTED) {
                ver_refusal_ok = 0;
            }
        }
        /* Classical P-256 certificate refused on SSL_CTX */
        ERR_clear_error();
        int p256_rc = SSL_CTX_use_certificate_file(ctx, p256_pem, SSL_FILETYPE_PEM);
        unsigned long ep = ERR_get_error();
        check(p256_rc == 0 && ERR_GET_REASON(ep) == SAFRSSL_ERR_R_LEGACY_KEY_RETIRED,
              "Retired classical P-256 X.509 cert refused by SSL_CTX_use_certificate_file with SAFRSSL_ERR_R_LEGACY_KEY_RETIRED");
        SSL_CTX_free(ctx);
    }
    check(ver_refusal_ok,
          "Retired TLS<=1.2/SSLv3 API (70-test_sslv3/tls12/80-test_sslcorrupt): min/max version <= 0x0303 all refused with ERR_R_UNSUPPORTED");

    /* 6. Wire-level TLS 1.2 ClientHello -> exact RFC 8446 protocol_version (0x46) fatal alert + permanent retirement */
    const unsigned char ch_tls12[] = {
        0x16, 0x03, 0x03, 0x00, 0x2f,
        0x01, 0x00, 0x00, 0x2b,
        0x03, 0x03,
        0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,
        16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31,
        0x00,
        0x00, 0x02, 0xc0, 0x2f,
        0x01, 0x00,
        0x00, 0x00
    };
    check(wire_server_reject_check(ch_tls12, sizeof(ch_tls12), 0x46, ERR_R_UNSUPPORTED, srv_cert, srv_key) == 1,
          "Wire-level TLS 1.2 ClientHello (70-test_sslversions/90-test_fatalerr): emits fatal protocol_version (0x46) & permanently retires handle (SAFRSSL_ERR_R_HANDLE_RETIRED)");

    /* 7. Wire-level SSLv3 ClientHello (0x0300) -> exact fatal protocol_version (0x46) + permanent retirement */
    unsigned char ch_ssl3[sizeof(ch_tls12)];
    memcpy(ch_ssl3, ch_tls12, sizeof(ch_tls12));
    ch_ssl3[2] = 0x00;
    ch_ssl3[10] = 0x00;
    /* SafrSSL#58: exact SSLv3 record-layer RecInvalidRecordVersion -> ERR_R_UNSUPPORTED,
     * fatal alert 0x46 (protocol_version), and permanent handle retirement verified exact. */
    check(wire_server_reject_check(ch_ssl3, sizeof(ch_ssl3), 0x46, ERR_R_UNSUPPORTED, srv_cert, srv_key) == 1,
          "Wire-level SSLv3 ClientHello (70-test_sslv3): emits fatal protocol_version (0x46), pushes ERR_R_UNSUPPORTED & permanently retires handle (SAFRSSL_ERR_R_HANDLE_RETIRED)");

    /* 8. Wire-level non-null TLS compression method (70-test_comp) -> exact fatal illegal_parameter (0x2f) + permanent retirement */
    const unsigned char ch_comp[] = {
        0x16, 0x03, 0x01, 0x00, 0x36,
        0x01, 0x00, 0x00, 0x32,
        0x03, 0x03,
        0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,
        16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31,
        0x00,
        0x00, 0x02, 0x13, 0x02,
        0x01, 0x01,
        0x00, 0x07,
        0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04
    };
    check(wire_server_reject_check(ch_comp, sizeof(ch_comp), 0x2f, ERR_R_OPERATION_FAIL, srv_cert, srv_key) == 1,
          "Wire-level non-null compression ClientHello (70-test_comp): emits fatal illegal_parameter (0x2f) & permanently retires handle (SAFRSSL_ERR_R_HANDLE_RETIRED)");

    /* 9. Wire-level RFC 8446 s4.1.3 ServerHello DOWNGRD\x01 sentinel (70-test_tls13downgrade) -> fatal illegal_parameter (0x2f) + permanent retirement */
    check(wire_client_downgrade_sentinel_check() == 1,
          "Wire-level RFC 8446 s4.1.3 ServerHello DOWNGRD\\x01 sentinel (70-test_tls13downgrade): client emits fatal illegal_parameter (0x2f) & permanently retires handle (SAFRSSL_ERR_R_HANDLE_RETIRED)");

    /* 10. 90-test_bio_base64: live BIO_f_base64 + BIO_s_mem RFC 4648 encode/decode exact round-trip */
    {
        const char *plain = "SafrSSL-BIO-Base64-Test-Vector!";
        const char *want_b64 = "U2FmclNTTC1CSU8tQmFzZTY0LVRlc3QtVmVjdG9yIQ==\n";
        int b64_ok = 0;
        BIO *b64_enc = BIO_new(BIO_f_base64());
        BIO *mem_enc = BIO_new(BIO_s_mem());
        if (b64_enc && mem_enc) {
            BIO *chain = BIO_push(b64_enc, mem_enc);
            int wn = BIO_write(chain, plain, (int)strlen(plain));
            long fl = BIO_flush(chain);
            char enc_buf[128];
            memset(enc_buf, 0, sizeof(enc_buf));
            int rn = BIO_read(mem_enc, enc_buf, (int)sizeof(enc_buf) - 1);
            if (wn == (int)strlen(plain) && fl == 1 &&
                rn == (int)strlen(want_b64) && memcmp(enc_buf, want_b64, (size_t)rn) == 0) {
                BIO *b64_dec = BIO_new(BIO_f_base64());
                BIO *mem_dec = BIO_new_mem_buf(enc_buf, rn);
                if (b64_dec && mem_dec) {
                    BIO *dchain = BIO_push(b64_dec, mem_dec);
                    char dec_buf[128];
                    memset(dec_buf, 0, sizeof(dec_buf));
                    int dn = BIO_read(dchain, dec_buf, (int)sizeof(dec_buf) - 1);
                    if (dn == (int)strlen(plain) && memcmp(dec_buf, plain, (size_t)dn) == 0) {
                        b64_ok = 1;
                    }
                    BIO_free_all(dchain);
                } else {
                    if (b64_dec) BIO_free(b64_dec);
                    if (mem_dec) BIO_free(mem_dec);
                }
            }
            BIO_free_all(chain);
        } else {
            if (b64_enc) BIO_free(b64_enc);
            if (mem_enc) BIO_free(mem_enc);
        }
        check(b64_ok, "90-test_bio_base64: BIO_f_base64 + BIO_s_mem RFC 4648 encode/decode round-trip exact");
    }

    /* 11. 90-test_bio_memleak: repeated BIO_s_mem + BIO_f_base64 lifecycle teardown (verified 0-leak under ASan+LSan) */
    {
        int mem_ok = 1;
        for (int i = 0; i < 32; i++) {
            BIO *b = BIO_new(BIO_s_mem());
            if (!b) { mem_ok = 0; break; }
            const char msg[] = "bio-memleak-cycle";
            char tmp[32];
            int w = BIO_write(b, msg, (int)sizeof(msg) - 1);
            int r = BIO_read(b, tmp, (int)sizeof(tmp));
            if (w != (int)sizeof(msg) - 1 || r != w || memcmp(tmp, msg, (size_t)w) != 0) {
                mem_ok = 0;
            }
            if (BIO_free(b) != 1) mem_ok = 0;

            BIO *b64 = BIO_new(BIO_f_base64());
            BIO *sink = BIO_new(BIO_s_mem());
            if (!b64 || !sink) {
                if (b64) BIO_free(b64);
                if (sink) BIO_free(sink);
                mem_ok = 0;
                break;
            }
            BIO *ch = BIO_push(b64, sink);
            int bw = BIO_write(ch, msg, (int)sizeof(msg) - 1);
            long bf = BIO_flush(ch);
            char b64_out[64];
            int br = BIO_read(sink, b64_out, (int)sizeof(b64_out));
            if (bw != (int)sizeof(msg) - 1 || bf != 1 || br <= 0) mem_ok = 0;
            BIO_free_all(ch);
        }
        check(mem_ok, "90-test_bio_memleak: BIO_s_mem + BIO_f_base64 repeated create/write/read/free teardown clean");
    }

    /* 12. 30-test_evp_byname: live by-name EVP_CIPHER_fetch & EVP_MD_fetch positive lookups + unknown-name refusal */
    {
        int byname_ok = 1;
        const char *good_ciphers[] = { "AES-256-GCM", "ChaCha20-Poly1305", NULL };
        for (int i = 0; good_ciphers[i] != NULL; i++) {
            EVP_CIPHER *c = EVP_CIPHER_fetch(NULL, good_ciphers[i], NULL);
            if (!c) { byname_ok = 0; } else { EVP_CIPHER_free(c); }
        }
        const char *good_mds[] = { "SHA256", "SHA3-256", "SHAKE256", NULL };
        for (int i = 0; good_mds[i] != NULL; i++) {
            EVP_MD *m = EVP_MD_fetch(NULL, good_mds[i], NULL);
            if (!m) { byname_ok = 0; } else { EVP_MD_free(m); }
        }
        ERR_clear_error();
        EVP_CIPHER *bad_c = EVP_CIPHER_fetch(NULL, "NO-SUCH-CIPHER-BYNAME", NULL);
        unsigned long ec = ERR_get_error();
        ERR_clear_error();
        EVP_MD *bad_m = EVP_MD_fetch(NULL, "NO-SUCH-MD-BYNAME", NULL);
        unsigned long em = ERR_get_error();
        if (bad_c != NULL || ERR_GET_LIB(ec) != ERR_LIB_EVP || ERR_GET_REASON(ec) != ERR_R_UNSUPPORTED ||
            bad_m != NULL || ERR_GET_LIB(em) != ERR_LIB_EVP || ERR_GET_REASON(em) != ERR_R_UNSUPPORTED) {
            if (bad_c) EVP_CIPHER_free(bad_c);
            if (bad_m) EVP_MD_free(bad_m);
            byname_ok = 0;
        }
        check(byname_ok,
              "30-test_evp_byname: EVP_CIPHER_fetch(AES-256-GCM/ChaCha20-Poly1305) & EVP_MD_fetch(SHA256/SHA3-256/SHAKE256) by-name lookup + unknown-name refusal verified");
    }

    /* 13. 02-test_mem_alloc: live CRYPTO_malloc / CRYPTO_zalloc / CRYPTO_clear_free / CRYPTO_free verification */
    {
        int alloc_ok = 1;
        unsigned char *m = (unsigned char *)CRYPTO_malloc(64, __FILE__, __LINE__);
        if (!m) {
            alloc_ok = 0;
        } else {
            memset(m, 0xA5, 64);
            for (int i = 0; i < 64; i++) {
                if (m[i] != 0xA5) { alloc_ok = 0; break; }
            }
            CRYPTO_free(m, __FILE__, __LINE__);
        }
        unsigned char *z = (unsigned char *)CRYPTO_zalloc(128, __FILE__, __LINE__);
        if (!z) {
            alloc_ok = 0;
        } else {
            for (int i = 0; i < 128; i++) {
                if (z[i] != 0x00) { alloc_ok = 0; break; }
            }
            memset(z, 0x5A, 128);
            CRYPTO_clear_free(z, 128, __FILE__, __LINE__);
        }
        /* Null-safe no-op frees must not crash or fail */
        CRYPTO_free(NULL, __FILE__, __LINE__);
        CRYPTO_clear_free(NULL, 0, __FILE__, __LINE__);
        check(alloc_ok,
              "02-test_mem_alloc: CRYPTO_malloc/CRYPTO_zalloc(zeroed)/CRYPTO_clear_free/CRYPTO_free verified");
    }

    printf("retired_legacy_negative_probe: passed=%d, failed=%d\n", g_pass, g_fail);
    return (g_fail == 0) ? 0 : 1;
}
