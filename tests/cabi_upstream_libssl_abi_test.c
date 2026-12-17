/*
 * SafeSSL#12 Zero-Recompile Upstream OpenSSL 3.5 Binary Drop-In Compatibility Test
 *
 * Compiled STRICTLY against STOCK system OpenSSL 3.5 headers (/usr/include/openssl-3)
 * and linked STRICTLY against STOCK /usr/lib/libssl.so.3 + /usr/lib/libcrypto.so.3:
 *   cc -std=c11 -Wall -Wextra -Werror -I/usr/include/openssl-3 \
 *      tests/cabi_upstream_libssl_abi_test.c -L/usr/lib -lssl -lcrypto -o <bin>
 *
 * The EXACT SAME UNMODIFIED ELF BINARY is executed twice:
 *   1. Against stock OpenSSL 3.5.10 (/usr/lib/libssl.so.3 + /usr/lib/libcrypto.so.3)
 *   2. Against SafeSSL (LD_LIBRARY_PATH=<SafeSSL>/build)
 *
 * Proves binary-level symbol, OPENSSL_3.0.0 symver, struct-opaque handle, macro ctrl,
 * and TLS 1.3 handshake/EKM/KeyUpdate/X509/shutdown drop-in compatibility without
 * recompiling a single line of C.
 */
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/bio.h>
#include <openssl/x509.h>
#include <stdio.h>
#include <string.h>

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

static int pump_handshake(SSL *cli, SSL *srv, BIO *cli_w, BIO *srv_r, BIO *srv_w, BIO *cli_r) {
    for (int i = 0; i < 64; i++) {
        if (!SSL_is_init_finished(cli)) {
            int r = SSL_connect(cli);
            forward_bio(cli_w, srv_r);
            if (r <= 0) {
                int e = SSL_get_error(cli, r);
                if (e != SSL_ERROR_WANT_READ && e != SSL_ERROR_WANT_WRITE) return 0;
            }
        }
        if (!SSL_is_init_finished(srv)) {
            int r = SSL_accept(srv);
            forward_bio(srv_w, cli_r);
            if (r <= 0) {
                int e = SSL_get_error(srv, r);
                if (e != SSL_ERROR_WANT_READ && e != SSL_ERROR_WANT_WRITE) return 0;
            }
        }
        if (SSL_is_init_finished(cli) && SSL_is_init_finished(srv)) return 1;
    }
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 4) {
        fprintf(stderr, "Usage: %s <ca.pem> <srv.pem> <srv.key>\n", argv[0]);
        return 2;
    }
    const char *ca_pem = argv[1];
    const char *srv_pem = argv[2];
    const char *srv_key = argv[3];

    printf("runtime=%s\n", OpenSSL_version(OPENSSL_VERSION));

    SSL_CTX *cctx = SSL_CTX_new(TLS_client_method());
    SSL_CTX *sctx = SSL_CTX_new(TLS_server_method());
    if (!cctx || !sctx) { fprintf(stderr, "SSL_CTX_new failed\n"); return 10; }

    if (SSL_CTX_set_min_proto_version(cctx, TLS1_3_VERSION) != 1 ||
        SSL_CTX_set_max_proto_version(cctx, TLS1_3_VERSION) != 1 ||
        SSL_CTX_set_min_proto_version(sctx, TLS1_3_VERSION) != 1 ||
        SSL_CTX_set_max_proto_version(sctx, TLS1_3_VERSION) != 1) {
        fprintf(stderr, "proto version setup failed\n");
        return 11;
    }
    if (SSL_CTX_load_verify_locations(cctx, ca_pem, NULL) != 1 ||
        SSL_CTX_use_certificate_file(sctx, srv_pem, SSL_FILETYPE_PEM) != 1 ||
        SSL_CTX_use_PrivateKey_file(sctx, srv_key, SSL_FILETYPE_PEM) != 1 ||
        SSL_CTX_check_private_key(sctx) != 1) {
        fprintf(stderr, "cert/key/CA load failed\n");
        return 12;
    }
    SSL_CTX_set_verify(cctx, SSL_VERIFY_PEER, NULL);
    if (SSL_CTX_set1_groups_list(cctx, "X25519MLKEM768") != 1 ||
        SSL_CTX_set1_groups_list(sctx, "X25519MLKEM768") != 1) {
        fprintf(stderr, "set1_groups_list(X25519MLKEM768) failed\n");
        return 13;
    }
    if (SSL_CTX_set_ciphersuites(cctx, "TLS_AES_256_GCM_SHA384") != 1 ||
        SSL_CTX_set_ciphersuites(sctx, "TLS_AES_256_GCM_SHA384") != 1) {
        fprintf(stderr, "set_ciphersuites failed\n");
        return 14;
    }
    const unsigned char alpn[] = { 2, 'h', '2' };
    if (SSL_CTX_set_alpn_protos(cctx, alpn, sizeof(alpn)) != 0) {
        fprintf(stderr, "set_alpn_protos failed\n");
        return 15;
    }

    SSL *cli = SSL_new(cctx);
    SSL *srv = SSL_new(sctx);
    if (!cli || !srv) { fprintf(stderr, "SSL_new failed\n"); return 16; }
    if (SSL_set_tlsext_host_name(cli, "server.safessl.test") != 1) {
        fprintf(stderr, "set_tlsext_host_name failed\n");
        return 17;
    }

    BIO *cli_r = BIO_new(BIO_s_mem());
    BIO *cli_w = BIO_new(BIO_s_mem());
    BIO *srv_r = BIO_new(BIO_s_mem());
    BIO *srv_w = BIO_new(BIO_s_mem());
    SSL_set_bio(cli, cli_r, cli_w);
    SSL_set_bio(srv, srv_r, srv_w);

    if (!pump_handshake(cli, srv, cli_w, srv_r, srv_w, cli_r)) {
        fprintf(stderr, "handshake failed (verify=%ld, err=0x%lx)\n",
                SSL_get_verify_result(cli), ERR_get_error());
        return 18;
    }

    if (SSL_version(cli) != TLS1_3_VERSION || strcmp(SSL_get_version(cli), "TLSv1.3") != 0) {
        fprintf(stderr, "version mismatch\n");
        return 19;
    }
    if (SSL_is_quic(cli) != 0) {
        fprintf(stderr, "SSL_is_quic mismatch\n");
        return 19;
    }
    long neg_grp = SSL_get_negotiated_group(cli);
    if (neg_grp != 0x010011ecL) {
        fprintf(stderr, "SSL_get_negotiated_group mismatch: got 0x%lx, expected 0x010011ec\n", (unsigned long)neg_grp);
        return 19;
    }
    if (strcmp(SSL_CIPHER_get_name(SSL_get_current_cipher(cli)), "TLS_AES_256_GCM_SHA384") != 0) {
        fprintf(stderr, "cipher mismatch\n");
        return 20;
    }
    if (SSL_get_verify_result(cli) != X509_V_OK) {
        fprintf(stderr, "verify result != X509_V_OK\n");
        return 21;
    }
    const char *sni = SSL_get_servername(srv, TLSEXT_NAMETYPE_host_name);
    if (!sni || strcmp(sni, "server.safessl.test") != 0) {
        fprintf(stderr, "SNI mismatch\n");
        return 22;
    }
    X509 *peer = SSL_get1_peer_certificate(cli);
    if (!peer || i2d_X509(peer, NULL) <= 500) {
        fprintf(stderr, "peer cert failed\n");
        return 23;
    }
    X509_free(peer);

    /* App data exchange */
    const char *msg = "ZERO_RECOMPILE_DROP_IN_OK";
    int mlen = (int)strlen(msg);
    unsigned char buf[64];
    if (SSL_write(cli, msg, mlen) != mlen) {
        fprintf(stderr, "SSL_write failed\n");
        return 24;
    }
    forward_bio(cli_w, srv_r);
    if (SSL_read(srv, buf, (int)sizeof(buf)) != mlen ||
        memcmp(buf, msg, (size_t)mlen) != 0) {
        fprintf(stderr, "app data exchange failed\n");
        return 24;
    }

    /* RFC 8446 §7.5 EKM match */
    unsigned char ekm_c[32], ekm_s[32];
    const unsigned char ctxb[] = "dropin";
    if (SSL_export_keying_material(cli, ekm_c, 32, "EXPERIMENTAL-dropin", 19, ctxb, 6, 1) != 1 ||
        SSL_export_keying_material(srv, ekm_s, 32, "EXPERIMENTAL-dropin", 19, ctxb, 6, 1) != 1 ||
        memcmp(ekm_c, ekm_s, 32) != 0) {
        fprintf(stderr, "EKM match failed\n");
        return 25;
    }

    /* KeyUpdate */
    if (SSL_key_update(cli, SSL_KEY_UPDATE_REQUESTED) != 1 ||
        SSL_write(cli, "KU_OK", 5) != 5) {
        fprintf(stderr, "KeyUpdate write failed\n");
        return 26;
    }
    forward_bio(cli_w, srv_r);
    if (SSL_read(srv, buf, (int)sizeof(buf)) != 5 ||
        memcmp(buf, "KU_OK", 5) != 0) {
        fprintf(stderr, "KeyUpdate failed\n");
        return 26;
    }

    SSL_shutdown(cli);
    forward_bio(cli_w, srv_r);
    SSL_free(srv);
    SSL_free(cli);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);

    printf("UPSTREAM_LIBSSL_DROPIN_PASS\n");
    return 0;
}
