/* SafrSSL#64 (M9 Tranche 1): Live OpenSSL 4.1.1 bidirectional EKM (RFC 5705 / RFC 8446 §7.5)
 * caller-output volatile zeroization, and RFC 8446 §4.6.2 Post-Handshake Authentication oracle.
 */
#define _POSIX_C_SOURCE 200809L
#include <arpa/inet.h>
#include <errno.h>
#include <malloc.h>
#include <netinet/in.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

static int is_all_zero(const unsigned char *buf, size_t len) {
    for (size_t i = 0; i < len; i++) {
        if (buf[i] != 0) return 0;
    }
    return 1;
}

static void print_hex(const unsigned char *buf, size_t len) {
    for (size_t i = 0; i < len; i++) printf("%02x", buf[i]);
}

static int hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int parse_hex(const char *s, unsigned char *out, size_t max_len, size_t *out_len) {
    size_t n = strlen(s);
    if (n == 0 || (n & 1) != 0 || (n / 2) > max_len) return 0;
    for (size_t i = 0; i < n / 2; i++) {
        int hi = hex_nibble(s[i * 2]);
        int lo = hex_nibble(s[i * 2 + 1]);
        if (hi < 0 || lo < 0) return 0;
        out[i] = (unsigned char)((hi << 4) | lo);
    }
    *out_len = n / 2;
    return 1;
}

static int tcp_connect_loopback(int port) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons((uint16_t)port);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static int listen_loopback(int port) {
    int lfd = socket(AF_INET, SOCK_STREAM, 0);
    if (lfd < 0) return -1;
    int one = 1;
    setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons((uint16_t)port);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(lfd, (struct sockaddr *)&addr, sizeof(addr)) != 0 || listen(lfd, 8) != 0) {
        close(lfd);
        return -1;
    }
    struct timeval tv;
    tv.tv_sec = 12;
    tv.tv_usec = 0;
    setsockopt(lfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    return lfd;
}

static int run_ekm_zeroize(int port, const char *ca, const char *suite, const char *want_label) {
    unsigned char out[32];
    const char *lbl = want_label;
    size_t llen = strlen(lbl);
    int z_ok = 1;

    /* 1. NULL SSL handle must zeroize caller out buffer */
    memset(out, 0xA5, sizeof(out));
    if (SSL_export_keying_material(NULL, out, sizeof(out), lbl, llen, NULL, 0, 0) != 0 || !is_all_zero(out, sizeof(out))) {
        fprintf(stderr, "FAIL: EKM NULL handle did not zeroize caller out\n");
        z_ok = 0;
    }

    /* 2. Forged/invalid SSL handle must zeroize caller out buffer */
    memset(out, 0xA5, sizeof(out));
    if (SSL_export_keying_material((SSL *)(uintptr_t)0xdeadbeefULL, out, sizeof(out), lbl, llen, NULL, 0, 0) != 0 || !is_all_zero(out, sizeof(out))) {
        fprintf(stderr, "FAIL: EKM invalid handle did not zeroize caller out\n");
        z_ok = 0;
    }

    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    if (!ctx) return 1;
    if (SSL_CTX_load_verify_locations(ctx, ca, NULL) != 1) return 1;
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
    if (suite && strcmp(suite, "-") != 0) {
        if (SSL_CTX_set_ciphersuites(ctx, suite) != 1) return 1;
    }

    SSL *ssl = SSL_new(ctx);
    if (!ssl) return 1;

    /* 3. Pre-handshake SSL handle must zeroize caller out buffer */
    memset(out, 0xA5, sizeof(out));
    if (SSL_export_keying_material(ssl, out, sizeof(out), lbl, llen, NULL, 0, 0) != 0 || !is_all_zero(out, sizeof(out))) {
        fprintf(stderr, "FAIL: EKM pre-handshake did not zeroize caller out\n");
        z_ok = 0;
    }

    /* 4. Live handshake against OpenSSL s_server -keymatexport */
    int fd = tcp_connect_loopback(port);
    if (fd < 0) { fprintf(stderr, "FAIL: connect %d\n", port); return 1; }
    SSL_set_fd(ssl, fd);
    SSL_set_tlsext_host_name(ssl, "srv.safrssl.test");
    if (SSL_connect(ssl) != 1) {
        fprintf(stderr, "FAIL: SSL_connect failed\n");
        return 1;
    }

    /* 5. Invalid label (llen=0) on connected handle must zeroize caller out buffer */
    memset(out, 0xA5, sizeof(out));
    if (SSL_export_keying_material(ssl, out, sizeof(out), lbl, 0, NULL, 0, 0) != 0 || !is_all_zero(out, sizeof(out))) {
        fprintf(stderr, "FAIL: EKM bad label len did not zeroize caller out\n");
        z_ok = 0;
    }

    /* 5b. B1 regression: 12 consecutive failing EKM calls (> 8 static pool slots) must never leak slots */
    for (int i = 0; i < 12; i++) {
        memset(out, 0xA5, sizeof(out));
        if (SSL_export_keying_material(ssl, out, sizeof(out), lbl, 0, NULL, 0, 0) != 0 || !is_all_zero(out, sizeof(out))) {
            fprintf(stderr, "FAIL: EKM repeated error %d did not zeroize caller out\n", i);
            z_ok = 0;
            break;
        }
    }

    /* 6. Real RFC 8446 §7.5 export matching OpenSSL s_server -keymatexport */
    memset(out, 0xA5, sizeof(out));
    if (SSL_export_keying_material(ssl, out, sizeof(out), lbl, llen, NULL, 0, 0) != 1) {
        fprintf(stderr, "FAIL: EKM export failed on live connection\n");
        return 1;
    }
    printf("EKM_HEX=");
    print_hex(out, sizeof(out));
    printf("\n");
    fflush(stdout);

    /* 6b. B1 regression: non-pooled olen=257 failing & succeeding calls must not corrupt pool ownership */
    unsigned char out257[257];
    memset(out257, 0xA5, sizeof(out257));
    if (SSL_export_keying_material(ssl, out257, sizeof(out257), lbl, 0, NULL, 0, 0) != 0 || !is_all_zero(out257, sizeof(out257))) {
        fprintf(stderr, "FAIL: EKM olen=257 error did not zeroize caller out\n");
        z_ok = 0;
    }
    memset(out257, 0xA5, sizeof(out257));
    if (SSL_export_keying_material(ssl, out257, sizeof(out257), lbl, llen, NULL, 0, 0) != 1 || is_all_zero(out257, sizeof(out257))) {
        fprintf(stderr, "FAIL: EKM olen=257 export failed or returned all zeros\n");
        z_ok = 0;
    }
    unsigned char out_recheck[32];
    memset(out_recheck, 0xA5, sizeof(out_recheck));
    if (SSL_export_keying_material(ssl, out_recheck, sizeof(out_recheck), lbl, llen, NULL, 0, 0) != 1 || memcmp(out_recheck, out, sizeof(out)) != 0) {
        fprintf(stderr, "FAIL: EKM pooled recheck after olen=257 failed or mismatched\n");
        z_ok = 0;
    }

    /* 7. Exchange app data so s_server finishes cleanly, then shutdown & test retired zeroize */
    (void)SSL_write(ssl, "PING\n", 5);
    unsigned char buf[32];
    (void)SSL_read(ssl, buf, sizeof(buf));
    SSL_shutdown(ssl);

    /* 8. B3: Deterministically retire handle via bidirectional close_notify (or closed-fd error),
     * then unconditionally require exporter refusal (0), exact queued SAFRSSL_ERR_R_HANDLE_RETIRED
     * (0x0a001007), SSL_ERROR_SSL/SSL_ERROR_ZERO_RETURN, and full caller-output zeroization. */
    close(fd);
    fd = -1;
    int sh2_rc = SSL_shutdown(ssl);
    if (sh2_rc == 0) {
        fprintf(stderr, "FAIL: second SSL_shutdown returned 0 (not retired) after closing fd\n");
        z_ok = 0;
    }
    ERR_clear_error();
    memset(out, 0xA5, sizeof(out));
    int ret_rc = SSL_export_keying_material(ssl, out, sizeof(out), lbl, llen, NULL, 0, 0);
    int ret_err = SSL_get_error(ssl, ret_rc);
    unsigned long ret_q = ERR_peek_last_error();
    if (ret_rc != 0 || ret_q != 0x0a001007UL ||
        (ret_err != SSL_ERROR_SSL && ret_err != SSL_ERROR_ZERO_RETURN) ||
        !is_all_zero(out, sizeof(out))) {
        fprintf(stderr, "FAIL: EKM retired handle check failed (rc=%d err=%d q=0x%lx zero=%d)\n",
                ret_rc, ret_err, ret_q, is_all_zero(out, sizeof(out)));
        z_ok = 0;
    }

    SSL_free(ssl);
    if (fd >= 0) close(fd);
    SSL_CTX_free(ctx);

    if (!z_ok) {
        fprintf(stderr, "FAIL [ekm_zeroize_on_error]\n");
        return 1;
    }
    printf("PASS [ekm_zeroize_on_error]\n");
    return 0;
}

static int run_pha_server(int port, const char *srv_cert, const char *srv_key,
                          const char *cli_ca, int expect_pha_ok) {
    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    if (!ctx) return 1;
    if (SSL_CTX_use_certificate_chain_file(ctx, srv_cert) != 1 ||
        SSL_CTX_use_PrivateKey_file(ctx, srv_key, SSL_FILETYPE_PEM) != 1 ||
        SSL_CTX_check_private_key(ctx) != 1 ||
        SSL_CTX_load_verify_locations(ctx, cli_ca, NULL) != 1) {
        fprintf(stderr, "FAIL: load server creds/CA\n");
        return 1;
    }
    SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);
    int lfd = listen_loopback(port);
    if (lfd < 0) return 1;
    printf("READY\n");
    fflush(stdout);
    int cfd = accept(lfd, NULL, NULL);
    close(lfd);
    if (cfd < 0) return 1;

    SSL *ssl = SSL_new(ctx);
    SSL_set_fd(ssl, cfd);
    int rc = SSL_accept(ssl);
    if (rc != 1) {
        fprintf(stderr, "FAIL: SSL_accept rc=%d\n", rc);
        SSL_free(ssl); close(cfd); SSL_CTX_free(ctx);
        return 1;
    }

    unsigned char buf[64];
    int nr1 = SSL_read(ssl, buf, sizeof(buf) - 1);
    if (nr1 <= 0) {
        fprintf(stderr, "FAIL: read1 nr1=%d\n", nr1);
        SSL_free(ssl); close(cfd); SSL_CTX_free(ctx);
        return 1;
    }
    (void)SSL_write(ssl, "ACK1\n", 5);

    /* Escalate anonymous connection to mandatory post-handshake mTLS */
    SSL_set_verify(ssl, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);
    int pha_rc = SSL_verify_client_post_handshake(ssl);
    printf("PHA_START rc=%d\n", pha_rc);
    fflush(stdout);

    if (expect_pha_ok) {
        if (pha_rc != 1) {
            fprintf(stderr, "FAIL: expected PHA start=1 got %d\n", pha_rc);
            SSL_free(ssl); close(cfd); SSL_CTX_free(ctx);
            return 1;
        }
        int nr2 = SSL_read(ssl, buf, sizeof(buf) - 1);
        long st = SSL_ctrl(ssl, SAFRSSL_CTRL_GET_PHA_STATE, 0, NULL);
        long vr = SSL_get_verify_result(ssl);
        X509 *peer = SSL_get1_peer_certificate(ssl);
        int has_peer = (peer != NULL) ? 1 : 0;
        if (peer) X509_free(peer);
        printf("PHA_DONE nr2=%d state=%ld vr=%ld has_peer=%d\n", nr2, st, vr, has_peer);
        fflush(stdout);
        if (nr2 <= 0 || st != 4 || vr != 0 || !has_peer) {
            SSL_free(ssl); close(cfd); SSL_CTX_free(ctx);
            return 1;
        }
        (void)SSL_write(ssl, "PHA_OK\n", 7);
    } else {
        if (pha_rc != 0) {
            fprintf(stderr, "FAIL: expected PHA start=0 without peer offer, got %d\n", pha_rc);
            SSL_free(ssl); close(cfd); SSL_CTX_free(ctx);
            return 1;
        }
        int nr2 = SSL_read(ssl, buf, sizeof(buf) - 1);
        printf("NOPHA_DONE nr2=%d\n", nr2);
        fflush(stdout);
        if (nr2 <= 0) {
            SSL_free(ssl); close(cfd); SSL_CTX_free(ctx);
            return 1;
        }
        (void)SSL_write(ssl, "NOPHA_OK\n", 9);
    }

    SSL_shutdown(ssl);
    SSL_free(ssl);
    close(cfd);
    SSL_CTX_free(ctx);
    return 0;
}

static int run_pha_client(int port, const char *ca, const char *cli_cert, const char *cli_key, int enable_pha) {
    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    if (!ctx) return 1;
    if (SSL_CTX_load_verify_locations(ctx, ca, NULL) != 1 ||
        SSL_CTX_use_certificate_chain_file(ctx, cli_cert) != 1 ||
        SSL_CTX_use_PrivateKey_file(ctx, cli_key, SSL_FILETYPE_PEM) != 1 ||
        SSL_CTX_check_private_key(ctx) != 1) {
        fprintf(stderr, "FAIL: load client creds/CA\n");
        return 1;
    }
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);

    SSL *ssl = SSL_new(ctx);
    if (!ssl) return 1;
    if (enable_pha) SSL_set_post_handshake_auth(ssl, 1);

    int fd = tcp_connect_loopback(port);
    if (fd < 0) return 1;
    SSL_set_fd(ssl, fd);
    SSL_set_tlsext_host_name(ssl, "srv.safrssl.test");
    if (SSL_connect(ssl) != 1) {
        fprintf(stderr, "FAIL: SSL_connect failed\n");
        SSL_free(ssl); close(fd); SSL_CTX_free(ctx);
        return 1;
    }

    unsigned char ekm[32];
    const unsigned char ekm_ctx[5] = { 'c', 't', 'x', '4', '2' };
    if (SSL_export_keying_material(ssl, ekm, sizeof(ekm), "EXPORTER-safrssl-ctx", 20, ekm_ctx, sizeof(ekm_ctx), 1) != 1) {
        fprintf(stderr, "FAIL: client EKM with context failed\n");
        return 1;
    }
    printf("CLI_EKM_CTX=");
    print_hex(ekm, sizeof(ekm));
    printf("\n");

    unsigned char buf[64];
    (void)SSL_write(ssl, "REQ1\n", 5);
    int nr1 = SSL_read(ssl, buf, sizeof(buf) - 1);
    if (nr1 <= 0) return 1;
    (void)SSL_write(ssl, "REQ2\n", 5);
    int nr2 = SSL_read(ssl, buf, sizeof(buf) - 1);
    if (nr2 <= 0) return 1;
    buf[nr2] = '\0';
    printf("CLI_REPLY=%s", (const char *)buf);
    fflush(stdout);

    SSL_shutdown(ssl);
    SSL_free(ssl);
    close(fd);
    SSL_CTX_free(ctx);
    return 0;
}

static int run_lifecycle(int n) {
    for (int i = 0; i < 4; i++) {
        SSL_CTX *c = SSL_CTX_new(TLS_client_method());
        if (!c) return 1;
        SSL_CTX_set_post_handshake_auth(c, 1);
        SSL_CTX_free(c);
    }
    struct mallinfo2 r0 = mallinfo2();
    for (int i = 0; i < n; i++) {
        SSL_CTX *c = SSL_CTX_new(TLS_client_method());
        if (!c) return 1;
        SSL_CTX_free(c);
    }
    struct mallinfo2 r1 = mallinfo2();
    for (int i = 0; i < n; i++) {
        SSL_CTX *c = SSL_CTX_new(TLS_client_method());
        if (!c) return 1;
        SSL_CTX_free(c);
    }
    struct mallinfo2 r2 = mallinfo2();
    long long d1 = (long long)r1.uordblks - (long long)r0.uordblks;
    long long d2 = (long long)r2.uordblks - (long long)r1.uordblks;
    printf("PHA_CTX_LIFECYCLE n=%d u0=%zu u1=%zu u2=%zu d1=%lld d2=%lld\n",
           n, r0.uordblks, r1.uordblks, r2.uordblks, d1, d2);
    return (d1 == 0 && d2 == 0) ? 0 : 1;
}

int main(int argc, char **argv) {
    if (argc < 2) return 2;
    if (strcmp(argv[1], "ekm_zeroize") == 0 && argc == 6) {
        return run_ekm_zeroize(atoi(argv[2]), argv[3], argv[4], argv[5]);
    }
    if (strcmp(argv[1], "pha_server") == 0 && argc == 7) {
        return run_pha_server(atoi(argv[2]), argv[3], argv[4], argv[5], atoi(argv[6]));
    }
    if (strcmp(argv[1], "pha_client") == 0 && argc == 7) {
        return run_pha_client(atoi(argv[2]), argv[3], argv[4], argv[5], atoi(argv[6]));
    }
    if (strcmp(argv[1], "lifecycle") == 0) {
        return run_lifecycle(argc >= 3 ? atoi(argv[2]) : 50);
    }
    if (strcmp(argv[1], "hex_eq") == 0 && argc == 4) {
        unsigned char a[64], b[64];
        size_t al = 0, bl = 0;
        if (!parse_hex(argv[2], a, sizeof(a), &al) || !parse_hex(argv[3], b, sizeof(b), &bl)) return 2;
        return (al == bl && memcmp(a, b, al) == 0) ? 0 : 1;
    }
    return 2;
}
