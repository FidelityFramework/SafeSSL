/* SafrSSL#63 (M9): Live multi-tenant SNI hot-reload, cross-tenant isolation, CRL reload,
 * wildcard matching, strict unknown-SNI refusal, and bidirectional OpenSSL 4.1.1 OCSP stapling
 * + bounded RevocationCache verification harness.
 */
#define _POSIX_C_SOURCE 200809L
#include <arpa/inet.h>
#include <errno.h>
#include <malloc.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

static unsigned char *read_file_all(const char *path, size_t *out_len) {
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    if (sz <= 0 || sz > 524288) { fclose(f); return NULL; }
    fseek(f, 0, SEEK_SET);
    unsigned char *buf = (unsigned char *)malloc((size_t)sz);
    if (!buf) { fclose(f); return NULL; }
    size_t got = fread(buf, 1, (size_t)sz, f);
    fclose(f);
    if (got != (size_t)sz) { free(buf); return NULL; }
    *out_len = got;
    return buf;
}

static SSL_CTX *make_server_ctx(const char *cert, const char *key, const char *ca,
                                const char *ocsp_der, const char *crl_der, int req_mtls) {
    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    if (!ctx) return NULL;
    if (SSL_CTX_use_certificate_chain_file(ctx, cert) != 1 ||
        SSL_CTX_use_PrivateKey_file(ctx, key, SSL_FILETYPE_PEM) != 1 ||
        SSL_CTX_check_private_key(ctx) != 1) {
        fprintf(stderr, "FAIL: load server cert/key %s\n", cert);
        SSL_CTX_free(ctx);
        return NULL;
    }
    if (ca && strcmp(ca, "-") != 0) {
        if (SSL_CTX_load_verify_locations(ctx, ca, NULL) != 1) {
            fprintf(stderr, "FAIL: load client CA %s\n", ca);
            SSL_CTX_free(ctx);
            return NULL;
        }
        int mode = SSL_VERIFY_PEER | (req_mtls ? SSL_VERIFY_FAIL_IF_NO_PEER_CERT : 0);
        SSL_CTX_set_verify(ctx, mode, NULL);
    }
    if (ocsp_der && strcmp(ocsp_der, "-") != 0) {
        size_t olen = 0;
        unsigned char *obuf = read_file_all(ocsp_der, &olen);
        if (!obuf || SSL_CTX_set_tlsext_status_ocsp_resp(ctx, obuf, olen) != 1) {
            fprintf(stderr, "FAIL: load ocsp staple %s\n", ocsp_der);
            free(obuf);
            SSL_CTX_free(ctx);
            return NULL;
        }
        free(obuf);
    }
    if (crl_der && strcmp(crl_der, "-") != 0) {
        size_t clen = 0;
        unsigned char *cbuf = read_file_all(crl_der, &clen);
        if (!cbuf || SSL_CTX_ctrl(ctx, SAFRSSL_CTRL_ADD_CRL_DER, (long)clen, cbuf) != 1) {
            fprintf(stderr, "FAIL: load crl %s\n", crl_der);
            free(cbuf);
            SSL_CTX_free(ctx);
            return NULL;
        }
        free(cbuf);
    }
    return ctx;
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

static int run_lifecycle_test(int n) {
    /* 1. Pooled SNI/OCSP SSL_CTX_new/SSL_CTX_free steady-state lifecycle (strict d1==0 && d2==0 after warmup) */
    for (int i = 0; i < 4; i++) {
        SSL_CTX *c = SSL_CTX_new(TLS_server_method());
        if (!c) return 1;
        SSL_CTX_ctrl(c, SAFRSSL_CTRL_OCSP_SET_CACHE_ON, 1, NULL);
        SSL_CTX_ctrl(c, SAFRSSL_CTRL_SNI_SET_STRICT, 1, NULL);
        SSL_CTX_free(c);
    }
    struct mallinfo2 r0 = mallinfo2();
    for (int i = 0; i < n; i++) {
        SSL_CTX *c = SSL_CTX_new(TLS_server_method());
        if (!c) return 1;
        SSL_CTX_free(c);
    }
    struct mallinfo2 r1 = mallinfo2();
    for (int i = 0; i < n; i++) {
        SSL_CTX *c = SSL_CTX_new(TLS_server_method());
        if (!c) return 1;
        SSL_CTX_free(c);
    }
    struct mallinfo2 r2 = mallinfo2();
    long long rd1 = (long long)r1.uordblks - (long long)r0.uordblks;
    long long rd2 = (long long)r2.uordblks - (long long)r1.uordblks;
    printf("SNI_OCSP_CTX_LIFECYCLE n=%d u0=%zu u1=%zu u2=%zu d1=%lld d2=%lld\n",
           n, r0.uordblks, r1.uordblks, r2.uordblks, rd1, rd2);

    /* 2. Pooled ctrl lifecycle (bounded strictly by #81 fsSslMarshalCtrlIn 32B/call) */
    struct mallinfo2 m0 = mallinfo2();
    for (int i = 0; i < n; i++) {
        SSL_CTX *c = SSL_CTX_new(TLS_server_method());
        if (!c) return 1;
        SSL_CTX_ctrl(c, SAFRSSL_CTRL_OCSP_SET_CACHE_ON, 1, NULL);
        SSL_CTX_ctrl(c, SAFRSSL_CTRL_SNI_SET_STRICT, 1, NULL);
        SSL_CTX_free(c);
    }
    struct mallinfo2 m1 = mallinfo2();
    for (int i = 0; i < n; i++) {
        SSL_CTX *c = SSL_CTX_new(TLS_server_method());
        if (!c) return 1;
        SSL_CTX_ctrl(c, SAFRSSL_CTRL_OCSP_SET_CACHE_ON, 1, NULL);
        SSL_CTX_ctrl(c, SAFRSSL_CTRL_SNI_SET_STRICT, 1, NULL);
        SSL_CTX_free(c);
    }
    struct mallinfo2 m2 = mallinfo2();
    long long d1 = (long long)m1.uordblks - (long long)m0.uordblks;
    long long d2 = (long long)m2.uordblks - (long long)m1.uordblks;
    int ctrl_ok = (d1 <= (long long)n * 128LL && d2 <= (long long)n * 128LL);
    printf("SNI_OCSP_CTRL_LIFECYCLE n=%d u0=%zu u1=%zu u2=%zu d1=%lld d2=%lld ok=%d\n",
           n, m0.uordblks, m1.uordblks, m2.uordblks, d1, d2, ctrl_ok);
    return (rd1 == 0 && rd2 == 0 && ctrl_ok) ? 0 : 1;
}

/* Multi-tenant SNI hot-reload server:
 * Accepts 7 sequential connections while keeping conn1 open across atomic hot-reload
 * of a.safrssl.test from tenantA_v1 -> tenantA_v2 (and immediate SSL_CTX_free(tenantA_v1)).
 */
static int run_sni_server(int port, const char *def_cert, const char *def_key,
                          const char *a1_cert, const char *a1_key,
                          const char *a2_cert, const char *a2_key,
                          const char *ca_a, const char *crl_a,
                          const char *b_cert, const char *b_key, const char *ca_b,
                          const char *w_cert, const char *w_key) {
    SSL_CTX *listener = make_server_ctx(def_cert, def_key, "-", "-", "-", 0);
    SSL_CTX *ctx_a1 = make_server_ctx(a1_cert, a1_key, ca_a, "-", "-", 1);
    SSL_CTX *ctx_a2 = make_server_ctx(a2_cert, a2_key, ca_a, "-", crl_a, 1);
    SSL_CTX *ctx_b = make_server_ctx(b_cert, b_key, ca_b, "-", "-", 1);
    SSL_CTX *ctx_b2 = make_server_ctx(b_cert, b_key, ca_a, "-", "-", 1);
    SSL_CTX *ctx_w = make_server_ctx(w_cert, w_key, "-", "-", "-", 0);
    if (!listener || !ctx_a1 || !ctx_a2 || !ctx_b || !ctx_b2 || !ctx_w) return 1;

    long g1 = SSL_CTX_ctrl(listener, SAFRSSL_CTRL_SNI_BIND_CTX, (long)ctx_a1, (void *)"a.safrssl.test");
    long g2 = SSL_CTX_ctrl(listener, SAFRSSL_CTRL_SNI_BIND_CTX, (long)ctx_b, (void *)"b.safrssl.test");
    long g3 = SSL_CTX_ctrl(listener, SAFRSSL_CTRL_SNI_BIND_CTX, (long)ctx_w, (void *)"*.wild.safrssl.test");
    long st = SSL_CTX_ctrl(listener, SAFRSSL_CTRL_SNI_SET_STRICT, 1, NULL);
    if (g1 != 1 || g2 != 2 || g3 != 3 || st != 1) {
        fprintf(stderr, "FAIL: bind vhosts g1=%ld g2=%ld g3=%ld st=%ld\n", g1, g2, g3, st);
        return 1;
    }

    int lfd = listen_loopback(port);
    if (lfd < 0) return 1;
    printf("READY\n");
    fflush(stdout);

    /* Conn 1: a.safrssl.test under tenantA_v1 (KEEP OPEN across hot-reload!) */
    int fd1 = accept(lfd, NULL, NULL);
    if (fd1 < 0) return 1;
    SSL *ssl1 = SSL_new(listener);
    SSL_set_fd(ssl1, fd1);
    int rc1 = SSL_accept(ssl1);
    printf("CONN1 rc=%d sni=%s vr=%ld alert=0x%x\n",
           rc1, SSL_get_servername(ssl1, TLSEXT_NAMETYPE_host_name) ? SSL_get_servername(ssl1, TLSEXT_NAMETYPE_host_name) : "-",
           SSL_get_verify_result(ssl1), (unsigned)SAFRSSL_SSL_get_quic_alert(ssl1));
    fflush(stdout);
    if (rc1 != 1) return 1;

    /* Hot-reload a.safrssl.test -> tenantA_v2 and immediately drop caller ref to tenantA_v1! */
    long g4 = SSL_CTX_ctrl(listener, SAFRSSL_CTRL_SNI_BIND_CTX, (long)ctx_a2, (void *)"A.SafrSSL.Test");
    long cur_gen = SSL_CTX_ctrl(listener, SAFRSSL_CTRL_SNI_GET_GENERATION, 0, NULL);
    SSL_CTX_free(ctx_a1);
    printf("RELOAD g4=%ld gen=%ld\n", g4, cur_gen);
    fflush(stdout);
    if (g4 != 4 || cur_gen != 4) return 1;

    /* Conn 1 MUST STILL exchange app data cleanly after reload + free(tenantA_v1)! */
    unsigned char buf1[64];
    int nr1 = SSL_read(ssl1, buf1, sizeof(buf1) - 1);
    if (nr1 > 0) {
        buf1[nr1] = '\0';
        (void)SSL_write(ssl1, "PONG_V1\n", 8);
        printf("CONN1_IO ok=1 len=%d\n", nr1);
    } else {
        printf("CONN1_IO ok=0 len=%d\n", nr1);
        return 1;
    }
    fflush(stdout);
    SSL_shutdown(ssl1);
    SSL_free(ssl1);
    close(fd1);

    /* Conns 2..10:
     * 2: a.safrssl.test (good clientA1) -> MUST get cert A2, rc=1
     * 3: b.safrssl.test (good clientB1) -> MUST get cert B1, rc=1
     * 4: b.safrssl.test (clientA1, cross-tenant!) -> MUST fail alert=0x130
     * 5: a.safrssl.test (revoked clientA2 under CRL!) -> MUST fail alert=0x12c vr=23
     * 6: sub.wild.safrssl.test -> MUST get cert W1, rc=1
     * 7: unknown.safrssl.test (strict mode!) -> MUST fail alert=0x170
     * [Reload b.safrssl.test trust anchor ca_b -> ca_a and free ctx_b]
     * 8: b.safrssl.test (clientA1 under replaced ca_a!) -> MUST succeed rc=1
     * 9: b.safrssl.test (old clientB1 after trust-anchor replacement!) -> MUST fail alert=0x130 vr=20
     * [Unbind all 3 vhosts while SniStrictMode==1]
     * 10: a.safrssl.test (empty strict listener!) -> MUST fail closed alert=0x170
     */
    for (int idx = 2; idx <= 10; idx++) {
        if (idx == 8) {
            long g5 = SSL_CTX_ctrl(listener, SAFRSSL_CTRL_SNI_BIND_CTX, (long)ctx_b2, (void *)"b.safrssl.test");
            long gen5 = SSL_CTX_ctrl(listener, SAFRSSL_CTRL_SNI_GET_GENERATION, 0, NULL);
            SSL_CTX_free(ctx_b);
            ctx_b = NULL;
            printf("RELOAD_B g5=%ld gen=%ld\n", g5, gen5);
            fflush(stdout);
            if (g5 != 5 || gen5 != 5) return 1;
        }
        if (idx == 10) {
            long u1 = SSL_CTX_ctrl(listener, SAFRSSL_CTRL_SNI_UNBIND, 0, (void *)"a.safrssl.test");
            long u2 = SSL_CTX_ctrl(listener, SAFRSSL_CTRL_SNI_UNBIND, 0, (void *)"b.safrssl.test");
            long u3 = SSL_CTX_ctrl(listener, SAFRSSL_CTRL_SNI_UNBIND, 0, (void *)"*.wild.safrssl.test");
            printf("UNBIND_ALL u1=%ld u2=%ld u3=%ld\n", u1, u2, u3);
            fflush(stdout);
            if (u1 <= 0 || u2 <= 0 || u3 <= 0) return 1;
        }
        int cfd = accept(lfd, NULL, NULL);
        if (cfd < 0) { fprintf(stderr, "FAIL: accept %d\n", idx); return 1; }
        SSL *s = SSL_new(listener);
        SSL_set_fd(s, cfd);
        int rc = SSL_accept(s);
        int alert = SAFRSSL_SSL_get_quic_alert(s);
        long vr = SSL_get_verify_result(s);
        int ssl_err = (rc == 1) ? 0 : SSL_get_error(s, rc);
        if (rc == 1) {
            unsigned char b[64];
            int nr = SSL_read(s, b, sizeof(b));
            if (nr > 0) (void)SSL_write(s, "OK\n", 3);
            SSL_shutdown(s);
        }
        printf("CONN%d rc=%d ssl_err=%d vr=%ld alert=0x%x\n", idx, rc, ssl_err, vr, alert > 0 ? (unsigned)alert : 0U);
        fflush(stdout);
        SSL_free(s);
        close(cfd);
    }

    close(lfd);
    SSL_CTX_free(ctx_a2);
    if (ctx_b) SSL_CTX_free(ctx_b);
    SSL_CTX_free(ctx_b2);
    SSL_CTX_free(ctx_w);
    SSL_CTX_free(listener);
    return 0;
}

/* Single-connection SNI server for mutant M_SNI_SKIP_VHOST_SWAP (exits 0 cleanly without kill). */
static int run_sni_server_once(int port, const char *def_cert, const char *def_key,
                               const char *a1_cert, const char *a1_key) {
    SSL_CTX *listener = make_server_ctx(def_cert, def_key, "-", "-", "-", 0);
    SSL_CTX *ctx_a1 = make_server_ctx(a1_cert, a1_key, "-", "-", "-", 0);
    if (!listener || !ctx_a1) return 1;
    if (SSL_CTX_ctrl(listener, SAFRSSL_CTRL_SNI_BIND_CTX, (long)ctx_a1, (void *)"a.safrssl.test") != 1) {
        SSL_CTX_free(ctx_a1);
        SSL_CTX_free(listener);
        return 1;
    }
    int lfd = listen_loopback(port);
    if (lfd < 0) {
        SSL_CTX_free(ctx_a1);
        SSL_CTX_free(listener);
        return 1;
    }
    printf("READY\n");
    fflush(stdout);
    int cfd = accept(lfd, NULL, NULL);
    close(lfd);
    if (cfd < 0) {
        SSL_CTX_free(ctx_a1);
        SSL_CTX_free(listener);
        return 1;
    }
    SSL *ssl = SSL_new(listener);
    SSL_set_fd(ssl, cfd);
    int rc = SSL_accept(ssl);
    if (rc == 1) {
        unsigned char b[64];
        int nr = SSL_read(ssl, b, sizeof(b));
        if (nr > 0) (void)SSL_write(ssl, "PONG\n", 5);
        SSL_shutdown(ssl);
    }
    printf("SNI_ONCE rc=%d\n", rc);
    fflush(stdout);
    SSL_free(ssl);
    close(cfd);
    SSL_CTX_free(ctx_a1);
    SSL_CTX_free(listener);
    return (rc == 1) ? 0 : 1;
}

/* Single-connection server with OCSP staple (for OpenSSL s_client -status verification) */
static int run_ocsp_server(int port, const char *cert, const char *key, const char *ocsp_der) {
    SSL_CTX *ctx = make_server_ctx(cert, key, "-", ocsp_der, "-", 0);
    if (!ctx) return 1;
    long slen = SSL_CTX_ctrl(ctx, SSL_CTRL_GET_TLSEXT_STATUS_REQ_OCSP_RESP, 0, NULL);
    int lfd = listen_loopback(port);
    if (lfd < 0) return 1;
    printf("READY staple_len=%ld\n", slen);
    fflush(stdout);
    int cfd = accept(lfd, NULL, NULL);
    close(lfd);
    if (cfd < 0) return 1;
    SSL *ssl = SSL_new(ctx);
    SSL_set_fd(ssl, cfd);
    int rc = SSL_accept(ssl);
    if (rc == 1) {
        unsigned char b[64];
        int nr = SSL_read(ssl, b, sizeof(b));
        if (nr > 0) (void)SSL_write(ssl, "PONG\n", 5);
        SSL_shutdown(ssl);
    }
    printf("RESULT rc=%d alert=0x%x\n", rc, SAFRSSL_SSL_get_quic_alert(ssl) > 0 ? (unsigned)SAFRSSL_SSL_get_quic_alert(ssl) : 0U);
    fflush(stdout);
    SSL_free(ssl);
    close(cfd);
    SSL_CTX_free(ctx);
    return (rc == 1) ? 0 : 1;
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

/* Client verifying OCSP stapling + RevocationCache against OpenSSL 4.1.1 s_server -status_file */
static int run_ocsp_client(int port, const char *ca, const char *sni, int conns, int req_staple) {
    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    if (!ctx) return 1;
    if (SSL_CTX_load_verify_locations(ctx, ca, NULL) != 1) return 1;
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
    SSL_CTX_set_tlsext_status_type(ctx, TLSEXT_STATUSTYPE_ocsp);
    if (req_staple) SSL_CTX_ctrl(ctx, SAFRSSL_CTRL_OCSP_REQUIRE, 1, NULL);
    SSL_CTX_ctrl(ctx, SAFRSSL_CTRL_OCSP_SET_CACHE_ON, 1, NULL);

    int last_rc = 0;
    for (int i = 0; i < conns; i++) {
        int fd = tcp_connect_loopback(port);
        if (fd < 0) { fprintf(stderr, "FAIL: connect %d\n", port); SSL_CTX_free(ctx); return 1; }
        SSL *ssl = SSL_new(ctx);
        SSL_set_fd(ssl, fd);
        SSL_set_tlsext_host_name(ssl, sni);
        int rc = SSL_connect(ssl);
        int ssl_err = (rc == 1) ? 0 : SSL_get_error(ssl, rc);
        long vr = SSL_get_verify_result(ssl);
        int alert = SAFRSSL_SSL_get_quic_alert(ssl);
        long peer_slen = SSL_ctrl(ssl, SAFRSSL_CTRL_OCSP_PEER_STAPLE_LEN, 0, NULL);
        if (rc == 1) {
            (void)SSL_write(ssl, "PING\n", 5);
            unsigned char b[64];
            (void)SSL_read(ssl, b, sizeof(b));
            SSL_shutdown(ssl);
        }
        printf("OCSP_CLI idx=%d rc=%d ssl_err=%d vr=%ld alert=0x%x peer_staple_len=%ld\n",
               i, rc, ssl_err, vr, alert > 0 ? (unsigned)alert : 0U, peer_slen);
        fflush(stdout);
        last_rc = rc;
        SSL_free(ssl);
        close(fd);
    }
    long cnt = SSL_CTX_ctrl(ctx, SAFRSSL_CTRL_OCSP_CACHE_STATS, 0, NULL);
    long hits = SSL_CTX_ctrl(ctx, SAFRSSL_CTRL_OCSP_CACHE_STATS, 1, NULL);
    long misses = SSL_CTX_ctrl(ctx, SAFRSSL_CTRL_OCSP_CACHE_STATS, 2, NULL);
    printf("OCSP_CACHE_STATS count=%ld hits=%ld misses=%ld\n", cnt, hits, misses);
    fflush(stdout);
    SSL_CTX_free(ctx);
    return (last_rc == 1) ? 0 : 1;
}

static int run_ctrl_tests(const char *cert, const char *key) {
    /* B4: Disabling status_type while OCSP_REQUIRE=1 MUST be rejected fail-closed */
    SSL_CTX *c = SSL_CTX_new(TLS_client_method());
    if (!c) return 1;
    if (SSL_CTX_ctrl(c, SAFRSSL_CTRL_OCSP_REQUIRE, 1, NULL) != 1 ||
        SSL_CTX_set_tlsext_status_type(c, 0) != 0) {
        fprintf(stderr, "FAIL: B4 SSL_CTX must refuse disabling status_type when OCSP_REQUIRE=1\n");
        SSL_CTX_free(c);
        return 1;
    }
    SSL *s = SSL_new(c);
    if (!s || SSL_set_tlsext_status_type(s, 0) != 0) {
        fprintf(stderr, "FAIL: B4 SSL must refuse disabling status_type when OCSP_REQUIRE=1\n");
        if (s) SSL_free(s);
        SSL_CTX_free(c);
        return 1;
    }
    SSL_free(s);
    SSL_CTX_free(c);

    /* B2: 2-node cyclic SNI binding (A -> B -> A) MUST be rejected fail-closed */
    SSL_CTX *a = make_server_ctx(cert, key, "-", "-", "-", 0);
    SSL_CTX *b = make_server_ctx(cert, key, "-", "-", "-", 0);
    if (!a || !b) { if (a) SSL_CTX_free(a); if (b) SSL_CTX_free(b); return 1; }
    long r_ab = SSL_CTX_ctrl(a, SAFRSSL_CTRL_SNI_BIND_CTX, (long)b, (void *)"b.cycle.test");
    long r_ba = SSL_CTX_ctrl(b, SAFRSSL_CTRL_SNI_BIND_CTX, (long)a, (void *)"a.cycle.test");
    if (r_ab != 1 || r_ba != 0) {
        fprintf(stderr, "FAIL: B2 2-node cycle expected r_ab=1 r_ba=0 got %ld %ld\n", r_ab, r_ba);
        SSL_CTX_free(b);
        SSL_CTX_free(a);
        return 1;
    }
    SSL_CTX_free(b);
    SSL_CTX_free(a);

    /* B2: 3-node cyclic SNI binding (A -> B -> C -> A) MUST be rejected fail-closed */
    SSL_CTX *c1 = make_server_ctx(cert, key, "-", "-", "-", 0);
    SSL_CTX *c2 = make_server_ctx(cert, key, "-", "-", "-", 0);
    SSL_CTX *c3 = make_server_ctx(cert, key, "-", "-", "-", 0);
    if (!c1 || !c2 || !c3) {
        if (c1) SSL_CTX_free(c1);
        if (c2) SSL_CTX_free(c2);
        if (c3) SSL_CTX_free(c3);
        return 1;
    }
    long r12 = SSL_CTX_ctrl(c1, SAFRSSL_CTRL_SNI_BIND_CTX, (long)c2, (void *)"b.c3.test");
    long r23 = SSL_CTX_ctrl(c2, SAFRSSL_CTRL_SNI_BIND_CTX, (long)c3, (void *)"c.c3.test");
    long r31 = SSL_CTX_ctrl(c3, SAFRSSL_CTRL_SNI_BIND_CTX, (long)c1, (void *)"a.c3.test");
    if (r12 != 1 || r23 != 1 || r31 != 0) {
        fprintf(stderr, "FAIL: B2 3-node cycle expected 1,1,0 got %ld,%ld,%ld\n", r12, r23, r31);
        SSL_CTX_free(c3);
        SSL_CTX_free(c2);
        SSL_CTX_free(c1);
        return 1;
    }
    SSL_CTX_free(c3);
    SSL_CTX_free(c2);
    SSL_CTX_free(c1);

    /* B2: Shared-target diamond DAG with duplicate edges (A->B, A->C, B->D x4, C->D x4).
     * Releasing caller refs B, C, D and then A must reclaim all 4 slots so all 64 slots are usable. */
    SSL_CTX *da = make_server_ctx(cert, key, "-", "-", "-", 0);
    SSL_CTX *db = make_server_ctx(cert, key, "-", "-", "-", 0);
    SSL_CTX *dc = make_server_ctx(cert, key, "-", "-", "-", 0);
    SSL_CTX *dd = make_server_ctx(cert, key, "-", "-", "-", 0);
    if (!da || !db || !dc || !dd) return 1;
    long dg = 0;
    dg += (SSL_CTX_ctrl(da, SAFRSSL_CTRL_SNI_BIND_CTX, (long)db, (void *)"b.dag.test") > 0);
    dg += (SSL_CTX_ctrl(da, SAFRSSL_CTRL_SNI_BIND_CTX, (long)dc, (void *)"c.dag.test") > 0);
    const char *bd_hosts[4] = { "d1.dag.test", "d2.dag.test", "d3.dag.test", "d4.dag.test" };
    const char *cd_hosts[4] = { "d5.dag.test", "d6.dag.test", "d7.dag.test", "d8.dag.test" };
    for (int i = 0; i < 4; i++) {
        dg += (SSL_CTX_ctrl(db, SAFRSSL_CTRL_SNI_BIND_CTX, (long)dd, (void *)bd_hosts[i]) > 0);
        dg += (SSL_CTX_ctrl(dc, SAFRSSL_CTRL_SNI_BIND_CTX, (long)dd, (void *)cd_hosts[i]) > 0);
    }
    if (dg != 10) {
        fprintf(stderr, "FAIL: B2 diamond DAG setup got %ld/10\n", dg);
        return 1;
    }
    SSL_CTX_free(dd);
    SSL_CTX_free(dc);
    SSL_CTX_free(db);
    SSL_CTX_free(da);
    SSL_CTX *slots[64];
    int got_slots = 0;
    for (int i = 0; i < 64; i++) {
        slots[i] = SSL_CTX_new(TLS_server_method());
        if (slots[i]) got_slots++;
    }
    for (int i = 0; i < 64; i++) {
        if (slots[i]) SSL_CTX_free(slots[i]);
    }
    if (got_slots != 64) {
        fprintf(stderr, "FAIL: B2 diamond DAG leaked slots: got %d/64\n", got_slots);
        return 1;
    }
    printf("PASS [sni_ocsp_ctrl_b2_b4]\n");
    return 0;
}

/* Concurrent SNI selection + hot-reload stress (8 concurrent handshakes across 4 reloads). */
struct conc_srv_arg {
    SSL_CTX *listener;
    int fd;
    int ok;
};

struct conc_cli_arg {
    int port;
    SSL_CTX *cli_ctx;
    int ok;
};

struct conc_reload_arg {
    SSL_CTX *listener;
    const char *a1_cert;
    const char *a1_key;
    const char *a2_cert;
    const char *a2_key;
    SSL_CTX *cur;
    int ok;
};

static void *conc_srv_worker(void *p) {
    struct conc_srv_arg *a = (struct conc_srv_arg *)p;
    SSL *s = SSL_new(a->listener);
    if (!s) { close(a->fd); return NULL; }
    SSL_set_fd(s, a->fd);
    int rc = SSL_accept(s);
    if (rc == 1) {
        unsigned char b[32];
        int nr = SSL_read(s, b, sizeof(b));
        if (nr > 0 && SSL_write(s, "OK\n", 3) == 3) a->ok = 1;
        SSL_shutdown(s);
    }
    SSL_free(s);
    close(a->fd);
    return NULL;
}

static void *conc_cli_worker(void *p) {
    struct conc_cli_arg *a = (struct conc_cli_arg *)p;
    int fd = tcp_connect_loopback(a->port);
    if (fd < 0) return NULL;
    SSL *s = SSL_new(a->cli_ctx);
    if (!s) { close(fd); return NULL; }
    SSL_set_fd(s, fd);
    SSL_set_tlsext_host_name(s, "a.safrssl.test");
    int rc = SSL_connect(s);
    if (rc == 1) {
        unsigned char b[32];
        if (SSL_write(s, "HI\n", 3) == 3 && SSL_read(s, b, sizeof(b)) > 0) a->ok = 1;
        SSL_shutdown(s);
    }
    SSL_free(s);
    close(fd);
    return NULL;
}

static void *conc_reloader(void *p) {
    struct conc_reload_arg *a = (struct conc_reload_arg *)p;
    for (int i = 0; i < 4; i++) {
        const char *cert = (i % 2 == 0) ? a->a2_cert : a->a1_cert;
        const char *key = (i % 2 == 0) ? a->a2_key : a->a1_key;
        SSL_CTX *next = make_server_ctx(cert, key, "-", "-", "-", 0);
        if (!next) { a->ok = 0; return NULL; }
        long g = SSL_CTX_ctrl(a->listener, SAFRSSL_CTRL_SNI_BIND_CTX, (long)next, (void *)"a.safrssl.test");
        if (g <= 0) { SSL_CTX_free(next); a->ok = 0; return NULL; }
        SSL_CTX_free(a->cur);
        a->cur = next;
        struct timespec ts = { 0, 5000000 };
        nanosleep(&ts, NULL);
    }
    a->ok = 1;
    return NULL;
}

static int run_sni_concurrent(int port, const char *def_cert, const char *def_key,
                              const char *a1_cert, const char *a1_key,
                              const char *a2_cert, const char *a2_key,
                              const char *ca_srv) {
    enum { N = 8 };
    SSL_CTX *listener = make_server_ctx(def_cert, def_key, "-", "-", "-", 0);
    SSL_CTX *initial = make_server_ctx(a1_cert, a1_key, "-", "-", "-", 0);
    SSL_CTX *cli_ctx = SSL_CTX_new(TLS_client_method());
    if (!listener || !initial || !cli_ctx) return 1;
    if (SSL_CTX_load_verify_locations(cli_ctx, ca_srv, NULL) != 1) return 1;
    SSL_CTX_set_verify(cli_ctx, SSL_VERIFY_PEER, NULL);
    if (SSL_CTX_ctrl(listener, SAFRSSL_CTRL_SNI_BIND_CTX, (long)initial, (void *)"a.safrssl.test") != 1) return 1;
    if (SSL_CTX_ctrl(listener, SAFRSSL_CTRL_SNI_SET_STRICT, 1, NULL) != 1) return 1;

    int lfd = listen_loopback(port);
    if (lfd < 0) return 1;

    struct conc_reload_arg rarg = { listener, a1_cert, a1_key, a2_cert, a2_key, initial, 0 };
    pthread_t rthr;
    if (pthread_create(&rthr, NULL, conc_reloader, &rarg) != 0) { close(lfd); return 1; }

    struct conc_cli_arg cargs[N];
    pthread_t cthrs[N];
    for (int i = 0; i < N; i++) {
        cargs[i].port = port;
        cargs[i].cli_ctx = cli_ctx;
        cargs[i].ok = 0;
        if (pthread_create(&cthrs[i], NULL, conc_cli_worker, &cargs[i]) != 0) return 1;
    }

    struct conc_srv_arg sargs[N];
    pthread_t sthrs[N];
    int accepted = 0;
    for (int i = 0; i < N; i++) {
        int cfd = accept(lfd, NULL, NULL);
        if (cfd < 0) break;
        sargs[i].listener = listener;
        sargs[i].fd = cfd;
        sargs[i].ok = 0;
        if (pthread_create(&sthrs[i], NULL, conc_srv_worker, &sargs[i]) != 0) { close(cfd); break; }
        accepted++;
    }
    close(lfd);

    int srv_ok = 0, cli_ok = 0;
    for (int i = 0; i < accepted; i++) { pthread_join(sthrs[i], NULL); srv_ok += sargs[i].ok; }
    for (int i = 0; i < N; i++) { pthread_join(cthrs[i], NULL); cli_ok += cargs[i].ok; }
    pthread_join(rthr, NULL);

    SSL_CTX_free(rarg.cur);
    SSL_CTX_free(cli_ctx);
    SSL_CTX_free(listener);
    printf("SNI_CONCURRENT accepted=%d srv_ok=%d cli_ok=%d reload_ok=%d\n", accepted, srv_ok, cli_ok, rarg.ok);
    fflush(stdout);
    return (accepted == N && srv_ok == N && cli_ok == N && rarg.ok == 1) ? 0 : 1;
}

int main(int argc, char **argv) {
    if (argc < 2) return 2;
    if (strcmp(argv[1], "ctrl") == 0 && argc == 4) return run_ctrl_tests(argv[2], argv[3]);
    if (strcmp(argv[1], "lifecycle") == 0) return run_lifecycle_test(argc >= 3 ? atoi(argv[2]) : 50);
    if (strcmp(argv[1], "sni_server") == 0 && argc == 16) {
        return run_sni_server(atoi(argv[2]), argv[3], argv[4], argv[5], argv[6], argv[7], argv[8],
                              argv[9], argv[10], argv[11], argv[12], argv[13], argv[14], argv[15]);
    }
    if (strcmp(argv[1], "sni_server_once") == 0 && argc == 7) {
        return run_sni_server_once(atoi(argv[2]), argv[3], argv[4], argv[5], argv[6]);
    }
    if (strcmp(argv[1], "sni_concurrent") == 0 && argc == 10) {
        return run_sni_concurrent(atoi(argv[2]), argv[3], argv[4], argv[5], argv[6], argv[7], argv[8], argv[9]);
    }
    if (strcmp(argv[1], "ocsp_server") == 0 && argc == 6) {
        return run_ocsp_server(atoi(argv[2]), argv[3], argv[4], argv[5]);
    }
    if (strcmp(argv[1], "ocsp_client") == 0 && argc == 7) {
        return run_ocsp_client(atoi(argv[2]), argv[3], argv[4], atoi(argv[5]), atoi(argv[6]));
    }
    return 2;
}
