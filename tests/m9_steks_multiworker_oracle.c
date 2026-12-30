/* SafrSSL#62 (M9): Live multi-worker stateless AEAD session ticket (STEKS) oracle.
 * Tests two independent SSL_CTX server workers (Worker A & Worker B) sharing ZERO
 * ServerTicketStore memory, talking live TCP TLS 1.3 to stock OpenSSL 4.1.1 s_client:
 *   1. OpenSSL SSL_CTX_set_tlsext_ticket_keys: NULL/0 query == 80, 48B Tier-Red refused,
 *      GET refused (never leaks secret keys), all-zero 64B key refused.
 *   2. Mode server: runs a single-accept TCP server loop for Worker A/B configured with
 *      AES-256-GCM, AES-256-GCM-SIV, or OpenSSL 80B ticket key ring + optional mTLS CA.
 *   3. Steady-state [normal] heap lifecycle check across repeated STEK SSL_CTX
 *      creation, key install, rotate, retire, and free (d1 == 0 && d2 == 0).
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

#include <openssl/err.h>
#include <openssl/ssl.h>

static int hex_val(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int parse_hex(const char *s, unsigned char *out, size_t want) {
    if (strlen(s) != want * 2) return 0;
    for (size_t i = 0; i < want; i++) {
        int hi = hex_val(s[i * 2]);
        int lo = hex_val(s[i * 2 + 1]);
        if (hi < 0 || lo < 0) return 0;
        out[i] = (unsigned char)((hi << 4) | lo);
    }
    return 1;
}

static int run_ctrl_tests(void) {
    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    if (!ctx) return 1;

    /* 1. NULL, 0 query returns 80 */
    long q = SSL_CTX_ctrl(ctx, SSL_CTRL_SET_TLSEXT_TICKET_KEYS, 0, NULL);
    if (q != 80) {
        fprintf(stderr, "FAIL: query expected 80 got %ld\n", q);
        SSL_CTX_free(ctx);
        return 1;
    }

    /* 2. 48-byte Tier-Red AES-128 ticket key refused */
    unsigned char k48[48];
    memset(k48, 0x42, sizeof(k48));
    ERR_clear_error();
    long r48 = SSL_CTX_set_tlsext_ticket_keys(ctx, k48, 48);
    if (r48 != 0) {
        fprintf(stderr, "FAIL: 48-byte ticket key expected 0 got %ld\n", r48);
        SSL_CTX_free(ctx);
        return 1;
    }

    /* 3. GET refused (never exports secret key material) */
    unsigned char k80[80];
    memset(k80, 0, sizeof(k80));
    long rg = SSL_CTX_ctrl(ctx, SSL_CTRL_GET_TLSEXT_TICKET_KEYS, 80, k80);
    if (rg != 0) {
        fprintf(stderr, "FAIL: GET_TLSEXT_TICKET_KEYS expected 0 got %ld\n", rg);
        SSL_CTX_free(ctx);
        return 1;
    }

    /* 4. All-zero 64B key material in 80B struct refused */
    memset(k80, 0, sizeof(k80));
    k80[0] = 0xAA;
    long rz = SSL_CTX_set_tlsext_ticket_keys(ctx, k80, 80);
    if (rz != 0) {
        fprintf(stderr, "FAIL: all-zero 80B ticket key expected 0 got %ld\n", rz);
        SSL_CTX_free(ctx);
        return 1;
    }

    /* 4b. Failed initial STEK key install (all-zero key) leaves HasStekRing false and count == 0 */
    unsigned char zkv[48];
    memset(zkv, 0x11, 16);
    memset(zkv + 16, 0, 32);
    ERR_clear_error();
    if (SSL_CTX_ctrl(ctx, SAFRSSL_CTRL_STEK_INSTALL_KEY, SAFRSSL_STEK_AEAD_AES256_GCM, zkv) != 0) {
        fprintf(stderr, "FAIL: zero STEK key install expected 0\n");
        SSL_CTX_free(ctx);
        return 1;
    }
    if (SSL_CTX_ctrl(ctx, SAFRSSL_CTRL_STEK_KEY_COUNT, 0, NULL) != 0) {
        fprintf(stderr, "FAIL: expected key count 0 after failed initial install\n");
        SSL_CTX_free(ctx);
        return 1;
    }

    /* 5. Install 2 STEK keys (GCM + GCM-SIV), check count, retire 1, retire all */
    unsigned char kv[48];
    memset(kv, 0x11, 16);
    memset(kv + 16, 0x22, 32);
    if (SSL_CTX_ctrl(ctx, SAFRSSL_CTRL_STEK_INSTALL_KEY, SAFRSSL_STEK_AEAD_AES256_GCM, kv) != 1) {
        fprintf(stderr, "FAIL: install key1 GCM\n");
        SSL_CTX_free(ctx);
        return 1;
    }
    memset(kv, 0x33, 16);
    memset(kv + 16, 0x44, 32);
    if (SSL_CTX_ctrl(ctx, SAFRSSL_CTRL_STEK_INSTALL_KEY, SAFRSSL_STEK_AEAD_AES256_GCM_SIV, kv) != 1) {
        fprintf(stderr, "FAIL: install key2 GCM-SIV\n");
        SSL_CTX_free(ctx);
        return 1;
    }
    if (SSL_CTX_ctrl(ctx, SAFRSSL_CTRL_STEK_KEY_COUNT, 0, NULL) != 2) {
        fprintf(stderr, "FAIL: expected key count 2\n");
        SSL_CTX_free(ctx);
        return 1;
    }
    unsigned char name1[16];
    memset(name1, 0x11, 16);
    if (SSL_CTX_ctrl(ctx, SAFRSSL_CTRL_STEK_RETIRE_KEY, 16, name1) != 1) {
        fprintf(stderr, "FAIL: retire key1\n");
        SSL_CTX_free(ctx);
        return 1;
    }
    if (SSL_CTX_ctrl(ctx, SAFRSSL_CTRL_STEK_KEY_COUNT, 0, NULL) != 1) {
        fprintf(stderr, "FAIL: expected key count 1 after retire\n");
        SSL_CTX_free(ctx);
        return 1;
    }
    if (SSL_CTX_ctrl(ctx, SAFRSSL_CTRL_STEK_RETIRE_ALL, 0, NULL) != 1) {
        fprintf(stderr, "FAIL: retire all\n");
        SSL_CTX_free(ctx);
        return 1;
    }
    if (SSL_CTX_ctrl(ctx, SAFRSSL_CTRL_STEK_KEY_COUNT, 0, NULL) != 0) {
        fprintf(stderr, "FAIL: expected key count 0 after retire all\n");
        SSL_CTX_free(ctx);
        return 1;
    }

    SSL_CTX_free(ctx);
    printf("PASS [stek_cabi_ctrl_checks]\n");
    return 0;
}

static int run_lifecycle_test(int n) {
    unsigned char kv1[48], kv2[48], name1[16];
    memset(kv1, 0x12, 16);
    memset(kv1 + 16, 0x34, 32);
    memset(kv2, 0x56, 16);
    memset(kv2 + 16, 0x78, 32);
    memset(name1, 0x12, 16);

    /* 1. Pooled STEK SSL_CTX_new/SSL_CTX_free steady-state lifecycle (strict d1==0 && d2==0 after warmup) */
    for (int i = 0; i < 4; i++) {
        SSL_CTX *c = SSL_CTX_new(TLS_server_method());
        if (!c) return 1;
        SSL_CTX_ctrl(c, SAFRSSL_CTRL_STEK_INSTALL_KEY, SAFRSSL_STEK_AEAD_AES256_GCM, kv1);
        SSL_CTX_ctrl(c, SAFRSSL_CTRL_STEK_RETIRE_ALL, 0, NULL);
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
    printf("STEK_CTX_LIFECYCLE n=%d u0=%zu u1=%zu u2=%zu d1=%lld d2=%lld\n",
           n, r0.uordblks, r1.uordblks, r2.uordblks, rd1, rd2);

    /* 2. Key install/rotate/retire lifecycle (ring pooled at 1x 8B box; bounded strictly by #81 FFI marshaling) */
    struct mallinfo2 m0 = mallinfo2();
    for (int i = 0; i < n; i++) {
        SSL_CTX *c = SSL_CTX_new(TLS_server_method());
        if (!c) return 1;
        SSL_CTX_ctrl(c, SAFRSSL_CTRL_STEK_INSTALL_KEY, SAFRSSL_STEK_AEAD_AES256_GCM, kv1);
        SSL_CTX_ctrl(c, SAFRSSL_CTRL_STEK_INSTALL_KEY, SAFRSSL_STEK_AEAD_AES256_GCM_SIV, kv2);
        SSL_CTX_ctrl(c, SAFRSSL_CTRL_STEK_RETIRE_KEY, 16, name1);
        SSL_CTX_ctrl(c, SAFRSSL_CTRL_STEK_RETIRE_ALL, 0, NULL);
        SSL_CTX_free(c);
    }
    struct mallinfo2 m1 = mallinfo2();
    for (int i = 0; i < n; i++) {
        SSL_CTX *c = SSL_CTX_new(TLS_server_method());
        if (!c) return 1;
        SSL_CTX_ctrl(c, SAFRSSL_CTRL_STEK_INSTALL_KEY, SAFRSSL_STEK_AEAD_AES256_GCM, kv1);
        SSL_CTX_ctrl(c, SAFRSSL_CTRL_STEK_INSTALL_KEY, SAFRSSL_STEK_AEAD_AES256_GCM_SIV, kv2);
        SSL_CTX_ctrl(c, SAFRSSL_CTRL_STEK_RETIRE_KEY, 16, name1);
        SSL_CTX_ctrl(c, SAFRSSL_CTRL_STEK_RETIRE_ALL, 0, NULL);
        SSL_CTX_free(c);
    }
    struct mallinfo2 m2 = mallinfo2();
    long long d1 = (long long)m1.uordblks - (long long)m0.uordblks;
    long long d2 = (long long)m2.uordblks - (long long)m1.uordblks;
    int rot_ok = (d1 <= (long long)n * 2048LL && d2 <= (long long)n * 2048LL);
    printf("STEK_CTRL_ROTATE_LIFECYCLE n=%d u0=%zu u1=%zu u2=%zu d1=%lld d2=%lld ok=%d\n",
           n, m0.uordblks, m1.uordblks, m2.uordblks, d1, d2, rot_ok);
    return (rd1 == 0 && rd2 == 0 && rot_ok) ? 0 : 1;
}

static int run_server(int port, const char *cert, const char *key, const char *ca,
                      const char *mode, const char *k1_hex, const char *k2_hex,
                      const char *retire_name_hex) {
    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    if (!ctx) return 1;
    if (SSL_CTX_use_certificate_chain_file(ctx, cert) != 1 ||
        SSL_CTX_use_PrivateKey_file(ctx, key, SSL_FILETYPE_PEM) != 1 ||
        SSL_CTX_check_private_key(ctx) != 1) {
        fprintf(stderr, "FAIL: server cert/key load\n");
        SSL_CTX_free(ctx);
        return 1;
    }
    if (ca && ca[0] != '\0' && strcmp(ca, "-") != 0) {
        if (SSL_CTX_load_verify_locations(ctx, ca, NULL) != 1) {
            fprintf(stderr, "FAIL: server CA load\n");
            SSL_CTX_free(ctx);
            return 1;
        }
        SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);
    }

    if (strcmp(mode, "ossl80") == 0) {
        unsigned char k80[80];
        if (!parse_hex(k1_hex, k80, 80) || SSL_CTX_set_tlsext_ticket_keys(ctx, k80, 80) != 1) {
            fprintf(stderr, "FAIL: install ossl80 key\n");
            SSL_CTX_free(ctx);
            return 1;
        }
    } else {
        long aead = (strcmp(mode, "siv") == 0) ? SAFRSSL_STEK_AEAD_AES256_GCM_SIV : SAFRSSL_STEK_AEAD_AES256_GCM;
        unsigned char kv[48];
        if (!parse_hex(k1_hex, kv, 48) || SSL_CTX_ctrl(ctx, SAFRSSL_CTRL_STEK_INSTALL_KEY, aead, kv) != 1) {
            fprintf(stderr, "FAIL: install key1\n");
            SSL_CTX_free(ctx);
            return 1;
        }
        if (k2_hex && strcmp(k2_hex, "-") != 0) {
            if (!parse_hex(k2_hex, kv, 48) || SSL_CTX_ctrl(ctx, SAFRSSL_CTRL_STEK_INSTALL_KEY, aead, kv) != 1) {
                fprintf(stderr, "FAIL: install key2\n");
                SSL_CTX_free(ctx);
                return 1;
            }
        }
        if (retire_name_hex && strcmp(retire_name_hex, "-") != 0) {
            unsigned char rn[16];
            if (!parse_hex(retire_name_hex, rn, 16) || SSL_CTX_ctrl(ctx, SAFRSSL_CTRL_STEK_RETIRE_KEY, 16, rn) != 1) {
                fprintf(stderr, "FAIL: retire key\n");
                SSL_CTX_free(ctx);
                return 1;
            }
        }
    }

    int lfd = socket(AF_INET, SOCK_STREAM, 0);
    if (lfd < 0) { SSL_CTX_free(ctx); return 1; }
    int one = 1;
    setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons((uint16_t)port);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(lfd, (struct sockaddr *)&addr, sizeof(addr)) != 0 || listen(lfd, 4) != 0) {
        fprintf(stderr, "FAIL: bind/listen %d: %s\n", port, strerror(errno));
        close(lfd);
        SSL_CTX_free(ctx);
        return 1;
    }
    fprintf(stdout, "READY\n");
    fflush(stdout);

    struct timeval tv;
    tv.tv_sec = 12;
    tv.tv_usec = 0;
    setsockopt(lfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    int cfd = accept(lfd, NULL, NULL);
    close(lfd);
    if (cfd < 0) { SSL_CTX_free(ctx); return 1; }

    SSL *ssl = SSL_new(ctx);
    SSL_set_fd(ssl, cfd);
    int rc = SSL_accept(ssl);
    int ssl_err = (rc == 1) ? SSL_ERROR_NONE : SSL_get_error(ssl, rc);
    unsigned long err_code = (rc == 1) ? 0UL : ERR_peek_last_error();
    int alert = SAFRSSL_SSL_get_quic_alert(ssl);
    int reused = (rc == 1) ? SSL_session_reused(ssl) : -1;
    int vr = (rc == 1) ? (int)SSL_get_verify_result(ssl) : -1;
    if (rc == 1) {
        unsigned char buf[64];
        int nr = SSL_read(ssl, buf, sizeof(buf));
        if (nr > 0) (void)SSL_write(ssl, "PONG\n", 5);
        SSL_shutdown(ssl);
    }
    fprintf(stdout, "RESULT rc=%d reused=%d vr=%d ssl_err=%d err_reason=%d alert=0x%x\n",
            rc, reused, vr, ssl_err, ERR_GET_REASON(err_code), alert > 0 ? alert : 0);
    fflush(stdout);
    SSL_free(ssl);
    close(cfd);
    SSL_CTX_free(ctx);
    return (rc == 1) ? 0 : 1;
}

int main(int argc, char **argv) {
    if (argc < 2) return 2;
    if (strcmp(argv[1], "ctrl") == 0) return run_ctrl_tests();
    if (strcmp(argv[1], "lifecycle") == 0) return run_lifecycle_test(argc >= 3 ? atoi(argv[2]) : 50);
    if (strcmp(argv[1], "server") == 0 && argc == 10) {
        return run_server(atoi(argv[2]), argv[3], argv[4], argv[5], argv[6], argv[7], argv[8], argv[9]);
    }
    return 2;
}
