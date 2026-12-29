/*
 * SafrSSL#16 Tranche 1: ISO C11 libssl.so.3 TCP server for TLS 1.3 ticket
 * resumption, mTLS resumption, SSL_OP_NO_TICKET negative control, and all
 * three wolfSSL-class mTLS negative controls (#16#issuecomment-16115, #61).
 *
 * Compiled strictly with: cc -std=c11 -Wall -Wextra -Werror
 * Verified under normal build and AddressSanitizer+LeakSanitizer (0 B leaked).
 */
#define _GNU_SOURCE
#include <openssl/ssl.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/x509.h>

#include <arpa/inet.h>
#include <dlfcn.h>
#include <errno.h>
#include <malloc.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define ACCEPT_TIMEOUT_MS 15000
#define IO_TIMEOUT_MS 5000

static void drain_errors(void) {
    while (ERR_get_error() != 0) {}
}

static int create_listener(int req_port, int *actual_port_out) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    int one = 1;
    if (setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one)) != 0) {
        close(fd);
        return -1;
    }
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons((uint16_t)req_port);
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(fd);
        return -1;
    }
    if (listen(fd, 8) != 0) {
        close(fd);
        return -1;
    }
    struct sockaddr_in bound;
    socklen_t blen = sizeof(bound);
    if (getsockname(fd, (struct sockaddr *)&bound, &blen) != 0) {
        close(fd);
        return -1;
    }
    *actual_port_out = (int)ntohs(bound.sin_port);
    return fd;
}

static int accept_with_timeout(int lfd, int timeout_ms) {
    struct pollfd pfd;
    pfd.fd = lfd;
    pfd.events = POLLIN;
    pfd.revents = 0;
    int pr = poll(&pfd, 1, timeout_ms);
    if (pr <= 0) return -1;
    struct sockaddr_in peer;
    socklen_t plen = sizeof(peer);
    return accept(lfd, (struct sockaddr *)&peer, &plen);
}

static int configure_server_ctx(SSL_CTX *ctx,
                                const char *srv_chain,
                                const char *srv_key,
                                const char *ca_pem,
                                int verify_mode,
                                int no_ticket) {
    if (!ctx) return 0;
    if (SSL_CTX_use_certificate_chain_file(ctx, srv_chain) != 1) return 0;
    if (SSL_CTX_use_PrivateKey_file(ctx, srv_key, SSL_FILETYPE_PEM) != 1) return 0;
    if (SSL_CTX_check_private_key(ctx) != 1) return 0;
    if (ca_pem && strcmp(ca_pem, "-") != 0) {
        if (SSL_CTX_load_verify_locations(ctx, ca_pem, NULL) != 1) return 0;
    }
    SSL_CTX_set_verify(ctx, verify_mode, NULL);
    if (no_ticket) {
        if ((SSL_CTX_set_options(ctx, SSL_OP_NO_TICKET) & SSL_OP_NO_TICKET) == 0) {
            return 0;
        }
    }
    return 1;
}

static void handle_one_connection(int idx,
                                  int cfd,
                                  SSL_CTX *ctx,
                                  int override_verify,
                                  int verify_mode,
                                  const char *reply) {
    drain_errors();
    SSL *ssl = SSL_new(ctx);
    if (!ssl) {
        printf("CONN idx=%d ok=0 err=-1 read_rc=-99 write_rc=-99 shutdown_rc=-99 verify_result=-1 peer_cert=0 alert=0x0\n", idx);
        fflush(stdout);
        close(cfd);
        return;
    }
    if (override_verify) {
        SSL_set_verify(ssl, verify_mode, NULL);
    }
    if (SSL_set_fd(ssl, cfd) != 1) {
        printf("CONN idx=%d ok=0 err=-1 read_rc=-99 write_rc=-99 shutdown_rc=-99 verify_result=-1 peer_cert=0 alert=0x0\n", idx);
        fflush(stdout);
        SSL_free(ssl);
        close(cfd);
        return;
    }

    int ar = SSL_accept(ssl);
    if (ar != 1) {
        int se = SSL_get_error(ssl, ar);
        long vr = SSL_get_verify_result(ssl);
        int al = SAFRSSL_SSL_get_quic_alert(ssl);
        unsigned long err_q = ERR_get_error();
        printf("CONN idx=%d ok=0 err=%d read_rc=-99 write_rc=-99 shutdown_rc=-99 verify_result=%ld peer_cert=0 alert=0x%x err_q=0x%lx\n",
               idx, se, vr, (unsigned int)(al < 0 ? 0 : al), err_q);
        fflush(stdout);
        drain_errors();
        SSL_free(ssl);
        close(cfd);
        return;
    }

    X509 *peer = SSL_get1_peer_certificate(ssl);
    int has_peer = peer ? 1 : 0;
    int peer_der_len = 0;
    char peer_sha[65];
    peer_sha[0] = '-';
    peer_sha[1] = '\0';
    if (peer) {
        unsigned char *der = NULL;
        int dlen = i2d_X509(peer, &der);
        if (dlen > 0 && der != NULL) {
            unsigned char md[32];
            unsigned int md_len = 0;
            if (EVP_Digest(der, (size_t)dlen, md, &md_len, EVP_sha256(), NULL) == 1 && md_len == 32) {
                static const char hex[] = "0123456789abcdef";
                for (unsigned int i = 0; i < 32; i++) {
                    peer_sha[i * 2] = hex[(md[i] >> 4) & 0xf];
                    peer_sha[i * 2 + 1] = hex[md[i] & 0xf];
                }
                peer_sha[64] = '\0';
                peer_der_len = dlen;
            }
            OPENSSL_free(der);
        }
        X509_free(peer);
    }

    long vr = SSL_get_verify_result(ssl);
    unsigned char buf[4096];
    size_t rlen = strlen(reply);
    int read_rc = SSL_read(ssl, buf, (int)sizeof(buf));
    int write_rc = 0;
    int err_code = 0;
    if (read_rc <= 0) {
        err_code = SSL_get_error(ssl, read_rc);
    } else if (rlen > 0) {
        write_rc = SSL_write(ssl, reply, (int)rlen);
        if (write_rc != (int)rlen) {
            err_code = SSL_get_error(ssl, write_rc);
        }
    }

    int sd = SSL_shutdown(ssl);
    if (sd == 0) {
        sd = SSL_shutdown(ssl);
    }
    if (sd < 0 && err_code == 0) {
        err_code = SSL_get_error(ssl, sd);
    }
    int al = SAFRSSL_SSL_get_quic_alert(ssl);
    int ok = (read_rc > 0 && (rlen == 0 || write_rc == (int)rlen) && sd == 1 && err_code == 0) ? 1 : 0;
    drain_errors();
    printf("CONN idx=%d ok=%d err=%d read_rc=%d write_rc=%d shutdown_rc=%d verify_result=%ld peer_cert=%d alert=0x%x peer_der_len=%d peer_sha256=%s\n",
           idx, ok, err_code, read_rc, write_rc, sd, vr, has_peer, (unsigned int)(al < 0 ? 0 : al), peer_der_len, peer_sha);
    fflush(stdout);
    SSL_free(ssl);
    close(cfd);
}

static int eval_reconnect_fault_ok(int fault_kind,
                                   int read_rc,
                                   size_t rlen,
                                   int write_rc,
                                   int sd,
                                   int sd_err) {
    if (fault_kind == 0) {
        return (read_rc > 0 && (rlen == 0 || write_rc == (int)rlen) && sd == 1) ? 1 : 0;
    } else if (fault_kind == 1) {
        int sd_ok = (sd == 0 || sd == 1 || (sd < 0 && sd_err == SSL_ERROR_SYSCALL)) ? 1 : 0;
        return (read_rc > 0 && write_rc == 0 && sd_ok) ? 1 : 0;
    } else if (fault_kind == 2) {
        return (read_rc > 0 && write_rc == 0 && sd >= 0) ? 1 : 0;
    }
    return 0;
}

static int eval_client_nst_shutdown_ok(int sd) {
    return (sd == 1) ? 1 : 0;
}

static int mode_selftest_i5(void) {
    if (eval_reconnect_fault_ok(1, 10, 8, 0, -1, SSL_ERROR_SSL) != 0) {
        fprintf(stderr, "FAIL: i5_timeout_ssl_error accepted as ok\n");
        return 1;
    }
    if (eval_reconnect_fault_ok(1, 10, 8, 0, -1, SSL_ERROR_SYSCALL) != 1) {
        fprintf(stderr, "FAIL: i5_timeout_syscall rejected\n");
        return 1;
    }
    if (eval_reconnect_fault_ok(1, 10, 8, 0, 0, SSL_ERROR_NONE) != 1) {
        fprintf(stderr, "FAIL: i5_timeout_sd0 rejected\n");
        return 1;
    }
    if (eval_reconnect_fault_ok(0, 10, 8, 8, 0, SSL_ERROR_NONE) != 0) {
        fprintf(stderr, "FAIL: i5_normal_sd0 accepted\n");
        return 1;
    }
    if (eval_reconnect_fault_ok(0, 0, 8, 8, 1, SSL_ERROR_NONE) != 0) {
        fprintf(stderr, "FAIL: i5_normal_read0 accepted\n");
        return 1;
    }
    if (eval_reconnect_fault_ok(0, -1, 8, 8, 1, SSL_ERROR_NONE) != 0) {
        fprintf(stderr, "FAIL: i5_normal_readneg accepted\n");
        return 1;
    }
    if (eval_reconnect_fault_ok(0, 10, 8, 4, 1, SSL_ERROR_NONE) != 0) {
        fprintf(stderr, "FAIL: i5_normal_short_write accepted\n");
        return 1;
    }
    if (eval_reconnect_fault_ok(1, 0, 8, 0, 0, SSL_ERROR_NONE) != 0) {
        fprintf(stderr, "FAIL: i5_timeout_read0 accepted\n");
        return 1;
    }
    if (eval_reconnect_fault_ok(2, 0, 8, 0, 0, SSL_ERROR_NONE) != 0) {
        fprintf(stderr, "FAIL: i5_close_read0 accepted\n");
        return 1;
    }
    if (eval_reconnect_fault_ok(0, 10, 8, 8, 1, SSL_ERROR_NONE) != 1) {
        fprintf(stderr, "FAIL: i5_normal_ok rejected\n");
        return 1;
    }
    if (eval_client_nst_shutdown_ok(0) != 0) {
        fprintf(stderr, "FAIL: i5_client_nst_sd0 accepted\n");
        return 1;
    }
    if (eval_client_nst_shutdown_ok(-1) != 0) {
        fprintf(stderr, "FAIL: i5_client_nst_sdneg accepted\n");
        return 1;
    }
    if (eval_client_nst_shutdown_ok(1) != 1) {
        fprintf(stderr, "FAIL: i5_client_nst_sd1 rejected\n");
        return 1;
    }
    printf("SELFTEST_I5 ok=1\n");
    fflush(stdout);
    return 0;
}

static int handle_reconnect_fault_conn(int idx,
                                       int cfd,
                                       SSL_CTX *ctx,
                                       const char *reply,
                                       int fault_kind) {
    /* fault_kind: 0=normal, 1=idle_timeout_no_reply, 2=close_notify_no_reply */
    drain_errors();
    SSL *ssl = SSL_new(ctx);
    if (!ssl || SSL_set_fd(ssl, cfd) != 1) {
        printf("CONN idx=%d ok=0 err=-1 read_rc=-99 write_rc=-99 shutdown_rc=-99 verify_result=-1 peer_cert=0 alert=0x0\n", idx);
        fflush(stdout);
        if (ssl) SSL_free(ssl);
        close(cfd);
        return 0;
    }
    int ar = SSL_accept(ssl);
    if (ar != 1) {
        int se = SSL_get_error(ssl, ar);
        long vr = SSL_get_verify_result(ssl);
        int al = SAFRSSL_SSL_get_quic_alert(ssl);
        printf("CONN idx=%d ok=0 err=%d read_rc=-99 write_rc=-99 shutdown_rc=-99 verify_result=%ld peer_cert=0 alert=0x%x\n",
               idx, se, vr, (unsigned int)(al < 0 ? 0 : al));
        fflush(stdout);
        drain_errors();
        SSL_free(ssl);
        close(cfd);
        return 0;
    }
    unsigned char buf[4096];
    int read_rc = SSL_read(ssl, buf, (int)sizeof(buf));
    int write_rc = 0;
    size_t rlen = strlen(reply);
    if (fault_kind == 0 && read_rc > 0) {
        if (rlen > 0) write_rc = SSL_write(ssl, reply, (int)rlen);
    } else if (fault_kind == 1) {
        struct timespec ts;
        ts.tv_sec = 2;
        ts.tv_nsec = 600000000L;
        (void)nanosleep(&ts, NULL);
    }
    int sd = SSL_shutdown(ssl);
    if (sd == 0 && fault_kind == 0) {
        sd = SSL_shutdown(ssl);
    }
    int sd_err = (sd < 0) ? SSL_get_error(ssl, sd) : SSL_ERROR_NONE;
    int ok = eval_reconnect_fault_ok(fault_kind, read_rc, rlen, write_rc, sd, sd_err);
    drain_errors();
    printf("CONN idx=%d ok=%d fault=%d read_rc=%d write_rc=%d shutdown_rc=%d shutdown_err=%d\n",
           idx, ok, fault_kind, read_rc, write_rc, sd, sd_err);
    fflush(stdout);
    SSL_free(ssl);
    close(cfd);
    return ok;
}

static int mode_serve_reconnect_fault(int port,
                                      const char *srv_chain,
                                      const char *srv_key,
                                      const char *fault_target,
                                      const char *fault_mode,
                                      const char *reply) {
    int target_idx = strcmp(fault_target, "conn1") == 0 ? 0 : (strcmp(fault_target, "conn2") == 0 ? 1 : -1);
    int fk = strcmp(fault_mode, "timeout") == 0 ? 1 : (strcmp(fault_mode, "close") == 0 ? 2 : -1);
    if (target_idx < 0 || fk < 0) return 2;
    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    if (!configure_server_ctx(ctx, srv_chain, srv_key, "-", SSL_VERIFY_NONE, 0)) {
        if (ctx) SSL_CTX_free(ctx);
        return 1;
    }
    int actual_port = 0;
    int lfd = create_listener(port, &actual_port);
    if (lfd < 0) {
        SSL_CTX_free(ctx);
        return 1;
    }
    printf("READY port=%d\n", actual_port);
    fflush(stdout);
    int naccept = target_idx + 1;
    int rc = 0;
    for (int i = 0; i < naccept; i++) {
        int cfd = accept_with_timeout(lfd, ACCEPT_TIMEOUT_MS);
        if (cfd < 0) {
            rc = 1;
            break;
        }
        if (!handle_reconnect_fault_conn(i, cfd, ctx, reply, i == target_idx ? fk : 0)) {
            rc = 1;
        }
    }
    close(lfd);
    SSL_CTX_free(ctx);
    return rc;
}

static int mode_serve(int port,
                      const char *srv_chain,
                      const char *srv_key,
                      const char *ca_pem,
                      const char *verify_str,
                      int no_ticket,
                      int naccept,
                      const char *reply) {
    int vmode = SSL_VERIFY_NONE;
    if (strcmp(verify_str, "req") == 0) {
        vmode = SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT;
    } else if (strcmp(verify_str, "opt") == 0) {
        vmode = SSL_VERIFY_PEER;
    } else if (strcmp(verify_str, "none") != 0) {
        fprintf(stderr, "invalid verify_mode: %s\n", verify_str);
        return 2;
    }
    if (naccept <= 0 || naccept > 32) {
        fprintf(stderr, "invalid naccept: %d\n", naccept);
        return 2;
    }

    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    if (!configure_server_ctx(ctx, srv_chain, srv_key, ca_pem, vmode, no_ticket)) {
        fprintf(stderr, "failed to configure SSL_CTX\n");
        if (ctx) SSL_CTX_free(ctx);
        return 1;
    }

    int actual_port = 0;
    int lfd = create_listener(port, &actual_port);
    if (lfd < 0) {
        fprintf(stderr, "failed to bind listener\n");
        SSL_CTX_free(ctx);
        return 1;
    }
    printf("READY port=%d\n", actual_port);
    fflush(stdout);

    int rc = 0;
    for (int i = 0; i < naccept; i++) {
        int cfd = accept_with_timeout(lfd, ACCEPT_TIMEOUT_MS);
        if (cfd < 0) {
            fprintf(stderr, "accept timeout at idx=%d\n", i);
            rc = 1;
            break;
        }
        handle_one_connection(i, cfd, ctx, 0, 0, reply);
    }

    close(lfd);
    SSL_CTX_free(ctx);
    return rc;
}

static int mode_serve_seq(int port,
                          const char *srv_chain,
                          const char *srv_key,
                          const char *ca_pem,
                          const char *seq_spec,
                          const char *reply) {
    int modes[16];
    int count = 0;
    const char *p = seq_spec;
    while (*p && count < 16) {
        const char *comma = strchr(p, ',');
        size_t len = comma ? (size_t)(comma - p) : strlen(p);
        if (len == 4 && strncmp(p, "none", 4) == 0) {
            modes[count++] = SSL_VERIFY_NONE;
        } else if (len == 3 && strncmp(p, "opt", 3) == 0) {
            modes[count++] = SSL_VERIFY_PEER;
        } else if (len == 3 && strncmp(p, "req", 3) == 0) {
            modes[count++] = SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT;
        } else {
            fprintf(stderr, "invalid seq token\n");
            return 2;
        }
        if (!comma) break;
        p = comma + 1;
    }
    if (count <= 0) {
        fprintf(stderr, "empty seq_spec\n");
        return 2;
    }

    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    if (!configure_server_ctx(ctx, srv_chain, srv_key, ca_pem, SSL_VERIFY_NONE, 0)) {
        fprintf(stderr, "failed to configure shared SSL_CTX\n");
        if (ctx) SSL_CTX_free(ctx);
        return 1;
    }

    int actual_port = 0;
    int lfd = create_listener(port, &actual_port);
    if (lfd < 0) {
        fprintf(stderr, "failed to bind listener\n");
        SSL_CTX_free(ctx);
        return 1;
    }
    printf("READY port=%d\n", actual_port);
    fflush(stdout);

    int rc = 0;
    for (int i = 0; i < count; i++) {
        int cfd = accept_with_timeout(lfd, ACCEPT_TIMEOUT_MS);
        if (cfd < 0) {
            fprintf(stderr, "accept timeout at idx=%d\n", i);
            rc = 1;
            break;
        }
        handle_one_connection(i, cfd, ctx, 1, modes[i], reply);
    }

    close(lfd);
    SSL_CTX_free(ctx);
    return rc;
}

static int mode_serve_vhost(int port,
                            const char *srv_chain,
                            const char *srv_key,
                            const char *ca_a,
                            const char *ca_b,
                            const char *reply) {
    int vmode = SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT;
    SSL_CTX *ctx_a = SSL_CTX_new(TLS_server_method());
    SSL_CTX *ctx_b = SSL_CTX_new(TLS_server_method());
    if (!configure_server_ctx(ctx_a, srv_chain, srv_key, ca_a, vmode, 0) ||
        !configure_server_ctx(ctx_b, srv_chain, srv_key, ca_b, vmode, 0)) {
        fprintf(stderr, "failed to configure vhost SSL_CTX pair\n");
        if (ctx_a) SSL_CTX_free(ctx_a);
        if (ctx_b) SSL_CTX_free(ctx_b);
        return 1;
    }

    int actual_port = 0;
    int lfd = create_listener(port, &actual_port);
    if (lfd < 0) {
        fprintf(stderr, "failed to bind listener\n");
        SSL_CTX_free(ctx_a);
        SSL_CTX_free(ctx_b);
        return 1;
    }
    printf("READY port=%d\n", actual_port);
    fflush(stdout);

    int rc = 0;
    for (int i = 0; i < 2; i++) {
        int cfd = accept_with_timeout(lfd, ACCEPT_TIMEOUT_MS);
        if (cfd < 0) {
            fprintf(stderr, "accept timeout at idx=%d\n", i);
            rc = 1;
            break;
        }
        handle_one_connection(i, cfd, (i == 0) ? ctx_a : ctx_b, 0, 0, reply);
    }

    close(lfd);
    SSL_CTX_free(ctx_a);
    SSL_CTX_free(ctx_b);
    return rc;
}

static int mode_serve_trust_switch(int port,
                                   const char *srv_chain,
                                   const char *srv_key,
                                   const char *ca_a,
                                   const char *ca_b,
                                   const char *reply) {
    int vmode = SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT;
    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    if (!configure_server_ctx(ctx, srv_chain, srv_key, ca_a, vmode, 0)) {
        fprintf(stderr, "failed to configure trust-switch SSL_CTX\n");
        if (ctx) SSL_CTX_free(ctx);
        return 1;
    }

    int actual_port = 0;
    int lfd = create_listener(port, &actual_port);
    if (lfd < 0) {
        fprintf(stderr, "failed to bind listener\n");
        SSL_CTX_free(ctx);
        return 1;
    }
    printf("READY port=%d\n", actual_port);
    fflush(stdout);

    int rc = 0;
    int cfd0 = accept_with_timeout(lfd, ACCEPT_TIMEOUT_MS);
    if (cfd0 < 0) {
        fprintf(stderr, "accept timeout at idx=0\n");
        rc = 1;
    } else {
        handle_one_connection(0, cfd0, ctx, 0, 0, reply);
        if (SSL_CTX_load_verify_locations(ctx, ca_b, NULL) != 1) {
            fprintf(stderr, "failed to switch trust bundle to ca_b\n");
            rc = 1;
        } else {
            int cfd1 = accept_with_timeout(lfd, ACCEPT_TIMEOUT_MS);
            if (cfd1 < 0) {
                fprintf(stderr, "accept timeout at idx=1\n");
                rc = 1;
            } else {
                handle_one_connection(1, cfd1, ctx, 0, 0, reply);
            }
        }
    }

    close(lfd);
    SSL_CTX_free(ctx);
    return rc;
}

static int mode_ctx_lifecycle_check(int n, int check_heap) {
    if (n <= 0 || n > 2000) {
        fprintf(stderr, "invalid n: %d\n", n);
        return 2;
    }
    const int warmup = 10;
    for (int i = 0; i < warmup; i++) {
        SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
        if (!ctx) {
            fprintf(stderr, "warmup SSL_CTX_new failed at %d\n", i);
            return 1;
        }
        SSL_CTX_free(ctx);
    }
    struct mallinfo2 m0 = {0}, m1 = {0}, m2 = {0};
    if (check_heap) m0 = mallinfo2();
    for (int i = 0; i < n; i++) {
        SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
        if (!ctx) {
            fprintf(stderr, "cycle N SSL_CTX_new failed at %d\n", i);
            return 1;
        }
        SSL_CTX_free(ctx);
    }
    if (check_heap) m1 = mallinfo2();
    for (int i = 0; i < n; i++) {
        SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
        if (!ctx) {
            fprintf(stderr, "cycle 2N SSL_CTX_new failed at %d\n", i);
            return 1;
        }
        SSL_CTX_free(ctx);
    }
    if (check_heap) {
        m2 = mallinfo2();
        long d1 = (long)(m1.uordblks - m0.uordblks);
        long d2 = (long)(m2.uordblks - m1.uordblks);
        long dh1 = (long)(m1.hblkhd - m0.hblkhd);
        long dh2 = (long)(m2.hblkhd - m1.hblkhd);
        long db1 = (long)(m1.hblks - m0.hblks);
        long db2 = (long)(m2.hblks - m1.hblks);
        printf("CTX_LIFECYCLE n=%d u0=%zu u1=%zu u2=%zu d1=%ld d2=%ld h0=%zu h1=%zu h2=%zu dh1=%ld dh2=%ld hblks=%zu/%zu/%zu db1=%ld db2=%ld\n",
               n, m0.uordblks, m1.uordblks, m2.uordblks, d1, d2,
               m0.hblkhd, m1.hblkhd, m2.hblkhd, dh1, dh2,
               m0.hblks, m1.hblks, m2.hblks, db1, db2);
        fflush(stdout);
        if (d1 != 0 || d2 != 0 || dh1 != 0 || dh2 != 0 || db1 != 0 || db2 != 0) {
            fprintf(stderr, "FAIL: non-zero SSL_CTX lifecycle heap slope (d1=%ld d2=%ld dh1=%ld dh2=%ld db1=%ld db2=%ld)\n",
                    d1, d2, dh1, dh2, db1, db2);
            return 1;
        }
    } else {
        printf("CTX_LIFECYCLE n=%d check_heap=0 ok=1\n", n);
        fflush(stdout);
    }
    return 0;
}

static int mode_ssl_lifecycle_check(int n, int check_heap) {
    if (n <= 0 || n > 2000) {
        fprintf(stderr, "invalid n: %d\n", n);
        return 2;
    }
    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    if (!ctx) return 1;
    const int warmup = 10;
    for (int i = 0; i < warmup; i++) {
        SSL *s = SSL_new(ctx);
        if (!s) { SSL_CTX_free(ctx); return 1; }
        SSL_free(s);
    }
    struct mallinfo2 m0 = {0}, m1 = {0}, m2 = {0};
    if (check_heap) m0 = mallinfo2();
    for (int i = 0; i < n; i++) {
        SSL *s = SSL_new(ctx);
        if (!s) { SSL_CTX_free(ctx); return 1; }
        SSL_free(s);
    }
    if (check_heap) m1 = mallinfo2();
    for (int i = 0; i < n; i++) {
        SSL *s = SSL_new(ctx);
        if (!s) { SSL_CTX_free(ctx); return 1; }
        SSL_free(s);
    }
    if (check_heap) {
        m2 = mallinfo2();
        long d1 = (long)(m1.uordblks - m0.uordblks);
        long d2 = (long)(m2.uordblks - m1.uordblks);
        long dh1 = (long)(m1.hblkhd - m0.hblkhd);
        long dh2 = (long)(m2.hblkhd - m1.hblkhd);
        long db1 = (long)(m1.hblks - m0.hblks);
        long db2 = (long)(m2.hblks - m1.hblks);
        printf("SSL_LIFECYCLE n=%d u0=%zu u1=%zu u2=%zu d1=%ld d2=%ld h0=%zu h1=%zu h2=%zu dh1=%ld dh2=%ld hblks=%zu/%zu/%zu db1=%ld db2=%ld\n",
               n, m0.uordblks, m1.uordblks, m2.uordblks, d1, d2,
               m0.hblkhd, m1.hblkhd, m2.hblkhd, dh1, dh2,
               m0.hblks, m1.hblks, m2.hblks, db1, db2);
        fflush(stdout);
        SSL_CTX_free(ctx);
        if (d1 != 0 || d2 != 0 || dh1 != 0 || dh2 != 0 || db1 != 0 || db2 != 0) {
            fprintf(stderr, "FAIL: non-zero SSL lifecycle heap slope (d1=%ld d2=%ld dh1=%ld dh2=%ld db1=%ld db2=%ld)\n",
                    d1, d2, dh1, dh2, db1, db2);
            return 1;
        }
    } else {
        printf("SSL_LIFECYCLE n=%d check_heap=0 ok=1\n", n);
        fflush(stdout);
        SSL_CTX_free(ctx);
    }
    return 0;
}

static int tcp_connect_loopback(int port) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons((uint16_t)port);
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static int one_client_nst_cycle(SSL_CTX *cctx, int port) {
    int fd = tcp_connect_loopback(port);
    if (fd < 0) return -1;
    SSL *ssl = SSL_new(cctx);
    if (!ssl) { close(fd); return -1; }
    SSL_set_tlsext_host_name(ssl, "server.safrssl.test");
    if (SSL_set_fd(ssl, fd) != 1) { SSL_free(ssl); close(fd); return -1; }
    if (SSL_connect(ssl) != 1) { SSL_free(ssl); close(fd); return -1; }
    const char *req = "GET / HTTP/1.0\r\n\r\n";
    if (SSL_write(ssl, req, (int)strlen(req)) != (int)strlen(req)) {
        SSL_free(ssl); close(fd); return -1;
    }
    /* First SSL_read consumes post-handshake NewSessionTicket records and receives HTTP 200 */
    unsigned char buf[4096];
    int rn = SSL_read(ssl, buf, (int)sizeof(buf) - 1);
    if (rn <= 0) { SSL_free(ssl); close(fd); return -1; }
    buf[rn] = '\0';
    if (!strstr((const char *)buf, "HTTP/1.0 200 ok")) {
        SSL_free(ssl); close(fd); return -1;
    }
    int sd = SSL_shutdown(ssl);
    if (sd == 0) sd = SSL_shutdown(ssl);
    if (!eval_client_nst_shutdown_ok(sd)) { SSL_free(ssl); close(fd); return -1; }
    SSL_free(ssl);
    close(fd);
    return 0;
}

static int mode_client_nst_lifecycle_check(int port, const char *ca_pem, int n) {
    if (n <= 0 || n > 500) return 2;
    SSL_CTX *cctx = SSL_CTX_new(TLS_client_method());
    if (!cctx || SSL_CTX_load_verify_locations(cctx, ca_pem, NULL) != 1) {
        if (cctx) SSL_CTX_free(cctx);
        return 1;
    }
    const int warmup = 10;
    for (int i = 0; i < warmup; i++) {
        if (one_client_nst_cycle(cctx, port) != 0) {
            fprintf(stderr, "FAIL: warmup client NST cycle failed at %d\n", i);
            SSL_CTX_free(cctx);
            return 1;
        }
    }
    struct mallinfo2 m0 = mallinfo2();
    for (int i = 0; i < n; i++) {
        if (one_client_nst_cycle(cctx, port) != 0) {
            fprintf(stderr, "FAIL: N client NST cycle failed at %d\n", i);
            SSL_CTX_free(cctx);
            return 1;
        }
    }
    struct mallinfo2 m1 = mallinfo2();
    for (int i = 0; i < n; i++) {
        if (one_client_nst_cycle(cctx, port) != 0) {
            fprintf(stderr, "FAIL: 2N client NST cycle failed at %d\n", i);
            SSL_CTX_free(cctx);
            return 1;
        }
    }
    struct mallinfo2 m2 = mallinfo2();
    SSL_CTX_free(cctx);
    long du1 = (long)(m1.uordblks - m0.uordblks);
    long du2 = (long)(m2.uordblks - m1.uordblks);
    long dh1 = (long)(m1.hblkhd - m0.hblkhd);
    long dh2 = (long)(m2.hblkhd - m1.hblkhd);
    long db1 = (long)(m1.hblks - m0.hblks);
    long db2 = (long)(m2.hblks - m1.hblks);
    printf("CLIENT_NST_LIFECYCLE n=%d u0=%zu u1=%zu u2=%zu du1=%ld du2=%ld h0=%zu h1=%zu h2=%zu dh1=%ld dh2=%ld hblks=%zu/%zu/%zu db1=%ld db2=%ld\n",
           n, m0.uordblks, m1.uordblks, m2.uordblks, du1, du2,
           m0.hblkhd, m1.hblkhd, m2.hblkhd, dh1, dh2,
           m0.hblks, m1.hblks, m2.hblks, db1, db2);
    fflush(stdout);
    return (dh1 == 0 && dh2 == 0 && db1 == 0 && db2 == 0 && du1 == 0 && du2 == 0) ? 0 : 1;
}

static ssize_t (*g_real_send)(int, const void *, size_t, int) = NULL;
static ssize_t (*g_real_read)(int, void *, size_t) = NULL;
static int g_hook_fd = -1;
static int g_hook_state = 0; /* 0=wait_sh, 1=saw_sh, 2=wait_nst_send, 3=captured_nst */
static int g_inject_epipe = 0;
static int g_nst_hook_errno = EAGAIN;
static unsigned char g_captured_nst[4096];
static size_t g_captured_nst_len = 0;

static void init_real_io(void) {
    if (!g_real_send) {
        void *sym = dlsym(RTLD_NEXT, "send");
        memcpy(&g_real_send, &sym, sizeof(g_real_send));
    }
    if (!g_real_read) {
        void *sym = dlsym(RTLD_NEXT, "read");
        memcpy(&g_real_read, &sym, sizeof(g_real_read));
    }
}

ssize_t send(int sockfd, const void *buf, size_t len, int flags) {
    init_real_io();
    if (!g_real_send) {
        errno = ENOSYS;
        return -1;
    }
    if (g_hook_fd >= 0 && sockfd == g_hook_fd) {
        if (g_inject_epipe) {
            errno = EPIPE;
            return -1;
        }
        const unsigned char *p = (const unsigned char *)buf;
        if (g_hook_state == 0 && len >= 3 && p[0] == 0x16 && p[1] == 0x03 && p[2] == 0x03) {
            g_hook_state = 1;
        } else if (g_hook_state == 2 && len > 0 && len <= sizeof(g_captured_nst)) {
            memcpy(g_captured_nst, buf, len);
            g_captured_nst_len = len;
            g_hook_state = 3;
            errno = g_nst_hook_errno;
            return -1;
        }
    }
    return g_real_send(sockfd, buf, len, flags);
}

ssize_t read(int fd, void *buf, size_t count) {
    init_real_io();
    if (!g_real_read) {
        errno = ENOSYS;
        return -1;
    }
    if (g_hook_fd >= 0 && fd == g_hook_fd && g_hook_state == 1) {
        g_hook_state = 2;
    }
    return g_real_read(fd, buf, count);
}

static int mode_serve_deferred_nst_rollback(int port,
                                            const char *srv_chain,
                                            const char *srv_key,
                                            const char *mode,
                                            const char *reply) {
    int is_flush_fail = strcmp(mode, "flush_fail") == 0 ? 1 : 0;
    int is_free_abandon = strcmp(mode, "free_abandon") == 0 ? 1 : 0;
    int is_immediate_epipe = strcmp(mode, "immediate_epipe") == 0 ? 1 : 0;
    if (!is_flush_fail && !is_free_abandon && !is_immediate_epipe) return 2;
    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    if (!configure_server_ctx(ctx, srv_chain, srv_key, "-", SSL_VERIFY_NONE, 0)) {
        if (ctx) SSL_CTX_free(ctx);
        return 1;
    }
    int actual_port = 0;
    int lfd = create_listener(port, &actual_port);
    if (lfd < 0) {
        SSL_CTX_free(ctx);
        return 1;
    }
    printf("READY port=%d\n", actual_port);
    fflush(stdout);

    int cfd1 = accept_with_timeout(lfd, ACCEPT_TIMEOUT_MS);
    if (cfd1 < 0) {
        close(lfd);
        SSL_CTX_free(ctx);
        return 1;
    }
    init_real_io();
    g_hook_fd = cfd1;
    g_hook_state = 0;
    g_inject_epipe = 0;
    g_nst_hook_errno = is_immediate_epipe ? EPIPE : EAGAIN;
    g_captured_nst_len = 0;

    drain_errors();
    SSL *srv1 = SSL_new(ctx);
    if (!srv1 || SSL_set_fd(srv1, cfd1) != 1) {
        g_hook_fd = -1;
        if (srv1) SSL_free(srv1);
        close(cfd1);
        close(lfd);
        SSL_CTX_free(ctx);
        return 1;
    }
    int ar = SSL_accept(srv1);
    int ae = SSL_get_error(srv1, ar);
    int flush_rc = -99;
    int flush_err = -99;
    if (is_flush_fail) {
        unsigned char rtmp[16];
        g_inject_epipe = 1;
        flush_rc = SSL_read(srv1, rtmp, (int)sizeof(rtmp));
        flush_err = SSL_get_error(srv1, flush_rc);
        g_inject_epipe = 0;
    }
    g_hook_fd = -1;
    /* For free_abandon, free srv1 before conn2 to test abandon-on-free rollback.
       For flush_fail and immediate_epipe, keep srv1 ALIVE until AFTER conn2 completes
       so rollback is proven strictly prior to SSL_free. */
    if (is_free_abandon) {
        SSL_free(srv1);
        srv1 = NULL;
    }
    drain_errors();

    /* Deliver exact captured NST bytes to client so OpenSSL saves the exact ticket into -sess_out */
    size_t sent_total = 0;
    if (g_real_send && g_captured_nst_len > 0) {
        while (sent_total < g_captured_nst_len) {
            ssize_t sn = g_real_send(cfd1, g_captured_nst + sent_total, g_captured_nst_len - sent_total, MSG_NOSIGNAL);
            if (sn <= 0) break;
            sent_total += (size_t)sn;
        }
    }
    close(cfd1);

    printf("DEFERRED_NST mode=%s accept_rc=%d accept_err=%d captured_len=%zu sent_len=%zu flush_rc=%d flush_err=%d srv1_freed_early=%d\n",
           mode, ar, ae, g_captured_nst_len, sent_total, flush_rc, flush_err, is_free_abandon);
    fflush(stdout);

    int cfd2 = accept_with_timeout(lfd, ACCEPT_TIMEOUT_MS);
    if (cfd2 < 0) {
        if (srv1) SSL_free(srv1);
        close(lfd);
        SSL_CTX_free(ctx);
        return 1;
    }
    handle_one_connection(1, cfd2, ctx, 0, 0, reply);
    if (srv1) {
        SSL_free(srv1);
        srv1 = NULL;
    }
    close(lfd);
    SSL_CTX_free(ctx);
    int mode_ok = 0;
    if (is_flush_fail) {
        mode_ok = (ar == -1 && ae == SSL_ERROR_WANT_WRITE && flush_rc == -1 && flush_err == SSL_ERROR_SYSCALL);
    } else if (is_free_abandon) {
        mode_ok = (ar == -1 && ae == SSL_ERROR_WANT_WRITE);
    } else if (is_immediate_epipe) {
        mode_ok = (ar == -1 && ae == SSL_ERROR_SYSCALL);
    }
    return (mode_ok && g_captured_nst_len > 0 && sent_total == g_captured_nst_len) ? 0 : 1;
}

static int mode_serve_no_ticket_resume(int port,
                                       const char *srv_chain,
                                       const char *srv_key,
                                       const char *reply) {
    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    if (!configure_server_ctx(ctx, srv_chain, srv_key, "-", SSL_VERIFY_NONE, 0)) {
        if (ctx) SSL_CTX_free(ctx);
        return 1;
    }
    int actual_port = 0;
    int lfd = create_listener(port, &actual_port);
    if (lfd < 0) {
        SSL_CTX_free(ctx);
        return 1;
    }
    printf("READY port=%d\n", actual_port);
    fflush(stdout);

    int rc = 0;
    int cfd0 = accept_with_timeout(lfd, ACCEPT_TIMEOUT_MS);
    if (cfd0 < 0) {
        rc = 1;
    } else {
        handle_one_connection(0, cfd0, ctx, 0, 0, reply);
        if ((SSL_CTX_set_options(ctx, SSL_OP_NO_TICKET) & SSL_OP_NO_TICKET) == 0) {
            rc = 1;
        } else {
            int cfd1 = accept_with_timeout(lfd, ACCEPT_TIMEOUT_MS);
            if (cfd1 < 0) {
                rc = 1;
            } else {
                handle_one_connection(1, cfd1, ctx, 0, 0, reply);
            }
        }
    }
    close(lfd);
    SSL_CTX_free(ctx);
    return rc;
}

int main(int argc, char **argv) {
    signal(SIGPIPE, SIG_IGN);
    if (argc >= 2 && strcmp(argv[1], "--selftest-i5") == 0) {
        return mode_selftest_i5();
    }
    if (argc >= 6 && strcmp(argv[1], "--serve-no-ticket-resume") == 0) {
        return mode_serve_no_ticket_resume(atoi(argv[2]), argv[3], argv[4], argv[5]);
    }
    if (argc >= 7 && strcmp(argv[1], "--serve-deferred-nst-rollback") == 0) {
        return mode_serve_deferred_nst_rollback(atoi(argv[2]), argv[3], argv[4], argv[5], argv[6]);
    }
    if (argc >= 4 && strcmp(argv[1], "--ctx-lifecycle-check") == 0) {
        return mode_ctx_lifecycle_check(atoi(argv[2]), atoi(argv[3]));
    }
    if (argc >= 4 && strcmp(argv[1], "--ssl-lifecycle-check") == 0) {
        return mode_ssl_lifecycle_check(atoi(argv[2]), atoi(argv[3]));
    }
    if (argc >= 5 && strcmp(argv[1], "--client-nst-lifecycle-check") == 0) {
        return mode_client_nst_lifecycle_check(atoi(argv[2]), argv[3], atoi(argv[4]));
    }
    if (argc >= 8 && strcmp(argv[1], "--serve-reconnect-fault") == 0) {
        return mode_serve_reconnect_fault(atoi(argv[2]), argv[3], argv[4], argv[5], argv[6], argv[7]);
    }
    if (argc >= 10 && strcmp(argv[1], "--serve") == 0) {
        return mode_serve(atoi(argv[2]), argv[3], argv[4], argv[5],
                          argv[6], atoi(argv[7]), atoi(argv[8]), argv[9]);
    }
    if (argc >= 8 && strcmp(argv[1], "--serve-seq") == 0) {
        return mode_serve_seq(atoi(argv[2]), argv[3], argv[4], argv[5],
                              argv[6], argv[7]);
    }
    if (argc >= 8 && strcmp(argv[1], "--serve-vhost") == 0) {
        return mode_serve_vhost(atoi(argv[2]), argv[3], argv[4], argv[5],
                                argv[6], argv[7]);
    }
    if (argc >= 8 && strcmp(argv[1], "--serve-trust-switch") == 0) {
        return mode_serve_trust_switch(atoi(argv[2]), argv[3], argv[4], argv[5],
                                       argv[6], argv[7]);
    }
    fprintf(stderr,
            "Usage:\n"
            "  %s --ctx-lifecycle-check <n> <check_heap:0|1>\n"
            "  %s --serve <port> <srv_chain> <srv_key> <ca|-> <none|opt|req> <no_ticket:0|1> <naccept> <reply>\n"
            "  %s --serve-seq <port> <srv_chain> <srv_key> <ca> <mode,mode,...> <reply>\n"
            "  %s --serve-vhost <port> <srv_chain> <srv_key> <ca_a> <ca_b> <reply>\n"
            "  %s --serve-trust-switch <port> <srv_chain> <srv_key> <ca_a> <ca_b> <reply>\n",
            argv[0], argv[0], argv[0], argv[0], argv[0]);
    return 2;
}
