/*
 * SafrSSL#72 (B4): Strict ISO C11 peer helper linked against stock OpenSSL 4.1.1
 * for discriminating post-handshake KeyUpdate and ticket-ordering tests:
 *   1. --ku-wrong-mode <port> <srv_chain> <srv_key> <send_early_app:0|1>
 *      Sends ONLY KeyUpdate(update_requested) (never update_not_requested).
 *      When send_early_app=1, immediately follows with "EARLY_APP_DATA\n" before closing.
 *   2. --app-before-ticket <port> <srv_chain> <srv_key>
 *      Disables automatic handshake NSTs (SSL_CTX_set_num_tickets=0), sends
 *      "APP_FIRST_OK\n" BEFORE calling SSL_new_session_ticket() + SSL_do_handshake(),
 *      then accepts conn2 and verifies SSL_session_reused(ssl2) == 1.
 */
#define _POSIX_C_SOURCE 200809L
#include <openssl/ssl.h>
#include <openssl/err.h>

#include <arpa/inet.h>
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
    if (listen(fd, 4) != 0) {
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
    if (poll(&pfd, 1, timeout_ms) <= 0) return -1;
    struct sockaddr_in peer;
    socklen_t plen = sizeof(peer);
    return accept(lfd, (struct sockaddr *)&peer, &plen);
}

static SSL_CTX *make_tls13_pq_ctx(const char *srv_chain, const char *srv_key) {
    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    if (!ctx) return NULL;
    if (SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION) != 1 ||
        SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION) != 1 ||
        SSL_CTX_set1_groups_list(ctx, "X25519MLKEM768") != 1 ||
        SSL_CTX_set_num_tickets(ctx, 0) != 1 ||
        SSL_CTX_use_certificate_chain_file(ctx, srv_chain) != 1 ||
        SSL_CTX_use_PrivateKey_file(ctx, srv_key, SSL_FILETYPE_PEM) != 1 ||
        SSL_CTX_check_private_key(ctx) != 1) {
        SSL_CTX_free(ctx);
        return NULL;
    }
    return ctx;
}

static void drain_incoming_briefly(SSL *ssl, int fd, int wait_ms) {
    struct pollfd pfd;
    pfd.fd = fd;
    pfd.events = POLLIN;
    pfd.revents = 0;
    unsigned char tmp[1024];
    for (int i = 0; i < 4; i++) {
        if (poll(&pfd, 1, wait_ms) <= 0) break;
        int rn = SSL_read(ssl, tmp, (int)sizeof(tmp));
        if (rn <= 0) break;
    }
}

static int mode_ku_wrong_mode(int port, const char *srv_chain, const char *srv_key, int send_early_app) {
    SSL_CTX *ctx = make_tls13_pq_ctx(srv_chain, srv_key);
    if (!ctx) return 1;
    int actual_port = 0;
    int lfd = create_listener(port, &actual_port);
    if (lfd < 0) {
        SSL_CTX_free(ctx);
        return 1;
    }
    printf("READY port=%d\n", actual_port);
    fflush(stdout);

    int cfd = accept_with_timeout(lfd, ACCEPT_TIMEOUT_MS);
    if (cfd < 0) {
        close(lfd);
        SSL_CTX_free(ctx);
        return 1;
    }
    SSL *ssl = SSL_new(ctx);
    if (!ssl || SSL_set_fd(ssl, cfd) != 1 || SSL_accept(ssl) != 1) {
        if (ssl) SSL_free(ssl);
        close(cfd);
        close(lfd);
        SSL_CTX_free(ctx);
        return 1;
    }

    if (send_early_app) {
        /* send_early_app=1: call SSL_read once to consume the client's app-data request
           before sending wrong-mode KeyUpdate(update_requested) followed by EARLY_APP_DATA. */
        unsigned char req[1024];
        int rn = SSL_read(ssl, req, (int)sizeof(req));
        if (rn <= 0) {
            SSL_free(ssl);
            close(cfd);
            close(lfd);
            SSL_CTX_free(ctx);
            return 1;
        }
    } else {
        /* send_early_app=0: poll briefly without calling SSL_read so the client's outbound
           KeyUpdate(update_requested) stays unread and OpenSSL does not auto-emit update_not_requested. */
        struct pollfd pfd;
        pfd.fd = cfd;
        pfd.events = POLLIN;
        pfd.revents = 0;
        (void)poll(&pfd, 1, 200);
    }

    /* Emit ONLY KeyUpdate(update_requested), never update_not_requested.
       OpenSSL auto-queues update_not_requested only when SSL_read() processes a peer's
       update_requested; neither branch calls SSL_read() after receiving the client's KeyUpdate. */
    int ku_ok = SSL_key_update(ssl, SSL_KEY_UPDATE_REQUESTED);
    int hs_ok = (ku_ok == 1) ? SSL_do_handshake(ssl) : 0;
    int wr_ok = 1;
    if (send_early_app && hs_ok == 1) {
        const char *early = "EARLY_APP_DATA\n";
        wr_ok = (SSL_write(ssl, early, (int)strlen(early)) == (int)strlen(early)) ? 1 : 0;
    }
    if (!send_early_app) {
        /* Give client time to read update_requested and send its reply before close_notify.
           Use nanosleep rather than poll(), because client's initial KeyUpdate stays unread
           in the kernel rx buffer (reading it would make OpenSSL auto-emit update_not_requested). */
        struct timespec ts;
        ts.tv_sec = 0;
        ts.tv_nsec = 250000000L;
        (void)nanosleep(&ts, NULL);
    }
    (void)SSL_shutdown(ssl);
    printf("B4_KU_PEER ok=%d ku_ok=%d hs_ok=%d wr_ok=%d early_app=%d\n",
           (ku_ok == 1 && hs_ok == 1 && wr_ok == 1) ? 1 : 0, ku_ok, hs_ok, wr_ok, send_early_app);
    fflush(stdout);
    SSL_free(ssl);
    close(cfd);
    close(lfd);
    SSL_CTX_free(ctx);
    return (ku_ok == 1 && hs_ok == 1 && wr_ok == 1) ? 0 : 1;
}

static int mode_app_before_ticket(int port, const char *srv_chain, const char *srv_key) {
    SSL_CTX *ctx = make_tls13_pq_ctx(srv_chain, srv_key);
    if (!ctx) return 1;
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
    SSL *ssl1 = SSL_new(ctx);
    if (!ssl1 || SSL_set_fd(ssl1, cfd1) != 1 || SSL_accept(ssl1) != 1) {
        if (ssl1) SSL_free(ssl1);
        close(cfd1);
        close(lfd);
        SSL_CTX_free(ctx);
        return 1;
    }

    unsigned char buf[1024];
    int rn1 = SSL_read(ssl1, buf, (int)sizeof(buf));
    const char *rep1 = "APP_FIRST_OK\n";
    int w1 = (rn1 > 0) ? SSL_write(ssl1, rep1, (int)strlen(rep1)) : -1;
    int nst_q = (w1 == (int)strlen(rep1)) ? SSL_new_session_ticket(ssl1) : 0;
    int nst_fl = (nst_q == 1) ? SSL_do_handshake(ssl1) : 0;
    printf("B4_APP_BEFORE_TICKET_CONN1 w1_ok=%d nst_q=%d nst_fl=%d\n",
           (rn1 > 0 && w1 == (int)strlen(rep1)) ? 1 : 0, nst_q, nst_fl);
    fflush(stdout);
    /* Wait for client's close_notify after it receives APP_FIRST_OK and the NST */
    drain_incoming_briefly(ssl1, cfd1, 1500);
    int sd1 = SSL_shutdown(ssl1);
    if (sd1 == 0) sd1 = SSL_shutdown(ssl1);
    SSL_free(ssl1);
    close(cfd1);

    int cfd2 = accept_with_timeout(lfd, ACCEPT_TIMEOUT_MS);
    if (cfd2 < 0) {
        close(lfd);
        SSL_CTX_free(ctx);
        return 1;
    }
    SSL *ssl2 = SSL_new(ctx);
    if (!ssl2 || SSL_set_fd(ssl2, cfd2) != 1 || SSL_accept(ssl2) != 1) {
        if (ssl2) SSL_free(ssl2);
        close(cfd2);
        close(lfd);
        SSL_CTX_free(ctx);
        return 1;
    }
    int reused = SSL_session_reused(ssl2);
    int rn2 = SSL_read(ssl2, buf, (int)sizeof(buf));
    const char *rep2 = "APP_SECOND_OK\n";
    int w2 = (rn2 > 0) ? SSL_write(ssl2, rep2, (int)strlen(rep2)) : -1;
    drain_incoming_briefly(ssl2, cfd2, 1500);
    int sd2 = SSL_shutdown(ssl2);
    if (sd2 == 0) sd2 = SSL_shutdown(ssl2);
    SSL_free(ssl2);
    close(cfd2);
    close(lfd);
    SSL_CTX_free(ctx);

    int c1_ok = (rn1 > 0 && w1 == (int)strlen(rep1) && nst_q == 1 && nst_fl == 1) ? 1 : 0;
    int c2_ok = (rn2 > 0 && w2 == (int)strlen(rep2)) ? 1 : 0;
    printf("B4_APP_BEFORE_TICKET conn1_ok=%d conn2_ok=%d conn2_reused=%d nst_q=%d nst_fl=%d sd1=%d sd2=%d\n",
           c1_ok, c2_ok, reused, nst_q, nst_fl, sd1, sd2);
    fflush(stdout);
    return (c1_ok && c2_ok && reused == 1) ? 0 : 1;
}

int main(int argc, char **argv) {
    signal(SIGPIPE, SIG_IGN);
    if (argc >= 6 && strcmp(argv[1], "--ku-wrong-mode") == 0) {
        return mode_ku_wrong_mode(atoi(argv[2]), argv[3], argv[4], atoi(argv[5]));
    }
    if (argc >= 5 && strcmp(argv[1], "--app-before-ticket") == 0) {
        return mode_app_before_ticket(atoi(argv[2]), argv[3], argv[4]);
    }
    fprintf(stderr, "Usage: %s --ku-wrong-mode <port> <chain> <key> <0|1> | --app-before-ticket <port> <chain> <key>\n", argv[0]);
    return 2;
}
