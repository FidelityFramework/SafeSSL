#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OSSL="${OPENSSL_BIN:-$(command -v openssl)}"
LIBSSL="$ROOT_DIR/build/libssl.so.3"
CLI_BIN="$ROOT_DIR/src/Cli/build/SafeSSL.Cli"
LIBSSL_ONLY=0

if [[ "${1:-}" == "--libssl-only" ]]; then
    LIBSSL_ONLY=1
fi

if [[ ! -f "$LIBSSL" ]]; then
    echo "FATAL: missing $LIBSSL" >&2
    exit 1
fi
if [[ "$LIBSSL_ONLY" -eq 0 && ! -x "$CLI_BIN" ]]; then
    echo "FATAL: missing $CLI_BIN" >&2
    exit 1
fi

TMPD="$(mktemp -d /tmp/safessl-clkfault-XXXXXX)"
cleanup() {
    if [[ -n "${SRV_PID:-}" ]]; then
        kill "$SRV_PID" 2>/dev/null || true
        wait "$SRV_PID" 2>/dev/null || true
    fi
    rm -rf "$TMPD"
}
trap cleanup EXIT

echo "=== SafeSSL Exact-Reason CLOCK_MONOTONIC Fault-Injection Oracle ==="
echo "LIBSSL_SHA256=$(sha256sum "$LIBSSL" | awk '{print $1}')"
if [[ "$LIBSSL_ONLY" -eq 0 ]]; then
    echo "CLI_SHA256=$(sha256sum "$CLI_BIN" | awk '{print $1}')"
fi

cat > "$TMPD/ext.cnf" <<'EOF'
[srv_ext]
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectAltName=DNS:server.safessl.test,DNS:localhost
EOF

"$OSSL" genpkey -algorithm ML-DSA-65 -out "$TMPD/ca.key" 2>/dev/null
"$OSSL" req -new -x509 -key "$TMPD/ca.key" -out "$TMPD/ca.crt" -days 30 \
    -subj "/CN=SafeSSL ClockFault CA" \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null
"$OSSL" genpkey -algorithm ML-DSA-65 -out "$TMPD/srv.key" 2>/dev/null
"$OSSL" req -new -key "$TMPD/srv.key" -out "$TMPD/srv.csr" -subj "/CN=server.safessl.test" 2>/dev/null
"$OSSL" x509 -req -in "$TMPD/srv.csr" -CA "$TMPD/ca.crt" -CAkey "$TMPD/ca.key" -CAcreateserial \
    -out "$TMPD/srv.crt" -days 30 -extfile "$TMPD/ext.cnf" -extensions srv_ext 2>/dev/null

cat > "$TMPD/failclock.c" <<'EOF'
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <stdlib.h>
#include <time.h>

static int (*real_clock_gettime)(clockid_t, struct timespec *) = NULL;
static volatile int g_fault_mode = -1;
static volatile long g_mono_calls = 0;

void safessl_set_clock_fault(int mode) { g_fault_mode = mode; }

static int current_mode(void) {
    if (g_fault_mode >= 0) return g_fault_mode;
    const char *env = getenv("SAFESSL_FAIL_CLOCK_MODE");
    if (!env || !*env) return 0;
    int m = atoi(env);
    if (m <= 0) return 0;
    const char *after_env = getenv("SAFESSL_FAIL_CLOCK_AFTER");
    long after = (after_env && *after_env) ? atol(after_env) : 0;
    long idx = __sync_fetch_and_add(&g_mono_calls, 1);
    return (idx >= after) ? m : 0;
}

int clock_gettime(clockid_t clk_id, struct timespec *tp) {
    if (!real_clock_gettime) {
        real_clock_gettime = (int (*)(clockid_t, struct timespec *))dlsym(RTLD_NEXT, "clock_gettime");
    }
    if (clk_id == CLOCK_MONOTONIC) {
        int m = current_mode();
        if (m == 1) { errno = EINVAL; return -1; }
        if (m == 2 && tp) { tp->tv_sec = 1000; tp->tv_nsec = 1000000000L; return 0; }
    }
    return real_clock_gettime(clk_id, tp);
}
EOF
gcc -shared -fPIC -O2 -o "$TMPD/libfailclock.so" "$TMPD/failclock.c" -ldl

cat > "$TMPD/test_clock_faults.c" <<'EOF'
#define _GNU_SOURCE
#include <dlfcn.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#include "openssl/ssl.h"
#include "openssl/err.h"

typedef void (*set_fault_fn)(int);
static set_fault_fn set_clock_fault = NULL;

static int drive_tcp_handshake(SSL *cli, SSL *srv) {
    int c_done = 0, s_done = 0;
    for (int i = 0; i < 64 && !(c_done && s_done); i++) {
        if (!c_done) {
            int r = SSL_connect(cli);
            if (r == 1) c_done = 1;
            else {
                int e = SSL_get_error(cli, r);
                if (e != SSL_ERROR_WANT_READ && e != SSL_ERROR_WANT_WRITE) return 0;
            }
        }
        if (!s_done) {
            int r = SSL_accept(srv);
            if (r == 1) s_done = 1;
            else {
                int e = SSL_get_error(srv, r);
                if (e != SSL_ERROR_WANT_READ && e != SSL_ERROR_WANT_WRITE) return 0;
            }
        }
    }
    return c_done && s_done;
}

static void make_nonblock_pair(int fds[2]) {
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, fds) != 0) exit(2);
    fcntl(fds[0], F_SETFL, fcntl(fds[0], F_GETFL, 0) | O_NONBLOCK);
    fcntl(fds[1], F_SETFL, fcntl(fds[1], F_GETFL, 0) | O_NONBLOCK);
}

static int exact_single_internal_error(unsigned long *e1_out, unsigned long *e2_out) {
    unsigned long e1 = ERR_get_error();
    unsigned long e2 = ERR_get_error();
    *e1_out = e1;
    *e2_out = e2;
    return (e1 != 0 && ERR_GET_REASON(e1) == ERR_R_INTERNAL_ERROR && e2 == 0);
}

int main(int argc, char **argv) {
    if (argc != 4) return 2;
    const char *ca_pem = argv[1], *srv_cert = argv[2], *srv_key = argv[3];
    set_clock_fault = (set_fault_fn)dlsym(RTLD_DEFAULT, "safessl_set_clock_fault");
    if (!set_clock_fault) return 2;

    SSL_CTX *cctx = SSL_CTX_new(TLS_client_method());
    SSL_CTX *sctx = SSL_CTX_new(TLS_server_method());
    SSL_CTX_load_verify_locations(cctx, ca_pem, NULL);
    SSL_CTX_use_certificate_file(sctx, srv_cert, SSL_FILETYPE_PEM);
    SSL_CTX_use_PrivateKey_file(sctx, srv_key, SSL_FILETYPE_PEM);

    int passed = 0, failed = 0;

    // [1] SSL_connect with CLOCK_MONOTONIC rc=-1 -> exact single ERR_R_INTERNAL_ERROR
    {
        int fds[2]; make_nonblock_pair(fds);
        SSL *cli = SSL_new(cctx);
        SSL_set_fd(cli, fds[0]);
        SSL_set_tlsext_host_name(cli, "server.safessl.test");
        ERR_clear_error();
        set_clock_fault(1);
        int rc = SSL_connect(cli);
        unsigned long e1 = 0, e2 = 0;
        int ok = (rc <= 0 && exact_single_internal_error(&e1, &e2));
        set_clock_fault(0);
        if (ok) { printf("PASS [libssl_connect_clock_err_refused] reason=%d e2=%lu\n", ERR_GET_REASON(e1), e2); passed++; }
        else { printf("FAIL [libssl_connect_clock_err_refused] rc=%d reason=%d e1=%lu e2=%lu\n", rc, ERR_GET_REASON(e1), e1, e2); failed++; }
        SSL_free(cli); close(fds[0]); close(fds[1]);
    }

    // [2] SSL_connect with malformed tv_nsec=1000000000 -> exact single ERR_R_INTERNAL_ERROR
    {
        int fds[2]; make_nonblock_pair(fds);
        SSL *cli = SSL_new(cctx);
        SSL_set_fd(cli, fds[0]);
        SSL_set_tlsext_host_name(cli, "server.safessl.test");
        ERR_clear_error();
        set_clock_fault(2);
        int rc = SSL_connect(cli);
        unsigned long e1 = 0, e2 = 0;
        int ok = (rc <= 0 && exact_single_internal_error(&e1, &e2));
        set_clock_fault(0);
        if (ok) { printf("PASS [libssl_connect_clock_bad_nsec_refused] reason=%d e2=%lu\n", ERR_GET_REASON(e1), e2); passed++; }
        else { printf("FAIL [libssl_connect_clock_bad_nsec_refused] rc=%d reason=%d e1=%lu e2=%lu\n", rc, ERR_GET_REASON(e1), e1, e2); failed++; }
        SSL_free(cli); close(fds[0]); close(fds[1]);
    }

    // [3] Post-handshake SSL_read with CLOCK_MONOTONIC failure -> exact single ERR_R_INTERNAL_ERROR
    {
        int fds[2]; make_nonblock_pair(fds);
        SSL *cli = SSL_new(cctx), *srv = SSL_new(sctx);
        SSL_set_fd(cli, fds[0]); SSL_set_fd(srv, fds[1]);
        SSL_set_tlsext_host_name(cli, "server.safessl.test");
        set_clock_fault(0);
        int hs_ok = drive_tcp_handshake(cli, srv);
        int w1 = hs_ok ? SSL_write(cli, "OK", 2) : -1;
        char buf[16] = {0};
        int r1 = (w1 == 2) ? SSL_read(srv, buf, sizeof(buf)) : -1;
        int w2 = (r1 == 2 && memcmp(buf, "OK", 2) == 0) ? SSL_write(cli, "FAIL_ME", 7) : -1;
        ERR_clear_error();
        set_clock_fault(1);
        int r2 = (w2 == 7) ? SSL_read(srv, buf, sizeof(buf)) : 99;
        unsigned long e1 = 0, e2 = 0;
        int ok = (hs_ok && r1 == 2 && r2 <= 0 && exact_single_internal_error(&e1, &e2));
        set_clock_fault(0);
        if (ok) { printf("PASS [libssl_read_clock_err_refused] reason=%d e2=%lu\n", ERR_GET_REASON(e1), e2); passed++; }
        else { printf("FAIL [libssl_read_clock_err_refused] hs=%d r1=%d r2=%d reason=%d e2=%lu\n", hs_ok, r1, r2, ERR_GET_REASON(e1), e2); failed++; }
        SSL_free(cli); SSL_free(srv); close(fds[0]); close(fds[1]);
    }

    // [4] Post-handshake SSL_shutdown (2nd call reading peer close_notify) -> exact single ERR_R_INTERNAL_ERROR
    {
        int fds[2]; make_nonblock_pair(fds);
        SSL *cli = SSL_new(cctx), *srv = SSL_new(sctx);
        SSL_set_fd(cli, fds[0]); SSL_set_fd(srv, fds[1]);
        SSL_set_tlsext_host_name(cli, "server.safessl.test");
        set_clock_fault(0);
        int hs_ok = drive_tcp_handshake(cli, srv);
        int sd_cli = hs_ok ? SSL_shutdown(cli) : -9;
        int sd_srv1 = (sd_cli >= 0) ? SSL_shutdown(srv) : -9;
        ERR_clear_error();
        set_clock_fault(1);
        int sd_srv2 = (sd_srv1 == 0) ? SSL_shutdown(srv) : 99;
        unsigned long e1 = 0, e2 = 0;
        int ok = (hs_ok && sd_srv1 == 0 && sd_srv2 < 0 && exact_single_internal_error(&e1, &e2));
        set_clock_fault(0);
        if (ok) { printf("PASS [libssl_shutdown_clock_err_refused] reason=%d e2=%lu\n", ERR_GET_REASON(e1), e2); passed++; }
        else { printf("FAIL [libssl_shutdown_clock_err_refused] hs=%d sd1=%d sd2=%d reason=%d e2=%lu\n", hs_ok, sd_srv1, sd_srv2, ERR_GET_REASON(e1), e2); failed++; }
        SSL_free(cli); SSL_free(srv); close(fds[0]); close(fds[1]);
    }

    // [5] QUIC SAFESSL_SSL_provide_quic_flight on EXISTING connection (ensureTlsConnection Some conn path):
    //     MUST fail closed with EXACT SINGLE ERR_R_INTERNAL_ERROR (zero duplicate error queue entry!)
    {
        SSL_CTX *qcctx = SSL_CTX_new(TLS_client_method());
        SSL_CTX *qsctx = SSL_CTX_new(TLS_server_method());
        SSL_CTX_load_verify_locations(qcctx, ca_pem, NULL);
        SSL_CTX_use_certificate_file(qsctx, srv_cert, SSL_FILETYPE_PEM);
        SSL_CTX_use_PrivateKey_file(qsctx, srv_key, SSL_FILETYPE_PEM);
        SAFESSL_SSL_CTX_set_quic_mode(qcctx, 1);
        SAFESSL_SSL_CTX_set_quic_mode(qsctx, 1);
        const unsigned char h3[] = { 2, 'h', '3' };
        SSL_CTX_set_alpn_protos(qcctx, h3, sizeof(h3));
        SSL_CTX_set_alpn_protos(qsctx, h3, sizeof(h3));
        SSL *qcli = SSL_new(qcctx), *qsrv = SSL_new(qsctx);
        SSL_set_tlsext_host_name(qcli, "server.safessl.test");
        const unsigned char tp[] = { 0x04, 0x02, 0x40, 0x64 };
        SAFESSL_SSL_set_quic_transport_params(qcli, tp, sizeof(tp));
        SAFESSL_SSL_set_quic_transport_params(qsrv, tp, sizeof(tp));
        unsigned char fbuf[65536], sinit[16384];
        int lvl = -1, slvl = -1;
        size_t flen = 0, slen = 0;
        set_clock_fault(0);
        int ok1 = (SAFESSL_SSL_provide_quic_flight(qcli, SAFESSL_QUIC_LEVEL_INITIAL, NULL, 0) == 1 &&
                   SAFESSL_SSL_pop_quic_flight(qcli, &lvl, fbuf, sizeof(fbuf), &flen) == 1 &&
                   SAFESSL_SSL_provide_quic_flight(qsrv, SAFESSL_QUIC_LEVEL_INITIAL, fbuf, flen) == 1 &&
                   SAFESSL_SSL_pop_quic_flight(qsrv, &slvl, sinit, sizeof(sinit), &slen) == 1);
        ERR_clear_error();
        set_clock_fault(1);
        int qrc = ok1 ? SAFESSL_SSL_provide_quic_flight(qcli, SAFESSL_QUIC_LEVEL_INITIAL, sinit, slen) : 99;
        unsigned long e1 = 0, e2 = 0;
        int ok = (ok1 && qrc == 0 && exact_single_internal_error(&e1, &e2));
        set_clock_fault(0);
        if (ok) { printf("PASS [libssl_quic_provide_flight_clock_err_refused] reason=%d e2=%lu\n", ERR_GET_REASON(e1), e2); passed++; }
        else { printf("FAIL [libssl_quic_provide_flight_clock_err_refused] ok1=%d qrc=%d reason=%d e1=%lu e2=%lu\n", ok1, qrc, ERR_GET_REASON(e1), e1, e2); failed++; }
        SSL_free(qcli); SSL_free(qsrv); SSL_CTX_free(qcctx); SSL_CTX_free(qsctx);
    }

    SSL_CTX_free(cctx); SSL_CTX_free(sctx);
    printf("LIBSSL_CLOCK_FAULTS: %d passed, %d failed\n", passed, failed);
    return (failed == 0 && passed == 5) ? 0 : 1;
}
EOF

gcc -O2 -I"$ROOT_DIR/include" -o "$TMPD/test_clock_faults" "$TMPD/test_clock_faults.c" \
    -L"$ROOT_DIR/build" -Wl,-rpath,"$ROOT_DIR/build" -lssl -lcrypto -ldl

LD_PRELOAD="$TMPD/libfailclock.so" LD_LIBRARY_PATH="$ROOT_DIR/build" \
    "$TMPD/test_clock_faults" "$TMPD/ca.crt" "$TMPD/srv.crt" "$TMPD/srv.key"

if [[ "$LIBSSL_ONLY" -eq 1 ]]; then
    echo "ALL_CLOCK_FAULT_INJECTION_PASSED: 5/5 (libssl-only)"
    exit 0
fi

PORT1=$((44941 + ($$ % 1000)))
PORT2=$((PORT1 + 1))
CLI_PASS=0
CLI_FAIL=0

"$CLI_BIN" s_server -accept "127.0.0.1:$PORT1" -cert "$TMPD/srv.crt" -key "$TMPD/srv.key" -naccept 2 > "$TMPD/srv1.log" 2>&1 &
SRV_PID=$!
sleep 0.5
set +e
printf "Q\n" | LD_PRELOAD="$TMPD/libfailclock.so" SAFESSL_FAIL_CLOCK_MODE=0 \
    "$CLI_BIN" s_client -connect "127.0.0.1:$PORT1" -servername server.safessl.test -CAfile "$TMPD/ca.crt" > "$TMPD/cli_ok.log" 2>&1
RC_OK=$?
set -e
if [[ "$RC_OK" -eq 0 ]]; then
    echo "PASS [cli_s_client_healthy_clock_positive_control]"
    CLI_PASS=$((CLI_PASS + 1))
else
    echo "FAIL [cli_s_client_healthy_clock_positive_control] rc=$RC_OK"
    CLI_FAIL=$((CLI_FAIL + 1))
fi

set +e
printf "Q\n" | LD_PRELOAD="$TMPD/libfailclock.so" SAFESSL_FAIL_CLOCK_MODE=1 SAFESSL_FAIL_CLOCK_AFTER=1 \
    "$CLI_BIN" s_client -connect "127.0.0.1:$PORT1" -servername server.safessl.test -CAfile "$TMPD/ca.crt" > "$TMPD/cli_fail.log" 2>&1
RC_FAIL=$?
set -e
kill "$SRV_PID" 2>/dev/null || true
wait "$SRV_PID" 2>/dev/null || true
SRV_PID=""
if [[ "$RC_FAIL" -ne 0 ]] && grep -Fq "safessl s_client: monotonic clock unavailable" "$TMPD/cli_fail.log"; then
    echo "PASS [cli_s_client_clock_err_refused] rc=$RC_FAIL (exact: monotonic clock unavailable)"
    CLI_PASS=$((CLI_PASS + 1))
else
    echo "FAIL [cli_s_client_clock_err_refused] rc=$RC_FAIL"
    CLI_FAIL=$((CLI_FAIL + 1))
fi

LD_PRELOAD="$TMPD/libfailclock.so" SAFESSL_FAIL_CLOCK_MODE=1 SAFESSL_FAIL_CLOCK_AFTER=2 \
    "$CLI_BIN" s_server -accept "127.0.0.1:$PORT2" -cert "$TMPD/srv.crt" -key "$TMPD/srv.key" -naccept 1 > "$TMPD/srv_fail.log" 2>&1 &
SRV_PID=$!
sleep 0.5
set +e
printf "Q\n" | "$CLI_BIN" s_client -connect "127.0.0.1:$PORT2" -servername server.safessl.test -CAfile "$TMPD/ca.crt" > "$TMPD/cli_vs_bad_srv.log" 2>&1
RC_CLI2=$?
wait "$SRV_PID"
RC_SRV2=$?
SRV_PID=""
set -e
if [[ "$RC_SRV2" -ne 0 && "$RC_CLI2" -ne 0 ]] && grep -Fq "monotonic clock failed" "$TMPD/srv_fail.log"; then
    echo "PASS [cli_s_server_clock_err_refused] srv_rc=$RC_SRV2 cli_rc=$RC_CLI2 (exact: monotonic clock failed)"
    CLI_PASS=$((CLI_PASS + 1))
else
    echo "FAIL [cli_s_server_clock_err_refused] srv_rc=$RC_SRV2 cli_rc=$RC_CLI2"
    CLI_FAIL=$((CLI_FAIL + 1))
fi

echo "CLI_CLOCK_FAULTS: $CLI_PASS passed, $CLI_FAIL failed"
if [[ "$CLI_FAIL" -ne 0 || "$CLI_PASS" -ne 3 ]]; then
    exit 1
fi
echo "ALL_CLOCK_FAULT_INJECTION_PASSED: 8/8"
