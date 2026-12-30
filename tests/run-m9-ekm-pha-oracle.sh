#!/usr/bin/env bash
# SafrSSL#64 (M9 Tranche 1): RFC 8448/7.5 TLS-Exporter KATs, caller-output volatile zeroization,
# EXT_POST_HANDSHAKE_AUTH codec, Zone-A RFC 8446 §4.6.2 PHA state machine, live bidirectional
# OpenSSL 4.1.1 EKM + PHA interop, ASan, steady-state lifecycle d1=0 d2=0, and 3/3 mutants.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OSSL_BIN="${OSSL_BIN:-$(command -v openssl)}"
WORK="$(mktemp -d "$ROOT_DIR/build/.tmp-m9-ekm-pha.XXXXXX")"
BG_PIDS=()
cleanup() {
    for p in "${BG_PIDS[@]}"; do
        kill "$p" 2>/dev/null || true
    done
    rm -rf "$WORK"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

cd "$ROOT_DIR"

PASS=0
check() {
    local ok="$1" desc="$2"
    if [[ "$ok" == "1" ]]; then
        PASS=$((PASS + 1))
        echo "  [PASS] $desc"
    else
        echo "  [FAIL] $desc" >&2
        exit 1
    fi
}

build_libssl() {
    clef compile --no-cache \
        --shared \
        --soname libssl.so.3 \
        --version-script exports/libssl.ver \
        --export-bare exports/libssl.fbare \
        src/CAbi/SafrSSL.LibSsl.fidproj \
        -o build/libssl.so.3 &&
    ln -sf libssl.so.3 build/libssl.so
}

echo "=== 1. Generate ephemeral ML-DSA-65 PKI ==="
cat > "$WORK/ca.cnf" <<'EOF'
[ ca ]
default_ca = CA_default
[ CA_default ]
dir = .
database = index.txt
new_certs_dir = .
serial = serial
default_md = sha384
policy = policy_any
unique_subject = no
[ policy_any ]
commonName = supplied
[ ext_ca ]
basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
[ ext_srv ]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = DNS:srv.safrssl.test
[ ext_cli ]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = clientAuth
EOF

mkdir -p "$WORK/ca"
cp "$WORK/ca.cnf" "$WORK/ca/ca.cnf"
touch "$WORK/ca/index.txt"
echo "1001" > "$WORK/ca/serial"
"$OSSL_BIN" genpkey -algorithm ML-DSA-65 -out "$WORK/ca/ca.key" >/dev/null 2>&1
"$OSSL_BIN" req -new -x509 -key "$WORK/ca/ca.key" -subj "/CN=SafrSSL-64-CA" -days 30 -config "$WORK/ca/ca.cnf" -extensions ext_ca -out "$WORK/ca/ca.pem" >/dev/null 2>&1
"$OSSL_BIN" x509 -in "$WORK/ca/ca.pem" -outform DER -out "$WORK/ca/ca.der"

issue_cert() {
    local name="$1" cn="$2" ext="$3"
    "$OSSL_BIN" genpkey -algorithm ML-DSA-65 -out "$WORK/ca/${name}.key" >/dev/null 2>&1
    "$OSSL_BIN" pkcs8 -topk8 -nocrypt -in "$WORK/ca/${name}.key" -outform DER -out "$WORK/ca/${name}.key.der"
    "$OSSL_BIN" req -new -key "$WORK/ca/${name}.key" -subj "/CN=${cn}" -out "$WORK/ca/${name}.csr" >/dev/null 2>&1
    (cd "$WORK/ca" && "$OSSL_BIN" ca -batch -config ca.cnf -cert ca.pem -keyfile ca.key -in "${name}.csr" -out "${name}.raw.pem" -days 15 -extensions "$ext" >/dev/null 2>&1)
    "$OSSL_BIN" x509 -in "$WORK/ca/${name}.raw.pem" -out "$WORK/ca/${name}.pem"
    "$OSSL_BIN" x509 -in "$WORK/ca/${name}.pem" -outform DER -out "$WORK/ca/${name}.der"
}

issue_cert "srv" "srv.safrssl.test" "ext_srv"
issue_cert "cli" "cli.safrssl.test" "ext_cli"

CA_HEX="$(od -An -tx1 -v "$WORK/ca/ca.der" | tr -d ' \n')"
SRV_HEX="$(od -An -tx1 -v "$WORK/ca/srv.der" | tr -d ' \n')"
SRV_KEY_HEX="$(od -An -tx1 -v "$WORK/ca/srv.key.der" | tr -d ' \n')"
CLI_HEX="$(od -An -tx1 -v "$WORK/ca/cli.der" | tr -d ' \n')"
CLI_KEY_HEX="$(od -An -tx1 -v "$WORK/ca/cli.key.der" | tr -d ' \n')"
NOW_UTC="$(date -u '+%Y-%m-%dT%H:%M:%SZ')"

echo "=== 2. Build & run SafrSSL.M9EkmPhaTests ==="
mkdir -p tests/build build
clef compile tests/M9EkmPhaTests.fidproj -o tests/build/SafrSSL.M9EkmPhaTests
tests/build/SafrSSL.M9EkmPhaTests "$CA_HEX" "$SRV_HEX" "$SRV_KEY_HEX" "$CLI_HEX" "$CLI_KEY_HEX" "$NOW_UTC" | tee "$WORK/unit.log"
check "$(grep -q '0 failed' "$WORK/unit.log" && echo 1 || echo 0)" "M9EkmPhaTests RFC 8448/7.5 + PHA codec + state machine passed"

echo "=== 3. Build libssl.so.3 (if needed), C11 oracle, ASan oracle & stock OpenSSL 4.1.1 PHA server ==="
if [[ "${SAFRSSL_M9_SKIP_LIBSSL_REBUILD:-0}" != "1" ]]; then
    build_libssl
fi
cc -std=c11 -Wall -Wextra -Werror -O2 -Iinclude \
    tests/m9_ekm_pha_oracle.c \
    -Lbuild -Wl,-rpath,"$ROOT_DIR/build" -lssl -lcrypto \
    -o "$WORK/ekm_pha_oracle"
cc -std=c11 -Wall -Wextra -Werror -O1 -g -fsanitize=address -Iinclude \
    tests/m9_ekm_pha_oracle.c \
    -Lbuild -Wl,-rpath,"$ROOT_DIR/build" -lssl -lcrypto \
    -o "$WORK/ekm_pha_oracle_asan"

cat > "$WORK/ossl_pha_server.c" <<'EOF'
#define _POSIX_C_SOURCE 200809L
#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/err.h>

int main(int argc, char **argv) {
    if (argc == 6 && strcmp(argv[1], "ekm") == 0) {
        int port = atoi(argv[2]);
        const char *suite = argv[5];
        SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
        if (!ctx) return 1;
        if (SSL_CTX_use_certificate_chain_file(ctx, argv[3]) != 1 ||
            SSL_CTX_use_PrivateKey_file(ctx, argv[4], SSL_FILETYPE_PEM) != 1 ||
            SSL_CTX_set_ciphersuites(ctx, suite) != 1) {
            return 1;
        }
        int lfd = socket(AF_INET, SOCK_STREAM, 0);
        int one = 1;
        setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
        struct sockaddr_in a;
        memset(&a, 0, sizeof(a));
        a.sin_family = AF_INET;
        a.sin_port = htons((uint16_t)port);
        a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        if (bind(lfd, (struct sockaddr *)&a, sizeof(a)) != 0 || listen(lfd, 4) != 0) return 1;
        printf("READY\n");
        fflush(stdout);
        int fd = accept(lfd, NULL, NULL);
        close(lfd);
        if (fd < 0) return 1;
        SSL *ssl = SSL_new(ctx);
        SSL_set_fd(ssl, fd);
        if (SSL_accept(ssl) != 1) return 1;
        unsigned char ekm[32];
        if (SSL_export_keying_material(ssl, ekm, sizeof(ekm), "EXPORTER-safrssl-kat", 20, NULL, 0, 0) != 1) return 1;
        printf("SRV_EKM_HEX=");
        for (size_t i = 0; i < 32; i++) printf("%02x", ekm[i]);
        printf("\n");
        fflush(stdout);
        unsigned char buf[64];
        int nr = SSL_read(ssl, buf, sizeof(buf));
        if (nr > 0) (void)SSL_write(ssl, buf, (size_t)nr);
        SSL_shutdown(ssl);
        SSL_free(ssl);
        close(fd);
        SSL_CTX_free(ctx);
        return 0;
    }
    if (argc != 6) return 2;
    int port = atoi(argv[1]);
    int expect_pha = atoi(argv[5]);
    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    if (!ctx) return 1;
    if (SSL_CTX_use_certificate_chain_file(ctx, argv[2]) != 1 ||
        SSL_CTX_use_PrivateKey_file(ctx, argv[3], SSL_FILETYPE_PEM) != 1 ||
        SSL_CTX_load_verify_locations(ctx, argv[4], NULL) != 1) {
        return 1;
    }
    SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);
    int lfd = socket(AF_INET, SOCK_STREAM, 0);
    int one = 1;
    setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_port = htons((uint16_t)port);
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(lfd, (struct sockaddr *)&a, sizeof(a)) != 0 || listen(lfd, 4) != 0) return 1;
    printf("READY\n");
    fflush(stdout);
    int fd = accept(lfd, NULL, NULL);
    close(lfd);
    if (fd < 0) return 1;
    SSL *ssl = SSL_new(ctx);
    SSL_set_fd(ssl, fd);
    if (SSL_accept(ssl) != 1) return 1;

    unsigned char ekm[32];
    const unsigned char ekm_ctx[5] = { 'c', 't', 'x', '4', '2' };
    if (SSL_export_keying_material(ssl, ekm, sizeof(ekm), "EXPORTER-safrssl-ctx", 20, ekm_ctx, sizeof(ekm_ctx), 1) != 1) return 1;
    printf("SRV_EKM_CTX=");
    for (size_t i = 0; i < 32; i++) printf("%02x", ekm[i]);
    printf("\n");

    unsigned char buf[64];
    if (SSL_read(ssl, buf, sizeof(buf)) <= 0) return 1;

    SSL_set_verify(ssl, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);
    int prc = SSL_verify_client_post_handshake(ssl);
    printf("OSSL_PHA_START=%d\n", prc);
    fflush(stdout);
    (void)SSL_write(ssl, "ACK1\n", 5);
    if (expect_pha) {
        if (prc != 1) return 1;
        if (SSL_read(ssl, buf, sizeof(buf)) <= 0) return 1;
        X509 *peer = SSL_get1_peer_certificate(ssl);
        long vr = SSL_get_verify_result(ssl);
        int has_peer = peer ? 1 : 0;
        if (peer) X509_free(peer);
        printf("OSSL_PHA_VERIFIED vr=%ld has_peer=%d\n", vr, has_peer);
        if (vr != 0 || !has_peer) return 1;
        (void)SSL_write(ssl, "PHA_OK\n", 7);
    } else {
        if (prc != 0) return 1;
        if (SSL_read(ssl, buf, sizeof(buf)) <= 0) return 1;
        (void)SSL_write(ssl, "NOPHA_OK\n", 9);
    }
    SSL_shutdown(ssl);
    SSL_free(ssl);
    close(fd);
    SSL_CTX_free(ctx);
    return 0;
}
EOF
cc -std=c11 -Wall -Wextra -Werror -O2 -I/usr/include \
    "$WORK/ossl_pha_server.c" -L/usr/lib -lssl -lcrypto \
    -o "$WORK/ossl_pha_server"

LC_OUT="$("$WORK/ekm_pha_oracle" lifecycle 50)"
echo "$LC_OUT"
check "$(echo "$LC_OUT" | grep -q 'PHA_CTX_LIFECYCLE.*d1=0 d2=0' && echo 1 || echo 0)" "PHA_CTX_LIFECYCLE d1=0 d2=0"

echo "=== 4. Live OpenSSL 4.1.1 -keymatexport interop & caller-output zeroization ==="
run_ekm_suite() {
    local label="$1" port="$2" suite="$3"
    local slog="$WORK/ekm_srv_${label}.log"
    local clog="$WORK/ekm_cli_${label}.log"
    "$WORK/ossl_pha_server" ekm "$port" "$WORK/ca/srv.pem" "$WORK/ca/srv.key" "$suite" > "$slog" 2>&1 &
    local spid=$!
    BG_PIDS+=("$spid")
    for _ in $(seq 1 50); do grep -q '^READY$' "$slog" 2>/dev/null && break; sleep 0.05; done
    if ! "$WORK/ekm_pha_oracle" ekm_zeroize "$port" "$WORK/ca/ca.pem" "$suite" "EXPORTER-safrssl-kat" > "$clog" 2>&1; then
        echo "=== ekm_cli_${label}.log ===" >&2; cat "$clog" >&2 || true
        echo "=== ekm_srv_${label}.log ===" >&2; cat "$slog" >&2 || true
        wait "$spid" || true
        exit 1
    fi
    wait "$spid" || true
    local cli_hex srv_hex
    cli_hex="$(grep '^EKM_HEX=' "$clog" | cut -d= -f2 || true)"
    srv_hex="$(grep '^SRV_EKM_HEX=' "$slog" | cut -d= -f2 || true)"
    if [[ -z "$srv_hex" ]]; then
        echo "=== ekm_srv_${label}.log ===" >&2; cat "$slog" >&2 || true
    fi
    echo "EKM[$label] cli=$cli_hex srv=$srv_hex"
    check "$([[ -n "$cli_hex" && "$cli_hex" == "$srv_hex" ]] && grep -q 'PASS \[ekm_zeroize_on_error\]' "$clog" && echo 1 || echo 0)" "Live OpenSSL EKM byte-exact + caller zeroize ($label)"
}
run_ekm_suite "aes256gcm_sha384" 45101 "TLS_AES_256_GCM_SHA384"
run_ekm_suite "chacha20_sha256" 45102 "TLS_CHACHA20_POLY1305_SHA256"

echo "=== 5. Live bidirectional OpenSSL 4.1.1 Post-Handshake Auth (RFC 8446 §4.6.2) ==="
# 5a. OpenSSL s_client -enable_pha -> SafrSSL server
"$WORK/ekm_pha_oracle" pha_server 45110 "$WORK/ca/srv.pem" "$WORK/ca/srv.key" "$WORK/ca/ca.pem" 1 > "$WORK/pha_srv1.log" 2>&1 &
SP1=$!; BG_PIDS+=("$SP1")
for _ in $(seq 1 50); do grep -q '^READY$' "$WORK/pha_srv1.log" 2>/dev/null && break; sleep 0.05; done
(printf 'PING1\n'; sleep 0.25; printf 'PING2\n'; sleep 0.25) | timeout 10 "$OSSL_BIN" s_client -connect 127.0.0.1:45110 \
    -servername srv.safrssl.test -CAfile "$WORK/ca/ca.pem" -groups X25519MLKEM768 -tls1_3 \
    -enable_pha -cert "$WORK/ca/cli.pem" -key "$WORK/ca/cli.key" > "$WORK/pha_sc1.out" 2>&1 || true
wait "$SP1" || { echo "=== pha_srv1.log ===" >&2; cat "$WORK/pha_srv1.log" >&2 || true; echo "=== pha_sc1.out ===" >&2; cat "$WORK/pha_sc1.out" >&2 || true; exit 1; }
cat "$WORK/pha_srv1.log"
check "$(grep -q 'PHA_START rc=1' "$WORK/pha_srv1.log" && grep -q 'PHA_DONE .* state=4 vr=0 has_peer=1' "$WORK/pha_srv1.log" && grep -q 'PHA_OK' "$WORK/pha_sc1.out" && echo 1 || echo 0)" "OpenSSL s_client -enable_pha -> SafrSSL server PHA verified (state=4 vr=0)"

# 5b. OpenSSL s_client (NO -enable_pha) -> SafrSSL server must refuse cleanly and continue app data
"$WORK/ekm_pha_oracle" pha_server 45111 "$WORK/ca/srv.pem" "$WORK/ca/srv.key" "$WORK/ca/ca.pem" 0 > "$WORK/pha_srv0.log" 2>&1 &
SP0=$!; BG_PIDS+=("$SP0")
for _ in $(seq 1 50); do grep -q '^READY$' "$WORK/pha_srv0.log" 2>/dev/null && break; sleep 0.05; done
(printf 'PING1\n'; sleep 0.25; printf 'PING2\n'; sleep 0.25) | timeout 10 "$OSSL_BIN" s_client -connect 127.0.0.1:45111 \
    -servername srv.safrssl.test -CAfile "$WORK/ca/ca.pem" -groups X25519MLKEM768 -tls1_3 > "$WORK/pha_sc0.out" 2>&1 || true
wait "$SP0" || { echo "=== pha_srv0.log ===" >&2; cat "$WORK/pha_srv0.log" >&2 || true; echo "=== pha_sc0.out ===" >&2; cat "$WORK/pha_sc0.out" >&2 || true; exit 1; }
cat "$WORK/pha_srv0.log"
check "$(grep -q 'PHA_START rc=0' "$WORK/pha_srv0.log" && grep -q 'NOPHA_OK' "$WORK/pha_sc0.out" && echo 1 || echo 0)" "OpenSSL s_client (no -enable_pha) -> SafrSSL server refuses PHA cleanly"

# 5c. SafrSSL client (enable_pha=1) -> stock OpenSSL 4.1.1 PHA server + use_context=1 EKM
"$WORK/ossl_pha_server" 45112 "$WORK/ca/srv.pem" "$WORK/ca/srv.key" "$WORK/ca/ca.pem" 1 > "$WORK/ossl_ps1.log" 2>&1 &
OP1=$!; BG_PIDS+=("$OP1")
for _ in $(seq 1 50); do grep -q '^READY$' "$WORK/ossl_ps1.log" 2>/dev/null && break; sleep 0.05; done
"$WORK/ekm_pha_oracle" pha_client 45112 "$WORK/ca/ca.pem" "$WORK/ca/cli.pem" "$WORK/ca/cli.key" 1 > "$WORK/pcli1.log" 2>&1 || { echo "=== pcli1.log ===" >&2; cat "$WORK/pcli1.log" >&2 || true; echo "=== ossl_ps1.log ===" >&2; cat "$WORK/ossl_ps1.log" >&2 || true; exit 1; }
wait "$OP1" || { echo "=== ossl_ps1.log ===" >&2; cat "$WORK/ossl_ps1.log" >&2 || true; exit 1; }
cat "$WORK/ossl_ps1.log" "$WORK/pcli1.log"
CE1="$(grep '^CLI_EKM_CTX=' "$WORK/pcli1.log" | cut -d= -f2)"
SE1="$(grep '^SRV_EKM_CTX=' "$WORK/ossl_ps1.log" | cut -d= -f2)"
check "$([[ -n "$CE1" && "$CE1" == "$SE1" ]] && grep -q 'OSSL_PHA_VERIFIED vr=0 has_peer=1' "$WORK/ossl_ps1.log" && grep -q 'CLI_REPLY=PHA_OK' "$WORK/pcli1.log" && echo 1 || echo 0)" "SafrSSL client -> stock OpenSSL 4.1.1 PHA server verified + use_context=1 EKM byte-exact"

# 5d. ASan SafrSSL client (enable_pha=1) -> stock OpenSSL 4.1.1 PHA server
"$WORK/ossl_pha_server" 45113 "$WORK/ca/srv.pem" "$WORK/ca/srv.key" "$WORK/ca/ca.pem" 1 > "$WORK/ossl_ps2.log" 2>&1 &
OP2=$!; BG_PIDS+=("$OP2")
for _ in $(seq 1 50); do grep -q '^READY$' "$WORK/ossl_ps2.log" 2>/dev/null && break; sleep 0.05; done
ASAN_OPTIONS=detect_leaks=0:halt_on_error=1 "$WORK/ekm_pha_oracle_asan" pha_client 45113 "$WORK/ca/ca.pem" "$WORK/ca/cli.pem" "$WORK/ca/cli.key" 1 > "$WORK/pcli2.log" 2>&1
wait "$OP2"
check "$(grep -q 'OSSL_PHA_VERIFIED vr=0 has_peer=1' "$WORK/ossl_ps2.log" && grep -q 'CLI_REPLY=PHA_OK' "$WORK/pcli2.log" && echo 1 || echo 0)" "ASan SafrSSL client -> stock OpenSSL 4.1.1 PHA server clean"

# 5e. SafrSSL client (enable_pha=0) -> stock OpenSSL 4.1.1 PHA server refuses PHA cleanly
"$WORK/ossl_pha_server" 45114 "$WORK/ca/srv.pem" "$WORK/ca/srv.key" "$WORK/ca/ca.pem" 0 > "$WORK/ossl_ps3.log" 2>&1 &
OP3=$!; BG_PIDS+=("$OP3")
for _ in $(seq 1 50); do grep -q '^READY$' "$WORK/ossl_ps3.log" 2>/dev/null && break; sleep 0.05; done
"$WORK/ekm_pha_oracle" pha_client 45114 "$WORK/ca/ca.pem" "$WORK/ca/cli.pem" "$WORK/ca/cli.key" 0 > "$WORK/pcli3.log" 2>&1
wait "$OP3"
check "$(grep -q 'OSSL_PHA_START=0' "$WORK/ossl_ps3.log" && grep -q 'CLI_REPLY=NOPHA_OK' "$WORK/pcli3.log" && echo 1 || echo 0)" "SafrSSL client (PHA disabled) -> stock OpenSSL 4.1.1 refuses PHA cleanly"

echo "=== 6. Controlled fault-injection mutants (3/3, BUILD_RC=0 + independent srv/cli/assert checks) ==="
run_mutant() {
    local mname="$1" file="$2" perl_expr="$3" mode="$4" expect_fail_pat="$5"
    local orig_sha
    orig_sha="$(sha256sum "$file" | awk '{print $1}')"
    cp "$file" "$WORK/bak_mut"
    set +e
    perl -0777 -i -pe "$perl_expr" "$file"
    if [[ "$(sha256sum "$file" | awk '{print $1}')" == "$orig_sha" ]]; then
        echo "  [FAIL] mutant $mname did not modify $file" >&2
        cp "$WORK/bak_mut" "$file"
        exit 1
    fi
    local brc=0 srv_rc=0 cli_rc=0 assert_rc=0 mlog="$WORK/mut_${mname}.log"
    if [[ "$mode" == "unit" ]]; then
        clef compile tests/M9EkmPhaTests.fidproj -o "$WORK/mut_unit" > "$mlog" 2>&1
        brc=$?
        if [[ "$brc" -eq 0 ]]; then
            "$WORK/mut_unit" "$CA_HEX" "$SRV_HEX" "$SRV_KEY_HEX" "$CLI_HEX" "$CLI_KEY_HEX" "$NOW_UTC" >> "$mlog" 2>&1
            cli_rc=$?
            assert_rc=$cli_rc
        fi
    else
        build_libssl > "$mlog" 2>&1
        brc=$?
        if [[ "$brc" -eq 0 ]]; then
            "$OSSL_BIN" s_server -accept "127.0.0.1:45190" -cert "$WORK/ca/srv.pem" -key "$WORK/ca/srv.key" \
                -tls1_3 -groups X25519MLKEM768 -ciphersuites TLS_AES_256_GCM_SHA384 \
                -keymatexport "EXPORTER-safrssl-kat" -keymatexportlen 32 -naccept 1 -rev < /dev/null >/dev/null 2>&1 &
            local spid=$!
            sleep 0.3
            timeout 10 "$WORK/ekm_pha_oracle" ekm_zeroize 45190 "$WORK/ca/ca.pem" TLS_AES_256_GCM_SHA384 "EXPORTER-safrssl-kat" >> "$mlog" 2>&1
            cli_rc=$?
            if [[ "$cli_rc" -eq 124 ]]; then kill "$spid" 2>/dev/null || true; fi
            wait "$spid"
            srv_rc=$?
            grep -qF 'PASS [ekm_zeroize_on_error]' "$mlog"
            assert_rc=$?
        fi
    fi
    cp "$WORK/bak_mut" "$file"
    set -e
    if [[ "$brc" -ne 0 ]]; then
        echo "  [FAIL] mutant $mname failed to compile (BUILD_RC=$brc):" >&2
        tail -n 20 "$mlog" >&2 || true
        exit 1
    fi
    if [[ "$cli_rc" -ne 1 || "$assert_rc" -ne 1 ]]; then
        echo "  [FAIL] mutant $mname expected cli_rc=1 assert_rc=1, got srv_rc=$srv_rc cli_rc=$cli_rc assert_rc=$assert_rc" >&2
        tail -n 20 "$mlog" >&2 || true
        exit 1
    fi
    if ! grep -qF "$expect_fail_pat" "$mlog"; then
        echo "  [FAIL] mutant $mname failed without expected pattern '$expect_fail_pat':" >&2
        tail -n 20 "$mlog" >&2 || true
        exit 1
    fi
    echo "  [PASS] mutant $mname killed (build_rc=0 srv_rc=$srv_rc cli_rc=$cli_rc assert_rc=$assert_rc match='$expect_fail_pat')"
}

if [[ "${SAFRSSL_M9_SKIP_MUTANTS:-0}" != "1" ]]; then
    run_mutant "M_EKM_SKIP_CALLER_ZEROIZE" "src/CAbi/SslBoundaryMem.clef" 's/c_explicit_bzero_addr outAddr olen/()/' "ekm_live" "FAIL [ekm_zeroize_on_error]"
    run_mutant "M_PHA_ALLOW_UNSOLICITED_CR" "src/Tls13/Handshake.clef" 's/if not conn\.OfferPostHandshakeAuth \|\| conn\.IsQuic \|\|/if conn.IsQuic ||/' "unit" "FAIL [pha.unsolicited_cr_rejected]"
    run_mutant "M_PHA_SKIP_CTX_MATCH" "src/Tls13/Handshake.clef" 's/if not \(ctEqualArrAndRo conn\.PhaCtx\.Data conn\.PhaCtx\.Len msgRo pcm\.ContextOffset pcm\.ContextLength\) then/if false then/' "unit" "FAIL [pha.wrong_context_rejected]"
    build_libssl >/dev/null 2>&1
fi

echo "=== SafrSSL#64 M9 EKM/PHA Oracle Summary: $PASS passed, 0 failed ==="
