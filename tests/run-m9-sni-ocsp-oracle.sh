#!/usr/bin/env bash
# SafrSSL#63 (M9): End-to-end zero-downtime SNI hot-reload, multi-tenant context isolation,
# live CRL reload, wildcard matching, strict unknown-SNI refusal, bidirectional OpenSSL 4.1.1
# OCSP stapling, bounded RevocationCache verification, lifecycle d1=0 d2=0, and 3/3 mutants.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OSSL_BIN="${OSSL_BIN:-$(command -v openssl)}"
WORK="$(mktemp -d "$ROOT_DIR/build/.tmp-m9-sni-ocsp.XXXXXX")"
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

echo "=== 1. Generate ephemeral ML-DSA-65 multi-tenant PKI, CRLs & OCSP staples ==="
cat > "$WORK/ca.cnf" <<'EOF'
[ ca ]
default_ca = CA_default
[ CA_default ]
dir = .
database = index.txt
new_certs_dir = .
serial = serial
crlnumber = crlnumber
default_md = sha384
default_crl_days = 7
policy = policy_any
unique_subject = no
[ policy_any ]
commonName = supplied
[ ext_ca ]
basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
[ ext_srv_a ]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = DNS:a.safrssl.test
[ ext_srv_b ]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = DNS:b.safrssl.test
[ ext_srv_w ]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = DNS:*.wild.safrssl.test
[ ext_srv_def ]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = DNS:default.safrssl.test
[ ext_cli ]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = clientAuth
[ ext_ocsp ]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = OCSPSigning
EOF

setup_ca() {
    local d="$WORK/$1" cn="$2"
    mkdir -p "$d"
    cp "$WORK/ca.cnf" "$d/ca.cnf"
    touch "$d/index.txt"
    echo "1001" > "$d/serial"
    echo "01" > "$d/crlnumber"
    "$OSSL_BIN" genpkey -algorithm ML-DSA-65 -out "$d/ca.key" >/dev/null 2>&1
    "$OSSL_BIN" req -new -x509 -key "$d/ca.key" -subj "/CN=${cn}" -days 30 -config "$d/ca.cnf" -extensions ext_ca -out "$d/ca.pem" >/dev/null 2>&1
    "$OSSL_BIN" x509 -in "$d/ca.pem" -outform DER -out "$d/ca.der"
}

issue_cert() {
    local d="$WORK/$1" name="$2" cn="$3" ext="$4"
    "$OSSL_BIN" genpkey -algorithm ML-DSA-65 -out "$d/${name}.key" >/dev/null 2>&1
    "$OSSL_BIN" req -new -key "$d/${name}.key" -subj "/CN=${cn}" -out "$d/${name}.csr" >/dev/null 2>&1
    (cd "$d" && "$OSSL_BIN" ca -batch -config ca.cnf -cert ca.pem -keyfile ca.key -in "${name}.csr" -out "${name}.raw.pem" -days 15 -extensions "$ext" >/dev/null 2>&1)
    "$OSSL_BIN" x509 -in "$d/${name}.raw.pem" -out "$d/${name}.pem"
    "$OSSL_BIN" x509 -in "$d/${name}.pem" -outform DER -out "$d/${name}.der"
}

setup_ca "ca_srv" "SafrSSL-Srv-CA"
setup_ca "ca_a" "SafrSSL-TenantA-CA"
setup_ca "ca_b" "SafrSSL-TenantB-CA"
setup_ca "ca_rogue" "SafrSSL-Rogue-CA"

issue_cert "ca_srv" "def" "default.safrssl.test" "ext_srv_def"
issue_cert "ca_srv" "a1" "a.safrssl.test" "ext_srv_a"
issue_cert "ca_srv" "a2" "a.safrssl.test" "ext_srv_a"
issue_cert "ca_srv" "b1" "b.safrssl.test" "ext_srv_b"
issue_cert "ca_srv" "w1" "*.wild.safrssl.test" "ext_srv_w"
issue_cert "ca_srv" "ocsp_resp" "SafrSSL-OCSP-Responder" "ext_ocsp"
issue_cert "ca_rogue" "rogue_resp" "SafrSSL-Rogue-OCSP" "ext_ocsp"

issue_cert "ca_a" "cli_a1" "client-a1.safrssl.test" "ext_cli"
issue_cert "ca_a" "cli_a2_rev" "client-a2.safrssl.test" "ext_cli"
issue_cert "ca_b" "cli_b1" "client-b1.safrssl.test" "ext_cli"

# Revoke cli_a2_rev on ca_a and generate DER CRL
(cd "$WORK/ca_a" && "$OSSL_BIN" ca -config ca.cnf -cert ca.pem -keyfile ca.key -revoke cli_a2_rev.pem >/dev/null 2>&1)
(cd "$WORK/ca_a" && "$OSSL_BIN" ca -config ca.cnf -cert ca.pem -keyfile ca.key -gencrl -out crl.pem >/dev/null 2>&1)
"$OSSL_BIN" crl -in "$WORK/ca_a/crl.pem" -outform DER -out "$WORK/ca_a/crl.der"

# Revoke a2 on ca_srv and generate OCSP staples (good a1, revoked a2, rogue-signed a1, no-EKU responder, expired)
(cd "$WORK/ca_srv" && "$OSSL_BIN" ca -config ca.cnf -cert ca.pem -keyfile ca.key -revoke a2.pem >/dev/null 2>&1)
"$OSSL_BIN" ocsp -sha384 -issuer "$WORK/ca_srv/ca.pem" -cert "$WORK/ca_srv/a1.pem" -no_nonce -reqout "$WORK/req_a1.der"
"$OSSL_BIN" ocsp -sha384 -issuer "$WORK/ca_srv/ca.pem" -cert "$WORK/ca_srv/a2.pem" -no_nonce -reqout "$WORK/req_a2.der"
"$OSSL_BIN" ocsp -index "$WORK/ca_srv/index.txt" -rsigner "$WORK/ca_srv/ocsp_resp.pem" -rkey "$WORK/ca_srv/ocsp_resp.key" -CA "$WORK/ca_srv/ca.pem" -reqin "$WORK/req_a1.der" -respout "$WORK/ocsp_a1_good.der" -ndays 1 >/dev/null 2>&1
"$OSSL_BIN" ocsp -index "$WORK/ca_srv/index.txt" -rsigner "$WORK/ca_srv/ocsp_resp.pem" -rkey "$WORK/ca_srv/ocsp_resp.key" -CA "$WORK/ca_srv/ca.pem" -reqin "$WORK/req_a2.der" -respout "$WORK/ocsp_a2_rev.der" -ndays 1 >/dev/null 2>&1
"$OSSL_BIN" ocsp -index "$WORK/ca_srv/index.txt" -rsigner "$WORK/ca_rogue/rogue_resp.pem" -rkey "$WORK/ca_rogue/rogue_resp.key" -CA "$WORK/ca_srv/ca.pem" -reqin "$WORK/req_a1.der" -respout "$WORK/ocsp_a1_rogue.der" -ndays 1 >/dev/null 2>&1
"$OSSL_BIN" ocsp -index "$WORK/ca_srv/index.txt" -rsigner "$WORK/ca_srv/def.pem" -rkey "$WORK/ca_srv/def.key" -CA "$WORK/ca_srv/ca.pem" -reqin "$WORK/req_a1.der" -respout "$WORK/ocsp_a1_no_eku.der" -ndays 1 >/dev/null 2>&1

cat > "$WORK/past_time.c" <<'EOF'
#define _GNU_SOURCE
#include <dlfcn.h>
#include <time.h>
#define SHIFT_SEC 172800L
time_t time(time_t *tloc) {
    typedef time_t (*fn_t)(time_t *);
    static fn_t real_time = NULL;
    if (!real_time) real_time = (fn_t)dlsym(RTLD_NEXT, "time");
    time_t r = real_time(tloc);
    if (r != (time_t)-1) { r -= SHIFT_SEC; if (tloc) *tloc = r; }
    return r;
}
int clock_gettime(clockid_t clk_id, struct timespec *tp) {
    typedef int (*fn_t)(clockid_t, struct timespec *);
    static fn_t real_cg = NULL;
    if (!real_cg) real_cg = (fn_t)dlsym(RTLD_NEXT, "clock_gettime");
    int rc = real_cg(clk_id, tp);
    if (rc == 0 && tp && (clk_id == CLOCK_REALTIME || clk_id == CLOCK_REALTIME_COARSE)) {
        tp->tv_sec -= SHIFT_SEC;
    }
    return rc;
}
EOF
cc -shared -fPIC -O2 "$WORK/past_time.c" -ldl -o "$WORK/libpast_time.so"
LD_PRELOAD="$WORK/libpast_time.so" "$OSSL_BIN" ocsp -index "$WORK/ca_srv/index.txt" \
    -rsigner "$WORK/ca_srv/ocsp_resp.pem" -rkey "$WORK/ca_srv/ocsp_resp.key" \
    -CA "$WORK/ca_srv/ca.pem" -reqin "$WORK/req_a1.der" \
    -respout "$WORK/ocsp_a1_expired.der" -ndays 1 >/dev/null 2>&1
EXP_LINE="$("$OSSL_BIN" ocsp -respin "$WORK/ocsp_a1_expired.der" -text -noverify 2>/dev/null | grep -m1 'Next Update:' | sed 's/.*Next Update: //')"
EXP_EPOCH="$(date -u -d "$EXP_LINE" +%s)"
NOW_EPOCH="$(date -u +%s)"
if [[ "$EXP_EPOCH" -ge "$NOW_EPOCH" ]]; then
    echo "  [FAIL] ocsp_a1_expired.der Next Update ($EXP_LINE) is not in the past!" >&2
    exit 1
fi

CA_HEX="$(od -An -tx1 -v "$WORK/ca_srv/ca.der" | tr -d ' \n')"
A1_HEX="$(od -An -tx1 -v "$WORK/ca_srv/a1.der" | tr -d ' \n')"
A2_HEX="$(od -An -tx1 -v "$WORK/ca_srv/a2.der" | tr -d ' \n')"
GOOD_HEX="$(od -An -tx1 -v "$WORK/ocsp_a1_good.der" | tr -d ' \n')"
REV_HEX="$(od -An -tx1 -v "$WORK/ocsp_a2_rev.der" | tr -d ' \n')"
BEFORE_UTC="$(date -u -d '-2 days' '+%Y-%m-%dT%H:%M:%SZ')"
NOW_UTC="$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
AFTER_UTC="$(date -u -d '+3 days' '+%Y-%m-%dT%H:%M:%SZ')"

echo "=== 2. Build & run SafrSSL.M9SniOcspTests ==="
mkdir -p tests/build build
clef compile tests/M9SniOcspTests.fidproj -o tests/build/SafrSSL.M9SniOcspTests
tests/build/SafrSSL.M9SniOcspTests "$CA_HEX" "$A1_HEX" "$A2_HEX" "$GOOD_HEX" "$REV_HEX" "$BEFORE_UTC" "$NOW_UTC" "$AFTER_UTC" | tee "$WORK/unit.log"
check "$(grep -q '0 failed' "$WORK/unit.log" && echo 1 || echo 0)" "M9SniOcspTests unit + RevocationCache suite passed"

echo "=== 3. Build libssl.so.3 (if needed) and C11 oracle ==="
if [[ "${SAFRSSL_M9_SKIP_LIBSSL_REBUILD:-0}" != "1" ]]; then
    build_libssl
fi
cc -std=c11 -Wall -Wextra -Werror -O2 -pthread -Iinclude \
    tests/m9_sni_ocsp_oracle.c \
    -Lbuild -Wl,-rpath,"$ROOT_DIR/build" -lssl -lcrypto \
    -o "$WORK/sni_ocsp_oracle"

cc -std=c11 -Wall -Wextra -Werror -O1 -g -fsanitize=address -pthread -Iinclude \
    tests/m9_sni_ocsp_oracle.c \
    -Lbuild -Wl,-rpath,"$ROOT_DIR/build" -lssl -lcrypto \
    -o "$WORK/sni_ocsp_oracle_asan"

"$WORK/sni_ocsp_oracle" ctrl "$WORK/ca_srv/def.pem" "$WORK/ca_srv/def.key"
check 1 "C-ABI B2 cycles (2/3-node), diamond DAG reclaim, and B4 mandatory OCSP invariant"

ASAN_OPTIONS=detect_leaks=0:halt_on_error=1 "$WORK/sni_ocsp_oracle_asan" ctrl "$WORK/ca_srv/def.pem" "$WORK/ca_srv/def.key"
check 1 "ASan B2 cycle/DAG + B4 ctrl checks clean"

LC_OUT="$("$WORK/sni_ocsp_oracle" lifecycle 50)"
echo "$LC_OUT"
check "$(echo "$LC_OUT" | grep -q 'SNI_OCSP_CTX_LIFECYCLE.*d1=0 d2=0' && echo "$LC_OUT" | grep -q 'SNI_OCSP_CTRL_LIFECYCLE.*ok=1' && echo 1 || echo 0)" "SNI_OCSP_CTX_LIFECYCLE d1=0 d2=0 and pooled ctrl ok=1"

CONC_OUT="$("$WORK/sni_ocsp_oracle" sni_concurrent 45015 \
    "$WORK/ca_srv/def.pem" "$WORK/ca_srv/def.key" \
    "$WORK/ca_srv/a1.pem" "$WORK/ca_srv/a1.key" \
    "$WORK/ca_srv/a2.pem" "$WORK/ca_srv/a2.key" \
    "$WORK/ca_srv/ca.pem")"
echo "$CONC_OUT"
check "$(echo "$CONC_OUT" | grep -qF 'SNI_CONCURRENT accepted=8 srv_ok=8 cli_ok=8 reload_ok=1' && echo 1 || echo 0)" "Concurrent SNI selection + hot-reload (8/8 handshakes, 4 reloads)"

CONC_ASAN_OUT="$(ASAN_OPTIONS=detect_leaks=0:halt_on_error=1 "$WORK/sni_ocsp_oracle_asan" sni_concurrent 45016 \
    "$WORK/ca_srv/def.pem" "$WORK/ca_srv/def.key" \
    "$WORK/ca_srv/a1.pem" "$WORK/ca_srv/a1.key" \
    "$WORK/ca_srv/a2.pem" "$WORK/ca_srv/a2.key" \
    "$WORK/ca_srv/ca.pem")"
echo "$CONC_ASAN_OUT"
check "$(echo "$CONC_ASAN_OUT" | grep -qF 'SNI_CONCURRENT accepted=8 srv_ok=8 cli_ok=8 reload_ok=1' && echo 1 || echo 0)" "ASan concurrent SNI selection + hot-reload clean"

echo "=== 4. Live multi-tenant SNI hot-reload, isolation, CRL, wildcard & strict unknown SNI ==="
SNI_PORT=45010
"$WORK/sni_ocsp_oracle" sni_server "$SNI_PORT" \
    "$WORK/ca_srv/def.pem" "$WORK/ca_srv/def.key" \
    "$WORK/ca_srv/a1.pem" "$WORK/ca_srv/a1.key" \
    "$WORK/ca_srv/a2.pem" "$WORK/ca_srv/a2.key" \
    "$WORK/ca_a/ca.pem" "$WORK/ca_a/crl.der" \
    "$WORK/ca_srv/b1.pem" "$WORK/ca_srv/b1.key" "$WORK/ca_b/ca.pem" \
    "$WORK/ca_srv/w1.pem" "$WORK/ca_srv/w1.key" > "$WORK/sni_srv.log" 2>&1 &
SPID=$!
BG_PIDS+=("$SPID")
for _ in $(seq 1 50); do
    if grep -q '^READY$' "$WORK/sni_srv.log" 2>/dev/null; then break; fi
    sleep 0.05
done

# Conn 1: open FIFO to keep s_client alive across hot-reload & SSL_CTX_free(tenantA_v1)!
mkfifo "$WORK/c1_in"
timeout 15 "$OSSL_BIN" s_client -connect "127.0.0.1:${SNI_PORT}" -servername a.safrssl.test \
    -CAfile "$WORK/ca_srv/ca.pem" -groups X25519MLKEM768 -tls1_3 \
    -cert "$WORK/ca_a/cli_a1.pem" -key "$WORK/ca_a/cli_a1.key" -showcerts < "$WORK/c1_in" > "$WORK/c1.out" 2>&1 &
C1PID=$!
BG_PIDS+=("$C1PID")
exec 3>"$WORK/c1_in"
for _ in $(seq 1 50); do
    if grep -q '^RELOAD ' "$WORK/sni_srv.log" 2>/dev/null; then break; fi
    if ! kill -0 "$SPID" 2>/dev/null; then break; fi
    sleep 0.05
done
if ! grep -q '^RELOAD ' "$WORK/sni_srv.log" 2>/dev/null; then
    echo "=== sni_srv.log ===" >&2; cat "$WORK/sni_srv.log" >&2 || true
    echo "=== c1.out ===" >&2; cat "$WORK/c1.out" >&2 || true
    exec 3>&-
    exit 1
fi
printf 'PING_V1\n' >&3
sleep 0.2
exec 3>&-
wait "$C1PID" || true

A1_SER="$(openssl x509 -in "$WORK/ca_srv/a1.pem" -noout -serial | cut -d= -f2)"
DEF_SER="$(openssl x509 -in "$WORK/ca_srv/def.pem" -noout -serial | cut -d= -f2)"
A2_SER="$(openssl x509 -in "$WORK/ca_srv/a2.pem" -noout -serial | cut -d= -f2)"
B1_SER="$(openssl x509 -in "$WORK/ca_srv/b1.pem" -noout -serial | cut -d= -f2)"
W1_SER="$(openssl x509 -in "$WORK/ca_srv/w1.pem" -noout -serial | cut -d= -f2)"

run_sc() {
    local out="$1"; shift
    set +e
    (printf 'PING\n'; sleep 0.2) | timeout 10 "$OSSL_BIN" s_client -connect "127.0.0.1:${SNI_PORT}" \
        -CAfile "$WORK/ca_srv/ca.pem" -groups X25519MLKEM768 -tls1_3 "$@" > "$out" 2>&1
    set -e
}

# Conn 2: a.safrssl.test post-reload -> MUST present cert A2!
run_sc "$WORK/c2.out" -servername a.safrssl.test -cert "$WORK/ca_a/cli_a1.pem" -key "$WORK/ca_a/cli_a1.key"
# Conn 3: b.safrssl.test with Tenant B client cert -> MUST present cert B1!
run_sc "$WORK/c3.out" -servername b.safrssl.test -cert "$WORK/ca_b/cli_b1.pem" -key "$WORK/ca_b/cli_b1.key"
# Conn 4: b.safrssl.test with Tenant A client cert -> cross-tenant refusal!
run_sc "$WORK/c4.out" -servername b.safrssl.test -cert "$WORK/ca_a/cli_a1.pem" -key "$WORK/ca_a/cli_a1.key"
# Conn 5: a.safrssl.test with revoked Tenant A client cert -> CRL refusal!
run_sc "$WORK/c5.out" -servername a.safrssl.test -cert "$WORK/ca_a/cli_a2_rev.pem" -key "$WORK/ca_a/cli_a2_rev.key"
# Conn 6: sub.wild.safrssl.test -> wildcard cert W1!
run_sc "$WORK/c6.out" -servername sub.wild.safrssl.test
# Conn 7: unknown.safrssl.test -> strict unrecognized_name (0x170)!
run_sc "$WORK/c7.out" -servername unknown.safrssl.test
# Conn 8: b.safrssl.test after trust-anchor replacement ca_b -> ca_a, clientA1 MUST succeed!
run_sc "$WORK/c8.out" -servername b.safrssl.test -cert "$WORK/ca_a/cli_a1.pem" -key "$WORK/ca_a/cli_a1.key"
# Conn 9: b.safrssl.test after trust-anchor replacement, old clientB1 MUST fail (vr=20 alert=0x130)!
run_sc "$WORK/c9.out" -servername b.safrssl.test -cert "$WORK/ca_b/cli_b1.pem" -key "$WORK/ca_b/cli_b1.key"
# Conn 10: a.safrssl.test after unbinding all vhosts while SniStrictMode==1 -> MUST fail closed (alert=0x170)!
run_sc "$WORK/c10.out" -servername a.safrssl.test

wait "$SPID"
cat "$WORK/sni_srv.log"

get_peer_serial() {
    openssl x509 -in "$1" -noout -serial 2>/dev/null | cut -d= -f2 || true
}
check "$(grep -q 'CONN1 rc=1 sni=a.safrssl.test vr=0' "$WORK/sni_srv.log" && grep -q 'CONN1_IO ok=1' "$WORK/sni_srv.log" && [[ "$(get_peer_serial "$WORK/c1.out")" == "$A1_SER" ]] && echo 1 || echo 0)" "SNI conn1 completes under tenantA_v1 (serial=$A1_SER) and survives hot-reload + SSL_CTX_free"
check "$(grep -q 'RELOAD g4=4 gen=4' "$WORK/sni_srv.log" && echo 1 || echo 0)" "SNI atomic hot-reload increments generation 3->4 (case-insensitive host match)"
check "$(grep -q 'CONN2 rc=1 ssl_err=0 vr=0' "$WORK/sni_srv.log" && [[ "$(get_peer_serial "$WORK/c2.out")" == "$A2_SER" ]] && echo 1 || echo 0)" "SNI conn2 immediately receives reloaded tenantA_v2 cert (serial=$A2_SER)"
check "$(grep -q 'CONN3 rc=1 ssl_err=0 vr=0' "$WORK/sni_srv.log" && [[ "$(get_peer_serial "$WORK/c3.out")" == "$B1_SER" ]] && echo 1 || echo 0)" "SNI conn3 routes b.safrssl.test to tenantB cert (serial=$B1_SER)"
check "$(grep -q 'CONN4 rc=-1 ssl_err=1 vr=20 alert=0x130' "$WORK/sni_srv.log" && echo 1 || echo 0)" "SNI conn4 blocks cross-tenant clientA on tenantB (exact vr=20 alert=0x130)"
check "$(grep -q 'CONN5 rc=-1 ssl_err=1 vr=23 alert=0x12c' "$WORK/sni_srv.log" && echo 1 || echo 0)" "SNI conn5 blocks revoked clientA2 under reloaded CRL (exact vr=23 alert=0x12c)"
check "$(grep -q 'CONN6 rc=1 ssl_err=0' "$WORK/sni_srv.log" && [[ "$(get_peer_serial "$WORK/c6.out")" == "$W1_SER" ]] && echo 1 || echo 0)" "SNI conn6 matches leftmost wildcard *.wild.safrssl.test (serial=$W1_SER)"
check "$(grep -q 'CONN7 rc=-1 ssl_err=1 .* alert=0x170' "$WORK/sni_srv.log" && echo 1 || echo 0)" "SNI conn7 strict mode rejects unknown SNI (exact alert=0x170 unrecognized_name)"
check "$(grep -q 'RELOAD_B g5=5 gen=5' "$WORK/sni_srv.log" && grep -q 'CONN8 rc=1 ssl_err=0 vr=0' "$WORK/sni_srv.log" && grep -q 'CONN9 rc=-1 ssl_err=1 vr=20 alert=0x130' "$WORK/sni_srv.log" && echo 1 || echo 0)" "SNI trust-anchor replacement ca_b->ca_a accepts clientA1 and refuses old clientB1"
check "$(grep -q 'UNBIND_ALL ' "$WORK/sni_srv.log" && grep -q 'CONN10 rc=-1 ssl_err=1 .* alert=0x170' "$WORK/sni_srv.log" && echo 1 || echo 0)" "SNI B1 empty strict listener after unbinding all vhosts still fails closed (alert=0x170)"

echo "=== 5. Live bidirectional OpenSSL 4.1.1 OCSP stapling & RevocationCache ==="
# 5a. Direction 1: SafrSSL server -> OpenSSL s_client -status
OS_PORT=45020
"$WORK/sni_ocsp_oracle" ocsp_server "$OS_PORT" "$WORK/ca_srv/a1.pem" "$WORK/ca_srv/a1.key" "$WORK/ocsp_a1_good.der" > "$WORK/ocsp_srv.log" 2>&1 &
OSP=$!
BG_PIDS+=("$OSP")
for _ in $(seq 1 50); do
    if grep -q '^READY ' "$WORK/ocsp_srv.log" 2>/dev/null; then break; fi
    sleep 0.05
done
(printf 'PING\n'; sleep 0.2) | timeout 10 "$OSSL_BIN" s_client -connect "127.0.0.1:${OS_PORT}" -servername a.safrssl.test \
    -CAfile "$WORK/ca_srv/ca.pem" -groups X25519MLKEM768 -tls1_3 -status > "$WORK/ocsp_sclient.out" 2>&1 || true
wait "$OSP"
check "$(grep -q 'OCSP Response Status: successful (0x0)' "$WORK/ocsp_sclient.out" && grep -q 'Cert Status: good' "$WORK/ocsp_sclient.out" && echo 1 || echo 0)" "OCSP server->OpenSSL s_client -status verified good"

# 5b. Direction 2: OpenSSL s_server -status_file -> SafrSSL client + RevocationCache
run_ossl_ocsp_case() {
    local label="$1" port="$2" cert="$3" key="$4" status_file="$5" conns="$6" req_st="$7" want_rc="$8" want_pat="$9"
    local slog="$WORK/ossl_srv_${label}.log"
    local clog="$WORK/cli_${label}.log"
    local sargs=(-accept "127.0.0.1:${port}" -cert "$cert" -key "$key" -tls1_3 -groups X25519MLKEM768 -naccept "$conns" -rev -quiet)
    if [[ "$status_file" != "-" ]]; then sargs+=(-status_file "$status_file"); fi
    "$OSSL_BIN" s_server "${sargs[@]}" < /dev/null > "$slog" 2>&1 &
    local spid=$!
    BG_PIDS+=("$spid")
    sleep 0.3
    set +e
    timeout 10 "$WORK/sni_ocsp_oracle" ocsp_client "$port" "$WORK/ca_srv/ca.pem" "a.safrssl.test" "$conns" "$req_st" > "$clog" 2>&1
    local crc=$?
    set -e
    kill "$spid" 2>/dev/null || true
    wait "$spid" 2>/dev/null || true
    cat "$clog"
    check "$([[ "$crc" -eq "$want_rc" ]] && grep -qF "$want_pat" "$clog" && echo 1 || echo 0)" "OCSP OpenSSL->$label (rc=$crc match='$want_pat')"
}

run_ossl_ocsp_case "good_cached" 45021 "$WORK/ca_srv/a1.pem" "$WORK/ca_srv/a1.key" "$WORK/ocsp_a1_good.der" 2 1 0 "OCSP_CACHE_STATS count=1 hits=1 misses=1"
run_ossl_ocsp_case "revoked" 45022 "$WORK/ca_srv/a2.pem" "$WORK/ca_srv/a2.key" "$WORK/ocsp_a2_rev.der" 1 1 1 "ssl_err=1 vr=23 alert=0x12c"
run_ossl_ocsp_case "rogue_signer" 45023 "$WORK/ca_srv/a1.pem" "$WORK/ca_srv/a1.key" "$WORK/ocsp_a1_rogue.der" 1 1 1 "ssl_err=1 vr=1 alert=0x12a"
run_ossl_ocsp_case "mismatched_cert" 45025 "$WORK/ca_srv/a2.pem" "$WORK/ca_srv/a2.key" "$WORK/ocsp_a1_good.der" 1 1 1 "ssl_err=1 vr=1 alert=0x12a"
run_ossl_ocsp_case "mismatched_responder" 45026 "$WORK/ca_srv/a1.pem" "$WORK/ca_srv/a1.key" "$WORK/ocsp_a1_no_eku.der" 1 1 1 "ssl_err=1 vr=1 alert=0x12a"
run_ossl_ocsp_case "expired" 45027 "$WORK/ca_srv/a1.pem" "$WORK/ca_srv/a1.key" "$WORK/ocsp_a1_expired.der" 1 1 1 "ssl_err=1 vr=10 alert=0x12d"
run_ossl_ocsp_case "missing_required" 45024 "$WORK/ca_srv/a1.pem" "$WORK/ca_srv/a1.key" "-" 1 1 1 "ssl_err=1 vr=1 alert=0x12a"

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
        clef compile tests/M9SniOcspTests.fidproj -o "$WORK/mut_unit" > "$mlog" 2>&1
        brc=$?
        if [[ "$brc" -eq 0 ]]; then
            "$WORK/mut_unit" "$CA_HEX" "$A1_HEX" "$A2_HEX" "$GOOD_HEX" "$REV_HEX" "$BEFORE_UTC" "$NOW_UTC" "$AFTER_UTC" >> "$mlog" 2>&1
            cli_rc=$?
            assert_rc=$cli_rc
        fi
    elif [[ "$mode" == "ocsp_live" ]]; then
        build_libssl > "$mlog" 2>&1
        brc=$?
        if [[ "$brc" -eq 0 ]]; then
            "$OSSL_BIN" s_server -accept "127.0.0.1:45090" -cert "$WORK/ca_srv/a2.pem" -key "$WORK/ca_srv/a2.key" -tls1_3 -groups X25519MLKEM768 -status_file "$WORK/ocsp_a2_rev.der" -naccept 1 -rev -quiet < /dev/null >/dev/null 2>&1 &
            local spid=$!
            sleep 0.3
            timeout 10 "$WORK/sni_ocsp_oracle" ocsp_client 45090 "$WORK/ca_srv/ca.pem" "a.safrssl.test" 1 1 > "$WORK/mut_cli.log" 2>&1
            cli_rc=$?
            if [[ "$cli_rc" -eq 124 ]]; then
                kill "$spid" 2>/dev/null || true
            fi
            wait "$spid"
            srv_rc=$?
            cp "$WORK/mut_cli.log" "$mlog"
            grep -qF "ssl_err=1 vr=23 alert=0x12c" "$mlog"
            assert_rc=$?
        fi
    else
        build_libssl > "$mlog" 2>&1
        brc=$?
        if [[ "$brc" -eq 0 ]]; then
            "$WORK/sni_ocsp_oracle" sni_server_once 45091 \
                "$WORK/ca_srv/def.pem" "$WORK/ca_srv/def.key" \
                "$WORK/ca_srv/a1.pem" "$WORK/ca_srv/a1.key" > "$WORK/mut_sni_srv.log" 2>&1 &
            local spid=$!
            for _ in $(seq 1 50); do
                if grep -q '^READY$' "$WORK/mut_sni_srv.log" 2>/dev/null; then break; fi
                sleep 0.05
            done
            (printf 'PING\n'; sleep 0.2) | timeout 5 "$OSSL_BIN" s_client -connect "127.0.0.1:45091" -servername a.safrssl.test -CAfile "$WORK/ca_srv/ca.pem" -groups X25519MLKEM768 -tls1_3 -showcerts > "$WORK/mut_sni_cli.out" 2>&1
            cli_rc=$?
            if [[ "$cli_rc" -eq 124 ]]; then
                kill "$spid" 2>/dev/null || true
            fi
            wait "$spid"
            srv_rc=$?
            local got_ser
            got_ser="$(get_peer_serial "$WORK/mut_sni_cli.out")"
            echo "MUT_SNI_GOT_SERIAL=$got_ser WANT_VHOST=$A1_SER DEF=$DEF_SER SRV_RC=$srv_rc CLI_RC=$cli_rc" > "$mlog"
            grep -qF "MUT_SNI_GOT_SERIAL=$A1_SER" "$mlog"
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
    if [[ "$mode" == "unit" && "$cli_rc" -ne 1 ]]; then
        echo "  [FAIL] unit mutant $mname expected exit=1, got exit=$cli_rc" >&2
        tail -n 20 "$mlog" >&2 || true
        exit 1
    fi
    if [[ "$mode" != "unit" && ( "$srv_rc" -ne 0 || "$cli_rc" -ne 0 ) ]]; then
        echo "  [FAIL] live mutant $mname unexpected process status (srv_rc=$srv_rc cli_rc=$cli_rc):" >&2
        tail -n 20 "$mlog" >&2 || true
        exit 1
    fi
    if [[ "$assert_rc" -ne 1 ]]; then
        echo "  [FAIL] mutant $mname expected assert_rc=1, got assert_rc=$assert_rc" >&2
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
    run_mutant "M_OCSP_SKIP_CACHE_EXPIRY" "src/Pkix/Revocation.clef" 's/elif X509Parser\.compareDerTime now expDt <= 0 then/elif true then/ or die "no match"' "unit" "FAIL [ocsp_cache.expired_entry_evicted_and_rejected]"
    run_mutant "M_OCSP_SKIP_REVOKED_FAIL" "src/Pkix/Revocation.clef" 's/elif foundStatus = 1 then Error PkixCertificateRevoked/elif foundStatus = 1 then Ok (foundThisUpdate, foundNextUpdate)/ or die "no match"' "ocsp_live" "OCSP_CLI idx=0 rc=1 ssl_err=0"
    run_mutant "M_SNI_SKIP_VHOST_SWAP" "src/CAbi/LibSslCore.clef" 's/let has = c\.SniVhostCount > 0 \|\| c\.SniStrictMode/let has = false/ or die "no match"' "sni_live" "MUT_SNI_GOT_SERIAL=$DEF_SER"
    build_libssl >/dev/null 2>&1
fi

echo "=== SafrSSL#63 M9 SNI/OCSP Oracle Summary: $PASS passed, 0 failed ==="
