#!/usr/bin/env bash
# SafrSSL#72 (B7/I6, Round 2): Controlled single-guard mutation harness for libssl,
# Handshake, CLI, C11 harness, and run-openssl-interop-matrix.sh predicates.
# - Backups live strictly under repo-local build/.tmp-mutations.XXXXXX (never /tmp).
# - Records BUILD_RC, CLIENT_RC, SERVER_RC, CHECKER_RC, and KILL_REASON separately.
# - Infrastructure errors (timeout 124, signal >=128, missing READY, build error,
#   or unexpected failure mode) return CHECKER_RC=2 and NEVER count as a kill.
# - CHECKER_RC=1 is emitted ONLY when the exact expected behavioral divergence occurs.
# - Zero Python anywhere in this harness.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BUILD_DIR="$ROOT_DIR/build"
OSSL_BIN="${OSSL_BIN:-$(command -v openssl)}"
cd "$ROOT_DIR"

[ -f "$BUILD_DIR/libssl.so.3" ] || { echo "FAIL: missing build/libssl.so.3" >&2; exit 1; }
[ -f "$BUILD_DIR/libcrypto.so.3" ] || { echo "FAIL: missing build/libcrypto.so.3" >&2; exit 1; }
[ -x "$ROOT_DIR/src/Cli/build/SafrSSL.Cli" ] || { echo "FAIL: missing src/Cli/build/SafrSSL.Cli" >&2; exit 1; }
[ -x "$ROOT_DIR/tests/build/SafrSSL.Tls13HandshakeTests" ] || { echo "FAIL: missing tests/build/SafrSSL.Tls13HandshakeTests" >&2; exit 1; }

WORK="$(mktemp -d "$BUILD_DIR/.tmp-mutations.XXXXXX")"
MUT_LOG="${MUT_LOG:-$WORK/mutations.log}"

SRC_FILES=(
    src/CAbi/LibSslCore.clef
    src/Tls13/Handshake.clef
    src/Cli/TlsCmds.clef
    tests/cabi_libssl_mtls_resumption_server.c
    tests/run-openssl-interop-matrix.sh
)
ART_FILES=(
    build/libssl.so.3
    src/Cli/build/SafrSSL.Cli
    tests/build/SafrSSL.Tls13HandshakeTests
)

mkdir -p "$WORK/bak_src" "$WORK/bak_art" "$WORK/pki"
for f in "${SRC_FILES[@]}"; do
    mkdir -p "$WORK/bak_src/$(dirname "$f")"
    cp -p "$f" "$WORK/bak_src/$f"
done
for f in "${ART_FILES[@]}"; do
    mkdir -p "$WORK/bak_art/$(dirname "$f")"
    cp -p "$f" "$WORK/bak_art/$f"
done

sha256sum "${SRC_FILES[@]}" > "$WORK/src_before.sha256"
sha256sum "${ART_FILES[@]}" > "$WORK/art_before.sha256"

# Extract governing helper functions directly from tests/run-openssl-interop-matrix.sh
awk '/^nst_ticket_identity_hex\(\)/{p=1} p{print} p && /^\}/{exit}' tests/run-openssl-interop-matrix.sh > "$WORK/matrix_helpers.sh"
awk '/^ch_has_psk_ext\(\)/{p=1} p{print} p && /^\}/{exit}' tests/run-openssl-interop-matrix.sh >> "$WORK/matrix_helpers.sh"
# shellcheck source=/dev/null
source "$WORK/matrix_helpers.sh"

BG_PIDS=()
kill_bgs() {
    local p
    for p in "${BG_PIDS[@]}"; do
        kill "$p" 2>/dev/null || true
        wait "$p" 2>/dev/null || true
    done
    BG_PIDS=()
}

restore_all() {
    kill_bgs
    local f
    for f in "${SRC_FILES[@]}"; do
        if [[ -f "$WORK/bak_src/$f" ]]; then cp -p "$WORK/bak_src/$f" "$f"; fi
    done
    for f in "${ART_FILES[@]}"; do
        if [[ -f "$WORK/bak_art/$f" ]]; then cp -p "$WORK/bak_art/$f" "$f"; fi
    done
}
cleanup() {
    restore_all
    rm -rf "$WORK"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

restore_file() { cp -p "$WORK/bak_src/$1" "$1"; }
restore_art()  { cp -p "$WORK/bak_art/$1" "$1"; }
restore_arts() {
    local f
    for f in "${ART_FILES[@]}"; do
        if [[ -f "$WORK/bak_art/$f" ]]; then cp -p "$WORK/bak_art/$f" "$f"; fi
    done
}

wait_port_from_log() {
    local log="$1" pat="$2" i line port
    for i in $(seq 1 80); do
        if [[ -f "$log" ]]; then
            line="$(grep -m1 -E "$pat" "$log" 2>/dev/null || true)"
            if [[ -n "$line" ]]; then
                port="$(echo "$line" | sed -E 's/.*[:=]([0-9]+).*/\1/')"
                if [[ -n "$port" ]]; then echo "$port"; return 0; fi
            fi
        fi
        sleep 0.05
    done
    return 1
}

# Generate minimal PKI once for fast targeted behavioral checkers
cat > "$WORK/pki/srv_ext.cnf" << 'EOF'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectAltName=DNS:server.safrssl.test,DNS:localhost,IP:127.0.0.1
EOF
cat > "$WORK/pki/cli_ext.cnf" << 'EOF'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=clientAuth
subjectAltName=DNS:client.safrssl.test
EOF
"$OSSL_BIN" genpkey -algorithm ML-DSA-65 -out "$WORK/pki/ca.key" 2>/dev/null
"$OSSL_BIN" req -x509 -new -key "$WORK/pki/ca.key" -subj "/CN=MutCA" -days 365 \
    -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -out "$WORK/pki/ca.pem" 2>/dev/null
"$OSSL_BIN" genpkey -algorithm ML-DSA-65 -out "$WORK/pki/srv.key" 2>/dev/null
"$OSSL_BIN" req -new -key "$WORK/pki/srv.key" -subj "/CN=server.safrssl.test" -out "$WORK/pki/srv.csr" 2>/dev/null
"$OSSL_BIN" x509 -req -in "$WORK/pki/srv.csr" -CA "$WORK/pki/ca.pem" -CAkey "$WORK/pki/ca.key" \
    -CAcreateserial -days 365 -extfile "$WORK/pki/srv_ext.cnf" -out "$WORK/pki/srv.pem" 2>/dev/null
"$OSSL_BIN" genpkey -algorithm ML-DSA-65 -out "$WORK/pki/cli.key" 2>/dev/null
"$OSSL_BIN" req -new -key "$WORK/pki/cli.key" -subj "/CN=client.safrssl.test" -out "$WORK/pki/cli.csr" 2>/dev/null
"$OSSL_BIN" x509 -req -in "$WORK/pki/cli.csr" -CA "$WORK/pki/ca.pem" -CAkey "$WORK/pki/ca.key" \
    -CAcreateserial -days 365 -extfile "$WORK/pki/cli_ext.cnf" -out "$WORK/pki/cli.pem" 2>/dev/null

CLI65_DER_LEN="$("$OSSL_BIN" x509 -in "$WORK/pki/cli.pem" -outform DER | wc -c)"
CLI65_DER_SHA256="$("$OSSL_BIN" x509 -in "$WORK/pki/cli.pem" -outform DER | sha256sum | awk '{print $1}')"

compile_mtls_srv() {
    local out_bin="$1"
    cc -std=c11 -Wall -Wextra -Werror -O2 -I"$ROOT_DIR/include" \
        "$ROOT_DIR/tests/cabi_libssl_mtls_resumption_server.c" \
        -L"$BUILD_DIR" -Wl,-rpath,"$BUILD_DIR" -lssl -lcrypto -lpthread \
        -o "$out_bin"
}
compile_mtls_srv "$WORK/mtls_srv"
cc -std=c11 -Wall -Wextra -Werror -O2 \
    "$ROOT_DIR/tests/ossl_b4_peer_helper.c" \
    -lssl -lcrypto \
    -o "$WORK/ossl_b4_helper"

# Pre-flight positive baseline on I5 selftest
"$WORK/mtls_srv" --selftest-i5 > /dev/null

rebuild_libssl() {
    clef compile --no-cache \
        --shared \
        --soname libssl.so.3 \
        --version-script exports/libssl.ver \
        --export-bare exports/libssl.fbare \
        src/CAbi/SafrSSL.LibSsl.fidproj \
        -o build/libssl.so.3
}
rebuild_cli() {
    clef build --no-cache src/Cli/SafrSSL.Cli.fidproj
}
rebuild_mtls_srv() {
    compile_mtls_srv "$WORK/mtls_srv_mut"
}
rebuild_hs_tests() {
    clef build --no-cache tests/Tls13HandshakeTests.fidproj
}

CLIENT1_RC=na
CLIENT_RC=na
SERVER_RC=na
ORIG_EVAL=na
MUT_EVAL=na
KILL_REASON="none"

# Helper: fail as infrastructure error (never counted as kill)
infra_err() {
    KILL_REASON="INFRA:$1"
    return 2
}

# 1. M_CABI_NO_TICKET_STORE (LibSslCore.clef ~1319)
chk_no_ticket_store() {
    local log="$WORK/c_9c2.log" o1="$WORK/c_9c2_1.out" o2="$WORK/c_9c2_2.out" s1="$WORK/c_9c2_1.sess" s2="$WORK/c_9c2_2.sess"
    rm -f "$log" "$o1" "$o2" "$s1" "$s2"
    "$WORK/mtls_srv" --serve-no-ticket-resume 0 "$WORK/pki/srv.pem" "$WORK/pki/srv.key" $'NT2\n' > "$log" 2>&1 &
    local spid=$!; BG_PIDS+=("$spid")
    local port; port="$(wait_port_from_log "$log" '^READY port=')" || { kill_bgs; infra_err "no_ready_9c2"; return 2; }
    set +e
    printf 'A\n' | timeout -k 2 10 "$OSSL_BIN" s_client -connect "127.0.0.1:$port" -servername server.safrssl.test \
        -CAfile "$WORK/pki/ca.pem" -tls1_3 -groups X25519MLKEM768 -msg -sess_out "$s1" -verify_return_error -ign_eof > "$o1" 2>&1
    CLIENT1_RC=$?
    printf 'B\n' | timeout -k 2 10 "$OSSL_BIN" s_client -connect "127.0.0.1:$port" -servername server.safrssl.test \
        -CAfile "$WORK/pki/ca.pem" -tls1_3 -groups X25519MLKEM768 -msg -sess_in "$s1" -sess_out "$s2" -verify_return_error -ign_eof > "$o2" 2>&1
    CLIENT_RC=$?
    wait "$spid" 2>/dev/null; SERVER_RC=$?; kill_bgs
    if [[ "$CLIENT1_RC" -ne 0 || "$CLIENT_RC" -ge 124 || "$SERVER_RC" -ne 0 ]]; then
        infra_err "9c2_exec_rc1=${CLIENT1_RC}_cli=${CLIENT_RC}_srv=${SERVER_RC}"; return 2
    fi
    local tid psk offer
    tid="$(nst_ticket_identity_hex "$o1" || true)"
    psk="$(ch_has_psk_ext "$o2" || true)"
    offer="$(echo "$psk" | sed -n 's/.*IDENT_HEX=\([0-9a-f]*\).*/\1/p')"
    if [[ -z "$tid" || "$tid" != "$offer" ]]; then infra_err "9c2_tid_mismatch"; return 2; fi
    if [[ "$CLIENT_RC" -eq 0 ]] && grep -q "CONN idx=1 ok=1 err=0" "$log" && grep -q "Reused, TLSv1.3" "$o2"; then
        KILL_REASON="resumed_despite_no_ticket"
        return 1
    fi
    if [[ "$CLIENT_RC" -eq 0 ]] && grep -q "New, TLSv1.3" "$o2"; then
        KILL_REASON="survived_declined_correctly"
        return 0
    fi
    infra_err "9c2_unexpected_outcome"; return 2
}

# 2. M_CABI_NO_TICKET_ISSUE (LibSslCore.clef ~1605)
chk_no_ticket_issue() {
    local log="$WORK/c_9c.log" out="$WORK/c_9c.out" sess="$WORK/c_9c.sess"
    rm -f "$log" "$out" "$sess"
    "$WORK/mtls_srv" --serve 0 "$WORK/pki/srv.pem" "$WORK/pki/srv.key" "-" none 1 1 $'NT\n' > "$log" 2>&1 &
    local spid=$!; BG_PIDS+=("$spid")
    local port; port="$(wait_port_from_log "$log" '^READY port=')" || { kill_bgs; infra_err "no_ready_9c"; return 2; }
    set +e
    printf 'N1\n' | timeout -k 2 10 "$OSSL_BIN" s_client -connect "127.0.0.1:$port" -servername server.safrssl.test \
        -CAfile "$WORK/pki/ca.pem" -tls1_3 -groups X25519MLKEM768 -sess_out "$sess" -verify_return_error -ign_eof > "$out" 2>&1
    CLIENT_RC=$?
    wait "$spid" 2>/dev/null; SERVER_RC=$?; kill_bgs
    if [[ "$CLIENT_RC" -ge 124 || "$SERVER_RC" -ne 0 ]]; then
        infra_err "9c_exec_cli=${CLIENT_RC}_srv=${SERVER_RC}"; return 2
    fi
    # With line 1319 keeping ticketStoreNone and line 1605 forced true, serverIssueNewSessionTicketInto
    # returns HsInvalidConfig -> ERR_R_OPERATION_FAIL (0xC0107) under ERR_LIB_SSL (20 << 23 = 0x0a000000) -> 0xa0c0107.
    if [[ "$CLIENT_RC" -eq 1 || "$CLIENT_RC" -eq 104 ]] && \
        grep -q "CONN idx=0 ok=0 err=1 read_rc=-99 write_rc=-99 shutdown_rc=-99 verify_result=0 peer_cert=0 alert=0x0 err_q=0xa0c0107" "$log"; then
        KILL_REASON="accept_failed_exact_err_r_operation_fail"
        return 1
    fi
    local sz=0; [[ -f "$sess" ]] && sz="$(wc -c < "$sess")"
    if [[ "$CLIENT_RC" -eq 0 && "$sz" -eq 0 ]] && grep -q "CONN idx=0 ok=1 err=0" "$log"; then
        KILL_REASON="survived_no_ticket_clean"
        return 0
    fi
    infra_err "9c_unexpected_outcome_cli=${CLIENT_RC}_log=$(tr '\n' ' ' < "$log")"; return 2
}

# 3 & 4. M_CABI_NST_ROLLBACK_DEFERRED / M_CABI_NST_ROLLBACK_IMMEDIATE (full 9l invariants)
chk_9l_rollback() {
    local dmode="$1" want_err="$2" want_reason="$3"
    local log="$WORK/c_9l_${dmode}.log" o1="$WORK/c_9l_${dmode}_1.out" o2="$WORK/c_9l_${dmode}_2.out" sess="$WORK/c_9l_${dmode}.sess"
    rm -f "$log" "$o1" "$o2" "$sess"
    "$WORK/mtls_srv" --serve-deferred-nst-rollback 0 "$WORK/pki/srv.pem" "$WORK/pki/srv.key" "$dmode" $'DEFERRED_OK\n' > "$log" 2>&1 &
    local spid=$!; BG_PIDS+=("$spid")
    local port; port="$(wait_port_from_log "$log" '^READY port=')" || { kill_bgs; infra_err "no_ready_9l_${dmode}"; return 2; }
    set +e
    printf 'D1\n' | timeout -k 2 15 "$OSSL_BIN" s_client -connect "127.0.0.1:$port" -servername server.safrssl.test \
        -CAfile "$WORK/pki/ca.pem" -tls1_3 -groups X25519MLKEM768 -msg -sess_out "$sess" -verify_return_error -ign_eof > "$o1" 2>&1
    CLIENT1_RC=$?
    printf 'D2\n' | timeout -k 2 15 "$OSSL_BIN" s_client -connect "127.0.0.1:$port" -servername server.safrssl.test \
        -CAfile "$WORK/pki/ca.pem" -tls1_3 -groups X25519MLKEM768 -msg -sess_in "$sess" -verify_return_error -ign_eof > "$o2" 2>&1
    CLIENT_RC=$?
    wait "$spid" 2>/dev/null; SERVER_RC=$?; kill_bgs
    if [[ "$CLIENT1_RC" -ne 0 && "$CLIENT1_RC" -ne 1 && "$CLIENT1_RC" -ne 104 ]]; then
        infra_err "9l_${dmode}_rc1_${CLIENT1_RC}"; return 2
    fi
    if [[ "$CLIENT_RC" -ge 124 || "$SERVER_RC" -ne 0 ]]; then
        infra_err "9l_${dmode}_exec_cli=${CLIENT_RC}_srv=${SERVER_RC}"; return 2
    fi
    local hdr_ok=0
    if [[ "$dmode" == "flush_fail" ]]; then
        grep -q "DEFERRED_NST mode=flush_fail accept_rc=-1 accept_err=${want_err} .* flush_rc=-1 flush_err=5 srv1_freed_early=0" "$log" && hdr_ok=1
    else
        grep -q "DEFERRED_NST mode=immediate_epipe accept_rc=-1 accept_err=${want_err} .* srv1_freed_early=0" "$log" && hdr_ok=1
    fi
    local tid psk offer
    tid="$(nst_ticket_identity_hex "$o1" || true)"
    psk="$(ch_has_psk_ext "$o2" || true)"
    offer="$(echo "$psk" | sed -n 's/.*IDENT_HEX=\([0-9a-f]*\).*/\1/p')"
    if [[ "$hdr_ok" -ne 1 || -z "$tid" || "$tid" != "$offer" ]]; then
        infra_err "9l_${dmode}_hdr_or_tid_mismatch"; return 2
    fi
    if ! grep -q "CONN idx=1 ok=1 err=0" "$log" || ! grep -q "DEFERRED_OK" "$o2"; then
        infra_err "9l_${dmode}_conn2_failed"; return 2
    fi
    if grep -q "Reused, TLSv1.3" "$o2"; then
        KILL_REASON="$want_reason"
        return 1
    fi
    if grep -q "New, TLSv1.3" "$o2"; then
        KILL_REASON="survived_rolled_back"
        return 0
    fi
    infra_err "9l_${dmode}_unknown_reuse_state"; return 2
}

# 5. M_CABI_SSL_LIFECYCLE_ALLOC
chk_ssl_lifecycle() {
    local out="$WORK/c_9j2.out"
    rm -f "$out"
    set +e
    "$WORK/mtls_srv" --ssl-lifecycle-check 50 1 > "$out" 2>&1
    SERVER_RC=$?
    CLIENT1_RC=na
    CLIENT_RC=na
    if [[ "$SERVER_RC" -ge 124 ]]; then infra_err "9j2_signal_${SERVER_RC}"; return 2; fi
    if [[ "$SERVER_RC" -eq 1 ]] && grep -q "FAIL: non-zero SSL lifecycle heap slope" "$out"; then
        KILL_REASON="nonzero_ssl_lifecycle_heap_slope"
        return 1
    fi
    if [[ "$SERVER_RC" -eq 0 ]]; then KILL_REASON="survived_zero_slope"; return 0; fi
    infra_err "9j2_unexpected_rc_${SERVER_RC}"; return 2
}

# 6. M_HS_RESUMED_LEAF_DER
chk_resumed_leaf_der() {
    local log="$WORK/c_9b.log" o1="$WORK/c_9b_1.out" o2="$WORK/c_9b_2.out" sess="$WORK/c_9b.sess"
    rm -f "$log" "$o1" "$o2" "$sess"
    "$WORK/mtls_srv" --serve 0 "$WORK/pki/srv.pem" "$WORK/pki/srv.key" "$WORK/pki/ca.pem" req 0 2 $'M_OK\n' > "$log" 2>&1 &
    local spid=$!; BG_PIDS+=("$spid")
    local port; port="$(wait_port_from_log "$log" '^READY port=')" || { kill_bgs; infra_err "no_ready_9b"; return 2; }
    set +e
    printf 'M1\n' | timeout -k 2 15 "$OSSL_BIN" s_client -connect "127.0.0.1:$port" -servername server.safrssl.test \
        -CAfile "$WORK/pki/ca.pem" -cert "$WORK/pki/cli.pem" -key "$WORK/pki/cli.key" \
        -tls1_3 -groups X25519MLKEM768 -sess_out "$sess" -verify_return_error -ign_eof > "$o1" 2>&1
    CLIENT1_RC=$?
    printf 'M2\n' | timeout -k 2 15 "$OSSL_BIN" s_client -connect "127.0.0.1:$port" -servername server.safrssl.test \
        -CAfile "$WORK/pki/ca.pem" -cert "$WORK/pki/cli.pem" -key "$WORK/pki/cli.key" \
        -tls1_3 -groups X25519MLKEM768 -sess_in "$sess" -verify_return_error -ign_eof > "$o2" 2>&1
    CLIENT_RC=$?
    wait "$spid" 2>/dev/null; SERVER_RC=$?; kill_bgs
    if [[ "$CLIENT1_RC" -ne 0 || "$CLIENT_RC" -ne 0 || "$SERVER_RC" -ne 0 ]]; then
        infra_err "9b_exec_rc1=${CLIENT1_RC}_cli=${CLIENT_RC}_srv=${SERVER_RC}"; return 2
    fi
    if ! grep -q "Reused, TLSv1.3" "$o2" || ! grep -q "CONN idx=0 ok=1 err=0 .* peer_cert=1 alert=0x0 peer_der_len=${CLI65_DER_LEN} peer_sha256=${CLI65_DER_SHA256}" "$log"; then
        infra_err "9b_conn0_or_reuse_failed"; return 2
    fi
    if grep -q "CONN idx=1 ok=1 err=0 .* peer_cert=0 alert=0x0 peer_der_len=0 peer_sha256=-" "$log"; then
        KILL_REASON="resumed_mtls_leaf_der_missing"
        return 1
    fi
    if grep -q "CONN idx=1 ok=1 err=0 .* peer_cert=1 alert=0x0 peer_der_len=${CLI65_DER_LEN} peer_sha256=${CLI65_DER_SHA256}" "$log"; then
        KILL_REASON="survived_leaf_der_present"
        return 0
    fi
    infra_err "9b_unexpected_conn1"; return 2
}

# 7. M_CLI_KU_APP_BEFORE_DONE
chk_b4b_early_app() {
    local slog="$WORK/c_b4b.log" out="$WORK/c_b4b.out" err="$WORK/c_b4b.err"
    rm -f "$slog" "$out" "$err"
    "$WORK/ossl_b4_helper" --ku-wrong-mode 0 "$WORK/pki/srv.pem" "$WORK/pki/srv.key" 1 > "$slog" 2>&1 &
    local spid=$!; BG_PIDS+=("$spid")
    local port; port="$(wait_port_from_log "$slog" '^READY port=')" || { kill_bgs; infra_err "no_ready_b4b"; return 2; }
    set +e
    timeout -k 2 15 "$ROOT_DIR/src/Cli/build/SafrSSL.Cli" s_client -connect "127.0.0.1:$port" -servername server.safrssl.test \
        -CAfile "$WORK/pki/ca.pem" -keyupdate -send $'PING\n' > "$out" 2> "$err"
    CLIENT_RC=$?
    wait "$spid" 2>/dev/null; SERVER_RC=$?; kill_bgs
    if [[ "$CLIENT_RC" -ge 124 || "$SERVER_RC" -ne 0 ]] || ! grep -q "B4_KU_PEER ok=1 ku_ok=1 hs_ok=1 wr_ok=1 early_app=1" "$slog"; then
        infra_err "b4b_exec_cli=${CLIENT_RC}_srv=${SERVER_RC}"; return 2
    fi
    if grep -q "EARLY_APP_DATA" "$out"; then
        KILL_REASON="early_app_data_printed_before_keyupdate"
        return 1
    fi
    if [[ "$CLIENT_RC" -eq 1 ]] && grep -q "KeyUpdate requested but peer sent application data before KeyUpdate response" "$err"; then
        KILL_REASON="survived_early_app_blocked"
        return 0
    fi
    infra_err "b4b_unexpected_outcome"; return 2
}

# 8. M_CLI_APP_BEFORE_TICKET
chk_b4c_app_before_ticket() {
    local slog="$WORK/c_b4c.log" out="$WORK/c_b4c.out" err="$WORK/c_b4c.err"
    rm -f "$slog" "$out" "$err"
    "$WORK/ossl_b4_helper" --app-before-ticket 0 "$WORK/pki/srv.pem" "$WORK/pki/srv.key" > "$slog" 2>&1 &
    local spid=$!; BG_PIDS+=("$spid")
    local port; port="$(wait_port_from_log "$slog" '^READY port=')" || { kill_bgs; infra_err "no_ready_b4c"; return 2; }
    set +e
    timeout -k 2 15 "$ROOT_DIR/src/Cli/build/SafrSSL.Cli" s_client -connect "127.0.0.1:$port" -servername server.safrssl.test \
        -CAfile "$WORK/pki/ca.pem" -reconnect -send $'PING\n' > "$out" 2> "$err"
    CLIENT_RC=$?
    wait "$spid" 2>/dev/null; SERVER_RC=$?; kill_bgs
    if [[ "$CLIENT_RC" -ge 124 || "$SERVER_RC" -ge 124 ]]; then
        infra_err "b4c_exec_cli=${CLIENT_RC}_srv=${SERVER_RC}"; return 2
    fi
    if ! grep -q "B4_APP_BEFORE_TICKET_CONN1 w1_ok=1 nst_q=1 nst_fl=1" "$slog"; then
        infra_err "b4c_peer_nst_not_flushed"; return 2
    fi
    if [[ "$CLIENT_RC" -eq 1 ]] && grep -q "APP_FIRST_OK" "$out" && ! grep -q "PSK_RESUMED=1" "$out" && \
        grep -q -- "-reconnect requested but server issued no NewSessionTicket" "$err"; then
        KILL_REASON="missed_post_appdata_ticket"
        return 1
    fi
    if [[ "$CLIENT_RC" -eq 0 && "$SERVER_RC" -eq 0 ]] && grep -q "PSK_RESUMED=1" "$out"; then
        KILL_REASON="survived_waited_for_ticket"
        return 0
    fi
    infra_err "b4c_unexpected_outcome"; return 2
}

# 9. M_MATRIX_CLOUDFLARE
chk_matrix_cloudflare() {
    CLIENT1_RC=na; CLIENT_RC=na; SERVER_RC=na
    local orig_pred mut_pred
    orig_pred="$(sed -n 's/^[[:space:]]*check "\$(\(.*\))".*$/\1/p' "$WORK/bak_src/tests/run-openssl-interop-matrix.sh" | grep 'Negotiated TLS1\.3 group: X25519MLKEM768' | head -n 1)"
    mut_pred="$(sed -n 's/^[[:space:]]*check "\$(\(.*\))".*$/\1/p' tests/run-openssl-interop-matrix.sh | grep 'Negotiated TLS1\.3 group: X25519MLKEM768' | head -n 1)"
    if [[ -z "$orig_pred" || -z "$mut_pred" ]]; then infra_err "cf_pred_missing"; return 2; fi
    local op op_rc os os_rc og og_rc mp mp_rc ms ms_rc mg mg_rc
    set +e
    printf 'Negotiated TLS1.3 group: X25519MLKEM768\nPeer signature type: ecdsa_secp256r1_sha256\n' > "$WORK/cf_ossl.out"
    op="$(CF_ORC=0; WORK="$WORK"; eval "$orig_pred")"; op_rc=$?
    mp="$(CF_ORC=0; WORK="$WORK"; eval "$mut_pred")"; mp_rc=$?
    printf 'Negotiated TLS1.3 group: X25519MLKEM768_EXTRA\nPeer signature type: ecdsa_secp256r1_sha256\n' > "$WORK/cf_ossl.out"
    os="$(CF_ORC=0; WORK="$WORK"; eval "$orig_pred")"; os_rc=$?
    ms="$(CF_ORC=0; WORK="$WORK"; eval "$mut_pred")"; ms_rc=$?
    printf 'Negotiated TLS1.3 group: X25519MLKEM768\nPeer signature type: rsa_pss_rsae_sha256\n' > "$WORK/cf_ossl.out"
    og="$(CF_ORC=0; WORK="$WORK"; eval "$orig_pred")"; og_rc=$?
    mg="$(CF_ORC=0; WORK="$WORK"; eval "$mut_pred")"; mg_rc=$?
    ORIG_EVAL="pos=${op_rc}:${op};suf=${os_rc}:${os};sig=${og_rc}:${og}"
    MUT_EVAL="pos=${mp_rc}:${mp};suf=${ms_rc}:${ms};sig=${mg_rc}:${mg}"
    if [[ "$op_rc" -ne 0 || "$os_rc" -ne 0 || "$og_rc" -ne 0 || "$mp_rc" -ne 0 || "$ms_rc" -ne 0 || "$mg_rc" -ne 0 ]]; then
        infra_err "cf_eval_nonzero_rc"; return 2
    fi
    if [[ "$op" != "1" || "$os" != "0" || "$og" != "0" || "$mp" != "1" || "$mg" != "0" ]]; then
        infra_err "cf_baseline_mismatch"; return 2
    fi
    if [[ "$ms" == "1" ]]; then
        KILL_REASON="unanchored_cloudflare_group_accepted"
        return 1
    fi
    if [[ "$ms" == "0" ]]; then KILL_REASON="survived_exact_anchor"; return 0; fi
    infra_err "cf_unexpected_suf=${ms}"; return 2
}

# 10. M_MATRIX_PSK_HEADER_BOUNDS
chk_matrix_psk_bounds() {
    CLIENT1_RC=na; CLIENT_RC=na; SERVER_RC=na
    awk '/^ch_has_psk_ext\(\)/{p=1} p{print} p && /^\}/{exit}' "$WORK/bak_src/tests/run-openssl-interop-matrix.sh" > "$WORK/orig_psk.sh"
    awk '/^ch_has_psk_ext\(\)/{p=1} p{print} p && /^\}/{exit}' tests/run-openssl-interop-matrix.sh > "$WORK/mut_psk.sh"
    local hdr="01 00 00 5e 03 03"
    local zeros32="00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00"
    local b32="11 11 11 11 11 11 11 11 11 11 11 11 11 11 11 11 11 11 11 11 11 11 11 11 11 11 11 11 11 11 11 11"
    {
        echo ">>> TLS 1.3, Handshake [length 0062], ClientHello"
        echo "    $hdr $zeros32"
        echo "    00 00 02 13 02 01 00 00 33"
        echo "    00 29 00 2f 00 0a 00 04 aa bb cc dd 00 00 00 01 00 21 20"
        echo "    $b32"
    } > "$WORK/ch_valid.msg"
    {
        echo ">>> TLS 1.3, Handshake [length 0062], ClientHello"
        echo "    $hdr $zeros32"
        echo "    00 00 02 13 02 01 00 00 33"
        echo "    00 29 00 2f 00 08 00 04 aa bb cc dd 00 00 00 23 20"
        echo "    $b32 00 00"
    } > "$WORK/ch_oob.msg"
    local ov ov_rc oo oo_rc mv mv_rc mo mo_rc
    set +e
    ov="$(source "$WORK/orig_psk.sh"; ch_has_psk_ext "$WORK/ch_valid.msg")"; ov_rc=$?
    oo="$(source "$WORK/orig_psk.sh"; ch_has_psk_ext "$WORK/ch_oob.msg")"; oo_rc=$?
    mv="$(source "$WORK/mut_psk.sh"; ch_has_psk_ext "$WORK/ch_valid.msg")"; mv_rc=$?
    mo="$(source "$WORK/mut_psk.sh"; ch_has_psk_ext "$WORK/ch_oob.msg")"; mo_rc=$?
    ORIG_EVAL="valid=${ov_rc}:${ov// /,};oob=${oo_rc}:${oo// /,}"
    MUT_EVAL="valid=${mv_rc}:${mv// /,};oob=${mo_rc}:${mo// /,}"
    if [[ "$ov_rc" -ne 0 || "$ov" != "PSK_EXT=1 IDENT_VEC_LEN=10 IDENT_LEN=4 IDENT_HEX=aabbccdd" ]]; then
        infra_err "psk_orig_valid_mismatch"; return 2
    fi
    if [[ "$oo_rc" -ne 1 || "$oo" != "PSK_EXT=0 REASON=missing_ext_41" ]]; then
        infra_err "psk_orig_oob_not_refused"; return 2
    fi
    if [[ "$mv_rc" -ne 0 || "$mv" != "PSK_EXT=1 IDENT_VEC_LEN=10 IDENT_LEN=4 IDENT_HEX=aabbccdd" ]]; then
        infra_err "psk_mut_valid_mismatch"; return 2
    fi
    if [[ "$mo_rc" -eq 0 && "$mo" == PSK_EXT=1* ]]; then
        KILL_REASON="oob_psk_ident_accepted"
        return 1
    fi
    if [[ "$mo_rc" -eq 1 && "$mo" == "PSK_EXT=0 REASON=missing_ext_41" ]]; then
        KILL_REASON="survived_oob_rejected"
        return 0
    fi
    infra_err "psk_oob_unexpected_rc=${mo_rc}"; return 2
}

# 11-16. Individual extracted predicate checks for 9f-9i (TID==OFFER and RC2==1)
chk_matrix_w3_pred() {
    local c_idx="$1" mode="$2" want_reason="$3"
    CLIENT1_RC=na; CLIENT_RC=na; SERVER_RC=na
    local tag_u rc2=0
    local ltag="mut" RC1=0 SRC=0 W3C_CHAIN="CERT_CNT=1 LENS=100"
    rm -f "$WORK/ls_mut_w3a.log" "$WORK/ls_mut_w3a2.out" "$WORK/ls_mut_w3b.log" "$WORK/ls_mut_w3b2.out" \
          "$WORK/ls_mut_w3c.log" "$WORK/ls_mut_w3c2.out" "$WORK/ls_mut_w3d.log" "$WORK/ls_mut_w3d2.out"
    case "$c_idx" in
        9f)
            tag_u="W3A"; rc2=1
            printf 'CONN idx=0 ok=1 err=0\nCONN idx=1 ok=0 err=1 read_rc=-99 write_rc=-99 shutdown_rc=-99 verify_result=0 peer_cert=0 alert=0x174\n' > "$WORK/ls_mut_w3a.log"
            printf 'no reuse\n' > "$WORK/ls_mut_w3a2.out"
            ;;
        9g)
            tag_u="W3B"; rc2=0
            printf 'CONN idx=1 ok=1 err=0 read_rc=10 write_rc=10 shutdown_rc=1 verify_result=0 peer_cert=1\n' > "$WORK/ls_mut_w3b.log"
            printf 'W3B_OK\nNew, TLSv1.3\n' > "$WORK/ls_mut_w3b2.out"
            ;;
        9h)
            tag_u="W3C"; rc2=1
            printf 'CONN idx=0 ok=1 err=0\nCONN idx=1 ok=0 err=1 read_rc=-99 write_rc=-99 shutdown_rc=-99 verify_result=20 peer_cert=0 alert=0x130\n' > "$WORK/ls_mut_w3c.log"
            printf 'no reuse\n' > "$WORK/ls_mut_w3c2.out"
            ;;
        9i)
            tag_u="W3D"; rc2=0
            printf 'CONN idx=1 ok=1 err=0 read_rc=10 write_rc=10 shutdown_rc=1 verify_result=0 peer_cert=1\n' > "$WORK/ls_mut_w3d.log"
            printf 'W3D_OK\nNew, TLSv1.3\n' > "$WORK/ls_mut_w3d2.out"
            ;;
    esac
    local orig_pred mut_pred
    orig_pred="$(sed -n "s/^[[:space:]]*check \"\$(\(.*${tag_u}_TID.*\))\".*\$/\1/p" "$WORK/bak_src/tests/run-openssl-interop-matrix.sh" | head -n 1)"
    mut_pred="$(sed -n "s/^[[:space:]]*check \"\$(\(.*${tag_u}_TID.*\))\".*\$/\1/p" tests/run-openssl-interop-matrix.sh | head -n 1)"
    if [[ -z "$orig_pred" || -z "$mut_pred" ]]; then infra_err "w3_pred_missing_${c_idx}"; return 2; fi
    local op op_rc on on_rc mp mp_rc mn mn_rc
    local neg_offer="aa" neg_rc2="$rc2"
    if [[ "$mode" == "tid" ]]; then
        neg_offer="bb"
    else
        neg_rc2=2
    fi
    set +e
    op="$(WORK="$WORK" ltag="$ltag" RC1="$RC1" RC2="$rc2" SRC="$SRC" W3C_CHAIN="$W3C_CHAIN" \
        W3A_TID=aa W3A_OFFER=aa W3B_TID=aa W3B_OFFER=aa W3C_TID=aa W3C_OFFER=aa W3D_TID=aa W3D_OFFER=aa eval "$orig_pred")"; op_rc=$?
    on="$(WORK="$WORK" ltag="$ltag" RC1="$RC1" RC2="$neg_rc2" SRC="$SRC" W3C_CHAIN="$W3C_CHAIN" \
        W3A_TID=aa W3A_OFFER="$neg_offer" W3B_TID=aa W3B_OFFER="$neg_offer" W3C_TID=aa W3C_OFFER="$neg_offer" W3D_TID=aa W3D_OFFER="$neg_offer" eval "$orig_pred")"; on_rc=$?
    mp="$(WORK="$WORK" ltag="$ltag" RC1="$RC1" RC2="$rc2" SRC="$SRC" W3C_CHAIN="$W3C_CHAIN" \
        W3A_TID=aa W3A_OFFER=aa W3B_TID=aa W3B_OFFER=aa W3C_TID=aa W3C_OFFER=aa W3D_TID=aa W3D_OFFER=aa eval "$mut_pred")"; mp_rc=$?
    mn="$(WORK="$WORK" ltag="$ltag" RC1="$RC1" RC2="$neg_rc2" SRC="$SRC" W3C_CHAIN="$W3C_CHAIN" \
        W3A_TID=aa W3A_OFFER="$neg_offer" W3B_TID=aa W3B_OFFER="$neg_offer" W3C_TID=aa W3C_OFFER="$neg_offer" W3D_TID=aa W3D_OFFER="$neg_offer" eval "$mut_pred")"; mn_rc=$?
    ORIG_EVAL="pos=${op_rc}:${op};neg=${on_rc}:${on}"
    MUT_EVAL="pos=${mp_rc}:${mp};neg=${mn_rc}:${mn}"
    if [[ "$c_idx" == "9f" || "$c_idx" == "9h" ]]; then
        local miss_file="$WORK/ls_mut_w3a2.out"
        if [[ "$c_idx" == "9h" ]]; then miss_file="$WORK/ls_mut_w3c2.out"; fi
        rm -f "$miss_file"
        local om om_rc
        om="$(WORK="$WORK" ltag="$ltag" RC1="$RC1" RC2="$rc2" SRC="$SRC" W3C_CHAIN="$W3C_CHAIN" \
            W3A_TID=aa W3A_OFFER=aa W3B_TID=aa W3B_OFFER=aa W3C_TID=aa W3C_OFFER=aa W3D_TID=aa W3D_OFFER=aa eval "$orig_pred")"; om_rc=$?
        ORIG_EVAL="${ORIG_EVAL};miss=${om_rc}:${om}"
        if [[ "$om_rc" -ne 0 || "$om" != "0" ]]; then
            infra_err "w3_missing_transcript_accepted_${c_idx}"; return 2
        fi
    fi
    if [[ "$op_rc" -ne 0 || "$on_rc" -ne 0 || "$mp_rc" -ne 0 || "$mn_rc" -ne 0 ]]; then
        infra_err "w3_eval_nonzero_${c_idx}"; return 2
    fi
    if [[ "$op" != "1" || "$on" != "0" || "$mp" != "1" ]]; then
        infra_err "w3_baseline_mismatch_${c_idx}"; return 2
    fi
    if [[ "$mn" == "1" ]]; then KILL_REASON="$want_reason"; return 1; fi
    if [[ "$mn" == "0" ]]; then KILL_REASON="survived_${mode}_rejected"; return 0; fi
    infra_err "w3_neg_unexpected_${c_idx}"; return 2
}

# 17-20. Dedicated I4/I5 timeout, client shutdown, read>0, and write==rlen mutants
chk_i5_timeout_sd() {
    local out="$WORK/c_i5.out"
    rm -f "$out"
    set +e
    "$WORK/mtls_srv_mut" --selftest-i5 > "$out" 2>&1
    SERVER_RC=$?
    CLIENT1_RC=na
    CLIENT_RC=na
    if [[ "$SERVER_RC" -ge 124 ]]; then infra_err "i5_signal_${SERVER_RC}"; return 2; fi
    if [[ "$SERVER_RC" -eq 1 ]] && grep -q "FAIL: i5_timeout_ssl_error accepted as ok" "$out"; then
        KILL_REASON="timeout_ssl_error_accepted_as_ok"
        return 1
    fi
    if [[ "$SERVER_RC" -eq 0 ]]; then KILL_REASON="survived_i5_selftest"; return 0; fi
    infra_err "i5_unexpected_rc_${SERVER_RC}"; return 2
}

chk_i5_client_sd() {
    local out="$WORK/c_i5_cli.out"
    rm -f "$out"
    set +e
    "$WORK/mtls_srv_mut" --selftest-i5 > "$out" 2>&1
    SERVER_RC=$?
    CLIENT1_RC=na
    CLIENT_RC=na
    if [[ "$SERVER_RC" -ge 124 ]]; then infra_err "i5_cli_signal_${SERVER_RC}"; return 2; fi
    if [[ "$SERVER_RC" -eq 1 ]] && grep -q "FAIL: i5_client_nst_sd0 accepted" "$out"; then
        KILL_REASON="client_nst_incomplete_shutdown_accepted"
        return 1
    fi
    if [[ "$SERVER_RC" -eq 0 ]]; then KILL_REASON="survived_i5_cli_selftest"; return 0; fi
    infra_err "i5_cli_unexpected_rc_${SERVER_RC}"; return 2
}

chk_i5_read_pos() {
    local out="$WORK/c_i5_rd.out"
    rm -f "$out"
    set +e
    "$WORK/mtls_srv_mut" --selftest-i5 > "$out" 2>&1
    SERVER_RC=$?
    CLIENT1_RC=na
    CLIENT_RC=na
    if [[ "$SERVER_RC" -ge 124 ]]; then infra_err "i5_rd_signal_${SERVER_RC}"; return 2; fi
    if [[ "$SERVER_RC" -eq 1 ]] && grep -q "FAIL: i5_normal_read0 accepted" "$out"; then
        KILL_REASON="normal_read0_accepted_as_ok"
        return 1
    fi
    if [[ "$SERVER_RC" -eq 0 ]]; then KILL_REASON="survived_i5_rd_selftest"; return 0; fi
    infra_err "i5_rd_unexpected_rc_${SERVER_RC}"; return 2
}

chk_i5_write_full() {
    local out="$WORK/c_i5_wr.out"
    rm -f "$out"
    set +e
    "$WORK/mtls_srv_mut" --selftest-i5 > "$out" 2>&1
    SERVER_RC=$?
    CLIENT1_RC=na
    CLIENT_RC=na
    if [[ "$SERVER_RC" -ge 124 ]]; then infra_err "i5_wr_signal_${SERVER_RC}"; return 2; fi
    if [[ "$SERVER_RC" -eq 1 ]] && grep -q "FAIL: i5_normal_short_write accepted" "$out"; then
        KILL_REASON="normal_short_write_accepted_as_ok"
        return 1
    fi
    if [[ "$SERVER_RC" -eq 0 ]]; then KILL_REASON="survived_i5_wr_selftest"; return 0; fi
    infra_err "i5_wr_unexpected_rc_${SERVER_RC}"; return 2
}

# 21. Major A1 expired mTLS leaf DER wipe mutant
chk_hs_expired_leaf_der_wipe() {
    local out="$WORK/c_hs_exp.out"
    rm -f "$out"
    set +e
    "$ROOT_DIR/tests/build/SafrSSL.Tls13HandshakeTests" > "$out" 2>&1
    SERVER_RC=$?
    CLIENT1_RC=na
    CLIENT_RC=na
    if [[ "$SERVER_RC" -ge 124 ]]; then infra_err "hs_exp_signal_${SERVER_RC}"; return 2; fi
    if [[ "$SERVER_RC" -eq 1 ]] && grep -qxF "FAIL_REASON: expired_mtls_leaf_der_not_wiped" "$out" && \
        grep -qxF "FAIL: mtlsPsk.requiredTicketResumesRestoresPeerCertAndFingerprint" "$out"; then
        KILL_REASON="expired_mtls_leaf_der_not_wiped"
        return 1
    fi
    if [[ "$SERVER_RC" -eq 0 ]]; then KILL_REASON="survived_expired_leaf_der"; return 0; fi
    infra_err "hs_exp_unexpected_rc_${SERVER_RC}"; return 2
}

PASS=0
FAIL=0

run_mutant() {
    local name="$1" file="$2" build_kind="$3" checker="$4" perl_expr="$5"
    echo "================================================================"
    echo "MUTANT: $name  FILE: $file"
    restore_file "$file"
    restore_arts
    perl -0777 -i -pe "$perl_expr" "$file"
    if cmp -s "$WORK/bak_src/$file" "$file"; then
        echo "ERROR: mutant $name did not change $file!" >&2
        restore_file "$file"
        FAIL=$((FAIL + 1))
        return 0
    fi
    diff -u "$WORK/bak_src/$file" "$file" > "$WORK/diff_${name}.txt" || true
    head -n 16 "$WORK/diff_${name}.txt"

    local BUILD_RC=na CHECKER_RC=0
    CLIENT1_RC=na; CLIENT_RC=na; SERVER_RC=na; ORIG_EVAL=na; MUT_EVAL=na; KILL_REASON="none"
    set +e
    if [[ "$build_kind" == "libssl" ]]; then
        rebuild_libssl > "$WORK/b_${name}.log" 2>&1; BUILD_RC=$?
    elif [[ "$build_kind" == "cli" ]]; then
        rebuild_cli > "$WORK/b_${name}.log" 2>&1; BUILD_RC=$?
    elif [[ "$build_kind" == "mtls_srv" ]]; then
        rebuild_mtls_srv > "$WORK/b_${name}.log" 2>&1; BUILD_RC=$?
    elif [[ "$build_kind" == "hs_tests" ]]; then
        rebuild_hs_tests > "$WORK/b_${name}.log" 2>&1; BUILD_RC=$?
    elif [[ "$build_kind" == "none" ]]; then
        BUILD_RC=na
    fi
    if [[ "$BUILD_RC" == "0" || ( "$build_kind" == "none" && "$BUILD_RC" == "na" ) ]]; then
        if $checker > "$WORK/chk_${name}.log" 2>&1; then
            CHECKER_RC=0
        else
            CHECKER_RC=$?
        fi
    else
        CHECKER_RC=na
        KILL_REASON="INFRA:build_failed"
    fi
    set -e
    echo "BUILD_RC=$BUILD_RC CLIENT1_RC=$CLIENT1_RC CLIENT_RC=$CLIENT_RC SERVER_RC=$SERVER_RC CHECKER_RC=$CHECKER_RC ORIG_EVAL=$ORIG_EVAL MUT_EVAL=$MUT_EVAL KILL_REASON=$KILL_REASON"
    if [[ ( "$BUILD_RC" == "0" || ( "$build_kind" == "none" && "$BUILD_RC" == "na" ) ) && "$CHECKER_RC" -eq 1 && "$KILL_REASON" != INFRA:* && "$KILL_REASON" != "none" ]]; then
        PASS=$((PASS + 1))
        echo "MUTANT_STATUS: KILLED ($KILL_REASON)"
    else
        FAIL=$((FAIL + 1))
        echo "MUTANT_STATUS: FAILED (BUILD_RC=$BUILD_RC CLIENT_RC=$CLIENT_RC SERVER_RC=$SERVER_RC CHECKER_RC=$CHECKER_RC KILL_REASON=$KILL_REASON)" >&2
        tail -n 10 "$WORK/b_${name}.log" 2>/dev/null || true
    fi
    restore_file "$file"
    restore_arts
}

{
    echo "=== SAFRSSL#72 ROUND 5 MUTATION PROOF LOG (21 MUTANTS) ==="
    echo "REPO_HEAD=$(git rev-parse HEAD)"
    echo "BACKUP_DIR=$WORK"

    # 1-2. Split SSL_OP_NO_TICKET single-guard mutants
    run_mutant M_CABI_NO_TICKET_STORE src/CAbi/LibSslCore.clef libssl chk_no_ticket_store \
        's/if not s\.IsQuic && \(s\.OptionsMask &&& SSL_OP_NO_TICKET\) = 0 then getConnTicketStoreOpt s/if not s.IsQuic then getConnTicketStoreOpt s/ || die "no match"'
    run_mutant M_CABI_NO_TICKET_ISSUE src/CAbi/LibSslCore.clef libssl chk_no_ticket_issue \
        's/(&& not s\.IsQuic\s*\n\s*)&& \(s\.OptionsMask &&& SSL_OP_NO_TICKET\) = 0/$1&& true/ || die "no match"'

    # 3-4. Full-invariant NST rollback mutants (srv1 alive)
    run_mutant M_CABI_NST_ROLLBACK_DEFERRED src/CAbi/LibSslCore.clef libssl "chk_9l_rollback flush_fail 3 deferred_flush_fail_ticket_resumed" \
        's/(let rollbackPendingNstLocked.*?\| Some store ->\s*\n\s*)let _ = Handshake\.serverRetireTicketSlotWith zeroizeIntBuf store slotIdx gen/$1()/s || die "no match"'
    run_mutant M_CABI_NST_ROLLBACK_IMMEDIATE src/CAbi/LibSslCore.clef libssl "chk_9l_rollback immediate_epipe 5 immediate_epipe_ticket_resumed" \
        's/(elif fl = SSL_ERROR_SYSCALL then\s*\n\s*if acquireConnTicketLock s then\s*\n\s*)let _ = Handshake\.serverRetireLastIssuedTicketWith zeroizeIntBuf conn/$1()/ || die "no match"'

    # 5. SSL_LIFECYCLE copyIntArray regression
    run_mutant M_CABI_SSL_LIFECYCLE_ALLOC src/CAbi/LibSslCore.clef libssl chk_ssl_lifecycle \
        's/s\.Groups <- c\.Groups/s.Groups <- copyIntArray c.Groups/ || die "no match"'

    # 6. Resumed mTLS leaf DER restore
    run_mutant M_HS_RESUMED_LEAF_DER src/Tls13/Handshake.clef libssl chk_resumed_leaf_der \
        's/conn\.PeerLeafDer\.Len <- slot\.PeerLeafDerLen/conn.PeerLeafDer.Len <- 0/ || die "no match"'

    # 7-8. B4 CLI ordering guards
    run_mutant M_CLI_KU_APP_BEFORE_DONE src/Cli/TlsCmds.clef cli chk_b4b_early_app \
        's/if not kuDone then(\s*\n\s*Console\.ewriteln "safrssl s_client: KeyUpdate requested but peer sent application data)/if false then$1/ || die "no match"'
    run_mutant M_CLI_APP_BEFORE_TICKET src/Cli/TlsCmds.clef cli chk_b4c_app_before_ticket \
        's/if not reconnectFlag \|\| gotTicket then/if true then/ || die "no match"'

    # 9. Full Cloudflare OpenSSL predicate
    run_mutant M_MATRIX_CLOUDFLARE tests/run-openssl-interop-matrix.sh none chk_matrix_cloudflare \
        's/grep -qxF "Negotiated TLS1\.3 group: X25519MLKEM768"/grep -qF "Negotiated TLS1.3 group: X25519MLKEM768"/ || die "no match"'

    # 10. PSK 0x0029 age-field header bounds
    run_mutant M_MATRIX_PSK_HEADER_BOUNDS tests/run-openssl-interop-matrix.sh none chk_matrix_psk_bounds \
        's/p \+ 4 \+ idlen \+ 4 <= ident_end/p + 4 + idlen <= ident_end/ || die "no match"'

    # 11-14. Four independent PSK equality mutants (9f, 9g, 9h, 9i)
    run_mutant M_MATRIX_PSK_BIND_9F tests/run-openssl-interop-matrix.sh none "chk_matrix_w3_pred 9f tid 9f_mismatched_psk_accepted" \
        's/"\$W3A_TID" == "\$W3A_OFFER"/"\$W3A_TID" != ""/ || die "no match"'
    run_mutant M_MATRIX_PSK_BIND_9G tests/run-openssl-interop-matrix.sh none "chk_matrix_w3_pred 9g tid 9g_mismatched_psk_accepted" \
        's/"\$W3B_TID" == "\$W3B_OFFER"/"\$W3B_TID" != ""/ || die "no match"'
    run_mutant M_MATRIX_PSK_BIND_9H tests/run-openssl-interop-matrix.sh none "chk_matrix_w3_pred 9h tid 9h_mismatched_psk_accepted" \
        's/"\$W3C_TID" == "\$W3C_OFFER"/"\$W3C_TID" != ""/ || die "no match"'
    run_mutant M_MATRIX_PSK_BIND_9I tests/run-openssl-interop-matrix.sh none "chk_matrix_w3_pred 9i tid 9i_mismatched_psk_accepted" \
        's/"\$W3D_TID" == "\$W3D_OFFER"/"\$W3D_TID" != ""/ || die "no match"'

    # 15-16. Two independent rc=1 exactness mutants (9f, 9h)
    run_mutant M_MATRIX_RC1_9F tests/run-openssl-interop-matrix.sh none "chk_matrix_w3_pred 9f rc1 9f_non_1_rc_accepted" \
        's/("\$RC1" -eq 0 && "\$RC2" )(-eq 1)( && "\$SRC" -eq 0 \]\] && \[\[ -n "\$W3A_TID")/$1-ne 0$3/ || die "no match"'
    run_mutant M_MATRIX_RC1_9H tests/run-openssl-interop-matrix.sh none "chk_matrix_w3_pred 9h rc1 9h_non_1_rc_accepted" \
        's/("\$RC1" -eq 0 && "\$RC2" )(-eq 1)( && "\$SRC" -eq 0 \]\] && \[\[ -n "\$W3C_TID")/$1-ne 0$3/ || die "no match"'

    # 17. Dedicated I4/I5 timeout SSL_shutdown error check mutant
    run_mutant M_CABI_I5_TIMEOUT_SD_OK tests/cabi_libssl_mtls_resumption_server.c mtls_srv chk_i5_timeout_sd \
        's/int sd_ok = \(sd == 0 \|\| sd == 1 \|\| \(sd < 0 && sd_err == SSL_ERROR_SYSCALL\)\) \? 1 : 0;/(void)sd; (void)sd_err; int sd_ok = 1;/ || die "no match"'

    # 18. Dedicated I5 one_client_nst_cycle shutdown check mutant
    run_mutant M_CABI_I5_CLIENT_SD_OK tests/cabi_libssl_mtls_resumption_server.c mtls_srv chk_i5_client_sd \
        's/static int eval_client_nst_shutdown_ok\(int sd\) \{\s*\n\s*return \(sd == 1\) \? 1 : 0;\s*\n\}/static int eval_client_nst_shutdown_ok(int sd) { (void)sd; return 1; }/s || die "no match"'

    # 19. Dedicated I5 normal read_rc > 0 check mutant
    run_mutant M_CABI_I5_READ_POS tests/cabi_libssl_mtls_resumption_server.c mtls_srv chk_i5_read_pos \
        's/(if \(fault_kind == 0\) \{\s*\n\s*)return \(read_rc > 0 && \(rlen == 0 \|\| write_rc == \(int\)rlen\) && sd == 1\) \? 1 : 0;/$1(void)read_rc;\n        return ((rlen == 0 || write_rc == (int)rlen) && sd == 1) ? 1 : 0;/ || die "no match"'

    # 20. Dedicated I5 normal write_rc == (int)rlen check mutant
    run_mutant M_CABI_I5_WRITE_FULL tests/cabi_libssl_mtls_resumption_server.c mtls_srv chk_i5_write_full \
        's/(if \(fault_kind == 0\) \{\s*\n\s*)return \(read_rc > 0 && \(rlen == 0 \|\| write_rc == \(int\)rlen\) && sd == 1\) \? 1 : 0;/$1(void)rlen; (void)write_rc;\n        return (read_rc > 0 && sd == 1) ? 1 : 0;/ || die "no match"'

    # 21. Major A1 expired mTLS leaf DER wipe mutant
    run_mutant M_HS_EXPIRED_LEAF_DER_WIPE src/Tls13/Handshake.clef hs_tests chk_hs_expired_leaf_der_wipe \
        's/(if slotExpired then.*?store\.WipeBuf slot\.PeerLeafFingerprint\s*\n\s*)store\.WipeBuf slot\.PeerLeafDer/$1()/s || die "no match"'

    echo "=== RESTORE & DETERMINISTIC VERIFICATION ==="
    restore_all
    sha256sum -c "$WORK/src_before.sha256" && echo "SRC_HASH_MATCH=OK"
    sha256sum -c "$WORK/art_before.sha256" && echo "ART_HASH_MATCH=OK"
    echo "=== MUTATION SUMMARY: $PASS killed, $FAIL failed ==="
} 2>&1 | tee "$MUT_LOG"

grep -qxF "=== MUTATION SUMMARY: 21 killed, 0 failed ===" "$MUT_LOG"
grep -qxF "SRC_HASH_MATCH=OK" "$MUT_LOG"
grep -qxF "ART_HASH_MATCH=OK" "$MUT_LOG"
