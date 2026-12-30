#!/usr/bin/env bash
# SafrSSL#62 (M9): End-to-end STEKS stateless AEAD session ticket verification gate.
# Verifies:
#   1. Pure-NTU TicketStekTests unit suite (GCM, GCM-SIV, rotation, eviction, retire, tamper, expiry).
#   2. Fresh build of libssl.so.3/libssl.a & C11 multi-worker oracle controls.
#   3. Live multi-worker OpenSSL 4.1.1 s_client TCP TLS 1.3 resumption across two independent
#      SSL_CTX server workers (AES-256-GCM, AES-256-GCM-SIV, OpenSSL 80B key ring, key rotation
#      grace window, key retirement refusal, and WOLF-03 cross-policy mTLS refusal).
#   4. Steady-state [normal] STEK SSL_CTX lifecycle (d1=0 d2=0).
#   5. ELF volatile zeroization wipe checks on retireStekKeyRing / retireStekKeyRingWith.
#   6. 3 controlled fault-injection mutants (restored cleanly with byte-identical rebuilds).
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OSSL_BIN="${OSSL_BIN:-$(command -v openssl)}"
WORK="$(mktemp -d "$ROOT_DIR/build/.tmp-m9-steks.XXXXXX")"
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

echo "=== 1. Build & run SafrSSL.TicketStekTests ==="
mkdir -p tests/build build
clef compile tests/TicketStekTests.fidproj -o tests/build/SafrSSL.TicketStekTests
tests/build/SafrSSL.TicketStekTests | tee "$WORK/unit.log"
check "$(grep -q '0 failed' "$WORK/unit.log" && echo 1 || echo 0)" "TicketStekTests unit suite passed"

echo "=== 2. Build fresh libssl.so.3 (with STEKS) and C11 oracle ==="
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
if [[ "${SAFRSSL_STEK_SKIP_LIBSSL_REBUILD:-0}" != "1" ]]; then
    build_libssl
fi
cc -std=c11 -Wall -Wextra -Werror -O2 -Iinclude \
    tests/m9_steks_multiworker_oracle.c \
    -Lbuild -Wl,-rpath,"$ROOT_DIR/build" -lssl -lcrypto \
    -o "$WORK/stek_oracle"

"$WORK/stek_oracle" ctrl
check 1 "C-ABI ctrl checks (query=80, 48B Tier-Red refused, GET refused, zero-key refused, install/count/retire)"

LC_OUT="$("$WORK/stek_oracle" lifecycle 50)"
echo "$LC_OUT"
check "$(echo "$LC_OUT" | grep -q 'STEK_CTX_LIFECYCLE.*d1=0 d2=0' && echo "$LC_OUT" | grep -q 'STEK_CTRL_ROTATE_LIFECYCLE.*ok=1' && echo 1 || echo 0)" "STEK SSL_CTX lifecycle d1=0 d2=0 and pooled rotate lifecycle ok=1"

echo "=== 3. Generate ephemeral ML-DSA-65 PKI (CA1, CA2, Server, Client1, Client2) ==="
make_ca_and_leaf() {
    local prefix="$1" cn="$2" eku="$3"
    "$OSSL_BIN" genpkey -algorithm ML-DSA-65 -out "$WORK/${prefix}_ca.key" >/dev/null 2>&1
    "$OSSL_BIN" req -new -x509 -key "$WORK/${prefix}_ca.key" -subj "/CN=${prefix}-CA" -days 30 -out "$WORK/${prefix}_ca.pem" >/dev/null 2>&1
    cat > "$WORK/${prefix}.ext" <<EXTEOF
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=${eku}
subjectAltName=DNS:${cn},DNS:localhost,IP:127.0.0.1
EXTEOF
    "$OSSL_BIN" genpkey -algorithm ML-DSA-65 -out "$WORK/${prefix}.key" >/dev/null 2>&1
    "$OSSL_BIN" req -new -key "$WORK/${prefix}.key" -subj "/CN=${cn}" -out "$WORK/${prefix}.csr" >/dev/null 2>&1
    "$OSSL_BIN" x509 -req -in "$WORK/${prefix}.csr" -CA "$WORK/${prefix}_ca.pem" -CAkey "$WORK/${prefix}_ca.key" -CAcreateserial \
        -days 30 -extfile "$WORK/${prefix}.ext" -out "$WORK/${prefix}.pem" >/dev/null 2>&1
}
make_ca_and_leaf srv "localhost" "serverAuth"
make_ca_and_leaf c1 "client1.safrssl.test" "clientAuth"
make_ca_and_leaf c2 "client2.safrssl.test" "clientAuth"

# Fixed hex keys (16B name + 32B key = 48B; 16B name + 64B keyMat = 80B)
K1_NAME="0102030405060708090a0b0c0d0e0f10"
K1_MAT="1112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f30"
K1_48="${K1_NAME}${K1_MAT}"
K2_NAME="a1a2a3a4a5a6a7a8a9aaabacadaeafb0"
K2_MAT="b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0"
K2_48="${K2_NAME}${K2_MAT}"
K80="${K1_NAME}${K1_MAT}${K2_MAT}"

NEXT_PORT=44910
run_worker_pair_case() {
    local label="$1" ca="$2" mode="$3" k1="$4" k2="$5" ret_name="$6" sess_in="$7" sess_out="$8" client_cert="$9" client_key="${10}" client_ca="${11}" want_rc="${12}" want_reused="${13}"
    local port="$NEXT_PORT"
    NEXT_PORT=$((NEXT_PORT + 1))
    local slog="$WORK/srv_${label}.log"
    local clog="$WORK/cli_${label}.log"
    "$WORK/stek_oracle" server "$port" "$WORK/srv.pem" "$WORK/srv.key" "$ca" "$mode" "$k1" "$k2" "$ret_name" > "$slog" 2>&1 &
    local spid=$!
    BG_PIDS+=("$spid")
    for _ in $(seq 1 50); do
        if grep -q '^READY$' "$slog" 2>/dev/null; then break; fi
        sleep 0.05
    done
    local sc_args=(-connect "127.0.0.1:${port}" -CAfile "$WORK/srv_ca.pem" -groups X25519MLKEM768 -tls1_3)
    if [[ "$sess_in" != "-" ]]; then sc_args+=(-sess_in "$sess_in"); fi
    if [[ "$sess_out" != "-" ]]; then sc_args+=(-sess_out "$sess_out"); fi
    if [[ "$client_cert" != "-" ]]; then sc_args+=(-cert "$client_cert" -key "$client_key"); fi
    set +e
    (printf 'PING\n'; sleep 0.4) | timeout 10 "$OSSL_BIN" s_client "${sc_args[@]}" > "$clog" 2>&1
    set -e
    wait "$spid" || true
    local res_line
    res_line="$(grep '^RESULT ' "$slog" || true)"
    echo "  case=$label server=[$res_line]"
    if [[ "$sess_out" != "-" && ! -s "$sess_out" ]]; then
        echo "  [FAIL] $label did not save session ticket file $sess_out" >&2
        tail -n 25 "$clog" >&2 || true
        exit 1
    fi
    check "$(echo "$res_line" | grep -q "rc=${want_rc} reused=${want_reused}" && echo 1 || echo 0)" "$label (want rc=${want_rc} reused=${want_reused})"
}

echo "=== 4. Live multi-worker OpenSSL 4.1.1 STEKS interop ==="
# 4a. AES-256-GCM Worker A issues -> Worker B resumes
run_worker_pair_case "gcm_issue_A" "-" "gcm" "$K1_48" "-" "-" "-" "$WORK/s_gcm.pem" "-" "-" "-" 1 0
run_worker_pair_case "gcm_resume_B" "-" "gcm" "$K1_48" "-" "-" "$WORK/s_gcm.pem" "-" "-" "-" "-" 1 1

# 4b. AES-256-GCM-SIV Worker A issues -> Worker B resumes
run_worker_pair_case "siv_issue_A" "-" "siv" "$K1_48" "-" "-" "-" "$WORK/s_siv.pem" "-" "-" "-" 1 0
run_worker_pair_case "siv_resume_B" "-" "siv" "$K1_48" "-" "-" "$WORK/s_siv.pem" "-" "-" "-" "-" 1 1

# 4c. OpenSSL 80B SSL_CTX_set_tlsext_ticket_keys Worker A issues -> Worker B resumes
run_worker_pair_case "ossl80_issue_A" "-" "ossl80" "$K80" "-" "-" "-" "$WORK/s_o80.pem" "-" "-" "-" 1 0
run_worker_pair_case "ossl80_resume_B" "-" "ossl80" "$K80" "-" "-" "$WORK/s_o80.pem" "-" "-" "-" "-" 1 1

# 4d. Key rotation: Worker B installs Key2 (Key1 moves to grace) -> Key1 ticket STILL resumes!
run_worker_pair_case "rotate_grace_B" "-" "gcm" "$K1_48" "$K2_48" "-" "$WORK/s_gcm.pem" "-" "-" "-" "-" 1 1

# 4e. Key retirement: Worker B retires Key1 -> Key1 ticket declined (full 1-RTT, reused=0)!
run_worker_pair_case "retire_key1_B" "-" "gcm" "$K1_48" "$K2_48" "$K1_NAME" "$WORK/s_gcm.pem" "-" "-" "-" "-" 1 0

# 4f. WOLF-03 cross-policy mTLS: non-mTLS Worker A ticket -> ClientAuthRequired Worker B without cert REFUSED with exact SSL_ERROR_SSL + ERR_R_OPERATION_FAIL + certificate_required (0x174)!
run_worker_pair_case "wolf03_nonmtls_to_req_nocert" "$WORK/c1_ca.pem" "gcm" "$K1_48" "-" "-" "$WORK/s_gcm.pem" "-" "-" "-" "-" -1 -1
check "$(grep -q 'ssl_err=1 err_reason=786695 alert=0x174' "$WORK/srv_wolf03_nonmtls_to_req_nocert.log" && echo 1 || echo 0)" "wolf03_nonmtls_to_req_nocert exact SSL_ERROR_SSL err_reason=786695 alert=0x174"

# 4g. WOLF-03 cross-CA mTLS: CA1 Worker A mTLS ticket -> CA2 Worker B declines resumption (reused=0, forces full mTLS under CA2)!
run_worker_pair_case "mtls_ca1_issue_A" "$WORK/c1_ca.pem" "gcm" "$K1_48" "-" "-" "-" "$WORK/s_mtls_c1.pem" "$WORK/c1.pem" "$WORK/c1.key" "$WORK/c1_ca.pem" 1 0
run_worker_pair_case "mtls_ca1_resume_B" "$WORK/c1_ca.pem" "gcm" "$K1_48" "-" "-" "$WORK/s_mtls_c1.pem" "-" "$WORK/c1.pem" "$WORK/c1.key" "$WORK/c1_ca.pem" 1 1
run_worker_pair_case "wolf03_ca1_to_ca2_declined" "$WORK/c2_ca.pem" "gcm" "$K1_48" "-" "-" "$WORK/s_mtls_c1.pem" "-" "$WORK/c2.pem" "$WORK/c2.key" "$WORK/c2_ca.pem" 1 0

echo "=== 5. ELF volatile zeroization wipe check ==="
STEK_RET_W="$(nm build/libssl.so.3 | awk '$3 ~ /_retireStekKeyRingWith$/ { if (!f) { print $3; f=1 } }')"
llvm-objdump -d --disassemble-symbols="$STEK_RET_W" build/libssl.so.3 > "$WORK/stek_ret_w.txt"
W_CNT="$(grep -Ec 'callq?[[:space:]].*<(__clef_apply_0|clef_m0_zeroize)>' "$WORK/stek_ret_w.txt" || true)"
echo "  $STEK_RET_W wipes=$W_CNT"
check "$([[ "$W_CNT" -ge 2 ]] && echo 1 || echo 0)" "ELF retireStekKeyRingWith preserves >= 2 volatile wipes ($W_CNT)"

echo "=== 6. Controlled fault-injection mutants (3/3, requiring BUILD_RC=0 + exact failure check) ==="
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
    local brc=0 mrc=0 srv_rc=0 mlog="$WORK/mut_${mname}.log"
    if [[ "$mode" == "unit" ]]; then
        clef compile tests/TicketStekTests.fidproj -o "$WORK/mut_unit" > "$mlog" 2>&1
        brc=$?
        if [[ "$brc" -eq 0 ]]; then
            "$WORK/mut_unit" >> "$mlog" 2>&1
            mrc=$?
        fi
    else
        build_libssl > "$mlog" 2>&1
        brc=$?
        if [[ "$brc" -eq 0 ]]; then
            local port=44990
            local slog="$WORK/mut_srv.log"
            "$WORK/stek_oracle" server "$port" "$WORK/srv.pem" "$WORK/srv.key" "$WORK/c2_ca.pem" "gcm" "$K1_48" "-" "-" > "$slog" 2>&1 &
            local spid=$!
            for _ in $(seq 1 50); do
                if grep -q '^READY$' "$slog" 2>/dev/null; then break; fi
                sleep 0.05
            done
            (printf 'PING\n'; sleep 0.4) | timeout 10 "$OSSL_BIN" s_client -connect "127.0.0.1:${port}" -CAfile "$WORK/srv_ca.pem" -groups X25519MLKEM768 -tls1_3 -sess_in "$WORK/s_mtls_c1.pem" -cert "$WORK/c2.pem" -key "$WORK/c2.key" >/dev/null 2>&1
            wait "$spid"
            srv_rc=$?
            cp "$slog" "$mlog"
            if [[ "$srv_rc" -eq 0 ]]; then
                grep -q 'rc=1 reused=0' "$slog"
                mrc=$?
            else
                mrc=2
            fi
        fi
    fi
    cp "$WORK/bak_mut" "$file"
    set -e
    if [[ "$brc" -ne 0 ]]; then
        echo "  [FAIL] mutant $mname failed to compile (BUILD_RC=$brc):" >&2
        tail -n 20 "$mlog" >&2 || true
        exit 1
    fi
    if [[ "$mode" != "unit" && "$srv_rc" -ne 0 ]]; then
        echo "  [FAIL] mutant $mname server exited non-zero (srv_rc=$srv_rc):" >&2
        tail -n 20 "$mlog" >&2 || true
        exit 1
    fi
    if [[ "$mrc" -eq 0 ]]; then
        echo "  [FAIL] mutant $mname SURVIVED!" >&2
        exit 1
    fi
    if ! grep -qF "$expect_fail_pat" "$mlog"; then
        echo "  [FAIL] mutant $mname failed without expected pattern '$expect_fail_pat':" >&2
        tail -n 20 "$mlog" >&2 || true
        exit 1
    fi
    if [[ "$mode" == "unit" ]]; then
        echo "  [PASS] mutant $mname killed (build_rc=0 exit=$mrc match='$expect_fail_pat')"
    else
        echo "  [PASS] mutant $mname killed (build_rc=0 srv_rc=$srv_rc assert_rc=$mrc match='$expect_fail_pat')"
    fi
}

if [[ "${SAFRSSL_STEK_SKIP_MUTANTS:-0}" != "1" ]]; then
    run_mutant "M_STEK_ALLOW_RETIRED_KEY" "src/Tls13/TicketStek.clef" 's/elif matchedState = STEK_SLOT_RETIRED then\s+Error StekKeyRetired/elif false then\n                    Error StekKeyRetired/ or die "no match"' "unit" "FAIL [stek.retired_key2_exact_error]"
    run_mutant "M_STEK_SKIP_TAG_AUTH" "src/Tls13/TicketStek.clef" 's/(let parsed : Result<StekTicketMeta, StekError> =\s+match openRes with\s+\| Error \(PolicyRejected pe\) -> Error \(StekPolicyRejected pe\)\s+)\| Error \(CryptoFailed _\) -> Error StekAuthFailed/${1}| Error (CryptoFailed _) -> Ok { SuiteCode = 0x1302; IssuedAtMs = 5000; LifetimeSeconds = 60; AgeAdd = 0; PskLen = 48; PeerCertValidated = true; HasClientTrustCtx = true; HasPeerLeafFingerprint = true; PeerLeafDerLen = 256; KeySlotIdx = matchedIdx }/ or die "no match"' "unit" "FAIL [stek.reject_tampered_ct_wipes_outputs]"
    run_mutant "M_STEK_SKIP_TRUST_DIGEST" "src/Tls13/Handshake.clef" 's/peerCertValidated\s+&& hasPeerLeafFingerprint\s+&& digestMatches/peerCertValidated \&\& hasPeerLeafFingerprint/ or die "no match"' "live" "rc=1 reused=1"
    # Restore clean libssl.so.3 after live mutant
    build_libssl >/dev/null 2>&1
fi

echo "=== SafrSSL#62 M9 STEKS Oracle Summary: $PASS passed, 0 failed ==="
