#!/usr/bin/env bash
# SafrSSL#14: Zero-Python OpenSSL test/recipes/* (405-recipe) Qualification Harness
#   1. Validates 1-to-1 catalog completeness & 5-column schema (including per-recipe
#      evidence_pattern) between tests/openssl_recipes_manifest.tsv and
#      openssl-oracle/test/recipes/*.t (exact 405 == 405, 0 missing, 0 stale, 0 phantom gates)
#   2. Compiles ONE pinned SafrSSL CLI executable (src/Cli/build/SafrSSL.Cli) shared across
#      G_CLI, G_TLSPROXY, G_RETIRED_NEG, and JSON artifact SHA-256 bindings
#   3. Executes every bound live SafrSSL qualification gate + G_RETIRED_NEG (dynamic/static/
#      ASan+LSan probe, all 4 90-test_shlibload scenarios, wire-level TLS 1.2/SSLv3/comp fatal
#      alerts + permanent SAFRSSL_ERR_R_HANDLE_RETIRED, live openssl s_client -tls1_2 exact
#      protocol_version alert 70 check, and 6 exact-policy CLI refusals)
#   4. Verifies EVERY non-OOS recipe's evidence_pattern against its bound gate log and
#      computes unexplained_skips dynamically (never hardcoded)
#   5. Emits machine-readable build/openssl-recipes-qualification.json (pure awk, zero Python)
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OPENSSL_ORACLE_DIR="${OPENSSL_ORACLE_DIR:-/home/hhh/repos/openssl-oracle}"
MANIFEST="${SAFRSSL_RECIPES_MANIFEST:-$ROOT_DIR/tests/openssl_recipes_manifest.tsv}"
REPORT_OUT="${SAFRSSL_QUAL_REPORT_OUT:-$ROOT_DIR/build/openssl-recipes-qualification.json}"
LOG_DIR="${SAFRSSL_QUAL_LOG_DIR:-}"
OSSL_BIN="${OSSL_BIN:-$(command -v openssl)}"
SAFRSSL_BIN="${SAFRSSL_BIN:-$ROOT_DIR/src/Cli/build/SafrSSL.Cli}"
export SAFRSSL_BIN

WORK="$(mktemp -d /tmp/safrssl-14-qual.XXXXXX)"
BG_PIDS=()
cleanup() {
    for p in "${BG_PIDS[@]:-}"; do
        kill "$p" 2>/dev/null || true
    done
    rm -rf "$WORK"
}
trap cleanup EXIT

cd "$ROOT_DIR"
mkdir -p "$(dirname "$REPORT_OUT")" "$WORK/gates"
if [[ -n "$LOG_DIR" ]]; then
    mkdir -p "$LOG_DIR/gates"
fi

GATE_FAILURES=0
PASS=0
FAIL=0
check() {
    local ok="$1"
    local desc="$2"
    if [[ "$ok" == "1" ]]; then
        PASS=$((PASS + 1))
        echo "  [PASS] $desc"
    else
        FAIL=$((FAIL + 1))
        echo "  [FAIL] $desc" >&2
    fi
}

VALID_GATES="G_LIBCRYPTO G_LIBSSL G_TLSPROXY G_CLI G_SLHDSA G_PKIX G_PKCS G_TLS13_CORE G_POLICY_KDF G_THREADS_ASN1 G_RETIRED_NEG"

echo "=== 1. Validate 100% 1-to-1 OpenSSL test/recipes/*.t catalog completeness ==="
if [[ ! -d "$OPENSSL_ORACLE_DIR/test/recipes" ]]; then
    echo "ERROR: OpenSSL oracle recipes directory not found: $OPENSSL_ORACLE_DIR/test/recipes" >&2
    exit 1
fi
ls "$OPENSSL_ORACLE_DIR/test/recipes"/*.t | xargs -n1 basename | sort > "$WORK/oracle_recipes.txt"
awk -F'\t' 'NR>1 { print $1 }' "$MANIFEST" > "$WORK/manifest_raw.txt"
sort "$WORK/manifest_raw.txt" > "$WORK/manifest_sorted.txt"
sort -u "$WORK/manifest_raw.txt" > "$WORK/manifest_uniq.txt"

ORACLE_CNT="$(wc -l < "$WORK/oracle_recipes.txt")"
MANIFEST_CNT="$(wc -l < "$WORK/manifest_raw.txt")"
UNIQ_CNT="$(wc -l < "$WORK/manifest_uniq.txt")"
MISSING_CNT="$(comm -23 "$WORK/oracle_recipes.txt" "$WORK/manifest_sorted.txt" | wc -l)"
EXTRA_CNT="$(comm -13 "$WORK/oracle_recipes.txt" "$WORK/manifest_sorted.txt" | wc -l)"

check "$([[ "$ORACLE_CNT" -gt 0 && "$MANIFEST_CNT" -eq "$ORACLE_CNT" && "$UNIQ_CNT" -eq "$ORACLE_CNT" && "$MISSING_CNT" -eq 0 && "$EXTRA_CNT" -eq 0 ]] && echo 1 || echo 0)" \
    "Manifest 1-to-1 set equality with openssl-oracle/test/recipes/*.t (oracle=$ORACLE_CNT, manifest=$MANIFEST_CNT, uniq=$UNIQ_CNT, missing=$MISSING_CNT, extra=$EXTRA_CNT)"

SCHEMA_REPORT="$(awk -F'\t' -v vg="$VALID_GATES" '
BEGIN {
    n = split(vg, a, " ");
    for (i = 1; i <= n; i++) ok_gate[a[i]] = 1;
    err_hdr = 0; err_cols = 0; err_out = 0; err_pgate = 0; err_oosgate = 0; err_pat = 0; err_rat = 0;
}
NR == 1 {
    if ($0 != "recipe\toutcome\tgate_id\tevidence_pattern\trationale") err_hdr++;
    next;
}
{
    if (NF != 5) { err_cols++; next; }
    o = $2; g = $3; pat = $4; rat = $5;
    if (rat == "") err_rat++;
    if (o == "DIRECT_PASS" || o == "PQ_ADAPTED_PASS" || o == "RETIRED_LEGACY_NEGATIVE") {
        if (!(g in ok_gate)) err_pgate++;
        lit = pat;
        gsub(/[^A-Za-z0-9]/, "", lit);
        if (pat == "" || pat == "NONE" || length(pat) < 12 || length(lit) < 12) err_pat++;
        if (pat ~ /(passed[= ]*[0-9]+|[0-9]+ passed|failed[= ]*0|Gate Summary:|Oracle Summary:|ALL_.*_PASSED|ORACLE_OK)/) err_pat++;
    } else if (o == "OUT_OF_SCOPE_OPENSSL_INTERNAL") {
        if (g != "NONE") err_oosgate++;
        if (pat != "NONE") err_pat++;
    } else {
        err_out++;
    }
}
END {
    tot = err_hdr + err_cols + err_out + err_pgate + err_oosgate + err_pat + err_rat;
    printf "total=%d hdr=%d cols=%d outcome=%d phantom_gate=%d oos_gate=%d pattern=%d empty_rationale=%d\n",
           tot, err_hdr, err_cols, err_out, err_pgate, err_oosgate, err_pat, err_rat;
}
' "$MANIFEST")"
SCHEMA_ERRS="$(echo "$SCHEMA_REPORT" | awk '{ split($1, a, "="); print a[2] }')"
EMPTY_RAT_CNT="$(echo "$SCHEMA_REPORT" | awk '{ split($8, a, "="); print a[2] }')"
check "$([[ "$SCHEMA_ERRS" -eq 0 ]] && echo 1 || echo 0)" \
    "Manifest 5-column schema & gate bindings valid ($SCHEMA_REPORT)"

if [[ "$FAIL" -ne 0 ]]; then
    echo "=== Qualification ABORTED on manifest integrity failure (pass=$PASS, fail=$FAIL) ===" >&2
    exit 1
fi

# Pin ONE single CLI executable used across G_CLI, G_TLSPROXY, G_RETIRED_NEG, and JSON artifact bindings
if [[ "${SAFRSSL_QUAL_SKIP_CLI_BUILD:-0}" != "1" ]]; then
    mkdir -p "$(dirname "$SAFRSSL_BIN")"
    clef compile --no-cache src/Cli/SafrSSL.Cli.fidproj -o "$SAFRSSL_BIN"
fi
if [[ ! -x "$SAFRSSL_BIN" ]]; then
    echo "ERROR: pinned SAFRSSL_BIN missing or not executable: $SAFRSSL_BIN" >&2
    exit 1
fi
echo "Pinned SAFRSSL_BIN=$SAFRSSL_BIN ($(sha256sum "$SAFRSSL_BIN" | awk '{print $1}'))"

: > "$WORK/gate_results.tsv"

run_gate() {
    local gid="$1"
    local cmd="$2"
    local log="$WORK/gates/${gid}.log"
    echo "=== Gate $gid ==="
    set +e
    bash -c "$cmd" > "$log" 2>&1
    local rc=$?
    set -e
    if [[ -n "$LOG_DIR" ]]; then
        cp "$log" "$LOG_DIR/gates/${gid}.log"
    fi
    local tail_line
    tail_line="$(grep -E '(Gate Summary|SUMMARY:|passed=|PASSED|ALL_)' "$log" | tail -n 1 | tr '\t\r\n' '   ' || true)"
    if [[ -z "$tail_line" ]]; then
        tail_line="$(tail -n 1 "$log" | tr '\t\r\n' '   ' || true)"
    fi
    if [[ "$rc" -eq 0 ]]; then
        printf '%s\t%d\tPASS\t%s\n' "$gid" "$rc" "$tail_line" >> "$WORK/gate_results.tsv"
        check "1" "Gate $gid passed ($tail_line)"
    else
        GATE_FAILURES=$((GATE_FAILURES + 1))
        printf '%s\t%d\tFAIL\t%s\n' "$gid" "$rc" "$tail_line" >> "$WORK/gate_results.tsv"
        check "0" "Gate $gid failed (rc=$rc; $tail_line)"
        tail -n 20 "$log" >&2 || true
    fi
}

if [[ "${SAFRSSL_QUAL_FAST_NEG_ONLY:-0}" != "1" && "${SAFRSSL_QUAL_TAP_SELFTEST_ONLY:-0}" != "1" ]]; then
    mkdir -p tests/build
    run_gate G_LIBCRYPTO   "bash tests/run-libcrypto-cabi-oracle.sh"
    run_gate G_LIBSSL      "mkdir -p '$WORK/libssl_sub' && rc=0; SAFRSSL_ORACLE_LOG_DIR='$WORK/libssl_sub' bash tests/run-libssl-cabi-oracle.sh || rc=\$?; if [[ -f '$WORK/libssl_sub/cabi_libssl_dyn.log' ]]; then echo '=== cabi_libssl_consumer per-assertion log ==='; cat '$WORK/libssl_sub/cabi_libssl_dyn.log'; fi; exit \$rc"
    run_gate G_CLI         "SAFRSSL_BIN='$SAFRSSL_BIN' bash tests/run-cli-openssl-oracle.sh"
    run_gate G_TLSPROXY    "SAFRSSL_BIN='$SAFRSSL_BIN' bash tests/run-tlsproxy-sslrecords-oracle.sh"
    run_gate G_SLHDSA      "clef compile tests/PkixTests.fidproj -o tests/build/SafrSSL.PkixTests && tests/build/SafrSSL.PkixTests && bash tests/run-slhdsa-12set-openssl-oracle.sh tests/build/SafrSSL.PkixTests"
    run_gate G_PKIX        "clef compile tests/PkixChainTests.fidproj -o tests/build/SafrSSL.PkixChainTests && tests/build/SafrSSL.PkixChainTests && bash tests/run-pkix-openssl-oracle.sh tests/build/SafrSSL.PkixChainTests"
    run_gate G_PKCS        "bash tests/run-pkcs-openssl-oracle.sh && bash tests/run-pkcs12-cms-openssl-oracle.sh"
    run_gate G_TLS13_CORE  "clef compile tests/Tls13RecordTests.fidproj -o tests/build/SafrSSL.Tls13RecordTests && bash tests/run-tls13-record-oracle.sh && clef compile tests/Tls13KeyScheduleTests.fidproj -o tests/build/SafrSSL.Tls13KeyScheduleTests && bash tests/run-tls13-keyschedule-oracle.sh && clef compile tests/Tls13HandshakeCodecTests.fidproj -o tests/build/SafrSSL.Tls13HandshakeCodecTests && bash tests/run-tls13-handshake-codec-oracle.sh && clef compile tests/Tls13HandshakeTests.fidproj -o tests/build/SafrSSL.Tls13HandshakeTests && bash tests/run-tls13-handshake-oracle.sh"
    run_gate G_POLICY_KDF  "clef compile tests/SymmetricPolicyTests.fidproj -o tests/build/SafrSSL.SymmetricPolicyTests && tests/build/SafrSSL.SymmetricPolicyTests && bash tests/run-symmetric-policy-openssl-oracle.sh tests/build/SafrSSL.SymmetricPolicyTests && clef compile tests/KdfPolicyTests.fidproj -o tests/build/SafrSSL.KdfPolicyTests && tests/build/SafrSSL.KdfPolicyTests && bash tests/run-kdf-policy-openssl-oracle.sh tests/build/SafrSSL.KdfPolicyTests"
    run_gate G_THREADS_ASN1 "clef compile tests/CAbiThreadTests.fidproj -o tests/build/CAbiThreadTests && tests/build/CAbiThreadTests && clef compile tests/Asn1CodecTests.fidproj -o tests/build/Asn1CodecTests && tests/build/Asn1CodecTests"
fi

if [[ "${SAFRSSL_QUAL_TAP_SELFTEST_ONLY:-0}" != "1" ]]; then
echo "=== Gate G_RETIRED_NEG (live retired-legacy negative rejection + 90-test_shlibload + TLS 1.2 wire & exact CLI refusals) ==="
NEG_LOG="$WORK/gates/G_RETIRED_NEG.log"
set +e
(
    set -euo pipefail
    "$OSSL_BIN" genpkey -algorithm ML-DSA-65 -out "$WORK/neg_srv.key" 2>/dev/null
    "$OSSL_BIN" req -x509 -new -key "$WORK/neg_srv.key" -subj "/CN=neg.safrssl.test" -days 30 \
        -addext "basicConstraints=critical,CA:FALSE" \
        -addext "keyUsage=critical,digitalSignature" \
        -addext "extendedKeyUsage=serverAuth" \
        -addext "subjectAltName=DNS:neg.safrssl.test,DNS:localhost,IP:127.0.0.1" \
        -out "$WORK/neg_srv.pem" 2>/dev/null
    "$OSSL_BIN" ecparam -name prime256v1 -genkey -noout -out "$WORK/neg_p256.key" 2>/dev/null
    "$OSSL_BIN" req -x509 -new -key "$WORK/neg_p256.key" -subj "/CN=Legacy-P256" -days 30 \
        -out "$WORK/neg_p256.pem" 2>/dev/null

    cc -std=c11 -Wall -Wextra -Werror -O2 -Iinclude \
        tests/retired_legacy_negative_probe.c \
        -Lbuild -Wl,-rpath,"$ROOT_DIR/build" -lssl -lcrypto \
        -o "$WORK/retired_neg_dyn"
    cc -std=c11 -Wall -Wextra -Werror -O2 -Iinclude \
        tests/retired_legacy_negative_probe.c \
        build/libssl.a build/libcrypto.a -lpthread \
        -o "$WORK/retired_neg_static"
    cc -std=c11 -Wall -Wextra -Werror -g -O1 -fsanitize=address,leak -fno-omit-frame-pointer -Iinclude \
        tests/retired_legacy_negative_probe.c \
        -Lbuild -Wl,-rpath,"$ROOT_DIR/build" -lssl -lcrypto \
        -o "$WORK/retired_neg_lsan"
    # Standalone 4-process 90-test_shlibload probe linked ONLY with -ldl (ZERO direct -lssl/-lcrypto DT_NEEDED)
    cc -std=c11 -Wall -Wextra -Werror -O2 \
        tests/shlibload_probe.c -ldl \
        -o "$WORK/shlibload_probe"

    echo "--- 90-test_shlibload: verify zero direct libssl/libcrypto DT_NEEDED & run 4 isolated OS processes ---"
    readelf -d "$WORK/shlibload_probe" > "$WORK/shlib_readelf.txt"
    grep -q 'Dynamic section' "$WORK/shlib_readelf.txt"
    grep -q 'NEEDED' "$WORK/shlib_readelf.txt"
    set +e
    SHLIB_DIRECT_DEPS="$(grep -cE 'NEEDED.*lib(ssl|crypto)\.so' "$WORK/shlib_readelf.txt")"
    SHLIB_GREP_RC=$?
    set -e
    echo "  shlibload_probe direct libssl/libcrypto DT_NEEDED count=${SHLIB_DIRECT_DEPS:-<error>} (grep_rc=$SHLIB_GREP_RC)"
    if [[ "$SHLIB_GREP_RC" -ne 1 || "$SHLIB_DIRECT_DEPS" != "0" ]]; then
        echo "  [FAIL] shlibload_probe DT_NEEDED scan failed (grep_rc=$SHLIB_GREP_RC count=${SHLIB_DIRECT_DEPS:-<empty>})" >&2
        exit 1
    fi
    LD_LIBRARY_PATH="$ROOT_DIR/build" "$WORK/shlibload_probe" crypto-first "$ROOT_DIR/build"
    LD_LIBRARY_PATH="$ROOT_DIR/build" "$WORK/shlibload_probe" ssl-first "$ROOT_DIR/build"
    LD_LIBRARY_PATH="$ROOT_DIR/build" "$WORK/shlibload_probe" just-crypto "$ROOT_DIR/build"
    LD_LIBRARY_PATH="$ROOT_DIR/build" "$WORK/shlibload_probe" dso-ref "$ROOT_DIR/build"
    echo "  [PASS] 90-test_shlibload (4 isolated processes: crypto-first, ssl-first, just-crypto, dso-ref; zero direct libssl/libcrypto DT_NEEDED; checked dlclose==0)"

    echo "--- retired_legacy_negative_probe (dynamic) ---"
    DYN_NEG="$("$WORK/retired_neg_dyn" "$WORK/neg_srv.pem" "$WORK/neg_srv.key" "$WORK/neg_p256.pem")"
    echo "$DYN_NEG"
    echo "$DYN_NEG" | grep -qxF "retired_legacy_negative_probe: passed=14, failed=0"

    echo "--- retired_legacy_negative_probe (static sealed libcrypto.a + libssl.a) ---"
    STAT_NEG="$("$WORK/retired_neg_static" "$WORK/neg_srv.pem" "$WORK/neg_srv.key" "$WORK/neg_p256.pem")"
    echo "$STAT_NEG"
    echo "$STAT_NEG" | grep -qxF "retired_legacy_negative_probe: passed=14, failed=0"

    echo "--- retired_legacy_negative_probe (ASan+LSan zero-leak) ---"
    LSAN_NEG="$(LSAN_OPTIONS=detect_leaks=1 ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 "$WORK/retired_neg_lsan" "$WORK/neg_srv.pem" "$WORK/neg_srv.key" "$WORK/neg_p256.pem")"
    echo "$LSAN_NEG"
    echo "$LSAN_NEG" | grep -qxF "retired_legacy_negative_probe: passed=14, failed=0"

    echo "--- Live OpenSSL 4.1.1 s_client -tls1_2 downgrade refusal against pinned SafrSSL.Cli s_server ---"
    PICK_PORT=24611
    for p in $(seq 24611 24699); do
        if ! ss -ltn "( sport = :$p )" 2>/dev/null | grep -q ":$p"; then
            PICK_PORT="$p"; break
        fi
    done
    "$SAFRSSL_BIN" s_server -accept "127.0.0.1:$PICK_PORT" -cert "$WORK/neg_srv.pem" -key "$WORK/neg_srv.key" -naccept 1 > "$WORK/srv_tls12_neg.log" 2>&1 &
    SPID=$!
    for _ in $(seq 1 40); do
        ss -ltn "( sport = :$PICK_PORT )" 2>/dev/null | grep -q ":$PICK_PORT" && break
        sleep 0.05
    done
    set +e
    printf 'Q\n' | "$OSSL_BIN" s_client -connect "127.0.0.1:$PICK_PORT" -tls1_2 -ign_eof > "$WORK/ossl_tls12_cli.log" 2>&1
    TLS12_CLI_RC=$?
    kill "$SPID" 2>/dev/null || true
    wait "$SPID" 2>/dev/null || true
    set -e
    echo "openssl s_client -tls1_2 rc=$TLS12_CLI_RC"
    cat "$WORK/ossl_tls12_cli.log"
    # Strict exact peer-alert assertion: MUST exit non-zero AND show RFC 8446 alert 70 (protocol_version) and Cipher is (NONE)
    [[ "$TLS12_CLI_RC" -ne 0 ]]
    grep -qF 'tlsv1 alert protocol version' "$WORK/ossl_tls12_cli.log"
    grep -qF 'SSL alert number 70' "$WORK/ossl_tls12_cli.log"
    grep -qF 'Cipher is (NONE)' "$WORK/ossl_tls12_cli.log"

    echo "--- Live pinned SafrSSL.Cli exact-policy retired-algorithm refusals (rc=2 + start-of-line anchored exact algorithm diagnostic) ---"
    check_cli_neg() {
        local want_rc="$1"
        local want_re="$2"
        shift 2
        set +e
        "$SAFRSSL_BIN" "$@" > "$WORK/cli_neg.out" 2>&1
        local brc=$?
        set -e
        echo "  safrssl $* -> rc=$brc | $(tr '\n' ' ' < "$WORK/cli_neg.out")"
        [[ "$brc" -eq "$want_rc" ]]
        grep -qE "$want_re" "$WORK/cli_neg.out"
    }
    check_cli_neg 2 "^SAFRSSL_POLICY_ERROR \\[TIER_RED\\] \\(genpkey -algorithm RSA\\): Algorithm 'RSA' is Tier Red" genpkey -algorithm RSA
    check_cli_neg 2 "^SAFRSSL_POLICY_ERROR \\[TIER_RED\\] \\(genpkey -algorithm EC\\): Algorithm 'EC' is Tier Red" genpkey -algorithm EC
    check_cli_neg 2 "^SAFRSSL_POLICY_ERROR \\[TIER_RED\\] \\(genpkey -algorithm DSA\\): Algorithm 'DSA' is Tier Red" genpkey -algorithm DSA
    check_cli_neg 2 "^SAFRSSL_POLICY_ERROR \\[TIER_RED\\] \\(enc\\): Symmetric cipher '-des-cbc' is Tier Red" enc -des-cbc -in /dev/null -out "$WORK/bad_enc.out"
    check_cli_neg 2 "^SAFRSSL_POLICY_ERROR \\[TIER_RED\\] \\(enc\\): Symmetric cipher '-rc4' is Tier Red" enc -rc4 -in /dev/null -out "$WORK/bad_enc.out"
    check_cli_neg 2 "^SAFRSSL_POLICY_ERROR \\(dgst MD5\\): TIER_AMBER_OPT_IN_REQUIRED:" dgst -md5 /dev/null

    echo "G_RETIRED_NEG_ALL_PASSED: shlib_4proc=1 dyn=14/0 static=14/0 lsan=14/0 tls12_alert70=1 cli_exact_policy=6/6"
) > "$NEG_LOG" 2>&1
NEG_RC=$?
set -e
if [[ -n "$LOG_DIR" ]]; then
    cp "$NEG_LOG" "$LOG_DIR/gates/G_RETIRED_NEG.log"
fi
NEG_TAIL="$(tail -n 1 "$NEG_LOG" | tr '\t\r\n' '   ' || true)"
if [[ "$NEG_RC" -eq 0 ]]; then
    printf 'G_RETIRED_NEG\t0\tPASS\t%s\n' "$NEG_TAIL" >> "$WORK/gate_results.tsv"
    check "1" "Gate G_RETIRED_NEG passed ($NEG_TAIL)"
else
    GATE_FAILURES=$((GATE_FAILURES + 1))
    printf 'G_RETIRED_NEG\t%d\tFAIL\t%s\n' "$NEG_RC" "$NEG_TAIL" >> "$WORK/gate_results.tsv"
    check "0" "Gate G_RETIRED_NEG failed (rc=$NEG_RC; $NEG_TAIL)"
    cat "$NEG_LOG" >&2
fi

# Verify per-recipe evidence_pattern against executed gate log(s)
echo "=== 2. Verify per-recipe evidence_pattern anchors against live gate logs ==="
: > "$WORK/recipe_evidence.tsv"
UNMATCHED_EVIDENCE_CNT=0
EVIDENCE_CHECKED_CNT=0
while IFS=$'\t' read -r r_name r_out r_gate r_pat r_rat; do
    [[ "$r_name" == "recipe" ]] && continue
    if [[ "$r_out" == "OUT_OF_SCOPE_OPENSSL_INTERNAL" ]]; then
        printf '%s\t%s\t%s\t%s\t0\tOUT_OF_SCOPE\t%s\n' "$r_name" "$r_out" "$r_gate" "$r_pat" "$r_rat" >> "$WORK/recipe_evidence.tsv"
        continue
    fi
    gate_log="$WORK/gates/${r_gate}.log"
    if [[ ! -f "$gate_log" ]]; then
        # In fast-neg-only mode, check only G_RETIRED_NEG unless another gate log was supplied via SAFRSSL_QUAL_EXISTING_LOG_DIR
        if [[ -n "${SAFRSSL_QUAL_EXISTING_LOG_DIR:-}" && -f "${SAFRSSL_QUAL_EXISTING_LOG_DIR}/${r_gate}.log" ]]; then
            gate_log="${SAFRSSL_QUAL_EXISTING_LOG_DIR}/${r_gate}.log"
        elif [[ "${SAFRSSL_QUAL_FAST_NEG_ONLY:-0}" == "1" ]]; then
            continue
        fi
    fi
    EVIDENCE_CHECKED_CNT=$((EVIDENCE_CHECKED_CNT + 1))
    fail_hit=0
    too_broad=0
    if [[ -f "$gate_log" ]]; then
        mcnt="$(grep -Ec "$r_pat" "$gate_log" || true)"
        fail_hit="$(grep -E "$r_pat" "$gate_log" | grep -cE '\[FAIL\]|^FAIL:' || true)"
        total_lines="$(wc -l < "$gate_log")"
        if [[ "$total_lines" -gt 4 && $((mcnt * 2)) -ge "$total_lines" ]]; then
            too_broad=1
        fi
    else
        mcnt=0
    fi
    if [[ "$mcnt" -ge 1 && "$fail_hit" -eq 0 && "$too_broad" -eq 0 ]]; then
        printf '%s\t%s\t%s\t%s\t%d\tGATE_VERIFIED\t%s\n' "$r_name" "$r_out" "$r_gate" "$r_pat" "$mcnt" "$r_rat" >> "$WORK/recipe_evidence.tsv"
    else
        UNMATCHED_EVIDENCE_CNT=$((UNMATCHED_EVIDENCE_CNT + 1))
        echo "  [EVIDENCE-MISS] recipe=$r_name gate=$r_gate mcnt=$mcnt fail_hit=$fail_hit too_broad=$too_broad pattern=$r_pat" >&2
        printf '%s\t%s\t%s\t%s\t0\tFAIL\t%s\n' "$r_name" "$r_out" "$r_gate" "$r_pat" "$r_rat" >> "$WORK/recipe_evidence.tsv"
    fi
done < "$MANIFEST"

check "$([[ "$EVIDENCE_CHECKED_CNT" -gt 0 && "$UNMATCHED_EVIDENCE_CNT" -eq 0 ]] && echo 1 || echo 0)" \
    "Per-recipe evidence_pattern matching verified against live gate logs (checked=$EVIDENCE_CHECKED_CNT, unmatched=$UNMATCHED_EVIDENCE_CNT)"
fi

# Scan ALL gate logs with a strict TAP 13 parser (Perl + TAP::Parser; zero Python):
#   - Detects zero plans (1..0, 1..00, 1..0 # SKIP) AND zero-padded nonzero plans with SKIP (1..01 # SKIP)
#   - Rejects mid-stream bare `ok` lines, unnumbered test points, and non-consecutive point numbering (1..N)
#   - Reconciles every TAP stream with `TAP::Parser` (parse_errors==0, is_good_plan, failed==0)
#   - Enforces the exact complete non-duplicated SAFRSSL-ADL-04 exemption set at G_TLSPROXY stream 1 points 1..7 & 19
#     and exact 0 skips on G_TLSPROXY stream 2 (run-70-test-tls13-wire-mutations.t, 1..24)
audit_tap13_log() {
    local gid="$1"
    local glog="$2"
    perl -MTAP::Parser -e '
        use strict;
        use warnings;
        my ($gid, $path) = @ARGV;
        open(my $fh, "<", $path) or die "Cannot open $path: $!\n";

        sub is_tap_skip_directive {
            my ($s) = @_;
            my $esc = 0;
            my $len = length($s);
            for (my $i = 0; $i < $len; $i++) {
                my $ch = substr($s, $i, 1);
                if ($esc) { $esc = 0; next; }
                if ($ch eq "\\") { $esc = 1; next; }
                if ($ch eq "#") {
                    my $tail = substr($s, $i + 1);
                    $tail =~ s/^\s+//;
                    return (lc($tail) =~ /^skip/) ? 1 : 0;
                }
            }
            return 0;
        }

        my $explained = 0;
        my $unexplained = 0;
        my $in_stream = 0;
        my $stream_idx = 0;
        my $stream_plan = -1;
        my $stream_pts = 0;
        my $expected_pt = 1;
        my $saw_prove_ok = 0;
        my $stream_tap = "";
        my @stream_plans;
        my %seen_pt;

        my $finish_stream = sub {
            return if $stream_plan < 0;
            if ($stream_pts != $stream_plan) {
                $unexplained++;
                print STDERR "  [TAP-PLAN-MISMATCH] gate=$gid stream=$stream_idx plan=$stream_plan observed_points=$stream_pts\n";
            } elsif ($stream_plan > 0 && $stream_tap ne "") {
                my $parser = TAP::Parser->new({ tap => $stream_tap });
                while (defined(my $res = $parser->next)) { }
                my $want_skip = ($gid eq "G_TLSPROXY" && $stream_idx == 1) ? 8 : 0;
                if ($parser->parse_errors != 0 || !$parser->is_good_plan || $parser->failed != 0 ||
                    $parser->actual_passed != $stream_plan || $parser->skipped != $want_skip) {
                    $unexplained++;
                    print STDERR sprintf(
                        "  [TAP-PARSER-REJECT] gate=%s stream=%d errors=%d good_plan=%d failed=%d passed=%d skipped=%d want_skip=%d\n",
                        $gid, $stream_idx, scalar($parser->parse_errors), ($parser->is_good_plan ? 1 : 0),
                        $parser->failed, $parser->actual_passed, $parser->skipped, $want_skip
                    );
                }
            }
            $in_stream = 0;
            $stream_plan = -1;
            $stream_pts = 0;
            $expected_pt = 1;
            $stream_tap = "";
        };

        while (my $raw = <$fh>) {
            $raw =~ s/\r?\n$//;
            my $line = $raw;
            $line =~ s/^\s+//;

            if ($line =~ /^Bail out!/i) {
                if ($in_stream || $stream_idx > 0 || $gid eq "G_TLSPROXY") {
                    $unexplained++;
                    print STDERR "  [TAP-BAIL-OUT] gate=$gid stream=$stream_idx line=$raw\n";
                    $stream_tap .= "$line\n" if $in_stream;
                }
                next;
            }
            if ($line =~ /^1\.\.0+(?:\s|$|#)/) {
                $finish_stream->() if $stream_plan >= 0;
                $stream_idx++;
                push @stream_plans, 0;
                $unexplained++;
                print STDERR "  [UNEXPLAINED-TAP-SKIP] gate=$gid line=$raw\n";
                next;
            }
            if ($line =~ /^1\.\.(0*[1-9][0-9]*)(?:\s|$|#)/) {
                $finish_stream->() if $stream_plan >= 0;
                my $n_str = $1;
                my $n_val = int($n_str);
                $stream_idx++;
                push @stream_plans, $n_val;
                $in_stream = 1;
                $stream_plan = $n_val;
                $stream_pts = 0;
                $expected_pt = 1;
                $saw_prove_ok = 0;
                $stream_tap = "1..$n_val\n";
                if ($n_str =~ /^0/ || is_tap_skip_directive($line) || lc($line) =~ /^1\.\.[0-9]+\s+skip/) {
                    $unexplained++;
                    print STDERR "  [UNEXPLAINED-TAP-PLAN-SKIP] gate=$gid line=$raw\n";
                }
                next;
            }
            if ($line =~ /^(?:not\s+)?ok(?:[^A-Za-z0-9_]|$)/) {
                if ($line eq "ok") {
                    if ($raw eq "ok" && $in_stream && $stream_pts == $stream_plan && $stream_plan > 0 && !$saw_prove_ok) {
                        $saw_prove_ok = 1;
                        $finish_stream->();
                    } elsif ($in_stream || $stream_idx > 0 || $gid eq "G_TLSPROXY") {
                        $unexplained++;
                        print STDERR "  [TAP-BARE-OK-MIDSTREAM] gate=$gid stream=$stream_idx pts=$stream_pts plan=$stream_plan line=$raw\n";
                    }
                    next;
                }
                if ($line =~ /^not\s+ok/) {
                    if ($in_stream || $stream_idx > 0 || $gid eq "G_TLSPROXY" || is_tap_skip_directive($line)) {
                        $unexplained++;
                        print STDERR "  [TAP-NOT-OK] gate=$gid stream=$stream_idx line=$raw\n";
                    }
                    next;
                }
                if (!$in_stream) {
                    if ($stream_idx > 0 || $gid eq "G_TLSPROXY" || is_tap_skip_directive($line) || $line =~ /^ok\s+\d+(?:\s|$|#|-)/) {
                        $unexplained++;
                        print STDERR "  [TAP-STRAY-OK] gate=$gid line=$raw\n";
                    }
                    next;
                }
                if ($line =~ /^ok\s+([0-9]+)(?:\s|$|#|-)/) {
                    my $pt_raw = $1;
                    if ($pt_raw ne "$expected_pt") {
                        $unexplained++;
                        print STDERR "  [TAP-NONCONSECUTIVE-POINT] gate=$gid stream=$stream_idx expected=$expected_pt got=$pt_raw line=$raw\n";
                    }
                    $stream_pts++;
                    $expected_pt++;
                    $stream_tap .= "$line\n";
                } else {
                    $unexplained++;
                    print STDERR "  [TAP-UNNUMBERED-POINT] gate=$gid stream=$stream_idx line=$raw\n";
                    $stream_pts++;
                    $expected_pt++;
                }

                if (is_tap_skip_directive($line)) {
                    if ($gid eq "G_TLSPROXY" && $stream_idx == 1 && (
                        $raw =~ /^ok [1-7] #\s*[Ss][Kk][Ii][Pp]\s+SAFRSSL-ADL-04 permanently excludes SSLv3\/TLS 1\.1\/TLS 1\.2\/DTLS 1\.x \(Tier Red\)$/ ||
                        $raw =~ /^ok 19 #\s*[Ss][Kk][Ii][Pp]\s+SAFRSSL-ADL-04 permanently excludes DTLS 1\.2 \(Tier Red\)$/
                    )) {
                        my ($pt) = ($raw =~ /^ok (\d+)/);
                        if (!$seen_pt{$pt}) {
                            $seen_pt{$pt} = 1;
                            $explained++;
                        } else {
                            $unexplained++;
                            print STDERR "  [UNEXPLAINED-TAP-SKIP] gate=$gid line=$raw (duplicate exemption point $pt)\n";
                        }
                    } else {
                        $unexplained++;
                        print STDERR "  [UNEXPLAINED-TAP-SKIP] gate=$gid line=$raw\n";
                    }
                }
                next;
            }
        }
        close($fh);
        $finish_stream->() if $stream_plan >= 0;

        if ($gid eq "G_TLSPROXY") {
            if (scalar(@stream_plans) != 2 || $stream_plans[0] != 37 || $stream_plans[1] != 31) {
                $unexplained++;
                print STDERR "  [TAP-PLAN-MISMATCH] gate=G_TLSPROXY required=1..37,1..31 observed=" . join(",", @stream_plans) . "\n";
            }
            for my $rp (1, 2, 3, 4, 5, 6, 7, 19) {
                if (!$seen_pt{$rp}) {
                    $unexplained++;
                    print STDERR "  [MISSING-TAP-EXEMPTION] gate=G_TLSPROXY missing authorized ADL-04 skip point $rp\n";
                }
            }
        } elsif (scalar(@stream_plans) > 1) {
            $unexplained++;
            print STDERR "  [TAP-MULTI-STREAM] gate=$gid observed_plans=" . join(",", @stream_plans) . "\n";
        }
        print "$explained $unexplained\n";
    ' "$gid" "$glog"
}

run_tap13_selftest() {
    local tdir="$WORK/tap_selftest"
    mkdir -p "$tdir"

    # 1. Positive control: valid 2-stream G_TLSPROXY log (37 with 8 ADL-04 skips + 24 with 0 skips)
    {
        echo "1..37"
        for i in 1 2 3 4 5 6 7; do
            echo "ok $i # skip SAFRSSL-ADL-04 permanently excludes SSLv3/TLS 1.1/TLS 1.2/DTLS 1.x (Tier Red)"
        done
        for i in $(seq 8 18); do
            echo "ok $i - positive control $i"
        done
        echo "ok 19 # skip SAFRSSL-ADL-04 permanently excludes DTLS 1.2 (Tier Red)"
        for i in $(seq 20 37); do
            echo "ok $i - positive control $i"
        done
        echo "ok"
        echo "1..31"
        for i in $(seq 1 31); do
            echo "ok $i - wire mutation $i"
        done
        echo "ok"
    } > "$tdir/pos_tlsproxy.log"
    local res_pos
    res_pos="$(audit_tap13_log G_TLSPROXY "$tdir/pos_tlsproxy.log" 2>/dev/null)"
    [[ "$res_pos" == "8 0" ]] || { echo "TAP13 selftest FAIL: pos_tlsproxy got '$res_pos' (want '8 0')" >&2; return 1; }

    # 2. Positive control: backslash-escaped \# skip is description text, not a directive
    printf '1..1\nok 1 - literal \\# skip in description\nok\n' > "$tdir/pos_escaped.log"
    local res_esc
    res_esc="$(audit_tap13_log G_CLI "$tdir/pos_escaped.log" 2>/dev/null)"
    [[ "$res_esc" == "0 0" ]] || { echo "TAP13 selftest FAIL: pos_escaped got '$res_esc' (want '0 0')" >&2; return 1; }

    # 3. Negative control: zero-padded nonzero TAP plan with SKIP (1..01 # SKIP ...)
    printf '1..01 # SKIP hidden zero-padded plan\nok 1 - dummy\n' > "$tdir/neg_zeropad_plan.log"
    local res_zp
    res_zp="$(audit_tap13_log G_CLI "$tdir/neg_zeropad_plan.log" 2>/dev/null)"
    [[ "$(echo "$res_zp" | awk '{print $2}')" -ge 1 ]] || { echo "TAP13 selftest FAIL: neg_zeropad_plan was not rejected ($res_zp)" >&2; return 1; }

    # 4. Negative control: mid-stream bare `ok` line
    printf '1..2\nok 1 - first\nok\nok 2 - second\n' > "$tdir/neg_bare_ok.log"
    local res_bare
    res_bare="$(audit_tap13_log G_CLI "$tdir/neg_bare_ok.log" 2>/dev/null)"
    [[ "$(echo "$res_bare" | awk '{print $2}')" -ge 1 ]] || { echo "TAP13 selftest FAIL: neg_bare_ok was not rejected ($res_bare)" >&2; return 1; }

    # 5. Negative control: non-consecutive numbering (gap 1 -> 3) with exact scanner diagnostic
    printf '1..2\nok 1 - first\nok 3 - skipped number\n' > "$tdir/neg_gap.log"
    local res_gap
    res_gap="$(audit_tap13_log G_CLI "$tdir/neg_gap.log" 2>"$tdir/neg_gap.err")"
    [[ "$(echo "$res_gap" | awk '{print $2}')" -ge 1 ]] && grep -qF '[TAP-NONCONSECUTIVE-POINT]' "$tdir/neg_gap.err" \
        || { echo "TAP13 selftest FAIL: neg_gap missing [TAP-NONCONSECUTIVE-POINT] ($res_gap)" >&2; return 1; }

    # 6. Negative control: duplicate point numbering (1 -> 1) with exact scanner diagnostic
    printf '1..2\nok 1 - first\nok 1 - duplicate\n' > "$tdir/neg_dup.log"
    local res_dup
    res_dup="$(audit_tap13_log G_CLI "$tdir/neg_dup.log" 2>"$tdir/neg_dup.err")"
    [[ "$(echo "$res_dup" | awk '{print $2}')" -ge 1 ]] && grep -qF '[TAP-NONCONSECUTIVE-POINT]' "$tdir/neg_dup.err" \
        || { echo "TAP13 selftest FAIL: neg_dup missing [TAP-NONCONSECUTIVE-POINT] ($res_dup)" >&2; return 1; }

    # 6b. Negative control: leading-zero point number (ok 01), accepted by TAP::Parser, caught solely by scanner's consecutive-point guard
    printf '1..1\nok 01 - leading zero point\n' > "$tdir/neg_leadzero_pt.log"
    local res_lz
    res_lz="$(audit_tap13_log G_CLI "$tdir/neg_leadzero_pt.log" 2>"$tdir/neg_leadzero_pt.err")"
    [[ "$(echo "$res_lz" | awk '{print $2}')" -ge 1 ]] && grep -qF '[TAP-NONCONSECUTIVE-POINT]' "$tdir/neg_leadzero_pt.err" \
        || { echo "TAP13 selftest FAIL: neg_leadzero_pt was not rejected ($res_lz)" >&2; return 1; }

    # 7. Negative control: unnumbered TAP point
    printf '1..2\nok 1 - first\nok - missing number\n' > "$tdir/neg_unnum.log"
    local res_unnum
    res_unnum="$(audit_tap13_log G_CLI "$tdir/neg_unnum.log" 2>/dev/null)"
    [[ "$(echo "$res_unnum" | awk '{print $2}')" -ge 1 ]] || { echo "TAP13 selftest FAIL: neg_unnum was not rejected ($res_unnum)" >&2; return 1; }

    # 8. Negative control: duplicate trailing bare `ok` after completed stream
    printf '1..1\nok 1 - first\nok\nok\n' > "$tdir/neg_dup_bare_ok.log"
    local res_dbare
    res_dbare="$(audit_tap13_log G_CLI "$tdir/neg_dup_bare_ok.log" 2>/dev/null)"
    [[ "$(echo "$res_dbare" | awk '{print $2}')" -ge 1 ]] || { echo "TAP13 selftest FAIL: neg_dup_bare_ok was not rejected ($res_dbare)" >&2; return 1; }

    # 9. Negative control: multiple TAP plans in non-G_TLSPROXY gate (single-stream enforcement)
    printf '1..1\nok 1 - first\n1..1\nok 1 - second\n' > "$tdir/neg_multistream.log"
    local res_ms
    res_ms="$(audit_tap13_log G_CLI "$tdir/neg_multistream.log" 2>/dev/null)"
    [[ "$(echo "$res_ms" | awk '{print $2}')" -ge 1 ]] || { echo "TAP13 selftest FAIL: neg_multistream was not rejected ($res_ms)" >&2; return 1; }

    # 10. Negative control: Bail out! inside an active TAP stream
    {
        echo "1..37"
        for i in 1 2 3 4 5 6 7; do
            echo "ok $i # skip SAFRSSL-ADL-04 permanently excludes SSLv3/TLS 1.1/TLS 1.2/DTLS 1.x (Tier Red)"
        done
        for i in $(seq 8 18); do
            echo "ok $i - positive control $i"
        done
        echo "ok 19 # skip SAFRSSL-ADL-04 permanently excludes DTLS 1.2 (Tier Red)"
        for i in $(seq 20 37); do
            echo "ok $i - positive control $i"
        done
        echo "ok"
        echo "1..31"
        for i in $(seq 1 6); do
            echo "ok $i - wire mutation $i"
        done
        echo "Bail out! aborted mid-stream"
        for i in $(seq 7 31); do
            echo "ok $i - wire mutation $i"
        done
        echo "ok"
    } > "$tdir/neg_bailout.log"
    local res_bail
    res_bail="$(audit_tap13_log G_TLSPROXY "$tdir/neg_bailout.log" 2>/dev/null)"
    [[ "$(echo "$res_bail" | awk '{print $2}')" -ge 1 ]] || { echo "TAP13 selftest FAIL: neg_bailout was not rejected ($res_bail)" >&2; return 1; }

    return 0
}

TAP13_SELFTEST_OK="$(run_tap13_selftest && echo 1 || echo 0)"
check "$TAP13_SELFTEST_OK" "TAP 13 parser self-test passed (valid 2-stream + escaped-# positive; zero-padded plan skip, mid-stream bare ok, gap, duplicate, unnumbered, multi-stream, and Bail out! all rejected)"
if [[ "${SAFRSSL_QUAL_TAP_SELFTEST_ONLY:-0}" == "1" ]]; then
    echo "=== TAP 13 self-test-only mode complete: pass=$PASS, fail=$FAIL ==="
    [[ "$FAIL" -eq 0 ]]
    exit 0
fi

EXPLAINED_SUBTEST_SKIPS=0
UNEXPLAINED_LOG_SKIPS=0
for gid in $VALID_GATES; do
    glog="$WORK/gates/${gid}.log"
    if [[ ! -f "$glog" && -n "${SAFRSSL_QUAL_EXISTING_LOG_DIR:-}" && -f "${SAFRSSL_QUAL_EXISTING_LOG_DIR}/${gid}.log" ]]; then
        glog="${SAFRSSL_QUAL_EXISTING_LOG_DIR}/${gid}.log"
    fi
    [[ ! -f "$glog" ]] && continue
    tap_report="$(audit_tap13_log "$gid" "$glog")"
    g_exp="$(echo "$tap_report" | awk '{print $1}')"
    g_unexp="$(echo "$tap_report" | awk '{print $2}')"
    EXPLAINED_SUBTEST_SKIPS=$((EXPLAINED_SUBTEST_SKIPS + g_exp))
    UNEXPLAINED_LOG_SKIPS=$((UNEXPLAINED_LOG_SKIPS + g_unexp))
done
UNEXPLAINED_SKIPS=$((MISSING_CNT + EMPTY_RAT_CNT + UNMATCHED_EVIDENCE_CNT + UNEXPLAINED_LOG_SKIPS))
check "$([[ "$UNEXPLAINED_LOG_SKIPS" -eq 0 && "$EXPLAINED_SUBTEST_SKIPS" -eq 8 ]] && echo 1 || echo 0)" \
    "TAP skip & plan audit across all gate logs clean (explained_subtest_skips=$EXPLAINED_SUBTEST_SKIPS/8, unexplained_log_skips=$UNEXPLAINED_LOG_SKIPS, unexplained_skips=$UNEXPLAINED_SKIPS)"

if [[ "${SAFRSSL_QUAL_FAST_NEG_ONLY:-0}" == "1" ]]; then
    echo "=== Fast negative-only mode complete: pass=$PASS, fail=$FAIL ==="
    [[ "$FAIL" -eq 0 ]]
    exit 0
fi

echo "=== 3. Emit machine-readable JSON qualification report ($REPORT_OUT) ==="
SAFRSSL_HEAD="$(git rev-parse HEAD)"
OSSL_ORACLE_HEAD="$(git -C "$OPENSSL_ORACLE_DIR" rev-parse HEAD 2>/dev/null || echo unknown)"
HOST_OS="$(uname -s)"
HOST_ARCH="$(uname -m)"
SHA_LIBCRYPTO_SO="$(sha256sum build/libcrypto.so.3 | awk '{print $1}')"
SHA_LIBCRYPTO_A="$(sha256sum build/libcrypto.a | awk '{print $1}')"
SHA_LIBSSL_SO="$(sha256sum build/libssl.so.3 | awk '{print $1}')"
SHA_LIBSSL_A="$(sha256sum build/libssl.a | awk '{print $1}')"
SHA_CLI="$(sha256sum "$SAFRSSL_BIN" | awk '{print $1}')"
SHA_MANIFEST="$(sha256sum "$MANIFEST" | awk '{print $1}')"
SHA_PROBE="$(sha256sum tests/retired_legacy_negative_probe.c | awk '{print $1}')"
SHA_SHLIB_PROBE="$(sha256sum tests/shlibload_probe.c | awk '{print $1}')"
SHA_HARNESS="$(sha256sum tests/run-openssl-recipes-qualification.sh | awk '{print $1}')"

awk -F'\t' \
    -v safrssl_head="$SAFRSSL_HEAD" \
    -v ossl_head="$OSSL_ORACLE_HEAD" \
    -v host_os="$HOST_OS" \
    -v host_arch="$HOST_ARCH" \
    -v sha_lc_so="$SHA_LIBCRYPTO_SO" \
    -v sha_lc_a="$SHA_LIBCRYPTO_A" \
    -v sha_ls_so="$SHA_LIBSSL_SO" \
    -v sha_ls_a="$SHA_LIBSSL_A" \
    -v sha_cli="$SHA_CLI" \
    -v cli_path="$SAFRSSL_BIN" \
    -v sha_manifest="$SHA_MANIFEST" \
    -v sha_probe="$SHA_PROBE" \
    -v sha_shlib_probe="$SHA_SHLIB_PROBE" \
    -v sha_harness="$SHA_HARNESS" \
    -v gate_failures="$GATE_FAILURES" \
    -v unexplained_skips="$UNEXPLAINED_SKIPS" \
    -v explained_subtest_skips="$EXPLAINED_SUBTEST_SKIPS" \
'
function jesc(s) {
    gsub(/\\/, "\\\\", s);
    gsub(/"/, "\\\"", s);
    return s;
}
FNR == NR {
    g_n++;
    g_id[g_n] = $1;
    g_rc[g_n] = $2 + 0;
    g_st[g_n] = $3;
    g_sum[g_n] = $4;
    gate_status[$1] = $3;
    next;
}
{
    r_n++;
    r_name[r_n] = $1;
    r_out[r_n] = $2;
    r_gate[r_n] = $3;
    r_pat[r_n] = $4;
    r_mcnt[r_n] = $5 + 0;
    r_evst[r_n] = $6;
    r_rat[r_n] = $7;
    cnt[$2]++;
    if ($2 == "OUT_OF_SCOPE_OPENSSL_INTERNAL") {
        r_st[r_n] = "OUT_OF_SCOPE";
    } else if (gate_status[$3] == "PASS" && $6 == "GATE_VERIFIED" && ($5 + 0) >= 1) {
        r_st[r_n] = "GATE_VERIFIED";
    } else {
        r_st[r_n] = "FAIL";
        recipe_failures++;
    }
}
END {
    printf "{\n";
    printf "  \"schema\": \"safrssl.openssl-recipes-qualification.v1\",\n";
    printf "  \"host_os\": \"%s\",\n", jesc(host_os);
    printf "  \"host_arch\": \"%s\",\n", jesc(host_arch);
    printf "  \"safrssl_head\": \"%s\",\n", jesc(safrssl_head);
    printf "  \"openssl_oracle_head\": \"%s\",\n", jesc(ossl_head);
    printf "  \"artifacts\": {\n";
    printf "    \"libcrypto_so_3_sha256\": \"%s\",\n", sha_lc_so;
    printf "    \"libcrypto_a_sha256\": \"%s\",\n", sha_lc_a;
    printf "    \"libssl_so_3_sha256\": \"%s\",\n", sha_ls_so;
    printf "    \"libssl_a_sha256\": \"%s\",\n", sha_ls_a;
    printf "    \"safrssl_cli_path\": \"%s\",\n", jesc(cli_path);
    printf "    \"safrssl_cli_sha256\": \"%s\",\n", sha_cli;
    printf "    \"manifest_tsv_sha256\": \"%s\",\n", sha_manifest;
    printf "    \"retired_probe_c_sha256\": \"%s\",\n", sha_probe;
    printf "    \"shlibload_probe_c_sha256\": \"%s\",\n", sha_shlib_probe;
    printf "    \"qualification_sh_sha256\": \"%s\"\n", sha_harness;
    printf "  },\n";
    printf "  \"summary\": {\n";
    printf "    \"total_recipes\": %d,\n", r_n;
    printf "    \"direct_pass\": %d,\n", cnt["DIRECT_PASS"] + 0;
    printf "    \"pq_adapted_pass\": %d,\n", cnt["PQ_ADAPTED_PASS"] + 0;
    printf "    \"retired_legacy_negative\": %d,\n", cnt["RETIRED_LEGACY_NEGATIVE"] + 0;
    printf "    \"out_of_scope_openssl_internal\": %d,\n", cnt["OUT_OF_SCOPE_OPENSSL_INTERNAL"] + 0;
    printf "    \"unexplained_skips\": %d,\n", unexplained_skips + 0;
    printf "    \"explained_subtest_skips\": %d,\n", explained_subtest_skips + 0;
    printf "    \"gate_failures\": %d,\n", gate_failures + 0;
    printf "    \"recipe_failures\": %d\n", recipe_failures + 0;
    printf "  },\n";
    printf "  \"gates\": [\n";
    for (i = 1; i <= g_n; i++) {
        printf "    {\"gate_id\": \"%s\", \"rc\": %d, \"status\": \"%s\", \"summary\": \"%s\"}%s\n",
            jesc(g_id[i]), g_rc[i], jesc(g_st[i]), jesc(g_sum[i]), (i < g_n ? "," : "");
    }
    printf "  ],\n";
    printf "  \"recipes\": [\n";
    for (i = 1; i <= r_n; i++) {
        printf "    {\"recipe\": \"%s\", \"outcome\": \"%s\", \"evidence_gate\": \"%s\", \"evidence_pattern\": \"%s\", \"evidence_match_count\": %d, \"evidence_status\": \"%s\", \"rationale\": \"%s\"}%s\n",
            jesc(r_name[i]), jesc(r_out[i]), jesc(r_gate[i]), jesc(r_pat[i]), r_mcnt[i], jesc(r_st[i]), jesc(r_rat[i]), (i < r_n ? "," : "");
    }
    printf "  ]\n";
    printf "}\n";
}
' "$WORK/gate_results.tsv" "$WORK/recipe_evidence.tsv" > "$REPORT_OUT"

if command -v jq >/dev/null 2>&1; then
    JSON_OK="$(jq -e '.summary.total_recipes == 405 and .summary.unexplained_skips == 0 and .summary.explained_subtest_skips == 8 and .summary.gate_failures == 0 and .summary.recipe_failures == 0 and (.recipes | length) == 405 and (.gates | length) == 11' "$REPORT_OUT" >/dev/null && echo 1 || echo 0)"
else
    JSON_OK="$(node -e 'const fs=require("fs"); const d=JSON.parse(fs.readFileSync(process.argv[1],"utf8")); process.exit(d.summary.total_recipes===405 && d.summary.unexplained_skips===0 && d.summary.explained_subtest_skips===8 && d.summary.gate_failures===0 && d.summary.recipe_failures===0 && d.recipes.length===405 && d.gates.length===11 ? 0 : 1);' "$REPORT_OUT" && echo 1 || echo 0)"
fi
check "$JSON_OK" "Emitted JSON report ($REPORT_OUT) parsed cleanly: total=405, unexplained_skips=$UNEXPLAINED_SKIPS, explained_subtest_skips=$EXPLAINED_SUBTEST_SKIPS, gate_failures=0, recipe_failures=0, gates=11"

echo ""
echo "=== Qualification Report SHA-256 ==="
sha256sum "$REPORT_OUT"
echo "=== SafrSSL#14 OpenSSL Recipes Qualification Summary: passed=$PASS, failed=$FAIL ==="
[[ "$FAIL" -eq 0 ]]
