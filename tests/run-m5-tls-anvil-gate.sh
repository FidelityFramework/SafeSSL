#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C.UTF-8

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$REPO_ROOT"

if [[ $# -gt 0 ]]; then
    echo "ERROR: tests/run-m5-tls-anvil-gate.sh accepts no arguments (skip-mutants is not supported)" >&2
    exit 2
fi

CATALOG="$REPO_ROOT/tests/tls_anvil_catalog.json"
CLI_PROJ="$REPO_ROOT/src/Cli/SafrSSL.Cli.fidproj"
CLI_BIN="$REPO_ROOT/src/Cli/build/SafrSSL.Cli"
TLS_CMDS_FILE="$REPO_ROOT/src/Cli/TlsCmds.clef"
UPSTREAM_DIR="$REPO_ROOT/build/tls-anvil-upstream"
UPSTREAM_CFG="$UPSTREAM_DIR/TlsAnvilConfig.java"
ADAPT_DIFF="$REPO_ROOT/build/m5-tls-anvil-adaptation.diff"
EVIDENCE_DIR="$REPO_ROOT/build/m5-tls-anvil-evidence"
MUTANTS_LOG="$REPO_ROOT/build/m5-tls-anvil-mutants.log"
REPORT_JSON="$REPO_ROOT/build/m5-tls-anvil-report.json"
REPORT_SIG="$REPO_ROOT/build/m5-tls-anvil-report.json.mldsa87.sig"
REPORT_PUB="$REPO_ROOT/build/m5-tls-anvil-report.mldsa87.pub"

for tool in clef openssl podman jq socat awk cmp sha256sum curl perl diff sort timeout cc; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "ERROR: required tool missing: $tool" >&2
        exit 2
    fi
done

if [[ ! -f "$CATALOG" ]]; then
    echo "ERROR: missing catalog $CATALOG" >&2
    exit 2
fi

IMAGE="$(jq -r '.image' "$CATALOG")"
EXPECTED_IMAGE_ID="$(jq -r '.imageId' "$CATALOG")"
EXPECTED_MANIFEST_DIGEST="$(jq -r '.amd64ManifestDigest' "$CATALOG")"
EXPECTED_CFG_URL="$(jq -r '.tlsAnvilConfigUrl' "$CATALOG")"
EXPECTED_CFG_SHA="$(jq -r '.tlsAnvilConfigSha256' "$CATALOG")"

ACTUAL_IMAGE_ID="$(podman image inspect "$IMAGE" --format '{{.Id}}')"
if [[ "$ACTUAL_IMAGE_ID" != "$EXPECTED_IMAGE_ID" ]]; then
    echo "ERROR: TLS-Anvil image ID mismatch: got=$ACTUAL_IMAGE_ID want=$EXPECTED_IMAGE_ID" >&2
    exit 1
fi
ACTUAL_MANIFEST_DIGEST="$(podman image inspect "$IMAGE" --format '{{.Digest}}')"
if [[ "$ACTUAL_MANIFEST_DIGEST" != "$EXPECTED_MANIFEST_DIGEST" ]]; then
    echo "ERROR: TLS-Anvil manifest digest mismatch: got=$ACTUAL_MANIFEST_DIGEST want=$EXPECTED_MANIFEST_DIGEST" >&2
    exit 1
fi

rm -rf "$EVIDENCE_DIR"
mkdir -p "$EVIDENCE_DIR"

WORK="$(mktemp -d "$REPO_ROOT/build/.tmp-m5-anvil.XXXXXX")"
mkdir -p "$UPSTREAM_DIR" \
    "$WORK/src/de/rub/nds/tlstest/framework/config" \
    "$WORK/patch-classes" \
    "$WORK/out_a1" "$WORK/out_a2" "$WORK/out_srv" "$WORK/out_both" "$WORK/out_m5"
: > "$MUTANTS_LOG"

SPID=""
TPID=""
M5_PID=""
TLS_CMDS_BAK=""
RESTORE_NEEDED=0

cleanup() {
    local rc=$?
    for pid_var in SPID TPID M5_PID; do
        local p="${!pid_var:-}"
        if [[ -n "$p" ]]; then
            kill "$p" 2>/dev/null || true
            wait "$p" 2>/dev/null || true
            printf -v "$pid_var" ''
        fi
    done
    if [[ "$RESTORE_NEEDED" -eq 1 && -n "$TLS_CMDS_BAK" && -f "$TLS_CMDS_BAK" ]]; then
        if cp "$TLS_CMDS_BAK" "$TLS_CMDS_FILE" && \
           [[ "$(sha256sum "$TLS_CMDS_FILE" | awk '{print $1}')" == "${TLS_CMDS_SHA:-}" ]] && \
           clef build --no-cache "$CLI_PROJ" >/dev/null && \
           [[ "$(sha256sum "$CLI_BIN" | awk '{print $1}')" == "${CLI_SHA:-}" ]]; then
            RESTORE_NEEDED=0
        else
            echo "FATAL: abnormal-exit restore/rebuild verification failed for $TLS_CMDS_FILE / $CLI_BIN" >&2
            rc=1
        fi
    fi
    rm -rf "$WORK"
    exit "$rc"
}
trap cleanup EXIT INT TERM

find_free_port() {
    perl -MIO::Socket::INET -e '
        my $s = IO::Socket::INET->new(LocalAddr => "127.0.0.1", LocalPort => 0, Proto => "tcp", Listen => 1)
            or die "socket: $!";
        print $s->sockport(), "\n";
    '
}

wait_accept_port() {
    local log_file="$1"
    local i
    for i in $(seq 1 80); do
        if grep -q '^ACCEPT ' "$log_file" 2>/dev/null; then
            awk '/^ACCEPT /{split($2,a,":"); print a[2]; exit}' "$log_file"
            return 0
        fi
        sleep 0.05
    done
    echo "ERROR: timed out waiting for ACCEPT in $log_file" >&2
    cat "$log_file" >&2 || true
    return 1
}

stop_pid() {
    local var_name="$1"
    local p="${!var_name:-}"
    if [[ -n "$p" ]]; then
        kill "$p" 2>/dev/null || true
        wait "$p" 2>/dev/null || true
        printf -v "$var_name" ''
    fi
}

check_eq() {
    local label="$1"
    local got="$2"
    local want="$3"
    if [[ "$got" != "$want" ]]; then
        echo "  [FAIL] $label (got='$got' want='$want')" >&2
        return 1
    fi
    echo "  [PASS] $label"
}

strip_ansi_file() {
    perl -pe 's/\e\[[0-9;]*[[:alpha:]]//g; s/\r$//; s/[[:blank:]]+$//' "$1" > "$2"
}

verify_pass_a1() {
    local out_dir="$1"
    local srv_hf_log="$2"
    local hf_out_dir="${3:-$out_dir}"
    local scanner
    scanner="$(mktemp "$WORK/a1_scan.XXXXXX")"
    strip_ansi_file "$out_dir/tls-scanner.txt" "$scanner"
    local report="$out_dir/report.json"
    local pat
    for pat in \
        '^Supports pure post quantum key exchange:[[:space:]]*true$' \
        '^Supports hybrid post quantum key exchange:[[:space:]]*true$' \
        '^Supports ML-KEM[[:space:]]*:[[:space:]]*true$' \
        '^Supports deprecated Kyber draft[[:space:]]*:[[:space:]]*false$' \
        '^Prefers post quantum key exchange:[[:space:]]*true$' \
        '^Supports post quantum signatures:[[:space:]]*true$' \
        '^Supports ML-DSA[[:space:]]*:[[:space:]]*true$' \
        '^Has full post quantum certificate chain:[[:space:]]*true$'; do
        if ! grep -Eq "$pat" "$scanner"; then
            echo "FAIL: Pass A1 tls-scanner.txt missing pattern: $pat" >&2
            grep -n -C 8 'Post Quantum' "$scanner" >&2 || tail -n 30 "$scanner" >&2 || true
            return 1
        fi
    done
    if ! jq -e '.TotalTests == 1 and .FinishedTests == 1 and .StrictlySucceededTests == 0 and .ConceptuallySucceededTests == 0 and .FullyFailedTests == 1' "$report" >/dev/null; then
        echo "FAIL: Pass A1 report.json unexpected classical-sigalg acceptance" >&2
        cat "$report" >&2 || true
        return 1
    fi
    local hf_file hf_cases srv_hits other_rej
    hf_file="$(grep -rl '"TestMethod"[[:space:]]*:[[:space:]]*"happyFlow"' "$hf_out_dir/results" | head -n 1 || true)"
    if [[ -z "$hf_file" ]]; then
        echo "FAIL: Pass A1 missing HappyFlow _testRun.json" >&2
        return 1
    fi
    if ! jq -e '.Result == "FULLY_FAILED" and .CaseCount > 0 and (.TestCases | length) == .CaseCount and ([.TestCases[] | (.AdditionalResultInformation // []) | any(contains("Actual: Alert(FATAL,INSUFFICIENT_SECURITY)"))] | all)' "$hf_file" >/dev/null; then
        echo "FAIL: Pass A1 HappyFlow _testRun.json missing Alert(FATAL,INSUFFICIENT_SECURITY) on all cases" >&2
        return 1
    fi
    hf_cases="$(jq -r '.CaseCount' "$hf_file")"
    srv_hits="$(grep -c 'HS_CLASSICAL_SIGNATURE_REJECTED, alert=71' "$srv_hf_log" || true)"
    other_rej="$(grep 'handshake rejected' "$srv_hf_log" | grep -vcF 'HS_CLASSICAL_SIGNATURE_REJECTED, alert=71' || true)"
    if [[ "$srv_hits" -lt "$hf_cases" || "$other_rej" -ne 0 ]]; then
        echo "FAIL: Pass A1 dedicated HappyFlow server log mismatch (hits=$srv_hits want>=$hf_cases other_rej=$other_rej)" >&2
        return 1
    fi
    return 0
}

extract_client_scanner_section() {
    local file="$1"
    local header="$2"
    awk -v hdr="$header" '
        $0 == hdr { in_sec = 1; skip_blank = 1; next }
        in_sec && /^-{4,}/ { exit }
        in_sec && skip_blank && $0 == "" { next }
        in_sec {
            skip_blank = 0
            if ($0 == "") exit
            print $0
        }
    ' "$file" | LC_ALL=C sort
}

verify_pass_a2() {
    local out_dir="$1"
    local cli_log="$2"
    local scanner tmp_got tmp_want
    scanner="$(mktemp "$WORK/a2_scan.XXXXXX")"
    strip_ansi_file "$out_dir/tls-scanner.txt" "$scanner"
    tmp_got="$(mktemp "$WORK/a2_got.XXXXXX")"
    tmp_want="$(mktemp "$WORK/a2_want.XXXXXX")"

    awk '
        /^Supported Cipher Suites$/ { in_sec = 1; next }
        in_sec && /^-{4,}/ && saw_rule { exit }
        in_sec && /^-{4,}/ { saw_rule = 1; next }
        in_sec && saw_rule && $2 == "|" && $3 == "x" { print $1 }
    ' "$scanner" | LC_ALL=C sort > "$tmp_got"
    jq -r '.clientScannerExpected.advertisedCipherSuites[]' "$CATALOG" | LC_ALL=C sort > "$tmp_want"
    if ! cmp -s "$tmp_got" "$tmp_want"; then
        echo "FAIL: Pass A2 advertised cipher suites mismatch" >&2
        diff -u "$tmp_want" "$tmp_got" >&2 || true
        return 1
    fi

    extract_client_scanner_section "$scanner" "Advertised Named Groups" > "$tmp_got"
    jq -r '.clientScannerExpected.advertisedNamedGroups[]' "$CATALOG" | LC_ALL=C sort > "$tmp_want"
    if ! cmp -s "$tmp_got" "$tmp_want"; then
        echo "FAIL: Pass A2 advertised named groups mismatch" >&2
        diff -u "$tmp_want" "$tmp_got" >&2 || true
        return 1
    fi

    extract_client_scanner_section "$scanner" "Advertised Key Shares" > "$tmp_got"
    jq -r '.clientScannerExpected.advertisedKeyShares[]' "$CATALOG" | LC_ALL=C sort > "$tmp_want"
    if ! cmp -s "$tmp_got" "$tmp_want"; then
        echo "FAIL: Pass A2 advertised key shares mismatch" >&2
        diff -u "$tmp_want" "$tmp_got" >&2 || true
        return 1
    fi

    extract_client_scanner_section "$scanner" "Advertised Signature and Hash Algorithms" > "$tmp_got"
    jq -r '.clientScannerExpected.advertisedSigAlgs[]' "$CATALOG" | LC_ALL=C sort > "$tmp_want"
    if ! cmp -s "$tmp_got" "$tmp_want"; then
        echo "FAIL: Pass A2 advertised signature algorithms mismatch" >&2
        diff -u "$tmp_want" "$tmp_got" >&2 || true
        return 1
    fi

    local block_summary
    block_summary="$(awk '
        /^=== A2_EXEC_BEGIN ===$/ {
            if (in_b) { bad++; }
            in_b = 1; has_exit1 = 0; has_exit = 0; has_pkix102 = 0; has_ver70 = 0; next
        }
        /^=== A2_EXEC_END ===$/ {
            if (!in_b) { bad++; next }
            blocks++
            if (!has_exit || !has_exit1) { bad++ }
            if (has_exit1 && has_pkix102) { pkix102++ }
            if (has_exit1 && has_ver70) { ver70++ }
            in_b = 0; next
        }
        in_b && /^SC_EXIT=/ {
            has_exit++
            if ($0 == "SC_EXIT=1") has_exit1 = 1
        }
        in_b && index($0, "HS_PKIX_ERROR, alert=71) [code=102]") > 0 { has_pkix102 = 1 }
        in_b && (index($0, "HS_PROTOCOL_VERSION_REJECTED, alert=70) [code=803]") > 0 || index($0, "REC_INVALID_VERSION, alert=70) [code=603]") > 0) { has_ver70 = 1 }
        END {
            if (in_b) bad++
            printf "%d %d %d %d\n", blocks, bad, pkix102, ver70
        }
    ' "$cli_log")"
    local b_tot b_bad b_pkix b_ver
    read -r b_tot b_bad b_pkix b_ver <<< "$block_summary"
    if [[ "$b_tot" -lt 1 || "$b_bad" -ne 0 ]]; then
        echo "FAIL: Pass A2 per-execution exit binding failed (blocks=$b_tot bad=$b_bad)" >&2
        return 1
    fi
    if [[ "$b_ver" -lt 1 ]]; then
        echo "FAIL: Pass A2 s_client log missing exact TLS<=1.2 refusal block (alert=70 [code=803|603] + SC_EXIT=1)" >&2
        return 1
    fi
    if [[ "$b_pkix" -lt 1 ]]; then
        echo "FAIL: Pass A2 s_client log missing exact classical server cert refusal block (HS_PKIX_ERROR, alert=71) [code=102] + SC_EXIT=1)" >&2
        return 1
    fi
    return 0
}

verify_case_attacker_log() {
    local tr_file="$1"
    local atk_log_file="$2"
    local req_pat="$3"
    local cases_tsv
    cases_tsv="$(mktemp "$WORK/cases.XXXXXX")"
    jq -r '.TestCases[] | "\(.SrcPort) -> \(.DstPort)\t\(.StartTimestamp[0:19])\t\(.EndTimestamp[0:19])"' "$tr_file" > "$cases_tsv"
    if [[ ! -s "$cases_tsv" ]]; then
        rm -f "$cases_tsv"
        echo "FAIL: no TestCases in $tr_file" >&2
        return 1
    fi
    local res
    res="$(awk -F'\t' -v pat="$req_pat" '
        function norm_ts(t,    parts, d, tm) {
            if (split(t, parts, "_") != 2) return ""
            if (split(parts[1], d, "-") != 3) return ""
            return d[3] "-" d[1] "-" d[2] "T" parts[2]
        }
        function flush_block(    i) {
            if (b_port == "" || b_ts == "") return
            for (i = 1; i <= n_cases; i++) {
                if (c_port[i] == b_port && b_ts >= c_start[i] && b_ts <= c_end[i]) {
                    c_seen[i]++
                    if (index(b_buf, pat) > 0) c_hit[i]++
                }
            }
        }
        NR == FNR {
            n_cases++
            c_port[n_cases] = $1
            c_start[n_cases] = $2
            c_end[n_cases] = $3
            c_seen[n_cases] = 0
            c_hit[n_cases] = 0
            next
        }
        /Connection established from ports / {
            flush_block()
            b_ts = norm_ts(substr($0, 1, 19))
            if (match($0, /Connection established from ports [0-9]+ -> [0-9]+/)) {
                b_port = substr($0, RSTART, RLENGTH)
                sub(/^Connection established from ports /, "", b_port)
            } else {
                b_port = ""
            }
            b_buf = $0 "\n"
            next
        }
        b_port != "" { b_buf = b_buf $0 "\n" }
        END {
            flush_block()
            bad = 0
            for (i = 1; i <= n_cases; i++) {
                if (c_seen[i] != 1 || c_hit[i] < 1) {
                    bad++
                    printf "MISS case=%d port=%s window=[%s,%s] seen=%d hit=%d\n", i, c_port[i], c_start[i], c_end[i], c_seen[i], c_hit[i]
                }
            }
            printf "BAD=%d TOTAL=%d\n", bad, n_cases
        }
    ' "$cases_tsv" "$atk_log_file")"
    rm -f "$cases_tsv"
    if ! printf '%s\n' "$res" | grep -q '^BAD=0 TOTAL='; then
        echo "FAIL: per-case tlsattacker log correlation failed for '$req_pat' in $tr_file" >&2
        printf '%s\n' "$res" | head -n 10 >&2
        return 1
    fi
    return 0
}

verify_anvil_suite() {
    local out_dir="$1"
    local cat_key="$2"
    local srv_log="${3:-}"
    local a1_scanner="${4:-}"
    local save_dir="${5:-}"
    local report="$out_dir/report.json"
    local exp_total exp_pass_cnt exp_dis_cnt exp_excl_cnt
    exp_total="$(jq -r ".${cat_key}.expectedTotal" "$CATALOG")"
    exp_pass_cnt="$(jq -r ".${cat_key}.expectedStrictlySucceeded | length" "$CATALOG")"
    exp_dis_cnt="$(jq -r ".${cat_key}.expectedDisabled | length" "$CATALOG")"
    exp_excl_cnt="$(jq -r ".${cat_key}.expectedExcluded | length" "$CATALOG")"

    if ! jq -e \
        --argjson et "$exp_total" \
        --argjson ep "$exp_pass_cnt" \
        --argjson ed "$exp_dis_cnt" \
        '.TotalTests == $et and .FinishedTests == $et and .StrictlySucceededTests == $ep and .ConceptuallySucceededTests == 0 and .DisabledTests == $ed' \
        "$report" >/dev/null; then
        echo "FAIL: $cat_key report.json count mismatch" >&2
        jq '{TotalTests, FinishedTests, StrictlySucceededTests, ConceptuallySucceededTests, DisabledTests, PartiallyFailedTests, FullyFailedTests, TestSuiteErrorTests}' "$report" >&2
        return 1
    fi

    local got_pass want_pass got_dis want_dis got_excl want_excl got_other
    got_pass="$(mktemp "$WORK/gp.XXXXXX")"
    want_pass="$(mktemp "$WORK/wp.XXXXXX")"
    got_dis="$(mktemp "$WORK/gd.XXXXXX")"
    want_dis="$(mktemp "$WORK/wd.XXXXXX")"
    got_excl="$(mktemp "$WORK/ge.XXXXXX")"
    want_excl="$(mktemp "$WORK/we.XXXXXX")"
    got_other="$(mktemp "$WORK/go.XXXXXX")"

    : > "$got_pass"; : > "$got_dis"; : > "$got_excl"; : > "$got_other"
    local f res name
    for f in "$out_dir"/results/*/_testRun.json; do
        res="$(jq -r '.Result' "$f")"
        name="$(jq -r '"\(.TestClass).\(.TestMethod)"' "$f")"
        case "$res" in
            STRICTLY_SUCCEEDED) printf '%s\n' "$name" >> "$got_pass" ;;
            DISABLED)           printf '%s\n' "$name" >> "$got_dis" ;;
            CONCEPTUALLY_SUCCEEDED) printf '%s\t%s\n' "$name" "$res" >> "$got_other" ;;
            *)                  printf '%s\t%s\n' "$name" "$res" >> "$got_excl" ;;
        esac
    done

    LC_ALL=C sort -o "$got_pass" "$got_pass"
    LC_ALL=C sort -o "$got_dis" "$got_dis"
    LC_ALL=C sort -o "$got_excl" "$got_excl"

    jq -r ".${cat_key}.expectedStrictlySucceeded[]" "$CATALOG" | LC_ALL=C sort > "$want_pass"
    jq -r ".${cat_key}.expectedDisabled[]" "$CATALOG" | LC_ALL=C sort > "$want_dis"
    jq -r ".${cat_key}.expectedExcluded | to_entries[] | \"\(.key)\t\(.value.expectedResult)\"" "$CATALOG" | LC_ALL=C sort > "$want_excl"

    if [[ -s "$got_other" ]]; then
        echo "FAIL: $cat_key unexpected CONCEPTUALLY_SUCCEEDED drift:" >&2
        cat "$got_other" >&2
        return 1
    fi
    if ! cmp -s "$got_pass" "$want_pass"; then
        echo "FAIL: $cat_key STRICTLY_SUCCEEDED set drift:" >&2
        diff -u "$want_pass" "$got_pass" >&2 || true
        return 1
    fi
    if ! cmp -s "$got_dis" "$want_dis"; then
        echo "FAIL: $cat_key DISABLED set drift:" >&2
        diff -u "$want_dis" "$got_dis" >&2 || true
        return 1
    fi
    if ! cmp -s "$got_excl" "$want_excl"; then
        echo "FAIL: $cat_key excluded (test, result) set drift:" >&2
        diff -u "$want_excl" "$got_excl" >&2 || true
        return 1
    fi
    local excl_lines
    excl_lines="$(wc -l < "$got_excl" | tr -d ' ')"
    if [[ "$excl_lines" -ne "$exp_excl_cnt" ]]; then
        echo "FAIL: $cat_key excluded count mismatch: got=$excl_lines want=$exp_excl_cnt" >&2
        return 1
    fi

    # Verify cause-specific evidence for every catalogued exclusion (SAFRSSL-ADL-09)
    local excl_key method tr_file ev_json fr_need log_need atk_pat info_all info_fail min_cc exact_cc scan_abs
    while IFS= read -r excl_key; do
        [[ -n "$excl_key" ]] || continue
        method="${excl_key##*.}"
        tr_file=""
        for f in "$out_dir"/results/*/_testRun.json; do
            if jq -e --arg k "$excl_key" '"\(.TestClass).\(.TestMethod)" == $k' "$f" >/dev/null; then
                tr_file="$f"
                break
            fi
        done
        if [[ -z "$tr_file" ]]; then
            echo "FAIL: $cat_key missing _testRun.json for excluded test $excl_key" >&2
            return 1
        fi
        if [[ -n "$save_dir" ]]; then
            cp "$tr_file" "$save_dir/${cat_key}_${method}._testRun.json"
        fi
        ev_json="$(jq -c --arg k "$excl_key" ".${cat_key}.expectedExcluded[\$k].evidence // {}" "$CATALOG")"
        fr_need="$(jq -r '.failedReasonContains // empty' <<< "$ev_json")"
        if [[ -n "$fr_need" ]]; then
            if ! jq -e --arg s "$fr_need" '(.FailedReason // "") | contains($s)' "$tr_file" >/dev/null; then
                echo "FAIL: $cat_key excluded $excl_key FailedReason missing '$fr_need'" >&2
                return 1
            fi
        fi
        min_cc="$(jq -r '.minCaseCount // empty' <<< "$ev_json")"
        if [[ -n "$min_cc" ]]; then
            if ! jq -e --argjson m "$min_cc" '.CaseCount >= $m and (.TestCases | length) == .CaseCount' "$tr_file" >/dev/null; then
                echo "FAIL: $cat_key excluded $excl_key CaseCount below $min_cc" >&2
                return 1
            fi
        fi
        exact_cc="$(jq -r '.exactCaseCount // empty' <<< "$ev_json")"
        if [[ -n "$exact_cc" ]]; then
            if ! jq -e --argjson e "$exact_cc" '.CaseCount == $e' "$tr_file" >/dev/null; then
                echo "FAIL: $cat_key excluded $excl_key CaseCount != $exact_cc" >&2
                return 1
            fi
        fi
        info_all="$(jq -r '.allCaseInfoContains // empty' <<< "$ev_json")"
        if [[ -n "$info_all" ]]; then
            if ! jq -e --arg s "$info_all" '(.TestCases | length) > 0 and ([.TestCases[] | (.AdditionalResultInformation // []) | any(contains($s))] | all)' "$tr_file" >/dev/null; then
                echo "FAIL: $cat_key excluded $excl_key cases missing AdditionalResultInformation '$info_all'" >&2
                return 1
            fi
        fi
        info_fail="$(jq -r '.allFailedCaseInfoContains // empty' <<< "$ev_json")"
        if [[ -n "$info_fail" ]]; then
            if ! jq -e --arg s "$info_fail" '([.TestCases[] | select(.Result != "STRICTLY_SUCCEEDED")] | length) > 0 and ([.TestCases[] | select(.Result != "STRICTLY_SUCCEEDED") | (.AdditionalResultInformation // []) | any(contains($s))] | all)' "$tr_file" >/dev/null; then
                echo "FAIL: $cat_key excluded $excl_key failed cases missing AdditionalResultInformation '$info_fail'" >&2
                return 1
            fi
        fi
        if jq -e 'has("exactFailedProtocolVersions")' <<< "$ev_json" >/dev/null; then
            if ! jq -e --argjson wf "$(jq -c '.exactFailedProtocolVersions | sort' <<< "$ev_json")" \
                '([.TestCases[] | select(.Result != "STRICTLY_SUCCEEDED") | .ParameterCombination.PROTOCOL_VERSION] | unique | sort) == $wf' "$tr_file" >/dev/null; then
                echo "FAIL: $cat_key excluded $excl_key failed PROTOCOL_VERSION set mismatch" >&2
                return 1
            fi
        fi
        if jq -e 'has("exactSucceededProtocolVersions")' <<< "$ev_json" >/dev/null; then
            if ! jq -e --argjson ws "$(jq -c '.exactSucceededProtocolVersions | sort' <<< "$ev_json")" \
                '([.TestCases[] | select(.Result == "STRICTLY_SUCCEEDED") | .ParameterCombination.PROTOCOL_VERSION] | unique | sort) == $ws' "$tr_file" >/dev/null; then
                echo "FAIL: $cat_key excluded $excl_key succeeded PROTOCOL_VERSION set mismatch" >&2
                return 1
            fi
        fi
        log_need="$(jq -r '.serverLogContains // empty' <<< "$ev_json")"
        if [[ -n "$log_need" ]]; then
            local log_hits case_cnt
            case_cnt="$(jq -r '.CaseCount' "$tr_file")"
            if [[ -z "$srv_log" || ! -f "$srv_log" ]]; then
                echo "FAIL: $cat_key excluded $excl_key missing dedicated s_server log" >&2
                return 1
            fi
            log_hits="$(grep -cF "$log_need" "$srv_log" || true)"
            if [[ "$log_hits" -lt "$case_cnt" ]]; then
                echo "FAIL: $cat_key excluded $excl_key dedicated s_server log count too low for '$log_need' (got=$log_hits want>=$case_cnt)" >&2
                return 1
            fi
        fi
        local atk_log_file="${6:-}"
        while IFS= read -r atk_pat; do
            [[ -n "$atk_pat" ]] || continue
            local atk_hits case_cnt
            case_cnt="$(jq -r '.CaseCount' "$tr_file")"
            if [[ -z "$atk_log_file" || ! -f "$atk_log_file" ]]; then
                echo "FAIL: $cat_key excluded $excl_key missing dedicated tlsattacker log" >&2
                return 1
            fi
            atk_hits="$(grep -cF "$atk_pat" "$atk_log_file" || true)"
            if [[ "$atk_hits" -lt "$case_cnt" ]]; then
                echo "FAIL: $cat_key excluded $excl_key dedicated tlsattacker log count too low for '$atk_pat' (got=$atk_hits want>=$case_cnt)" >&2
                return 1
            fi
        done < <(jq -r '(.attackerLogContains // [])[]' <<< "$ev_json")
        while IFS= read -r atk_pat; do
            [[ -n "$atk_pat" ]] || continue
            if [[ -z "$atk_log_file" || ! -f "$atk_log_file" ]]; then
                echo "FAIL: $cat_key excluded $excl_key missing tlsattacker log for per-case check" >&2
                return 1
            fi
            if ! verify_case_attacker_log "$tr_file" "$atk_log_file" "$atk_pat"; then
                echo "FAIL: $cat_key excluded $excl_key per-case tlsattacker log check failed for '$atk_pat'" >&2
                return 1
            fi
        done < <(jq -r '(.caseAttackerLogContains // [])[]' <<< "$ev_json")
        scan_abs="$(jq -r '.scannerAbsent // empty' <<< "$ev_json")"
        if [[ -n "$scan_abs" ]]; then
            if [[ -z "$a1_scanner" || ! -f "$a1_scanner" ]]; then
                echo "FAIL: $cat_key excluded $excl_key missing scanner output for absence check" >&2
                return 1
            fi
            if grep -Fq "$scan_abs" "$a1_scanner"; then
                echo "FAIL: $cat_key excluded $excl_key unexpectedly present in tls-scanner.txt: '$scan_abs'" >&2
                return 1
            fi
        fi
    done < <(jq -r ".${cat_key}.expectedExcluded | keys[]" "$CATALOG")

    # Pin exact parameter coverage for promoted STRICTLY_SUCCEEDED tests (Braidpoint/SafrSSL#82)
    local cov_key cov_method cov_file cov_json cov_exact_cc cov_want_vers
    while IFS= read -r cov_key; do
        [[ -n "$cov_key" ]] || continue
        cov_method="${cov_key##*.}"
        cov_file=""
        for f in "$out_dir"/results/*/_testRun.json; do
            if jq -e --arg k "$cov_key" '"\(.TestClass).\(.TestMethod)" == $k' "$f" >/dev/null; then
                cov_file="$f"
                break
            fi
        done
        if [[ -z "$cov_file" ]]; then
            echo "FAIL: $cat_key missing _testRun.json for promoted coverage test $cov_key" >&2
            return 1
        fi
        if [[ -n "$save_dir" ]]; then
            cp "$cov_file" "$save_dir/${cat_key}_${cov_method}._testRun.json"
        fi
        cov_json="$(jq -c --arg k "$cov_key" ".${cat_key}.expectedStrictlySucceededCoverage[\$k]" "$CATALOG")"
        if ! jq -e '.Result == "STRICTLY_SUCCEEDED"' "$cov_file" >/dev/null; then
            echo "FAIL: $cat_key promoted coverage test $cov_key is not STRICTLY_SUCCEEDED" >&2
            return 1
        fi
        cov_exact_cc="$(jq -r '.exactCaseCount' <<< "$cov_json")"
        if ! jq -e --argjson m "$cov_exact_cc" '.CaseCount == $m and (.TestCases | length) == .CaseCount' "$cov_file" >/dev/null; then
            echo "FAIL: $cat_key promoted coverage test $cov_key CaseCount != $cov_exact_cc" >&2
            return 1
        fi
        cov_want_vers="$(jq -c '.exactSucceededProtocolVersions | sort' <<< "$cov_json")"
        if ! jq -e --argjson ws "$cov_want_vers" \
            '([.TestCases[] | select(.Result == "STRICTLY_SUCCEEDED") | .ParameterCombination.PROTOCOL_VERSION] | unique | sort) == $ws' "$cov_file" >/dev/null; then
            echo "FAIL: $cat_key promoted coverage test $cov_key succeeded PROTOCOL_VERSION set mismatch (want=$cov_want_vers)" >&2
            return 1
        fi
    done < <(jq -r "(.${cat_key}.expectedStrictlySucceededCoverage // {}) | keys[]" "$CATALOG")

    if [[ "$cat_key" == "bothTls13" ]]; then
        if ! jq -e '.Score.Crypto == 100.0 and .Score.Alert == 100.0 and .Score.RecordLayer == 100.0 and .Score.Security == 100.0' "$report" >/dev/null; then
            echo "FAIL: bothTls13 core scores below 100.0" >&2
            jq '.Score' "$report" >&2
            return 1
        fi
    fi
    return 0
}

expect_mut_fail() {
    local mut_name="$1"
    shift
    local out_file="$WORK/${mut_name}.out"
    set +e
    "$@" > "$out_file" 2>&1
    local rc=$?
    set -e
    if [[ "$rc" -ne 1 ]]; then
        echo "  [FAIL] mutant $mut_name exited $rc (expected 1)" | tee -a "$MUTANTS_LOG" >&2
        tail -n 10 "$out_file" >&2 || true
        return 1
    fi
    echo "  [PASS] mutant $mut_name killed (exit=1): $(head -n 1 "$out_file")" | tee -a "$MUTANTS_LOG"
    MUT_PASS=$((MUT_PASS + 1))
}

echo "=== 1. Tooling, Upstream Pin & SafrSSL.Cli Build ==="
CLEF_VER="$(clef --version | head -n 1)"
OSSL_VER="$(openssl version)"
echo "  CLEF=$CLEF_VER"
echo "  OPENSSL=$OSSL_VER"
echo "  IMAGE=$IMAGE ($ACTUAL_IMAGE_ID / $ACTUAL_MANIFEST_DIGEST)"

clef build --no-cache "$CLI_PROJ" >/dev/null
CLI_SHA="$(sha256sum "$CLI_BIN" | awk '{print $1}')"
TLS_CMDS_SHA="$(sha256sum "$TLS_CMDS_FILE" | awk '{print $1}')"
echo "  SAFRSSL_CLI_SHA256=$CLI_SHA"

if [[ ! -f "$UPSTREAM_CFG" ]]; then
    curl -sSf "$EXPECTED_CFG_URL" -o "$UPSTREAM_CFG"
fi
ACTUAL_CFG_SHA="$(sha256sum "$UPSTREAM_CFG" | awk '{print $1}')"
check_eq "Pinned TlsAnvilConfig.java SHA-256" "$ACTUAL_CFG_SHA" "$EXPECTED_CFG_SHA"

echo "=== 2. Generate Ephemeral ML-DSA-65 CA & Server Cert ==="
openssl genpkey -algorithm ML-DSA-65 -out "$WORK/ca.key" >/dev/null 2>&1
openssl req -x509 -new -key "$WORK/ca.key" -subj "/CN=SafrSSL TLS-Anvil Gate CA" -days 2 -out "$WORK/ca.pem" >/dev/null 2>&1
openssl genpkey -algorithm ML-DSA-65 -out "$WORK/srv.key" >/dev/null 2>&1
openssl req -new -key "$WORK/srv.key" -subj "/CN=server.safrssl.test" -out "$WORK/srv.csr" >/dev/null 2>&1
cat > "$WORK/srv.ext" <<'EOF'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectAltName=DNS:server.safrssl.test,IP:127.0.0.1
EOF
openssl x509 -req -in "$WORK/srv.csr" -CA "$WORK/ca.pem" -CAkey "$WORK/ca.key" -CAcreateserial -days 2 -extfile "$WORK/srv.ext" -out "$WORK/srv.pem" >/dev/null 2>&1
openssl verify -CAfile "$WORK/ca.pem" "$WORK/srv.pem" >/dev/null 2>&1
openssl genpkey -algorithm ML-DSA-65 -out "$WORK/cli.key" >/dev/null 2>&1
openssl req -new -key "$WORK/cli.key" -subj "/CN=client.safrssl.test" -out "$WORK/cli.csr" >/dev/null 2>&1
cat > "$WORK/cli.ext" <<'EOF'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=clientAuth
EOF
openssl x509 -req -in "$WORK/cli.csr" -CA "$WORK/ca.pem" -CAkey "$WORK/ca.key" -CAcreateserial -days 2 -extfile "$WORK/cli.ext" -out "$WORK/cli.pem" >/dev/null 2>&1
openssl verify -CAfile "$WORK/ca.pem" "$WORK/cli.pem" >/dev/null 2>&1
echo "  [PASS] ML-DSA-65 test PKI ready and verified"

echo "=== 3. CLI Resilience Controls (7 checks, incl. B2/B3/B6 fault controls) ==="
cat > "$WORK/failclock.c" <<'EOF'
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static int (*real_clock_gettime)(clockid_t, struct timespec *) = NULL;
static ssize_t (*real_send)(int, const void *, size_t, int) = NULL;
static volatile long g_rt_calls = 0;
static volatile long g_mono_calls = 0;
static volatile long g_send_calls = 0;

int clock_gettime(clockid_t clk_id, struct timespec *tp) {
    if (!real_clock_gettime) {
        real_clock_gettime = (int (*)(clockid_t, struct timespec *))dlsym(RTLD_NEXT, "clock_gettime");
    }
    if (clk_id == CLOCK_MONOTONIC) {
        const char *fm = getenv("SAFRSSL_FAIL_MONO_AFTER");
        if (fm && fm[0] != '\0') {
            long target = atol(fm);
            long idx = __sync_fetch_and_add(&g_mono_calls, 1);
            const char *once = getenv("SAFRSSL_FAIL_MONO_ONCE");
            if ((once && once[0] == '1') ? (idx == target) : (idx >= target)) {
                errno = EINVAL;
                return -1;
            }
        }
    }
    int rc = real_clock_gettime(clk_id, tp);
    if (rc == 0 && clk_id == CLOCK_REALTIME && tp) {
        const char *sh = getenv("SAFRSSL_REALTIME_SHIFT_SEC");
        if (sh && sh[0] != '\0') {
            const char *af = getenv("SAFRSSL_REALTIME_SHIFT_AFTER");
            long after = (af && af[0] != '\0') ? atol(af) : 0;
            long idx = __sync_fetch_and_add(&g_rt_calls, 1);
            if (idx >= after) {
                tp->tv_sec += atol(sh);
            }
        }
    }
    return rc;
}

ssize_t send(int sockfd, const void *buf, size_t len, int flags) {
    if (!real_send) {
        real_send = (ssize_t (*)(int, const void *, size_t, int))dlsym(RTLD_NEXT, "send");
    }
    const char *fa = getenv("SAFRSSL_FAIL_SEND_AT");
    if (fa && fa[0] != '\0') {
        long idx = __sync_fetch_and_add(&g_send_calls, 1);
        if (idx == atol(fa)) {
            errno = EPIPE;
            return -1;
        }
    }
    return real_send(sockfd, buf, len, flags);
}
EOF
cc -shared -fPIC "$WORK/failclock.c" -o "$WORK/failclock.so" -ldl

set +e
"$CLI_BIN" s_server -accept 127.0.0.1:0 -cert "$WORK/srv.pem" -key "$WORK/srv.key" -naccept -1 > "$WORK/cli_neg1.out" 2>&1
RC_NEG1=$?
"$CLI_BIN" s_server -accept 127.0.0.1:0 -cert "$WORK/srv.pem" -key "$WORK/srv.key" -idle-timeout 9 > "$WORK/cli_neg2.out" 2>&1
RC_NEG2=$?
set -e
check_eq "Negative: s_server -naccept -1 exits 1" "$RC_NEG1" "1"
grep -q "Invalid non-negative integer '-1'" "$WORK/cli_neg1.out"
check_eq "Negative: s_server -idle-timeout 9 exits 1" "$RC_NEG2" "1"
grep -q 'idle-timeout must be between 10 and 60000 ms' "$WORK/cli_neg2.out"

# Negative regression: finite -naccept 1 without -continue-on-error exits non-zero on empty TCP drop
"$CLI_BIN" s_server -accept 127.0.0.1:0 -cert "$WORK/srv.pem" -key "$WORK/srv.key" -naccept 1 -timeout 1500 -www > "$WORK/cli_neg3.log" 2>&1 &
SPID=$!
NEG3_PORT="$(wait_accept_port "$WORK/cli_neg3.log")"
bash -c "exec 3<>/dev/tcp/127.0.0.1/$NEG3_PORT; exec 3>&-" || true
set +e
wait "$SPID"; RC_NEG3=$?; SPID=""
set -e
check_eq "Negative regression: s_server -naccept 1 exits non-zero on empty TCP drop" "$RC_NEG3" "1"

# Positive: -naccept 2 -continue-on-error survives empty TCP drop and completes PQ TLS 1.3 handshake on conn 2
"$CLI_BIN" s_server -accept 127.0.0.1:0 -cert "$WORK/srv.pem" -key "$WORK/srv.key" -naccept 2 -continue-on-error -timeout 3000 -idle-timeout 150 -www > "$WORK/cli_pos.log" 2>&1 &
SPID=$!
POS_PORT="$(wait_accept_port "$WORK/cli_pos.log")"
bash -c "exec 3<>/dev/tcp/127.0.0.1/$POS_PORT; exec 3>&-" || true
set +e
printf 'GET / HTTP/1.0\r\n\r\n' | openssl s_client -connect "127.0.0.1:$POS_PORT" -servername server.safrssl.test -CAfile "$WORK/ca.pem" -tls1_3 -groups X25519MLKEM768 -verify_return_error -ign_eof > "$WORK/cli_pos_ossl.out" 2>&1
RC_OSSL=$?
wait "$SPID"; RC_POS=$?; SPID=""
set -e
check_eq "Positive: s_server -naccept 2 -continue-on-error completes PQ handshake after TCP drop" "$RC_OSSL:$RC_POS" "0:0"
grep -q 'SERVER CONNECTED: TLSv1.3 .* X25519MLKEM768' "$WORK/cli_pos.log"

# B6 discriminating negative control: one-shot CLOCK_MONOTONIC fault on conn 1 MUST abort s_server immediately
# even under -naccept 2 -continue-on-error (a subsequent conn 2 would succeed if the fault were suppressed).
SAFRSSL_FAIL_MONO_AFTER=2 SAFRSSL_FAIL_MONO_ONCE=1 LD_PRELOAD="$WORK/failclock.so" \
    "$CLI_BIN" s_server -accept 127.0.0.1:0 -cert "$WORK/srv.pem" -key "$WORK/srv.key" \
    -naccept 2 -continue-on-error -timeout 3000 -idle-timeout 150 -www > "$WORK/cli_b6.log" 2>&1 &
SPID=$!
B6_PORT="$(wait_accept_port "$WORK/cli_b6.log")"
printf 'GET / HTTP/1.0\r\n\r\n' | openssl s_client -connect "127.0.0.1:$B6_PORT" -servername server.safrssl.test -CAfile "$WORK/ca.pem" -tls1_3 -groups X25519MLKEM768 -verify_return_error -ign_eof >/dev/null 2>&1 || true
sleep 0.15
set +e
printf 'GET / HTTP/1.0\r\n\r\n' | timeout 3 openssl s_client -connect "127.0.0.1:$B6_PORT" -servername server.safrssl.test -CAfile "$WORK/ca.pem" -tls1_3 -groups X25519MLKEM768 -verify_return_error -ign_eof >/dev/null 2>&1
RC_B6_C2=$?
wait "$SPID"; RC_B6=$?; SPID=""
set -e
check_eq "B6 Negative: s_server -naccept 2 -continue-on-error aborts non-zero on internal clock fault" "$RC_B6" "1"
if [[ "$RC_B6_C2" -eq 0 ]]; then
    echo "  [FAIL] B6 Negative conn 2 unexpectedly succeeded (internal fault was suppressed)" >&2
    exit 1
fi
echo "  [PASS] B6 Negative conn 2 refused after conn 1 internal fault (rc=$RC_B6_C2)"
grep -Fq 'OS CSPRNG or monotonic clock failed for key-exchange entropy' "$WORK/cli_b6.log"
! grep -Fq 'timed out waiting for client connection' "$WORK/cli_b6.log"
! grep -Fq 'SERVER CONNECTED' "$WORK/cli_b6.log"

# B2 live continuation control: NST send() EPIPE on conn 1 (call index 5) retires ticket slot cleanly and conn 2 completes fresh handshake
SAFRSSL_FAIL_SEND_AT=5 LD_PRELOAD="$WORK/failclock.so" \
    "$CLI_BIN" s_server -accept 127.0.0.1:0 -cert "$WORK/srv.pem" -key "$WORK/srv.key" \
    -num_tickets 1 -naccept 2 -continue-on-error -timeout 3000 -idle-timeout 150 -www > "$WORK/cli_b2.log" 2>&1 &
SPID=$!
B2_PORT="$(wait_accept_port "$WORK/cli_b2.log")"
set +e
printf 'GET / HTTP/1.0\r\n\r\n' | openssl s_client -connect "127.0.0.1:$B2_PORT" -servername server.safrssl.test -CAfile "$WORK/ca.pem" -tls1_3 -groups X25519MLKEM768 -verify_return_error -ign_eof >/dev/null 2>&1
printf 'GET / HTTP/1.0\r\n\r\n' | openssl s_client -connect "127.0.0.1:$B2_PORT" -servername server.safrssl.test -CAfile "$WORK/ca.pem" -tls1_3 -groups X25519MLKEM768 -verify_return_error -ign_eof >/dev/null 2>&1
RC_B2_C2=$?
wait "$SPID"; RC_B2_SRV=$?; SPID=""
set -e
check_eq "B2 Live NST EPIPE rollback + continuation conn 2" "$RC_B2_C2:$RC_B2_SRV" "0:0"
grep -Fq 'NewSessionTicket send failed' "$WORK/cli_b2.log"
! grep -Fq 'failed to retire undelivered NewSessionTicket slot' "$WORK/cli_b2.log"
B2_CONN_CNT="$(grep -c '^SERVER CONNECTED:' "$WORK/cli_b2.log" || true)"
check_eq "B2 Live both connections completed handshake" "$B2_CONN_CNT" "2"

# B3 control: s_server -Verify 1 refreshes X.509 validation wall clock per accepted connection
SAFRSSL_REALTIME_SHIFT_AFTER=1 SAFRSSL_REALTIME_SHIFT_SEC=864000 LD_PRELOAD="$WORK/failclock.so" \
    "$CLI_BIN" s_server -accept 127.0.0.1:0 -cert "$WORK/srv.pem" -key "$WORK/srv.key" \
    -CAfile "$WORK/ca.pem" -Verify 1 -naccept 2 -continue-on-error -timeout 3000 -idle-timeout 150 -www > "$WORK/cli_b3.log" 2>&1 &
SPID=$!
B3_PORT="$(wait_accept_port "$WORK/cli_b3.log")"
set +e
printf 'GET / HTTP/1.0\r\n\r\n' | openssl s_client -connect "127.0.0.1:$B3_PORT" -servername server.safrssl.test -CAfile "$WORK/ca.pem" -cert "$WORK/cli.pem" -key "$WORK/cli.key" -tls1_3 -groups X25519MLKEM768 -verify_return_error -ign_eof > "$WORK/cli_b3_c1.out" 2>&1
RC_B3_C1=$?
printf 'GET / HTTP/1.0\r\n\r\n' | openssl s_client -connect "127.0.0.1:$B3_PORT" -servername server.safrssl.test -CAfile "$WORK/ca.pem" -cert "$WORK/cli.pem" -key "$WORK/cli.key" -tls1_3 -groups X25519MLKEM768 -verify_return_error -ign_eof > "$WORK/cli_b3_c2.out" 2>&1
RC_B3_C2=$?
wait "$SPID"; RC_B3_SRV=$?; SPID=""
set -e
check_eq "B3 Positive conn 1: mTLS succeeds at unshifted wall clock" "$RC_B3_C1:$RC_B3_SRV" "0:0"
if [[ "$RC_B3_C2" -eq 0 ]]; then
    echo "  [FAIL] B3 Negative conn 2: expired mTLS cert unexpectedly succeeded" >&2
    exit 1
fi
echo "  [PASS] B3 Negative conn 2: mTLS rejected after wall clock shift (rc=$RC_B3_C2)"
grep -Fq 'HS_PKIX_ERROR, alert=45' "$WORK/cli_b3.log"

echo "=== 4. Pass A1: Unmodified Upstream TLS-Anvil Server Scanner & Classical Refusal ==="
"$CLI_BIN" s_server -accept 127.0.0.1:0 -cert "$WORK/srv.pem" -key "$WORK/srv.key" \
    -naccept 0 -continue-on-error -timeout 1500 -idle-timeout 150 -www > "$WORK/s_server_main.log" 2>&1 &
SPID=$!
SRV_PORT="$(wait_accept_port "$WORK/s_server_main.log")"
echo "  s_server listening on 127.0.0.1:$SRV_PORT"

set +e
timeout 300 podman run --rm --network host --userns=keep-id \
    -v "$WORK/out_a1:/output" \
    "$IMAGE" \
    -disableTcpDump -strength 1 -parallelHandshakes 1 -parallelTests 1 \
    -connectionTimeout 800 -outputFolder /output \
    -testPackage de.rub.nds.tlstest.suite.tests.both.tls13.rfc8446 -tags happyflow13 \
    server -connect "127.0.0.1:$SRV_PORT" -server_name 127.0.0.1 > "$WORK/anvil_a1.log" 2>&1
RC_A1=$?
set -e
check_eq "Pass A1 process exit code" "$RC_A1" "0"
strip_ansi_file "$WORK/out_a1/tls-scanner.txt" "$WORK/a1_scanner_stripped.txt"
cp "$WORK/a1_scanner_stripped.txt" "$EVIDENCE_DIR/a1_scanner.txt"

# Pass A1b: isolated HappyFlow run reusing cache so server log lines bind 1:1 to HappyFlow cases
mkdir -p "$WORK/out_a1_hf"
cp -a "$WORK/out_a1/cache" "$WORK/out_a1_hf/cache"
PRE_HF_LINES="$(wc -l < "$WORK/s_server_main.log")"
set +e
timeout 120 podman run --rm --network host --userns=keep-id \
    -v "$WORK/out_a1_hf:/output" \
    "$IMAGE" \
    -disableTcpDump -strength 1 -parallelHandshakes 1 -parallelTests 1 \
    -connectionTimeout 800 -outputFolder /output \
    -testPackage de.rub.nds.tlstest.suite.tests.both.tls13.rfc8446 -tags happyflow13 \
    server -connect "127.0.0.1:$SRV_PORT" -server_name 127.0.0.1 > "$WORK/anvil_a1_hf.log" 2>&1
RC_A1_HF=$?
set -e
check_eq "Pass A1b isolated HappyFlow exit code" "$RC_A1_HF" "0"
tail -n +$((PRE_HF_LINES + 1)) "$WORK/s_server_main.log" > "$WORK/s_server_a1_happyflow.log"
cp "$WORK/s_server_a1_happyflow.log" "$EVIDENCE_DIR/s_server_a1_happyflow.log"
verify_pass_a1 "$WORK/out_a1" "$WORK/s_server_a1_happyflow.log" "$WORK/out_a1_hf"
A1_HF_FILE="$(grep -rl '"TestMethod"[[:space:]]*:[[:space:]]*"happyFlow"' "$WORK/out_a1_hf/results" | head -n 1)"
cp "$A1_HF_FILE" "$EVIDENCE_DIR/passA1_happyFlow._testRun.json"
echo "  [PASS] Pass A1: PQ server capabilities detected; isolated classical-only HappyFlow refused on all cases (alert=71)"

echo "=== 5. Pass A2: Unmodified Upstream TLS-Anvil Client Scanner vs safrssl s_client ==="
ANVIL_CLI_PORT="$(find_free_port)"
TRIG_PORT="$(find_free_port)"
cat > "$WORK/on_trigger.sh" <<EOF
#!/usr/bin/env bash
set +e
TMP_EXEC="\$(mktemp "$WORK/a2_exec.XXXXXX")"
echo "=== A2_EXEC_BEGIN ===" > "\$TMP_EXEC"
"$CLI_BIN" s_client -connect 127.0.0.1:$ANVIL_CLI_PORT -servername server.safrssl.test -CAfile "$WORK/ca.pem" -timeout 1500 >> "\$TMP_EXEC" 2>&1
RC=\$?
echo "SC_EXIT=\$RC" >> "\$TMP_EXEC"
echo "=== A2_EXEC_END ===" >> "\$TMP_EXEC"
flock "$WORK/a2.lock" -c "cat '\$TMP_EXEC' >> '$WORK/s_client_a2.log'"
rm -f "\$TMP_EXEC"
echo "TRIGGERED \$RC"
EOF
chmod +x "$WORK/on_trigger.sh"
socat "TCP-LISTEN:$TRIG_PORT,bind=127.0.0.1,reuseaddr,fork" "EXEC:$WORK/on_trigger.sh" > "$WORK/socat_a2.log" 2>&1 &
TPID=$!
sleep 0.1

set +e
timeout 120 podman run --rm --network host --userns=keep-id \
    -v "$WORK/out_a2:/output" \
    "$IMAGE" \
    -disableTcpDump -ignoreCache -strength 1 -parallelHandshakes 1 -parallelTests 1 \
    -connectionTimeout 800 -outputFolder /output \
    -testPackage de.rub.nds.tlstest.suite.tests.client.tls13.statemachine \
    client -port "$ANVIL_CLI_PORT" \
    -triggerScript bash -c "exec 3<>/dev/tcp/127.0.0.1/$TRIG_PORT; cat <&3; exec 3>&-" > "$WORK/anvil_a2.log" 2>&1
RC_A2=$?
set -e
stop_pid TPID
check_eq "Pass A2 process exit code" "$RC_A2" "0"
strip_ansi_file "$WORK/out_a2/tls-scanner.txt" "$EVIDENCE_DIR/a2_scanner.txt"
cp "$WORK/s_client_a2.log" "$EVIDENCE_DIR/s_client_a2.log"
verify_pass_a2 "$WORK/out_a2" "$WORK/s_client_a2.log"
echo "  [PASS] Pass A2: exact PQ-only ClientHello advertised sets verified; classical certs/TLS<=1.2 refused per execution"

echo "=== 6. Pass B: PQ-Adapted TlsAnvilConfig Overlay (server.tls13 96/96 + both.tls13 28/28) ==="
cp "$UPSTREAM_CFG" "$WORK/src/de/rub/nds/tlstest/framework/config/TlsAnvilConfig.java"
perl -0777 -i -pe '
    my $old = <<'\''OLD'\'';
        config.setDefaultServerSupportedSignatureAndHashAlgorithms(
                SignatureAndHashAlgorithm.RSA_PSS_RSAE_SHA384,
                SignatureAndHashAlgorithm.RSA_PSS_RSAE_SHA256,
                SignatureAndHashAlgorithm.RSA_PSS_RSAE_SHA512,
                SignatureAndHashAlgorithm.RSA_SHA256,
                SignatureAndHashAlgorithm.RSA_SHA384,
                SignatureAndHashAlgorithm.RSA_SHA512,
                SignatureAndHashAlgorithm.ECDSA_SHA256,
                SignatureAndHashAlgorithm.ECDSA_SHA384,
                SignatureAndHashAlgorithm.ECDSA_SHA512);
        config.setDefaultClientSupportedSignatureAndHashAlgorithms(
                config.getDefaultServerSupportedSignatureAndHashAlgorithms());

        config.setDefaultServerSupportedCipherSuites(
                CipherSuite.getImplemented().stream()
                        .filter(CipherSuite::isTls13)
                        .collect(Collectors.toList()));
        config.setDefaultClientSupportedCipherSuites(
                config.getDefaultServerSupportedCipherSuites());
        config.setDefaultSelectedCipherSuite(CipherSuite.TLS_AES_128_GCM_SHA256);
        config.setDefaultClientNamedGroups(
                NamedGroup.getImplemented().stream()
                        .filter(NamedGroup::isTls13)
                        .collect(Collectors.toList()));
        config.setDefaultServerNamedGroups(config.getDefaultClientNamedGroups());
        config.setDefaultSelectedNamedGroup(NamedGroup.ECDH_X25519);

        config.setDefaultClientKeyShareNamedGroups(config.getDefaultClientNamedGroups());
OLD
    my $new = <<'\''NEW'\'';
        config.setDefaultServerSupportedSignatureAndHashAlgorithms(
                SignatureAndHashAlgorithm.MLDSA65,
                SignatureAndHashAlgorithm.MLDSA87,
                SignatureAndHashAlgorithm.MLDSA44,
                SignatureAndHashAlgorithm.SLHDSA_SHA2_128F,
                SignatureAndHashAlgorithm.RSA_PSS_RSAE_SHA384,
                SignatureAndHashAlgorithm.RSA_PSS_RSAE_SHA256,
                SignatureAndHashAlgorithm.RSA_PSS_RSAE_SHA512,
                SignatureAndHashAlgorithm.RSA_SHA256,
                SignatureAndHashAlgorithm.RSA_SHA384,
                SignatureAndHashAlgorithm.RSA_SHA512,
                SignatureAndHashAlgorithm.ECDSA_SHA256,
                SignatureAndHashAlgorithm.ECDSA_SHA384,
                SignatureAndHashAlgorithm.ECDSA_SHA512);
        config.setDefaultClientSupportedSignatureAndHashAlgorithms(
                config.getDefaultServerSupportedSignatureAndHashAlgorithms());

        config.setDefaultServerSupportedCipherSuites(
                CipherSuite.getImplemented().stream()
                        .filter(CipherSuite::isTls13)
                        .collect(Collectors.toList()));
        config.setDefaultClientSupportedCipherSuites(
                config.getDefaultServerSupportedCipherSuites());
        config.setDefaultSelectedCipherSuite(CipherSuite.TLS_AES_256_GCM_SHA384);
        config.setDefaultClientNamedGroups(
                NamedGroup.getImplemented().stream()
                        .filter(g -> g.isTls13() || g.isMlKemGroup())
                        .collect(Collectors.toList()));
        config.setDefaultServerNamedGroups(config.getDefaultClientNamedGroups());
        config.setDefaultSelectedNamedGroup(NamedGroup.X25519_MLKEM768);

        config.setDefaultClientKeyShareNamedGroups(
                java.util.List.of(NamedGroup.X25519_MLKEM768));
NEW
    my $n = s/\Q$old\E/$new/;
    die "TlsAnvilConfig patch did not match exactly once (n=$n)" unless $n == 1;
' "$WORK/src/de/rub/nds/tlstest/framework/config/TlsAnvilConfig.java"

set +e
diff -u "$UPSTREAM_CFG" "$WORK/src/de/rub/nds/tlstest/framework/config/TlsAnvilConfig.java" > "$ADAPT_DIFF"
DIFF_RC=$?
set -e
check_eq "TlsAnvilConfig.java diff produced" "$DIFF_RC" "1"
PLUS_CNT="$(grep -c '^+[^+]' "$ADAPT_DIFF")"
MINUS_CNT="$(grep -c '^-[^-]' "$ADAPT_DIFF")"
check_eq "TlsAnvilConfig.java exact adaptation size (+9/-4)" "$PLUS_CNT:$MINUS_CNT" "9:4"

podman run --rm --userns=keep-id --entrypoint javac -v "$WORK:/work" "$IMAGE" \
    -cp "/apps/TLS-Anvil.jar:/apps/lib/*" -d /work/patch-classes \
    /work/src/de/rub/nds/tlstest/framework/config/TlsAnvilConfig.java >/dev/null 2>&1
echo "  [PASS] TlsAnvilConfig.java PQ overlay compiled inside pinned container"

cp -a "$WORK/out_a1/cache" "$WORK/out_srv/cache"
cp -a "$WORK/out_a1/cache" "$WORK/out_both/cache"

PRE_B1_LINES="$(wc -l < "$WORK/s_server_main.log")"
set +e
timeout 600 podman run --rm --network host --userns=keep-id \
    --entrypoint java \
    -v "$WORK/patch-classes:/work/patch-classes:ro" \
    -v "$WORK/out_srv:/output" \
    "$IMAGE" \
    -cp "/work/patch-classes:/apps/TLS-Anvil.jar:/apps/lib/*" \
    de.rub.nds.tlstest.suite.Main \
    -disableTcpDump -strength 1 -parallelHandshakes 1 -parallelTests 1 \
    -connectionTimeout 800 -outputFolder /output \
    -testPackage de.rub.nds.tlstest.suite.tests.server.tls13 \
    server -connect "127.0.0.1:$SRV_PORT" -server_name 127.0.0.1 > "$WORK/anvil_srv.log" 2>&1
RC_B1=$?
set -e
check_eq "Pass B1 (server.tls13) exit code" "$RC_B1" "0"

# Bind Pass B1 s_server and tlsattacker logs (TLS-Anvil v1.7.1 -tags matches JUnit @Tag, not method names)
tail -n +$((PRE_B1_LINES + 1)) "$WORK/s_server_main.log" > "$EVIDENCE_DIR/serverTls13.s_server.log"
B1_ATK_LOG="$(ls -1 "$WORK"/out_srv/logs/*_tlsattacker.log 2>/dev/null | head -n 1 || true)"
if [[ -z "$B1_ATK_LOG" || ! -f "$B1_ATK_LOG" ]]; then
    echo "FAIL: Pass B1 (server.tls13) did not emit tlsattacker.log" >&2
    exit 1
fi
cp "$B1_ATK_LOG" "$EVIDENCE_DIR/serverTls13.tlsattacker.log"
DED_SRV_LOG="$EVIDENCE_DIR/serverTls13.s_server.log"
DED_ATK_LOG="$EVIDENCE_DIR/serverTls13.tlsattacker.log"

verify_anvil_suite "$WORK/out_srv" "serverTls13" "$DED_SRV_LOG" "$WORK/a1_scanner_stripped.txt" "$EVIDENCE_DIR" "$DED_ATK_LOG"
cp "$WORK/out_srv/report.json" "$EVIDENCE_DIR/out_srv.report.json"
for f in "$WORK"/out_srv/results/*/_testRun.json; do
    jq -r '"\(.TestClass).\(.TestMethod)\t\(.Result)\t\(.CaseCount)"' "$f"
done | LC_ALL=C sort > "$EVIDENCE_DIR/out_srv.test_index.tsv"
echo "  [PASS] Pass B1 (server.tls13): 57 STRICTLY_SUCCEEDED, 35 DISABLED, 4 catalogued exclusions (causes verified)"

set +e
timeout 600 podman run --rm --network host --userns=keep-id \
    --entrypoint java \
    -v "$WORK/patch-classes:/work/patch-classes:ro" \
    -v "$WORK/out_both:/output" \
    "$IMAGE" \
    -cp "/work/patch-classes:/apps/TLS-Anvil.jar:/apps/lib/*" \
    de.rub.nds.tlstest.suite.Main \
    -disableTcpDump -strength 1 -parallelHandshakes 1 -parallelTests 1 \
    -connectionTimeout 800 -outputFolder /output \
    -testPackage de.rub.nds.tlstest.suite.tests.both.tls13 \
    server -connect "127.0.0.1:$SRV_PORT" -server_name 127.0.0.1 > "$WORK/anvil_both.log" 2>&1
RC_B2=$?
set -e
check_eq "Pass B2 (both.tls13) exit code" "$RC_B2" "0"
verify_anvil_suite "$WORK/out_both" "bothTls13" "$DED_SRV_LOG" "$WORK/a1_scanner_stripped.txt" "$EVIDENCE_DIR" "$DED_ATK_LOG"
cp "$WORK/out_both/report.json" "$EVIDENCE_DIR/out_both.report.json"
for f in "$WORK"/out_both/results/*/_testRun.json; do
    jq -r '"\(.TestClass).\(.TestMethod)\t\(.Result)\t\(.CaseCount)"' "$f"
done | LC_ALL=C sort > "$EVIDENCE_DIR/out_both.test_index.tsv"
echo "  [PASS] Pass B2 (both.tls13): 26 STRICTLY_SUCCEEDED, 2 policy exclusions (causes verified), core scores 100.0"

stop_pid SPID

echo "=== 7. Discriminating Fault-Injection Mutants (9 pre-sign + 1 post-sign) ==="
MUT_PASS=0

# M1: unexpected failure in both.tls13
cp -a "$WORK/out_both" "$WORK/mut_m1"
M1_FILE="$(grep -rl '"TestMethod"[[:space:]]*:[[:space:]]*"happyFlow"' "$WORK/mut_m1/results")"
jq '.Result = "FULLY_FAILED"' "$M1_FILE" > "$M1_FILE.tmp" && mv "$M1_FILE.tmp" "$M1_FILE"
jq '.StrictlySucceededTests -= 1 | .FullyFailedTests += 1' "$WORK/mut_m1/report.json" > "$WORK/mut_m1/report.json.tmp" && mv "$WORK/mut_m1/report.json.tmp" "$WORK/mut_m1/report.json"
expect_mut_fail "M1_ANVIL_UNEXPECTED_FAILURE" verify_anvil_suite "$WORK/mut_m1" "bothTls13" "$DED_SRV_LOG" "$WORK/a1_scanner_stripped.txt" "" "$DED_ATK_LOG"

# M2: pass-set drift in server.tls13 with identical counts (proves set comparison is load-bearing)
cp -a "$WORK/out_srv" "$WORK/mut_m2"
M2_FILE="$(grep -rl '"TestMethod"[[:space:]]*:[[:space:]]*"testCompressionValue"' "$WORK/mut_m2/results")"
jq '.TestMethod = "tamperedTestMethod"' "$M2_FILE" > "$M2_FILE.tmp" && mv "$M2_FILE.tmp" "$M2_FILE"
expect_mut_fail "M2_ANVIL_PASS_SET_DRIFT" verify_anvil_suite "$WORK/mut_m2" "serverTls13" "$DED_SRV_LOG" "$WORK/a1_scanner_stripped.txt" "" "$DED_ATK_LOG"

# M3: Pass A1 classical-sigalg acceptance
cp -a "$WORK/out_a1" "$WORK/mut_m3"
jq '.StrictlySucceededTests = 1 | .FullyFailedTests = 0' "$WORK/mut_m3/report.json" > "$WORK/mut_m3/report.json.tmp" && mv "$WORK/mut_m3/report.json.tmp" "$WORK/mut_m3/report.json"
expect_mut_fail "M3_ANVIL_PASSA_CLASSICAL_ACCEPT" verify_pass_a1 "$WORK/mut_m3" "$WORK/s_server_a1_happyflow.log" "$WORK/out_a1_hf"

# M4: Pass A2 classical named group injected into ClientScanner output
cp -a "$WORK/out_a2" "$WORK/mut_m4"
strip_ansi_file "$WORK/out_a2/tls-scanner.txt" "$WORK/mut_m4/tls-scanner.stripped"
awk '
    { print }
    /^Advertised Named Groups$/ { in_g = 1; next }
    in_g && /MLKEM768/ { print "SECP256R1"; in_g = 0 }
' "$WORK/mut_m4/tls-scanner.stripped" > "$WORK/mut_m4/tls-scanner.txt"
grep -q '^SECP256R1$' "$WORK/mut_m4/tls-scanner.txt"
expect_mut_fail "M4_ANVIL_CLIENT_CLASSICAL_ADVERTISED" verify_pass_a2 "$WORK/mut_m4" "$WORK/s_client_a2.log"

# M5: real Clef compiler mutant omitting RFC 8446 D.4 middlebox CCS in runSServer
TLS_CMDS_BAK="$WORK/TlsCmds.clef.bak"
cp "$TLS_CMDS_FILE" "$TLS_CMDS_BAK"
RESTORE_NEEDED=1
perl -i -pe '
    if (s/let needCcs = not srvCcsSent && Handshake\.connHasLegacySessionId conn/let needCcs = false && Handshake.connHasLegacySessionId conn/) {
        $main::hits++;
    }
    END { die "expected 1 hit in TlsCmds.clef, got " . ($main::hits // 0) unless ($main::hits // 0) == 1; }
' "$TLS_CMDS_FILE"
clef build --no-cache "$CLI_PROJ" >/dev/null
"$CLI_BIN" s_server -accept "127.0.0.1:$SRV_PORT" -cert "$WORK/srv.pem" -key "$WORK/srv.key" \
    -naccept 0 -continue-on-error -timeout 1500 -idle-timeout 150 -www > "$WORK/s_server_m5.log" 2>&1 &
M5_PID=$!
M5_PORT="$(wait_accept_port "$WORK/s_server_m5.log")"
cp -a "$WORK/out_a1/cache" "$WORK/out_m5/cache"
set +e
timeout 120 podman run --rm --network host --userns=keep-id \
    --entrypoint java \
    -v "$WORK/patch-classes:/work/patch-classes:ro" \
    -v "$WORK/out_m5:/output" \
    "$IMAGE" \
    -cp "/work/patch-classes:/apps/TLS-Anvil.jar:/apps/lib/*" \
    de.rub.nds.tlstest.suite.Main \
    -disableTcpDump -strength 1 -parallelHandshakes 1 -parallelTests 1 \
    -connectionTimeout 800 -outputFolder /output \
    -testPackage de.rub.nds.tlstest.suite.tests.server.tls13.rfc8446 -tags new \
    server -connect "127.0.0.1:$M5_PORT" -server_name 127.0.0.1 > "$WORK/anvil_m5.log" 2>&1
M5_RUN_RC=$?
set -e
stop_pid M5_PID

check_m5_killed() {
    if [[ "$M5_RUN_RC" -ne 0 ]]; then
        echo "M5 container failed unexpectedly rc=$M5_RUN_RC"
        return 2
    fi
    if ! grep -q 'Did not receive a compatibility CCS' "$WORK/anvil_m5.log"; then
        echo "M5 did not trigger expected CCS failure"
        return 2
    fi
    local m5_res_file
    grep -rl '"TestMethod"[[:space:]]*:[[:space:]]*"respectsClientCompatibilityWish"' "$WORK/out_m5/results" > "$WORK/m5_res_list.txt" || true
    m5_res_file="$(head -n 1 "$WORK/m5_res_list.txt")"
    if [[ -z "$m5_res_file" ]]; then
        echo "M5 did not emit respectsClientCompatibilityWish result"
        return 2
    fi
    if jq -e '.Result == "FULLY_FAILED"' "$m5_res_file" >/dev/null; then
        echo "MiddleboxCompatibility.respectsClientCompatibilityWish FULLY_FAILED as expected without D.4 CCS"
        return 1
    fi
    return 0
}
expect_mut_fail "M5_CLI_CCS_OMIT" check_m5_killed

# M7: same-classification, wrong-reason mutant on excluded offerLegacySignatureAlgorithms (B4)
cp -a "$WORK/out_srv" "$WORK/mut_m7"
M7_FILE="$(grep -rl '"TestMethod"[[:space:]]*:[[:space:]]*"offerLegacySignatureAlgorithms"' "$WORK/mut_m7/results")"
sed -i 's/INSUFFICIENT_SECURITY/INTERNAL_ERROR/g' "$M7_FILE"
expect_mut_fail "M7_EXCLUDED_WRONG_REASON" verify_anvil_suite "$WORK/mut_m7" "serverTls13" "$DED_SRV_LOG" "$WORK/a1_scanner_stripped.txt" "" "$DED_ATK_LOG"

# M8: wrong nested PKIX error code mutant in Pass A2 log (102 -> 104, B5)
cp "$WORK/s_client_a2.log" "$WORK/s_client_a2_m8.log"
sed -i 's/\[code=102\]/[code=104]/g' "$WORK/s_client_a2_m8.log"
expect_mut_fail "M8_PASSA2_WRONG_PKIX_CODE" verify_pass_a2 "$WORK/out_a2" "$WORK/s_client_a2_m8.log"

# M9: single correlated KeyShare case alert tampered (DECODE_ERROR -> HANDSHAKE_FAILURE) while keeping all other cases and unrelated logs intact
M9_TR="$(grep -rl '"TestMethod"[[:space:]]*:[[:space:]]*"serverOnlyOffersOneKeyshareAllGroupsAtOnce"' "$WORK/out_srv/results" | head -n 1)"
M9_PORT="$(jq -r '.TestCases[0] | "\(.SrcPort) -> \(.DstPort)"' "$M9_TR")"
M9_START="$(jq -r '.TestCases[0].StartTimestamp[0:19]' "$M9_TR")"
M9_END="$(jq -r '.TestCases[0].EndTimestamp[0:19]' "$M9_TR")"
awk -v port="$M9_PORT" -v ts_start="$M9_START" -v ts_end="$M9_END" '
    function norm_ts(t,    parts, d) {
        if (split(t, parts, "_") != 2) return ""
        if (split(parts[1], d, "-") != 3) return ""
        return d[3] "-" d[1] "-" d[2] "T" parts[2]
    }
    /Connection established from ports / {
        b_ts = norm_ts(substr($0, 1, 19))
        in_tgt = (b_ts >= ts_start && b_ts <= ts_end && index($0, "Connection established from ports " port) > 0)
    }
    in_tgt && !done && sub(/Alert\(FATAL,DECODE_ERROR\)/, "Alert(FATAL,HANDSHAKE_FAILURE)") { done = 1 }
    { print }
    END { if (!done) exit 2 }
' "$DED_ATK_LOG" > "$WORK/atk_m9.log"
expect_mut_fail "M9_B1_PER_CASE_WRONG_ALERT" verify_anvil_suite "$WORK/out_srv" "serverTls13" "$DED_SRV_LOG" "$WORK/a1_scanner_stripped.txt" "" "$WORK/atk_m9.log"

# M10: promoted RecordLayer.ignoresInitialRecordVersion parameter-set shrinkage with unchanged CaseCount == 6
cp -a "$WORK/out_srv" "$WORK/mut_m10"
M10_FILE="$(grep -rl '"TestMethod"[[:space:]]*:[[:space:]]*"ignoresInitialRecordVersion"' "$WORK/mut_m10/results")"
jq '.TestCases |= map(if .ParameterCombination.PROTOCOL_VERSION == "03 05" then .ParameterCombination.PROTOCOL_VERSION = "03 04" else . end)' "$M10_FILE" > "$M10_FILE.tmp" && mv "$M10_FILE.tmp" "$M10_FILE"
expect_mut_fail "M10_PROMOTED_VERSION_SHRINK" verify_anvil_suite "$WORK/mut_m10" "serverTls13" "$DED_SRV_LOG" "$WORK/a1_scanner_stripped.txt" "" "$DED_ATK_LOG"

# Unconditionally restore TlsCmds.clef and rebuild byte-identical SafrSSL.Cli; clear RESTORE_NEEDED only after both match
cp "$TLS_CMDS_BAK" "$TLS_CMDS_FILE"
TLS_CMDS_AFTER="$(sha256sum "$TLS_CMDS_FILE" | awk '{print $1}')"
check_eq "M5 source restored verbatim" "$TLS_CMDS_AFTER" "$TLS_CMDS_SHA"
clef build --no-cache "$CLI_PROJ" >/dev/null
CLI_SHA_AFTER="$(sha256sum "$CLI_BIN" | awk '{print $1}')"
check_eq "M5 binary rebuilt byte-identical" "$CLI_SHA_AFTER" "$CLI_SHA"
RESTORE_NEEDED=0

echo "=== 8. Emit & Sign Machine-Readable Qualification Report (ML-DSA-87) ==="
SRV_SUMMARY="$(jq -c '{elapsedMs: .ElapsedTime, total: .TotalTests, finished: .FinishedTests, strictlySucceeded: .StrictlySucceededTests, conceptuallySucceeded: .ConceptuallySucceededTests, disabled: .DisabledTests, partiallyFailed: .PartiallyFailedTests, fullyFailed: .FullyFailedTests, testSuiteError: .TestSuiteErrorTests, testCaseCount: .TestCaseCount, score: .Score}' "$WORK/out_srv/report.json")"
BOTH_SUMMARY="$(jq -c '{elapsedMs: .ElapsedTime, total: .TotalTests, finished: .FinishedTests, strictlySucceeded: .StrictlySucceededTests, conceptuallySucceeded: .ConceptuallySucceededTests, disabled: .DisabledTests, partiallyFailed: .PartiallyFailedTests, fullyFailed: .FullyFailedTests, testSuiteError: .TestSuiteErrorTests, testCaseCount: .TestCaseCount, score: .Score}' "$WORK/out_both/report.json")"
ADAPT_SHA="$(sha256sum "$ADAPT_DIFF" | awk '{print $1}')"

jq -n \
    --arg schema "safrssl.m5.tls-anvil.v1" \
    --arg image "$IMAGE" \
    --arg image_id "$ACTUAL_IMAGE_ID" \
    --arg manifest_digest "$ACTUAL_MANIFEST_DIGEST" \
    --arg cfg_sha "$ACTUAL_CFG_SHA" \
    --arg adapt_sha "$ADAPT_SHA" \
    --arg clef_ver "$CLEF_VER" \
    --arg ossl_ver "$OSSL_VER" \
    --arg cli_sha "$CLI_SHA" \
    --argjson srv "$SRV_SUMMARY" \
    --argjson both "$BOTH_SUMMARY" \
    --argjson mut_pass "$MUT_PASS" \
    '{
        schema: $schema,
        skipMutantsFlagSupported: false,
        pinnedUpstream: {
            image: $image,
            imageId: $image_id,
            amd64ManifestDigest: $manifest_digest,
            tlsAnvilConfigSha256: $cfg_sha,
            adaptationDiffSha256: $adapt_sha
        },
        artifacts: {
            clefVersion: $clef_ver,
            opensslOracle: $ossl_ver,
            safrsslCliSha256: $cli_sha
        },
        cliResilienceControls: {
            negativeNaccept: "PASS (exit=1)",
            negativeIdleTimeout: "PASS (exit=1)",
            negativeFiniteDropRegression: "PASS (exit=1)",
            positiveContinueOnErrorPqHandshake: "PASS (0:0)",
            negativeInternalClockFaultAbortsContinueOnError: "PASS (exit=1, conn2 refused)",
            liveB2NstFailRetireContinue: "PASS (0:0, slot retired, 2/2 connected)",
            mtlsPerConnectionWallClockRefresh: "PASS (conn1=0, conn2 expired alert=45)"
        },
        passA1_unmodifiedServer: {
            pqCapabilitiesDetected: true,
            classicalSigAlgRefused: "HS_CLASSICAL_SIGNATURE_REJECTED, alert=71"
        },
        passA2_unmodifiedClient: {
            exactPqOnlyAdvertisedSets: true,
            allClientExitsOne: true,
            tls12Refused: "alert=70 [code=803|603]",
            classicalServerCertRefused: "HS_PKIX_ERROR, alert=71 [code=102]"
        },
        passB1_serverTls13: $srv,
        passB2_bothTls13: $both,
        promotedRecordVersionCoverage: {
            test: "RecordLayer.ignoresInitialRecordVersion",
            exactCaseCount: 6,
            versions: ["03 00", "03 01", "03 02", "03 03", "03 04", "03 05"]
        },
        mutantsBeforeSign: { passed: $mut_pass, expected: 9 },
        deferredCoverage: [
            "Optional/Tier Amber profiles qualified separately in tests/run-m5-tls-anvil-profiles-gate.sh (build/m5-tls-anvil-profiles-report.json, Braidpoint/SafrSSL#80)",
            "Upstream TLS-Anvil v1.7.1 (https://github.com/tls-attacker/TLS-Anvil/releases/tag/v1.7.1, PQC tracking https://github.com/tls-attacker/TLS-Attacker/issues/245): KeyShare.serverOnlyOffersOneKeyshare (NamedGroupDerivation), KeyShare.serverOnlyOffersOneKeyshareAllGroupsAtOnce (FeatureExtractionResult.getTls13Groups), StateMachine.sendLegacyFlowECDHClientKeyExchange (ECDHClientKeyExchangePreparator), and client-mode classical-only X509CertificateChainProvider (Pass A2 verifies ClientScanner PQ-only advertised sets and refusals)"
        ]
    }' > "$REPORT_JSON"

jq -e '.passB1_serverTls13.strictlySucceeded == 57 and .passB1_serverTls13.disabled == 35 and .passB1_serverTls13.partiallyFailed == 0 and .passB2_bothTls13.strictlySucceeded == 26 and .passB2_bothTls13.score.Crypto == 100.0 and .passB2_bothTls13.score.Alert == 100.0 and .passB2_bothTls13.score.RecordLayer == 100.0 and .passB2_bothTls13.score.Security == 100.0 and .promotedRecordVersionCoverage.exactCaseCount == 6 and .promotedRecordVersionCoverage.versions == ["03 00", "03 01", "03 02", "03 03", "03 04", "03 05"] and .mutantsBeforeSign.passed == 9' "$REPORT_JSON" >/dev/null

openssl genpkey -algorithm ML-DSA-87 -out "$WORK/rep_mldsa87.key" >/dev/null 2>&1
openssl pkey -in "$WORK/rep_mldsa87.key" -pubout -out "$REPORT_PUB" >/dev/null 2>&1
openssl dgst -sign "$WORK/rep_mldsa87.key" -out "$REPORT_SIG" "$REPORT_JSON" >/dev/null 2>&1
rm -f "$WORK/rep_mldsa87.key"
openssl dgst -verify "$REPORT_PUB" -signature "$REPORT_SIG" "$REPORT_JSON" >/dev/null 2>&1
echo "  [PASS] report JSON emitted, self-verified, and detached ML-DSA-87 signature verified"

# M6 (post-sign tamper check)
cp "$REPORT_JSON" "$WORK/tampered_report.json"
printf ' ' >> "$WORK/tampered_report.json"
set +e
openssl dgst -verify "$REPORT_PUB" -signature "$REPORT_SIG" "$WORK/tampered_report.json" > "$WORK/m6.out" 2>&1
M6_RC=$?
set -e
if [[ "$M6_RC" -ne 1 ]] || ! grep -Eq 'Verification [Ff]ailure' "$WORK/m6.out"; then
    echo "  [FAIL] mutant M6_REPORT_SIG_TAMPER rc=$M6_RC" | tee -a "$MUTANTS_LOG" >&2
    exit 1
fi
MUT_PASS=$((MUT_PASS + 1))
echo "  [PASS] mutant M6_REPORT_SIG_TAMPER killed (exit=1): $(grep -m1 -E 'Verification [Ff]ailure' "$WORK/m6.out")" | tee -a "$MUTANTS_LOG"

echo "=== M5 TLS-Anvil v1.7.1 Gate PASS (server=57/96 disabled=35 excl=4, both=26/28 excl=2, mutants=$MUT_PASS/10) ==="
