#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C.UTF-8

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$REPO_ROOT"

if [[ $# -gt 0 ]]; then
    echo "ERROR: tests/run-m5-tls-anvil-profiles-gate.sh accepts no arguments (skip-mutants is not supported)" >&2
    exit 2
fi

CATALOG="$REPO_ROOT/tests/tls_anvil_profiles_catalog.json"
CLI_PROJ="$REPO_ROOT/src/Cli/SafrSSL.Cli.fidproj"
CLI_BIN="$REPO_ROOT/src/Cli/build/SafrSSL.Cli"
UPSTREAM_DIR="$REPO_ROOT/build/tls-anvil-upstream"
UPSTREAM_CFG="$UPSTREAM_DIR/TlsAnvilConfig.java"
ADAPT_DIFF="$REPO_ROOT/build/m5-tls-anvil-profiles-adaptation.diff"
EVIDENCE_DIR="$REPO_ROOT/build/m5-tls-anvil-profiles-evidence"
MUTANTS_LOG="$REPO_ROOT/build/m5-tls-anvil-profiles-mutants.log"
REPORT_JSON="$REPO_ROOT/build/m5-tls-anvil-profiles-report.json"
REPORT_SIG="$REPO_ROOT/build/m5-tls-anvil-profiles-report.json.mldsa87.sig"
REPORT_PUB="$REPO_ROOT/build/m5-tls-anvil-profiles-report.mldsa87.pub"

for tool in clef openssl podman jq awk cmp sha256sum curl perl diff sort timeout; do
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

WORK="$(mktemp -d "$REPO_ROOT/build/.tmp-m5-anvil-profiles.XXXXXX")"
mkdir -p "$UPSTREAM_DIR" \
    "$WORK/src/de/rub/nds/tlstest/framework/config" \
    "$WORK/patch-classes" \
    "$WORK/out_amber" "$WORK/out_psk" "$WORK/out_mtls"
: > "$MUTANTS_LOG"

SPID=""
cleanup() {
    local rc=$?
    if [[ -n "$SPID" ]]; then
        kill "$SPID" 2>/dev/null || true
        wait "$SPID" 2>/dev/null || true
        SPID=""
    fi
    rm -rf "$WORK"
    exit "$rc"
}
trap cleanup EXIT INT TERM

stop_pid() {
    if [[ -n "$SPID" ]]; then
        kill "$SPID" 2>/dev/null || true
        wait "$SPID" 2>/dev/null || true
        SPID=""
    fi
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
        function norm_ts(t,    parts, d) {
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

verify_profile_suite() {
    local out_dir="$1"
    local cat_key="$2"
    local srv_log="$3"
    local atk_log="$4"
    local scanner_file="$5"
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

    # Verify expected disabled reasons where pinned
    local dis_key dis_need tr_file
    while IFS= read -r dis_key; do
        [[ -n "$dis_key" ]] || continue
        dis_need="$(jq -r --arg k "$dis_key" ".${cat_key}.expectedDisabledReasons[\$k]" "$CATALOG")"
        tr_file=""
        for f in "$out_dir"/results/*/_testRun.json; do
            if jq -e --arg k "$dis_key" '"\(.TestClass).\(.TestMethod)" == $k' "$f" >/dev/null; then
                tr_file="$f"
                break
            fi
        done
        if [[ -z "$tr_file" ]] || ! jq -e --arg s "$dis_need" '(.DisabledReason // "") | contains($s)' "$tr_file" >/dev/null; then
            echo "FAIL: $cat_key disabled $dis_key DisabledReason missing '$dis_need'" >&2
            return 1
        fi
    done < <(jq -r "(.${cat_key}.expectedDisabledReasons // {}) | keys[]" "$CATALOG")

    # Verify cause-specific evidence for every catalogued exclusion
    local excl_key ev_json fr_need log_need atk_pat info_all min_cc exact_cc scan_abs
    while IFS= read -r excl_key; do
        [[ -n "$excl_key" ]] || continue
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
        log_need="$(jq -r '.serverLogContains // empty' <<< "$ev_json")"
        if [[ -n "$log_need" ]]; then
            local log_hits case_cnt
            case_cnt="$(jq -r '.CaseCount' "$tr_file")"
            if [[ -z "$srv_log" || ! -f "$srv_log" ]]; then
                echo "FAIL: $cat_key excluded $excl_key missing server log" >&2
                return 1
            fi
            log_hits="$(grep -cF "$log_need" "$srv_log" || true)"
            if [[ "$log_hits" -lt "$case_cnt" ]]; then
                echo "FAIL: $cat_key excluded $excl_key server log count too low for '$log_need' (got=$log_hits want>=$case_cnt)" >&2
                return 1
            fi
        fi
        while IFS= read -r atk_pat; do
            [[ -n "$atk_pat" ]] || continue
            local atk_hits case_cnt
            case_cnt="$(jq -r '.CaseCount' "$tr_file")"
            if [[ -z "$atk_log" || ! -f "$atk_log" ]]; then
                echo "FAIL: $cat_key excluded $excl_key missing tlsattacker log" >&2
                return 1
            fi
            atk_hits="$(grep -cF "$atk_pat" "$atk_log" || true)"
            if [[ "$atk_hits" -lt "$case_cnt" ]]; then
                echo "FAIL: $cat_key excluded $excl_key tlsattacker log count too low for '$atk_pat' (got=$atk_hits want>=$case_cnt)" >&2
                return 1
            fi
        done < <(jq -r '(.attackerLogContains // [])[]' <<< "$ev_json")
        while IFS= read -r atk_pat; do
            [[ -n "$atk_pat" ]] || continue
            if [[ -z "$atk_log" || ! -f "$atk_log" ]]; then
                echo "FAIL: $cat_key excluded $excl_key missing tlsattacker log for per-case check" >&2
                return 1
            fi
            if ! verify_case_attacker_log "$tr_file" "$atk_log" "$atk_pat"; then
                echo "FAIL: $cat_key excluded $excl_key per-case tlsattacker log check failed for '$atk_pat'" >&2
                return 1
            fi
        done < <(jq -r '(.caseAttackerLogContains // [])[]' <<< "$ev_json")
        scan_abs="$(jq -r '.scannerAbsent // empty' <<< "$ev_json")"
        if [[ -n "$scan_abs" ]]; then
            if [[ -z "$scanner_file" || ! -f "$scanner_file" ]]; then
                echo "FAIL: $cat_key missing scanner output for absence check" >&2
                return 1
            fi
            if grep -Fq "$scan_abs" "$scanner_file"; then
                echo "FAIL: $cat_key excluded $excl_key unexpectedly present in scanner output: '$scan_abs'" >&2
                return 1
            fi
        fi
    done < <(jq -r ".${cat_key}.expectedExcluded | keys[]" "$CATALOG")

    if [[ "$cat_key" == "amberBothTls13" ]]; then
        if ! jq -e '.Score.Crypto == 100.0 and .Score.Alert == 100.0 and .Score.RecordLayer == 100.0 and .Score.Security == 100.0' "$report" >/dev/null; then
            echo "FAIL: amberBothTls13 core scores below 100.0" >&2
            jq '.Score' "$report" >&2
            return 1
        fi
        local req_suite
        while IFS= read -r req_suite; do
            if ! grep -Fq "$req_suite" "$scanner_file"; then
                echo "FAIL: amberBothTls13 scanner missing required cipher suite '$req_suite'" >&2
                return 1
            fi
        done < <(jq -r '.amberBothTls13.scannerRequiredSuites[]' "$CATALOG")
        local warn_tag aes128_conns warn_hits
        warn_tag="$(jq -r '.amberBothTls13.warningTag' "$CATALOG")"
        aes128_conns="$(grep -c '^SERVER CONNECTED: TLSv1.3 TLS_AES_128_GCM_SHA256 ' "$srv_log" || true)"
        warn_hits="$(grep -cF "${warn_tag}: Tier Amber cipher suite negotiated on server" "$srv_log" || true)"
        if [[ "$aes128_conns" -lt 1 || "$warn_hits" -lt "$aes128_conns" ]]; then
            echo "FAIL: amberBothTls13 warning mismatch (aes128_conns=$aes128_conns warn_hits=$warn_hits tag=$warn_tag)" >&2
            return 1
        fi
    fi
    return 0
}

echo "=== 1. Tooling, Upstream Pin & SafrSSL.Cli Build ==="
CLEF_VER="$(clef --version | head -n 1)"
OSSL_VER="$(openssl version)"
echo "  CLEF=$CLEF_VER"
echo "  OPENSSL=$OSSL_VER"
echo "  IMAGE=$IMAGE ($ACTUAL_IMAGE_ID / $ACTUAL_MANIFEST_DIGEST)"

clef build --no-cache "$CLI_PROJ" >/dev/null
CLI_SHA="$(sha256sum "$CLI_BIN" | awk '{print $1}')"
echo "  SAFRSSL_CLI_SHA256=$CLI_SHA"

if [[ ! -f "$UPSTREAM_CFG" ]]; then
    curl -sSf "$EXPECTED_CFG_URL" -o "$UPSTREAM_CFG"
fi
ACTUAL_CFG_SHA="$(sha256sum "$UPSTREAM_CFG" | awk '{print $1}')"
check_eq "Pinned TlsAnvilConfig.java SHA-256" "$ACTUAL_CFG_SHA" "$EXPECTED_CFG_SHA"

echo "=== 2. Generate Ephemeral ML-DSA-65 CA, Server & Client PKI ==="
openssl genpkey -algorithm ML-DSA-65 -out "$WORK/ca.key" >/dev/null 2>&1
openssl req -x509 -new -key "$WORK/ca.key" -subj "/CN=SafrSSL Anvil Profiles CA" -days 2 -out "$WORK/ca.pem" >/dev/null 2>&1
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
echo "  [PASS] ML-DSA-65 CA, server, and client certs ready"

echo "=== 3. Compile +9/-4 PQ TlsAnvilConfig Overlay ==="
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
ADAPT_SHA="$(sha256sum "$ADAPT_DIFF" | awk '{print $1}')"
podman run --rm --userns=keep-id --entrypoint javac -v "$WORK:/work" "$IMAGE" \
    -cp "/apps/TLS-Anvil.jar:/apps/lib/*" -d /work/patch-classes \
    /work/src/de/rub/nds/tlstest/framework/config/TlsAnvilConfig.java >/dev/null 2>&1
echo "  [PASS] TlsAnvilConfig.java PQ overlay compiled"

echo "=== 4. Profile 1: Tier Amber Opt-In (--allow-aes128) ==="
set +e
"$CLI_BIN" s_server -accept 127.0.0.1:0 -cert "$WORK/srv.pem" -key "$WORK/srv.key" \
    -ciphersuites TLS_AES_128_GCM_SHA256 > "$WORK/amber_neg1.out" 2>&1
RC_ANEG1=$?
"$CLI_BIN" s_server --profile cnsa-2.0 --allow-aes128 -accept 127.0.0.1:0 -cert "$WORK/srv.pem" -key "$WORK/srv.key" \
    -ciphersuites TLS_AES_128_GCM_SHA256 > "$WORK/amber_neg2.out" 2>&1
RC_ANEG2=$?
set -e
check_eq "Amber Neg1: missing --allow-aes128 exits 2" "$RC_ANEG1" "2"
grep -Fq 'TIER_AMBER_OPT_IN_REQUIRED' "$WORK/amber_neg1.out"
check_eq "Amber Neg2: --profile cnsa-2.0 --allow-aes128 exits 2" "$RC_ANEG2" "2"
grep -Fq 'PROFILE_BLOCKED' "$WORK/amber_neg2.out"

# Default-off live handshake refusal
"$CLI_BIN" s_server -accept 127.0.0.1:0 -cert "$WORK/srv.pem" -key "$WORK/srv.key" \
    -naccept 1 -timeout 3000 -idle-timeout 150 -www > "$WORK/amber_neg3_srv.log" 2>&1 &
SPID=$!
ANEG3_PORT="$(wait_accept_port "$WORK/amber_neg3_srv.log")"
set +e
printf 'GET / HTTP/1.0\r\n\r\n' | openssl s_client -connect "127.0.0.1:$ANEG3_PORT" -servername server.safrssl.test -CAfile "$WORK/ca.pem" -tls1_3 -groups X25519MLKEM768 -ciphersuites TLS_AES_128_GCM_SHA256 -verify_return_error -ign_eof > "$WORK/amber_neg3_cli.out" 2>&1
RC_ANEG3_CLI=$?
wait "$SPID"; RC_ANEG3_SRV=$?; SPID=""
set -e
if [[ "$RC_ANEG3_CLI" -eq 0 || "$RC_ANEG3_SRV" -eq 0 ]]; then
    echo "  [FAIL] Amber Neg3: default server unexpectedly accepted AES-128-GCM ($RC_ANEG3_CLI:$RC_ANEG3_SRV)" >&2
    exit 1
fi
grep -Fq 'POLICY_AMBER_OPT_IN_REQUIRED, alert=40' "$WORK/amber_neg3_srv.log"
echo "  [PASS] Amber Neg3: default server refused AES-128-GCM (POLICY_AMBER_OPT_IN_REQUIRED, alert=40)"

# Opt-in live handshake positive + warning
"$CLI_BIN" s_server --allow-aes128 -accept 127.0.0.1:0 -cert "$WORK/srv.pem" -key "$WORK/srv.key" \
    -naccept 1 -timeout 3000 -idle-timeout 150 -www > "$WORK/amber_pos_srv.log" 2>&1 &
SPID=$!
APOS_PORT="$(wait_accept_port "$WORK/amber_pos_srv.log")"
set +e
printf 'GET / HTTP/1.0\r\n\r\n' | openssl s_client -connect "127.0.0.1:$APOS_PORT" -servername server.safrssl.test -CAfile "$WORK/ca.pem" -tls1_3 -groups X25519MLKEM768 -ciphersuites TLS_AES_128_GCM_SHA256 -verify_return_error -ign_eof > "$WORK/amber_pos_cli.out" 2>&1
RC_APOS_CLI=$?
wait "$SPID"; RC_APOS_SRV=$?; SPID=""
set -e
check_eq "Amber Pos: --allow-aes128 live OpenSSL handshake" "$RC_APOS_CLI:$RC_APOS_SRV" "0:0"
grep -Fq 'SAFRSSL_WARN_REDUCED_SYMMETRIC_MARGIN: Tier Amber cipher suite negotiated on server' "$WORK/amber_pos_srv.log"

# TLS-Anvil both.tls13 against --allow-aes128
"$CLI_BIN" s_server --allow-aes128 -accept 127.0.0.1:0 -cert "$WORK/srv.pem" -key "$WORK/srv.key" \
    -naccept 0 -continue-on-error -timeout 1500 -idle-timeout 150 -www > "$WORK/s_server_amber.log" 2>&1 &
SPID=$!
AMBER_PORT="$(wait_accept_port "$WORK/s_server_amber.log")"
set +e
timeout 600 podman run --rm --network host --userns=keep-id \
    --entrypoint java \
    -v "$WORK/patch-classes:/work/patch-classes:ro" \
    -v "$WORK/out_amber:/output" \
    "$IMAGE" \
    -cp "/work/patch-classes:/apps/TLS-Anvil.jar:/apps/lib/*" \
    de.rub.nds.tlstest.suite.Main \
    -disableTcpDump -strength 1 -parallelHandshakes 1 -parallelTests 1 \
    -connectionTimeout 800 -outputFolder /output \
    -testPackage de.rub.nds.tlstest.suite.tests.both.tls13 \
    server -connect "127.0.0.1:$AMBER_PORT" -server_name 127.0.0.1 > "$WORK/anvil_amber.log" 2>&1
RC_AMBER=$?
set -e
stop_pid
check_eq "Amber both.tls13 exit code" "$RC_AMBER" "0"
strip_ansi_file "$WORK/out_amber/tls-scanner.txt" "$WORK/amber_scanner.txt"
AMBER_ATK_LOG="$(ls -1 "$WORK"/out_amber/logs/*_tlsattacker.log | head -n 1)"
verify_profile_suite "$WORK/out_amber" "amberBothTls13" "$WORK/s_server_amber.log" "$AMBER_ATK_LOG" "$WORK/amber_scanner.txt"
AMBER_AES128_CONNS="$(grep -c '^SERVER CONNECTED: TLSv1.3 TLS_AES_128_GCM_SHA256 ' "$WORK/s_server_amber.log" || true)"
AMBER_WARN_CONNS="$(grep -cF 'SAFRSSL_WARN_REDUCED_SYMMETRIC_MARGIN: Tier Amber cipher suite negotiated on server' "$WORK/s_server_amber.log" || true)"
cp "$WORK/out_amber/report.json" "$EVIDENCE_DIR/amber_both.report.json"
cp "$WORK/amber_scanner.txt" "$EVIDENCE_DIR/amber_scanner.txt"
echo "  [PASS] Profile 1 Amber: 27/28 STRICTLY_SUCCEEDED (supportsAes128GcmSha256 PASS), warnings=$AMBER_WARN_CONNS/$AMBER_AES128_CONNS"

echo "=== 5. Profile 2: PSK & NewSessionTicket (-num_tickets 1) ==="
"$CLI_BIN" s_server -num_tickets 1 -accept 127.0.0.1:0 -cert "$WORK/srv.pem" -key "$WORK/srv.key" \
    -naccept 2 -timeout 3000 -idle-timeout 150 -www > "$WORK/psk_live_srv.log" 2>&1 &
SPID=$!
PSK_LIVE_PORT="$(wait_accept_port "$WORK/psk_live_srv.log")"
set +e
printf 'GET / HTTP/1.0\r\n\r\n' | openssl s_client -connect "127.0.0.1:$PSK_LIVE_PORT" -servername server.safrssl.test -CAfile "$WORK/ca.pem" -tls1_3 -groups X25519MLKEM768 -sess_out "$WORK/sess.pem" -verify_return_error -ign_eof > "$WORK/psk_live_c1.out" 2>&1
RC_P1=$?
printf 'GET / HTTP/1.0\r\n\r\n' | openssl s_client -connect "127.0.0.1:$PSK_LIVE_PORT" -servername server.safrssl.test -CAfile "$WORK/ca.pem" -tls1_3 -groups X25519MLKEM768 -sess_in "$WORK/sess.pem" -verify_return_error -ign_eof > "$WORK/psk_live_c2.out" 2>&1
RC_P2=$?
wait "$SPID"; RC_PSRV=$?; SPID=""
set -e
check_eq "PSK Live OpenSSL resumption (c1:c2:srv)" "$RC_P1:$RC_P2:$RC_PSRV" "0:0:0"
grep -Fq 'SERVER PSK_RESUMED=false' "$WORK/psk_live_srv.log"
grep -Fq 'SERVER PSK_RESUMED=true' "$WORK/psk_live_srv.log"
grep -Fq 'Reused, TLSv1.3' "$WORK/psk_live_c2.out"
echo "  [PASS] PSK Live: OpenSSL 4.x session ticket issued and resumed (PSK_RESUMED=true)"

"$CLI_BIN" s_server -num_tickets 1 -accept 127.0.0.1:0 -cert "$WORK/srv.pem" -key "$WORK/srv.key" \
    -naccept 0 -continue-on-error -timeout 1500 -idle-timeout 150 -www > "$WORK/s_server_psk.log" 2>&1 &
SPID=$!
PSK_PORT="$(wait_accept_port "$WORK/s_server_psk.log")"
set +e
timeout 600 podman run --rm --network host --userns=keep-id \
    --entrypoint java \
    -v "$WORK/patch-classes:/work/patch-classes:ro" \
    -v "$WORK/out_psk:/output" \
    "$IMAGE" \
    -cp "/work/patch-classes:/apps/TLS-Anvil.jar:/apps/lib/*" \
    de.rub.nds.tlstest.suite.Main \
    -disableTcpDump -strength 1 -parallelHandshakes 1 -parallelTests 1 \
    -connectionTimeout 800 -outputFolder /output \
    -testPackage de.rub.nds.tlstest.suite.tests.server.tls13 \
    server -connect "127.0.0.1:$PSK_PORT" -server_name 127.0.0.1 > "$WORK/anvil_psk.log" 2>&1
RC_PSK=$?
set -e
stop_pid
check_eq "PSK server.tls13 exit code" "$RC_PSK" "0"
strip_ansi_file "$WORK/out_psk/tls-scanner.txt" "$WORK/psk_scanner.txt"
PSK_ATK_LOG="$(ls -1 "$WORK"/out_psk/logs/*_tlsattacker.log | head -n 1)"
verify_profile_suite "$WORK/out_psk" "pskServerTls13" "$WORK/s_server_psk.log" "$PSK_ATK_LOG" "$WORK/psk_scanner.txt"
grep -Fq 'Issues TLS 1.3 Session Tickets directly after handshake: true' "$WORK/psk_scanner.txt"
grep -Fq 'Supports TLS 1.3 PSK-DHE        : true' "$WORK/psk_scanner.txt"
grep -Fq 'Supports TLS 1.3 PSK            : false' "$WORK/psk_scanner.txt"
cp "$WORK/out_psk/report.json" "$EVIDENCE_DIR/psk_server.report.json"
cp "$WORK/psk_scanner.txt" "$EVIDENCE_DIR/psk_scanner.txt"
cp "$WORK/s_server_psk.log" "$EVIDENCE_DIR/psk_server.s_server.log"
cp "$PSK_ATK_LOG" "$EVIDENCE_DIR/psk_server.tlsattacker.log"
cp "$(grep -rl '"TestMethod"[[:space:]]*:[[:space:]]*"serverOnlyOffersOneKeyshareAllGroupsAtOnce"' "$WORK/out_psk/results" | head -n 1)" "$EVIDENCE_DIR/psk_server_serverOnlyOffersOneKeyshareAllGroupsAtOnce._testRun.json"
cp "$(grep -rl '"TestMethod"[[:space:]]*:[[:space:]]*"sendLegacyFlowECDHClientKeyExchange"' "$WORK/out_psk/results" | head -n 1)" "$EVIDENCE_DIR/psk_server_sendLegacyFlowECDHClientKeyExchange._testRun.json"
echo "  [PASS] Profile 2 PSK: 66/96 STRICTLY_SUCCEEDED, 26 DISABLED (psk_only disabled), 4 baseline exclusions"

echo "=== 6. Profile 3: Mutual TLS (-Verify 1 -CAfile) ==="
"$CLI_BIN" s_server -Verify 1 -CAfile "$WORK/ca.pem" -accept 127.0.0.1:0 -cert "$WORK/srv.pem" -key "$WORK/srv.key" \
    -naccept 2 -continue-on-error -timeout 3000 -idle-timeout 150 -www > "$WORK/mtls_live_srv.log" 2>&1 &
SPID=$!
MTLS_LIVE_PORT="$(wait_accept_port "$WORK/mtls_live_srv.log")"
set +e
printf 'GET / HTTP/1.0\r\n\r\n' | openssl s_client -connect "127.0.0.1:$MTLS_LIVE_PORT" -servername server.safrssl.test -CAfile "$WORK/ca.pem" -cert "$WORK/cli.pem" -key "$WORK/cli.key" -tls1_3 -groups X25519MLKEM768 -verify_return_error -msg -ign_eof > "$WORK/mtls_live_pos.out" 2>&1
RC_MPOS=$?
printf 'GET / HTTP/1.0\r\n\r\n' | openssl s_client -connect "127.0.0.1:$MTLS_LIVE_PORT" -servername server.safrssl.test -CAfile "$WORK/ca.pem" -tls1_3 -groups X25519MLKEM768 -verify_return_error -ign_eof > "$WORK/mtls_live_neg.out" 2>&1
RC_MNEG=$?
wait "$SPID"; RC_MSRV=$?; SPID=""
set -e
check_eq "mTLS Live Positive (client cert + server exit 0)" "$RC_MPOS:$RC_MSRV" "0:0"
if [[ "$RC_MNEG" -eq 0 ]]; then
    echo "  [FAIL] mTLS Live Negative: server accepted missing client cert" >&2
    exit 1
fi
grep -Fq 'HS_CERTIFICATE_REQUIRED, alert=116' "$WORK/mtls_live_srv.log"
# Parse CertificateRequest wire bytes from openssl -msg output: must carry ext 0x000d with strictly PQ 0x09xx sigalgs
CR_HEX="$(awk '
    /CertificateRequest$/ { in_cr = 1; next }
    in_cr && /^<<< / { exit }
    in_cr && /^    / { gsub(/[[:space:]]+/, ""); printf "%s", $0 }
' "$WORK/mtls_live_pos.out")"
perl -e '
    my $hex = shift @ARGV;
    die "missing CertificateRequest hex" unless length($hex) >= 26;
    my @b = map { hex($_) } ($hex =~ /../g);
    die "bad msg_type $b[0]" unless $b[0] == 0x0d;
    die "non-empty cert_req_context $b[4]" unless $b[4] == 0x00;
    my $exts_len = ($b[5] << 8) | $b[6];
    die "truncated extensions" unless 7 + $exts_len <= scalar(@b);
    my $pos = 7;
    my $end = 7 + $exts_len;
    my $found_sig = 0;
    my @schemes;
    while ($pos + 4 <= $end) {
        my $etype = ($b[$pos] << 8) | $b[$pos + 1];
        my $elen = ($b[$pos + 2] << 8) | $b[$pos + 3];
        $pos += 4;
        die "truncated ext" unless $pos + $elen <= $end;
        if ($etype == 0x000d) {
            $found_sig = 1;
            my $slen = ($b[$pos] << 8) | $b[$pos + 1];
            die "bad sig list len" unless $slen + 2 == $elen && ($slen % 2) == 0 && $slen > 0;
            for (my $j = 2; $j < $elen; $j += 2) {
                my $code = ($b[$pos + $j] << 8) | $b[$pos + $j + 1];
                die sprintf("non-PQ sigalg 0x%04x in CertificateRequest", $code) unless ($code & 0xff00) == 0x0900;
                push @schemes, sprintf("0x%04x", $code);
            }
        }
        $pos += $elen;
    }
    die "CertificateRequest missing signature_algorithms (0x000d)" unless $found_sig;
    print "PQ_SIGALGS=" . join(",", @schemes) . "\n";
' "$CR_HEX" > "$WORK/mtls_cr_check.txt"
CR_SIGALGS="$(cat "$WORK/mtls_cr_check.txt")"
echo "  [PASS] mTLS Live: CertificateRequest carries ext 0x000d ($CR_SIGALGS); missing cert refused (alert=116)"

"$CLI_BIN" s_server -Verify 1 -CAfile "$WORK/ca.pem" -accept 127.0.0.1:0 -cert "$WORK/srv.pem" -key "$WORK/srv.key" \
    -naccept 0 -continue-on-error -timeout 1500 -idle-timeout 150 -www > "$WORK/s_server_mtls.log" 2>&1 &
SPID=$!
MTLS_PORT="$(wait_accept_port "$WORK/s_server_mtls.log")"
set +e
timeout 600 podman run --rm --network host --userns=keep-id \
    --entrypoint java \
    -v "$WORK/patch-classes:/work/patch-classes:ro" \
    -v "$WORK/out_mtls:/output" \
    "$IMAGE" \
    -cp "/work/patch-classes:/apps/TLS-Anvil.jar:/apps/lib/*" \
    de.rub.nds.tlstest.suite.Main \
    -disableTcpDump -strength 1 -parallelHandshakes 1 -parallelTests 1 \
    -connectionTimeout 800 -outputFolder /output \
    -testPackage de.rub.nds.tlstest.suite.tests.server.tls13 \
    server -connect "127.0.0.1:$MTLS_PORT" -server_name 127.0.0.1 > "$WORK/anvil_mtls.log" 2>&1
RC_MTLS=$?
set -e
stop_pid
check_eq "mTLS server.tls13 exit code" "$RC_MTLS" "0"
strip_ansi_file "$WORK/out_mtls/tls-scanner.txt" "$WORK/mtls_scanner.txt"
MTLS_ATK_LOG="$(ls -1 "$WORK"/out_mtls/logs/*_tlsattacker.log | head -n 1)"
verify_profile_suite "$WORK/out_mtls" "mtlsServerTls13" "$WORK/s_server_mtls.log" "$MTLS_ATK_LOG" "$WORK/mtls_scanner.txt"
grep -Fq 'Supported                       : not tested (probe was excluded from the scan)' "$WORK/mtls_scanner.txt"
cp "$WORK/out_mtls/report.json" "$EVIDENCE_DIR/mtls_server.report.json"
cp "$WORK/mtls_scanner.txt" "$EVIDENCE_DIR/mtls_scanner.txt"
cp "$WORK/s_server_mtls.log" "$EVIDENCE_DIR/mtls_server.s_server.log"
cp "$MTLS_ATK_LOG" "$EVIDENCE_DIR/mtls_server.tlsattacker.log"
cp "$(grep -rl '"TestMethod"[[:space:]]*:[[:space:]]*"serverOnlyOffersOneKeyshareAllGroupsAtOnce"' "$WORK/out_mtls/results" | head -n 1)" "$EVIDENCE_DIR/mtls_server_serverOnlyOffersOneKeyshareAllGroupsAtOnce._testRun.json"
echo "  [PASS] Profile 3 mTLS: 37/96 STRICTLY_SUCCEEDED, 35 DISABLED (ClientAuthentication @Disabled), 24 catalogued exclusions"

echo "=== 7. Discriminating Fault-Injection Mutants (5 pre-sign + 1 post-sign) ==="
MUT_PASS=0

# MP1: supportsAes128GcmSha256 unexpectedly fails in amberBothTls13
cp -a "$WORK/out_amber" "$WORK/mut_mp1"
MP1_FILE="$(grep -rl '"supportsAes128GcmSha256"' "$WORK/mut_mp1/results")"
jq '.Result = "FULLY_FAILED"' "$MP1_FILE" > "$MP1_FILE.tmp" && mv "$MP1_FILE.tmp" "$MP1_FILE"
jq '.StrictlySucceededTests -= 1 | .FullyFailedTests += 1' "$WORK/mut_mp1/report.json" > "$WORK/mut_mp1/report.json.tmp" && mv "$WORK/mut_mp1/report.json.tmp" "$WORK/mut_mp1/report.json"
expect_mut_fail "MP1_AMBER_UNEXPECTED_FAIL" verify_profile_suite "$WORK/mut_mp1" "amberBothTls13" "$WORK/s_server_amber.log" "$AMBER_ATK_LOG" "$WORK/amber_scanner.txt"

# MP2: missing SAFRSSL_WARN_REDUCED_SYMMETRIC_MARGIN in amberBothTls13 server log
grep -vF 'SAFRSSL_WARN_REDUCED_SYMMETRIC_MARGIN' "$WORK/s_server_amber.log" > "$WORK/s_server_amber_nowarn.log"
expect_mut_fail "MP2_AMBER_MISSING_WARNING" verify_profile_suite "$WORK/out_amber" "amberBothTls13" "$WORK/s_server_amber_nowarn.log" "$AMBER_ATK_LOG" "$WORK/amber_scanner.txt"

# MP3: pass-set drift in pskServerTls13
cp -a "$WORK/out_psk" "$WORK/mut_mp3"
MP3_FILE="$(grep -rl '"newSessionTicketsAreValid"' "$WORK/mut_mp3/results")"
jq '.TestMethod = "tamperedNstMethod"' "$MP3_FILE" > "$MP3_FILE.tmp" && mv "$MP3_FILE.tmp" "$MP3_FILE"
expect_mut_fail "MP3_PSK_SET_DRIFT" verify_profile_suite "$WORK/mut_mp3" "pskServerTls13" "$WORK/s_server_psk.log" "$PSK_ATK_LOG" "$WORK/psk_scanner.txt"

# MP4: DisabledReason drift on ClientAuthentication.certificateRequestContainsSignAlgoExtension in mtlsServerTls13
cp -a "$WORK/out_mtls" "$WORK/mut_mp4"
MP4_FILE="$(grep -rl '"certificateRequestContainsSignAlgoExtension"' "$WORK/mut_mp4/results")"
jq '.DisabledReason = "tampered reason"' "$MP4_FILE" > "$MP4_FILE.tmp" && mv "$MP4_FILE.tmp" "$MP4_FILE"
expect_mut_fail "MP4_MTLS_CERTREQ_DRIFT" verify_profile_suite "$WORK/mut_mp4" "mtlsServerTls13" "$WORK/s_server_mtls.log" "$MTLS_ATK_LOG" "$WORK/mtls_scanner.txt"

# MP6: single correlated KeyShare case alert tampered in pskServerTls13 (DECODE_ERROR -> HANDSHAKE_FAILURE) while keeping all other cases and unrelated logs intact
MP6_TR="$(grep -rl '"TestMethod"[[:space:]]*:[[:space:]]*"serverOnlyOffersOneKeyshareAllGroupsAtOnce"' "$WORK/out_psk/results" | head -n 1)"
MP6_PORT="$(jq -r '.TestCases[0] | "\(.SrcPort) -> \(.DstPort)"' "$MP6_TR")"
MP6_START="$(jq -r '.TestCases[0].StartTimestamp[0:19]' "$MP6_TR")"
MP6_END="$(jq -r '.TestCases[0].EndTimestamp[0:19]' "$MP6_TR")"
awk -v port="$MP6_PORT" -v ts_start="$MP6_START" -v ts_end="$MP6_END" '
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
' "$PSK_ATK_LOG" > "$WORK/psk_atk_mp6.log"
expect_mut_fail "MP6_B1_PER_CASE_WRONG_ALERT" verify_profile_suite "$WORK/out_psk" "pskServerTls13" "$WORK/s_server_psk.log" "$WORK/psk_atk_mp6.log" "$WORK/psk_scanner.txt"

echo "=== 8. Emit & Sign Profiles Qualification Report (ML-DSA-87) ==="
AMBER_SUMMARY="$(jq -c '{elapsedMs: .ElapsedTime, total: .TotalTests, finished: .FinishedTests, strictlySucceeded: .StrictlySucceededTests, conceptuallySucceeded: .ConceptuallySucceededTests, disabled: .DisabledTests, partiallyFailed: .PartiallyFailedTests, fullyFailed: .FullyFailedTests, testSuiteError: .TestSuiteErrorTests, testCaseCount: .TestCaseCount, score: .Score}' "$WORK/out_amber/report.json")"
PSK_SUMMARY="$(jq -c '{elapsedMs: .ElapsedTime, total: .TotalTests, finished: .FinishedTests, strictlySucceeded: .StrictlySucceededTests, conceptuallySucceeded: .ConceptuallySucceededTests, disabled: .DisabledTests, partiallyFailed: .PartiallyFailedTests, fullyFailed: .FullyFailedTests, testSuiteError: .TestSuiteErrorTests, testCaseCount: .TestCaseCount, score: .Score}' "$WORK/out_psk/report.json")"
MTLS_SUMMARY="$(jq -c '{elapsedMs: .ElapsedTime, total: .TotalTests, finished: .FinishedTests, strictlySucceeded: .StrictlySucceededTests, conceptuallySucceeded: .ConceptuallySucceededTests, disabled: .DisabledTests, partiallyFailed: .PartiallyFailedTests, fullyFailed: .FullyFailedTests, testSuiteError: .TestSuiteErrorTests, testCaseCount: .TestCaseCount, score: .Score}' "$WORK/out_mtls/report.json")"
UPSTREAM_RETENTION="$(jq -c '.upstreamRetention' "$CATALOG")"

jq -n \
    --arg schema "safrssl.m5.tls-anvil-profiles.v1" \
    --arg image "$IMAGE" \
    --arg image_id "$ACTUAL_IMAGE_ID" \
    --arg manifest_digest "$ACTUAL_MANIFEST_DIGEST" \
    --arg cfg_sha "$ACTUAL_CFG_SHA" \
    --arg adapt_sha "$ADAPT_SHA" \
    --arg clef_ver "$CLEF_VER" \
    --arg ossl_ver "$OSSL_VER" \
    --arg cli_sha "$CLI_SHA" \
    --argjson amber "$AMBER_SUMMARY" \
    --argjson amber_conns "$AMBER_AES128_CONNS" \
    --argjson amber_warns "$AMBER_WARN_CONNS" \
    --argjson psk "$PSK_SUMMARY" \
    --argjson mtls "$MTLS_SUMMARY" \
    --arg mtls_sigalgs "$CR_SIGALGS" \
    --argjson mut_pass "$MUT_PASS" \
    --argjson upstream "$UPSTREAM_RETENTION" \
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
        profile1_amberAllowAes128: {
            missingOptInExit2: "TIER_AMBER_OPT_IN_REQUIRED",
            cnsa20BlockedExit2: "PROFILE_BLOCKED",
            defaultLiveRefused: "POLICY_AMBER_OPT_IN_REQUIRED, alert=40",
            optInLiveHandshake: "PASS (0:0)",
            warningTag: "SAFRSSL_WARN_REDUCED_SYMMETRIC_MARGIN",
            cAbiWarningEnum: "SAFRSSL_WARN_GROVER_128_MARGIN",
            aes128Connections: $amber_conns,
            warningLines: $amber_warns,
            bothTls13: $amber
        },
        profile2_pskNumTickets1: {
            openSslResumption: "PASS (PSK_RESUMED=true, Reused TLSv1.3)",
            serverTls13: $psk
        },
        profile3_mtlsVerify1: {
            openSslPositive: "PASS (0:0)",
            openSslMissingCertRefused: "HS_CERTIFICATE_REQUIRED, alert=116",
            certificateRequestWireCheck: $mtls_sigalgs,
            serverTls13: $mtls
        },
        upstreamRetention: $upstream,
        mutantsBeforeSign: { passed: $mut_pass, expected: 5 }
    }' > "$REPORT_JSON"

jq -e '.profile1_amberAllowAes128.bothTls13.strictlySucceeded == 27 and .profile1_amberAllowAes128.warningLines >= .profile1_amberAllowAes128.aes128Connections and .profile1_amberAllowAes128.aes128Connections >= 1 and .profile2_pskNumTickets1.serverTls13.strictlySucceeded == 66 and .profile2_pskNumTickets1.serverTls13.disabled == 26 and .profile3_mtlsVerify1.serverTls13.strictlySucceeded == 37 and .profile3_mtlsVerify1.serverTls13.disabled == 35 and .mutantsBeforeSign.passed == 5' "$REPORT_JSON" >/dev/null

openssl genpkey -algorithm ML-DSA-87 -out "$WORK/rep_mldsa87.key" >/dev/null 2>&1
openssl pkey -in "$WORK/rep_mldsa87.key" -pubout -out "$REPORT_PUB" >/dev/null 2>&1
openssl dgst -sign "$WORK/rep_mldsa87.key" -out "$REPORT_SIG" "$REPORT_JSON" >/dev/null 2>&1
rm -f "$WORK/rep_mldsa87.key"
openssl dgst -verify "$REPORT_PUB" -signature "$REPORT_SIG" "$REPORT_JSON" >/dev/null 2>&1
echo "  [PASS] profiles report JSON emitted, self-verified, and detached ML-DSA-87 signature verified"

# MP5 (post-sign tamper check)
cp "$REPORT_JSON" "$WORK/tampered_report.json"
printf ' ' >> "$WORK/tampered_report.json"
set +e
openssl dgst -verify "$REPORT_PUB" -signature "$REPORT_SIG" "$WORK/tampered_report.json" > "$WORK/mp5.out" 2>&1
MP5_RC=$?
set -e
if [[ "$MP5_RC" -ne 1 ]] || ! grep -Eq 'Verification [Ff]ailure' "$WORK/mp5.out"; then
    echo "  [FAIL] mutant MP5_PROFILES_REPORT_SIG_TAMPER rc=$MP5_RC" | tee -a "$MUTANTS_LOG" >&2
    exit 1
fi
MUT_PASS=$((MUT_PASS + 1))
echo "  [PASS] mutant MP5_PROFILES_REPORT_SIG_TAMPER killed (exit=1): $(grep -m1 -E 'Verification [Ff]ailure' "$WORK/mp5.out")" | tee -a "$MUTANTS_LOG"

echo "=== M5 TLS-Anvil v1.7.1 Optional Profiles Gate PASS (amber=27/28, psk=66/96, mtls=37/96, mutants=$MUT_PASS/6) ==="
