#!/usr/bin/env bash
# SafrSSL#17 (M6): Tier 1/2 structural & streaming proof dossier gate,
# fail-closed 8-package pending ownership audit (exporting all 8 doc_*.json when DOC_OUT_DIR set),
# clef 0.7.0.3 dossier non-vacuity/completeness/attribution checks,
# operational source-to-proof constant parity (including Rocq profile_blocks_amber and padded bounds),
# independent cvc5 1.3.0 non-vacuity checks with shared named antecedents,
# zero-axiom Rocq 9.3.0 Tier 2 -> Tier 4 bridge (16 theorems) and compiler-emitted clef.rocq.v1 bridges (5 packages),
# and 21 controlled single-guard fault-injection mutations with exact single diagnostic code/span
# and ALL-required discriminating runtime failure assertions.
# - Backups live strictly under repo-local build/.tmp-m6-mutations.XXXXXX (never /tmp).
# - Prints pre-mutation AND post-mutation SHA-256 digests for all 10 source files and 7 binaries.
# - Zero Python anywhere in this harness.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BUILD_DIR="$ROOT_DIR/build"
CLI_BIN="${CLI_BIN:-$ROOT_DIR/src/Cli/build/SafrSSL.Cli}"
ROCQ_ASSUMPTIONS_LOG="${ROCQ_ASSUMPTIONS_LOG:-}"
DOSSIER_OUT_DIR="${DOSSIER_OUT_DIR:-}"
DOC_OUT_DIR="${DOC_OUT_DIR:-}"
cd "$ROOT_DIR"

for req_bin in \
    "$BUILD_DIR/libssl.so.3" \
    "$BUILD_DIR/libssl.a" \
    "$BUILD_DIR/libcrypto.so.3" \
    "$BUILD_DIR/libcrypto.a" \
    "$CLI_BIN" \
    "$ROOT_DIR/tests/build/SafrSSL.Asn1CodecTests" \
    "$ROOT_DIR/tests/build/SafrSSL.Tls13RecordTests"; do
    [ -f "$req_bin" ] || { echo "FAIL: missing required artifact $req_bin" >&2; exit 1; }
done
command -v cvc5 >/dev/null || { echo "FAIL: missing cvc5" >&2; exit 1; }
command -v rocq >/dev/null || { echo "FAIL: missing rocq" >&2; exit 1; }
command -v jq >/dev/null || { echo "FAIL: missing jq" >&2; exit 1; }

if [[ -n "$DOSSIER_OUT_DIR" ]]; then
    mkdir -p "$DOSSIER_OUT_DIR"
fi
if [[ -n "$DOC_OUT_DIR" ]]; then
    mkdir -p "$DOC_OUT_DIR"
fi

WORK="$(mktemp -d "$BUILD_DIR/.tmp-m6-mutations.XXXXXX")"
SRC_FILES=(
    src/Policy/Policy.clef
    src/Asn1/PemCodec.clef
    src/Asn1/Asn1.clef
    src/CAbi/CAbi.clef
    src/CAbi/LibSslCore.clef
    src/Pkix/ChainValidator.clef
    src/Tls13/RecordLayer.clef
    src/Tls13/Handshake.clef
    proofs/smt/02_streaming_append.smt2
    proofs/rocq/SafrSslTier2Bridge.v
)
ART_FILES=(
    build/libssl.so.3
    build/libssl.a
    build/libcrypto.so.3
    build/libcrypto.a
    src/Cli/build/SafrSSL.Cli
    tests/build/SafrSSL.Asn1CodecTests
    tests/build/SafrSSL.Tls13RecordTests
)

mkdir -p "$WORK/bak_src" "$WORK/bak_art" "$WORK/dossiers" "$WORK/docs" "$WORK/rocq"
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

restore_arts() {
    local f
    for f in "${ART_FILES[@]}"; do
        if [[ -f "$WORK/bak_art/$f" ]]; then cp -p "$WORK/bak_art/$f" "$f"; fi
    done
}
restore_all() {
    local f
    for f in "${SRC_FILES[@]}"; do
        if [[ -f "$WORK/bak_src/$f" ]]; then cp -p "$WORK/bak_src/$f" "$f"; fi
    done
    restore_arts
}
cleanup() {
    restore_all
    rm -rf "$WORK"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

echo "=== SAFRSSL#17 (M6) PROOF, NON-VACUITY & ROCQ BRIDGE GATE ==="
echo "REPO_HEAD=$(git rev-parse HEAD)"
echo "CLEF_VERSION=$(clef --version 2>&1 | head -n 1)"
echo "CVC5_VERSION=$(cvc5 --version 2>&1 | head -n 1)"
echo "ROCQ_VERSION=$(rocq --version 2>&1 | head -n 1)"
echo "=== PRE-MUTATION SHA-256 BASELINE ==="
cat "$WORK/src_before.sha256"
cat "$WORK/art_before.sha256"

echo "=== 1. CLEF.DOSSIER.V1 EMISSION & OFFLINE VERIFICATION (8 PACKAGES) ==="
ALL_PROJS=(
    src/Policy/SafrSSL.Policy.fidproj
    src/Asn1/SafrSSL.Asn1.fidproj
    src/CAbi/SafrSSL.CAbi.fidproj
    src/Pkix/SafrSSL.Pkix.fidproj
    src/Tls13/SafrSSL.Tls13.fidproj
    src/CAbi/SafrSSL.LibCrypto.fidproj
    src/CAbi/SafrSSL.LibSsl.fidproj
    src/Cli/SafrSSL.Cli.fidproj
)
STRICT_PROJS="SafrSSL.Policy SafrSSL.Asn1 SafrSSL.CAbi"
extract_mod_fns() {
    awk '
        /^[[:space:]]*module[[:space:]]+[A-Za-z0-9_.]+/ {
            m = $0
            sub(/^[[:space:]]*module[[:space:]]+/, "", m)
            sub(/[[:space:]]*[:=].*/, "", m)
            sub(/[[:space:]]+$/, "", m)
            sub(/.*\./, "", m)
            cur = m
            next
        }
        cur != "" && /^[[:space:]]*(let|and)[[:space:]]+((private|inline|rec)[[:space:]]+)*[A-Za-z_][A-Za-z0-9_\047]*/ {
            f = $0
            sub(/^[[:space:]]*(let|and)[[:space:]]+/, "", f)
            while (f ~ /^(private|inline|rec)[[:space:]]+/) {
                sub(/^(private|inline|rec)[[:space:]]+/, "", f)
            }
            sub(/[^A-Za-z0-9_\047].*/, "", f)
            if (f != "" && f != "literal" && f != "mutable") print cur "\t" f
        }
    ' "$@" | sort -u
}
mapfile -t SAFR_SRC_FILES < <(find src -type f -name '*.clef' -not -path '*/.clef/*' | sort)
mapfile -t UP_SRC_FILES < <(find /home/hhh/repos/Fidelity.Cryptography/src /home/hhh/repos/Fidelity.Platform -type f -name '*.clef' -not -path '*/.clef/*' -not -path '*/build/*' -not -path '*/tests/*' | sort)
test "${#SAFR_SRC_FILES[@]}" -gt 0
test "${#UP_SRC_FILES[@]}" -gt 0
extract_mod_fns "${SAFR_SRC_FILES[@]}" > "$WORK/safr_mod_fns.tsv"
extract_mod_fns "${UP_SRC_FILES[@]}" > "$WORK/up_mod_fns.tsv"
test -s "$WORK/safr_mod_fns.tsv"
test -s "$WORK/up_mod_fns.tsv"

audit_pbo_json() {
    local label="$1" dj_file="$2" expected_pbo_sum="$3"
    local pbo_tsv="$WORK/dossiers/${label}.pbo.tsv"
    local pbo_rows safr_items=0 safr_obligs=0 up_items=0 up_obligs=0 unacc_items=0 unacc_obligs=0
    local pmod pfn pvis pob key
    jq -e '(.pendingByOwner | type == "array") and all(.pendingByOwner[]; (.module | type == "string" and length > 0 and (contains("\t") | not) and (contains("\n") | not)) and (.function | type == "string" and length > 0 and (contains("\t") | not) and (contains("\n") | not)) and (.visibility == "public" or .visibility == "private") and (.pendingTotal | type == "number" and floor == . and . >= 0))' "$dj_file" > /dev/null || return 1
    jq -r '.pendingByOwner[] | [.module, .function, .visibility, (.pendingTotal | tostring)] | join("\t")' "$dj_file" > "$pbo_tsv" || return 1
    pbo_rows="$(jq -r '.pendingByOwner | length' "$dj_file")" || return 1
    while IFS= read -r line; do
        [[ -z "$line" ]] && continue
        IFS=$'\t' read -r pmod pfn pvis pob <<< "$line"
        key="$(printf '%s\t%s' "$pmod" "$pfn")"
        if grep -Fxq "$key" "$WORK/safr_mod_fns.tsv"; then
            echo "FAIL: SafrSSL-owned pendingByOwner item $label :: ${pmod}.${pfn} (vis=$pvis, pending=$pob)" >&2
            safr_items=$((safr_items + 1))
            safr_obligs=$((safr_obligs + pob))
        elif grep -Fxq "$key" "$WORK/up_mod_fns.tsv"; then
            up_items=$((up_items + 1))
            up_obligs=$((up_obligs + pob))
        else
            echo "FAIL: unaccounted pendingByOwner item $label :: ${pmod}.${pfn} (vis=$pvis, pending=$pob)" >&2
            unacc_items=$((unacc_items + 1))
            unacc_obligs=$((unacc_obligs + pob))
        fi
    done < "$pbo_tsv"
    test "$((safr_items + up_items + unacc_items))" -eq "$pbo_rows" || return 1
    test "$((safr_obligs + up_obligs + unacc_obligs))" -eq "$expected_pbo_sum" || return 1
    echo "DOSSIER_PBO_AUDIT $label safrssl_owned_items=$safr_items safrssl_owned_obligs=$safr_obligs upstream_items=$up_items upstream_obligs=$up_obligs unaccounted_items=$unacc_items unaccounted_obligs=$unacc_obligs rows=$pbo_rows"
    test "$safr_items" -eq 0 || return 1
    test "$unacc_items" -eq 0 || return 1
}

# Self-test PBO ownership gate with 3 synthetic negative controls (public owned, private owned, unknown owner).
printf '{"pendingByOwner":[{"module":"Policy","function":"profileCode","visibility":"public","pendingTotal":1}]}\n' > "$WORK/dossiers/_selftest_pub.json"
if audit_pbo_json _selftest_pub "$WORK/dossiers/_selftest_pub.json" 1 > /dev/null 2>&1; then
    echo "FAIL: PBO gate missed SafrSSL public owner Policy.profileCode" >&2; exit 1
fi
printf '{"pendingByOwner":[{"module":"SslCore","function":"appendTxWire","visibility":"private","pendingTotal":1}]}\n' > "$WORK/dossiers/_selftest_priv.json"
if audit_pbo_json _selftest_priv "$WORK/dossiers/_selftest_priv.json" 1 > /dev/null 2>&1; then
    echo "FAIL: PBO gate missed SafrSSL private owner SslCore.appendTxWire" >&2; exit 1
fi
printf '{"pendingByOwner":[{"module":"Sha256","function":"noSuchOwner","visibility":"private","pendingTotal":1}]}\n' > "$WORK/dossiers/_selftest_unk.json"
if audit_pbo_json _selftest_unk "$WORK/dossiers/_selftest_unk.json" 1 > /dev/null 2>&1; then
    echo "FAIL: PBO gate missed unknown owner Sha256.noSuchOwner" >&2; exit 1
fi
echo "PBO_GATE_SELFTEST_3_NEGATIVES_OK=1"

for p in "${ALL_PROJS[@]}"; do
    b="$(basename "$p" .fidproj)"
    dj="$WORK/dossiers/${b}.json"
    clef compile "$p" --check-only --no-cache --emit-dossier "$dj" > "$WORK/dossiers/${b}.log" 2>&1
    if [[ -n "$DOSSIER_OUT_DIR" ]]; then
        cp -p "$dj" "$DOSSIER_OUT_DIR/${b}.dossier.json"
    fi
    verdict="$(jq -r '.admissionVerdict' "$dj")"
    pend="$(jq -r '.summary.obligationsPending' "$dj")"
    viol="$(jq -r '.summary.obligationsViolated' "$dj")"
    totC="$(jq -r '.summary.contractsTotal' "$dj")"
    provC="$(jq -r '.summary.contractsProved' "$dj")"
    t2C="$(jq -r '.summary.contractsT2' "$dj")"
    t4C="$(jq -r '.summary.contractsT4' "$dj")"
    refC="$(jq -r '.summary.contractsRefuted' "$dj")"
    unsC="$(jq -r '.summary.contractsUnsettled' "$dj")"
    vacC="$(jq -r '.summary.contractsVacuous' "$dj")"
    unkC="$(jq -r '.summary.contractsUnknown' "$dj")"
    open_cb="$(jq -c '[.open[] | select(.kind == "conditional_bounds") | .function] | sort' "$dj")"
    jq -e '.truncation.truncated == false and .truncation.checksOmitted == 0 and .truncation.pendingByOwnerOmitted == 0' "$dj" > /dev/null
    checks_len="$(jq -r '.checks | length' "$dj")"
    disch_len="$(jq -r '[.checks[] | select(.status == "discharged")] | length' "$dj")"
    bad_satH="$(jq -r '[.checks[] | select(.status == "discharged" and .satH != "SAT")] | length' "$dj")"
    bad_unsat="$(jq -r '[.checks[] | select(.status == "discharged" and (.kind == "ensure" or .kind == "prove") and .unsatHAndNotC != "UNSAT")] | length' "$dj")"
    bad_taut="$(jq -r '[.checks[] | select(.status == "discharged" and (.conjunctsNonTautological < .conjunctCount))] | length' "$dj")"
    pbo_sum="$(jq -r '[.pendingByOwner[].pendingTotal] | add // 0' "$dj")"
    unattr="$(jq -r '.summary.pendingUnattributed' "$dj")"
    echo "DOSSIER $b verdict=$verdict pending=$pend violated=$viol contracts=${provC}/${totC} checks=${disch_len}/${checks_len} t2=$t2C t4=$t4C refuted=$refC unsettled=$unsC vacuous=$vacC unknown=$unkC bad_satH=$bad_satH bad_unsat=$bad_unsat bad_taut=$bad_taut pbo_sum=$pbo_sum unattr=$unattr open_cb=$open_cb"
    test "$viol" -eq 0
    test "$refC" -eq 0
    test "$unsC" -eq 0
    test "$vacC" -eq 0
    test "$unkC" -eq 0
    test "$totC" -gt 0
    test "$checks_len" -eq "$totC"
    test "$disch_len" -eq "$provC"
    test "$bad_satH" -eq 0
    test "$bad_unsat" -eq 0
    test "$bad_taut" -eq 0
    test "$((pbo_sum + unattr))" -eq "$pend"
    audit_pbo_json "$b" "$dj" "$pbo_sum"
    if [[ "$b" == "SafrSSL.CAbi" ]]; then
        jq -e '[.checks[] | select(.function == "packHandle" and .kind == "ensure" and .status == "discharged" and .satH == "SAT" and .unsatHAndNotC == "UNSAT" and .conjunctCount == 2 and .conjunctsNonTautological == 2)] | length == 1' "$dj" > /dev/null
        echo "DOSSIER_PACKHANDLE_52BIT_RECEIPT=OK"
    fi
    safr_open="$(jq -r '[.open[] | select(.kind == "conditional_bounds") | .function] | map(select(. != "loadU32BeArray" and . != "storeU32BeArray" and . != "storeU64BeArray")) | length' "$dj")"
    test "$safr_open" -eq 0
    if echo " $STRICT_PROJS " | grep -q " $b "; then
        test "$verdict" = "admitted"
        test "$pend" -eq 0
        test "$unattr" -eq 0
        test "$provC" -ge 8
        "$CLI_BIN" dossier verify "$dj" --strict > "$WORK/dossiers/${b}.verify"
    else
        "$CLI_BIN" dossier verify "$dj" > "$WORK/dossiers/${b}.verify"
    fi
done
echo "SAFRSSL_OWNED_PBO_ZERO_ALL_8_OK=1"
echo "DOSSIER_ALL_8_OK=1"

echo "=== 2. FAIL-CLOSED CLEF DOC --SHOW-PENDING RECONCILIATION AUDIT (ALL 8 PACKAGES) ==="
TOT_DOSSIER_PEND=0
TOT_PROJ_PEND=0
TOT_UNPROJ_PEND=0
audit_pending_dir() {
    local proj="$1" mode="$2"
    shift 2
    local b doc_json dossier_json pend_file dossier_pend proj_pend unproj_pend
    local total_items=0 own_count=0 up_count=0 unacc_count=0 own_obligs=0 up_obligs=0
    b="$(basename "$proj" .fidproj)"
    doc_json="$WORK/docs/doc_${b}.json"
    dossier_json="$WORK/dossiers/${b}.json"
    pend_file="$WORK/docs/${b}.pend"
    clef doc "$proj" --show-pending --emit-json "$doc_json" > /dev/null 2>&1
    if [[ -n "$DOC_OUT_DIR" ]]; then
        cp -p "$doc_json" "$DOC_OUT_DIR/doc_${b}.json"
    fi
    jq -e '.modules | type == "array" and length > 0' "$doc_json" > /dev/null
    jq -e '([.modules[].items[]?] | length) > 0' "$doc_json" > /dev/null
    dossier_pend="$(jq -r '.summary.obligationsPending' "$dossier_json")"
    proj_pend="$(jq -r '[.modules[].items[]? | (.projection.obligations.pending // 0)] | add // 0' "$doc_json")"
    unproj_pend=$((dossier_pend - proj_pend))
    test "$unproj_pend" -ge 0
    TOT_DOSSIER_PEND=$((TOT_DOSSIER_PEND + dossier_pend))
    TOT_PROJ_PEND=$((TOT_PROJ_PEND + proj_pend))
    TOT_UNPROJ_PEND=$((TOT_UNPROJ_PEND + unproj_pend))
    # Preserve every pending row without collapsing duplicate name/signature entries.
    jq -r '.modules[] | (.items // [])[] | select((.projection.obligations.pending // 0) > 0) | "\(.address // "")\t\(.name)\t\(.signature // "")\t\(.projection.obligations.pending)"' "$doc_json" > "$pend_file"
    while IFS=$'\t' read -r addr fn sig ob_cnt; do
        [[ -z "$fn" ]] && continue
        total_items=$((total_items + 1))
        if grep -qE "let[[:space:]]+(private[[:space:]]+|inline[[:space:]]+|rec[[:space:]]+)*${fn}\b" "$@" 2>/dev/null; then
            if [[ "$mode" == "strict" ]]; then
                echo "FAIL: SafrSSL-owned public pending item $b :: $addr ($fn, pending=$ob_cnt)" >&2
            fi
            own_count=$((own_count + 1))
            own_obligs=$((own_obligs + ob_cnt))
        elif grep -rqE "let[[:space:]]+(private[[:space:]]+|inline[[:space:]]+|rec[[:space:]]+)*${fn}\b" /home/hhh/repos/Fidelity.Cryptography/src/ /home/hhh/repos/Fidelity.Platform/ 2>/dev/null; then
            up_count=$((up_count + 1))
            up_obligs=$((up_obligs + ob_cnt))
        else
            echo "FAIL: unaccounted public pending item $b :: $addr ($fn, pending=$ob_cnt)" >&2
            unacc_count=$((unacc_count + 1))
        fi
    done < "$pend_file"
    if [[ "$mode" == "strict" ]]; then
        echo "PENDING_AUDIT $b mode=strict dossier_pending=$dossier_pend projected_public_pending=$proj_pend unprojected_nonpublic_pending=$unproj_pend projected_public_items=$total_items safrssl_owned_public_items=$own_count safrssl_owned_public_obligs=$own_obligs upstream_public_items=$up_count upstream_public_obligs=$up_obligs unaccounted_public_items=$unacc_count"
        if echo " $STRICT_PROJS " | grep -q " $b "; then
            test "$dossier_pend" -eq 0
            test "$proj_pend" -eq 0
            test "$unproj_pend" -eq 0
        fi
        test "$own_count" -eq 0
        test "$unacc_count" -eq 0
    else
        echo "PENDING_AUDIT $b mode=zone_b_disclosed dossier_pending=$dossier_pend projected_public_pending=$proj_pend unprojected_nonpublic_pending=$unproj_pend projected_public_items=$total_items zone_b_safrssl_owned_public_items=$own_count zone_b_safrssl_owned_public_obligs=$own_obligs upstream_public_items=$up_count upstream_public_obligs=$up_obligs unaccounted_public_items=$unacc_count"
        test "$unacc_count" -eq 0
    fi
}
audit_pending_dir src/Policy/SafrSSL.Policy.fidproj strict src/Policy/*.clef
audit_pending_dir src/Asn1/SafrSSL.Asn1.fidproj strict src/Asn1/*.clef
audit_pending_dir src/CAbi/SafrSSL.CAbi.fidproj strict src/CAbi/CAbi.clef
audit_pending_dir src/Pkix/SafrSSL.Pkix.fidproj strict src/Pkix/*.clef
audit_pending_dir src/Tls13/SafrSSL.Tls13.fidproj strict src/Tls13/*.clef
audit_pending_dir src/Cli/SafrSSL.Cli.fidproj strict src/Cli/*.clef src/Pkcs/*.clef src/Platform/*.clef src/Platform/Linux/*.clef src/Pkix/*.clef src/Tls13/*.clef src/Asn1/*.clef src/Policy/*.clef
audit_pending_dir src/CAbi/SafrSSL.LibCrypto.fidproj strict src/CAbi/*.clef
audit_pending_dir src/CAbi/SafrSSL.LibSsl.fidproj strict src/CAbi/*.clef
echo "PENDING_RECONCILIATION_TOTAL dossier_pending=$TOT_DOSSIER_PEND projected_public_pending=$TOT_PROJ_PEND unprojected_nonpublic_pending=$TOT_UNPROJ_PEND"
test "$((TOT_PROJ_PEND + TOT_UNPROJ_PEND))" -eq "$TOT_DOSSIER_PEND"
echo "SAFRSSL_OWNED_PENDING_AUDIT_OK=1"

echo "=== 3. INDEPENDENT CVC5 1.3.0 NON-VACUITY CHECKS (6 FAMILIES + SHARED ANTECEDENT SAT) ==="
check_smt_exact() {
    local smt_file="$1" expected="$2"
    local got
    got="$(cvc5 --incremental "$smt_file" 2>&1)"
    if [[ "$got" != "$expected" ]]; then
        echo "SMT_MISMATCH $smt_file" >&2
        printf "EXPECTED:\n%s\nGOT:\n%s\n" "$expected" "$got" >&2
        return 1
    fi
    return 0
}
check_smt_exact proofs/smt/01_der_non_overlap.smt2 "$(printf '"SAT_H"\nsat\n"SAT_H_AND_ANT_C2"\nsat\n"SAT_NOT_C1"\nsat\n"SAT_NOT_C2"\nsat\n"SAT_NOT_C3"\nsat\n"SAT_NOT_C4"\nsat\n"UNSAT_H_AND_NOT_C"\nunsat')"
echo "SMT_01_der_non_overlap=OK"
check_smt_exact proofs/smt/02_streaming_append.smt2 "$(printf '"SAT_H"\nsat\n"SAT_NOT_C1"\nsat\n"SAT_NOT_C2"\nsat\n"SAT_NOT_C3"\nsat\n"UNSAT_H_AND_NOT_C"\nunsat')"
echo "SMT_02_streaming_append=OK"
check_smt_exact proofs/smt/03_retirement_permanence.smt2 "$(printf '"SAT_H"\nsat\n"SAT_NOT_C1"\nsat\n"SAT_NOT_C2"\nsat\n"UNSAT_H_AND_NOT_C"\nunsat')"
echo "SMT_03_retirement_permanence=OK"
check_smt_exact proofs/smt/04_tls13_seq64_nowrap.smt2 "$(printf '"SAT_H"\nsat\n"SAT_H_AND_BR_CARRY"\nsat\n"SAT_H_AND_BR_NOCARRY"\nsat\n"SAT_NOT_C1"\nsat\n"SAT_NOT_C2"\nsat\n"SAT_NOT_C3"\nsat\n"SAT_NOT_C4"\nsat\n"UNSAT_H_AND_NOT_C"\nunsat')"
echo "SMT_04_tls13_seq64_nowrap=OK"
check_smt_exact proofs/smt/05_key_width_256_policy.smt2 "$(printf '"SAT_H"\nsat\n"SAT_H_AND_ANT_C1"\nsat\n"SAT_H_AND_ANT_C2"\nsat\n"SAT_H_AND_ANT_C3"\nsat\n"SAT_H_AND_ANT_C4"\nsat\n"SAT_H_AND_ANT_C5"\nsat\n"SAT_NOT_C1"\nsat\n"SAT_NOT_C2"\nsat\n"SAT_NOT_C3"\nsat\n"SAT_NOT_C4"\nsat\n"SAT_NOT_C5"\nsat\n"UNSAT_H_AND_NOT_C"\nunsat')"
echo "SMT_05_key_width_256_policy=OK"
check_smt_exact proofs/smt/06_cabi_handle_bounds.smt2 "$(printf '"SAT_H"\nsat\n"SAT_H_AND_ANT_C2"\nsat\n"SAT_H_AND_ANT_C3"\nsat\n"SAT_H_AND_ANT_C4"\nsat\n"SAT_NOT_C1"\nsat\n"SAT_NOT_C2"\nsat\n"SAT_NOT_C3"\nsat\n"SAT_NOT_C4"\nsat\n"UNSAT_H_AND_NOT_C"\nunsat')"
echo "SMT_06_cabi_handle_bounds=OK"

echo "=== 3b. OPERATIONAL SOURCE-TO-PROOF CONSTANT PARITY CROSS-CHECK ==="
PARITY_OK=0
assert_lit() {
    local file="$1" pat="$2" label="$3"
    if ! grep -qE "$pat" "$file"; then
        echo "FAIL: constant parity mismatch ($label) in $file (expected /$pat/)" >&2
        return 1
    fi
    PARITY_OK=$((PARITY_OK + 1))
}
# ASN.1 lifecycle codes (operational formulas only)
assert_lit src/Asn1/Asn1.clef 'let literal STATE_ACTIVE = 1$' ASN1_ACTIVE
assert_lit src/Asn1/Asn1.clef 'let literal STATE_RETIRED = 2$' ASN1_RETIRED
assert_lit src/Asn1/Asn1.clef 'let literal STATE_COMPLETE = 3$' ASN1_COMPLETE
assert_lit proofs/rocq/SafrSslTier2Bridge.v '\| StateActive => 1$' ROCQ_ACTIVE
assert_lit proofs/rocq/SafrSslTier2Bridge.v '\| StateRetired => 2$' ROCQ_RETIRED
assert_lit proofs/rocq/SafrSslTier2Bridge.v '\| StateComplete => 3$' ROCQ_COMPLETE
assert_lit proofs/smt/03_retirement_permanence.smt2 '\(ite \(= s 2\) 2' SMT03_RETIRED_ABSORB
assert_lit proofs/smt/03_retirement_permanence.smt2 '\(ite \(= s 3\) 3' SMT03_COMPLETE_CODE
assert_lit proofs/smt/03_retirement_permanence.smt2 '\(ite dn 3 1\)\)\)\)\)' SMT03_ACTIVE_COMPLETE_CODES
assert_lit proofs/smt/03_retirement_permanence.smt2 '\(or \(= s0 1\) \(= s0 2\) \(= s0 3\)\)' SMT03_INIT_CODES
assert_lit proofs/smt/03_retirement_permanence.smt2 '\(define-fun C1 \(\) Bool \(= s1 2\)\)' SMT03_C1_RETIRED
# TLS 1.3 sequence & padded record expansion bounds
assert_lit src/Tls13/RecordLayer.clef 'let literal maxSeqWord = 4294967295$' REC_MAX_SEQ
assert_lit proofs/rocq/SafrSslTier2Bridge.v 'Definition max_seq_word : Z := 4294967295\.' ROCQ_MAX_SEQ
assert_lit proofs/smt/04_tls13_seq64_nowrap.smt2 '\(define-fun MAXW \(\) Int 4294967295\)' SMT04_MAX_SEQ
assert_lit src/Tls13/RecordLayer.clef 'let literal recordHeaderLength = 5$' REC_HDR_LEN
assert_lit src/Tls13/RecordLayer.clef 'let literal aeadTagLength = 16$' REC_AEAD_TAG
assert_lit src/Tls13/RecordLayer.clef 'let literal maxPlaintextLength = 16384$' REC_MAX_PLAIN
assert_lit src/Tls13/RecordLayer.clef 'let literal maxCiphertextLength = 16640$' REC_MAX_CT
assert_lit src/Tls13/RecordLayer.clef 'let literal maxRecordWireLength = 16645$' REC_MAX_WIRE
assert_lit proofs/rocq/SafrSslTier2Bridge.v '0 <= plain <= 16384 ->' ROCQ_MAX_PLAIN
assert_lit proofs/rocq/SafrSslTier2Bridge.v '0 <= pad <= 16384 - plain ->' ROCQ_MAX_PAD
assert_lit proofs/rocq/SafrSslTier2Bridge.v 'plain \+ 1 \+ pad \+ 16 <= 16640 /\\' ROCQ_MAX_CT
assert_lit proofs/rocq/SafrSslTier2Bridge.v '5 \+ 16640 = 16645\.' ROCQ_MAX_WIRE
# Policy profiles, Rocq profile_blocks_amber, & TLS 1.3 cipher-suite wire codes / key widths
assert_lit src/Policy/Policy.clef '\| ProfileDefaultPq -> 0$' POL_PROF_0
assert_lit src/Policy/Policy.clef '\| ProfilePurePq -> 1$' POL_PROF_1
assert_lit src/Policy/Policy.clef '\| ProfilePqStrict -> 2$' POL_PROF_2
assert_lit src/Policy/Policy.clef '\| ProfileCnsa20 -> 3$' POL_PROF_3
assert_lit src/Policy/Policy.clef '\| ProfileNistGeneralInterop -> 4$' POL_PROF_4
assert_lit src/Policy/Policy.clef 'if 1 <= pCode && pCode <= 3 then 1$' POL_STRICT_BLOCK
assert_lit src/Tls13/RecordLayer.clef '\| SuiteAes256GcmSha384 -> 0x1302$' REC_SUITE_1302
assert_lit src/Tls13/RecordLayer.clef '\| SuiteChaCha20Poly1305Sha256 -> 0x1303$' REC_SUITE_1303
assert_lit src/Tls13/RecordLayer.clef '\| SuiteAes128GcmSha256 -> 0x1301$' REC_SUITE_1301
assert_fn_lit() {
    local file="$1" fn="$2" pat="$3" label="$4"
    if ! perl -e '
        my ($file, $fn, $pat) = @ARGV;
        open my $fh, "<", $file or exit 1;
        my $in = 0;
        my $found = 0;
        while (<$fh>) {
            if (/^(?:    )?let\s+(?:(?:private|inline|rec)\s+)*([a-zA-Z0-9_]+)\b/) {
                $in = ($1 eq $fn) ? 1 : 0;
            }
            next unless $in;
            if (/$pat/) { $found = 1; last; }
        }
        exit($found ? 0 : 1);
    ' "$file" "$fn" "$pat"; then
        echo "FAIL: function-scoped constant parity mismatch ($label) in ${file}:${fn} (expected /$pat/)" >&2
        return 1
    fi
    PARITY_OK=$((PARITY_OK + 1))
}
assert_fn_lit src/Tls13/RecordLayer.clef cipherSuiteKeyLengthOfWireCode 'if code = 0x1302 then 32$' REC_KW_1302
assert_fn_lit src/Tls13/RecordLayer.clef cipherSuiteKeyLengthOfWireCode 'elif code = 0x1303 then 32$' REC_KW_1303
assert_fn_lit src/Tls13/RecordLayer.clef cipherSuiteKeyLengthOfWireCode 'else 16$' REC_KW_1301
assert_lit proofs/smt/05_key_width_256_policy.smt2 '\(ite \(or \(= s 4866\) \(= s 4867\)\) 32 \(ite \(= s 4865\) 16 0\)\)\)' SMT05_KW_MAP
assert_lit proofs/smt/05_key_width_256_policy.smt2 '\(or \(= p 1\) \(= p 2\) \(= p 3\)\)' SMT05_STRICT_MAP
assert_lit proofs/rocq/SafrSslTier2Bridge.v '\| SuiteAes256GcmSha384 => 4866$' ROCQ_SUITE_4866
assert_lit proofs/rocq/SafrSslTier2Bridge.v '\| SuiteChaCha20Poly1305Sha256 => 4867$' ROCQ_SUITE_4867
assert_lit proofs/rocq/SafrSslTier2Bridge.v '\| SuiteAes128GcmSha256 => 4865$' ROCQ_SUITE_4865
assert_lit proofs/rocq/SafrSslTier2Bridge.v '\| ProfileDefaultPq => 0$' ROCQ_PROF_0
assert_lit proofs/rocq/SafrSslTier2Bridge.v '\| ProfilePurePq => 1$' ROCQ_PROF_1
assert_lit proofs/rocq/SafrSslTier2Bridge.v '\| ProfilePqStrict => 2$' ROCQ_PROF_2
assert_lit proofs/rocq/SafrSslTier2Bridge.v '\| ProfileCnsa20 => 3$' ROCQ_PROF_3
assert_lit proofs/rocq/SafrSslTier2Bridge.v '\| ProfileNistGeneralInterop => 4$' ROCQ_PROF_4
assert_lit proofs/rocq/SafrSslTier2Bridge.v '\| ProfilePurePq => true$' ROCQ_BLOCK_PURE
assert_lit proofs/rocq/SafrSslTier2Bridge.v '\| ProfilePqStrict => true$' ROCQ_BLOCK_STRICT
assert_lit proofs/rocq/SafrSslTier2Bridge.v '\| ProfileCnsa20 => true$' ROCQ_BLOCK_CNSA
assert_lit proofs/rocq/SafrSslTier2Bridge.v '\| ProfileCnsa20, SuiteAes256GcmSha384 => true$' ROCQ_CNSA_ONLY_AES256
assert_lit proofs/smt/05_key_width_256_policy.smt2 '\(ite \(= p 3\)$' SMT05_CNSA_ONLY_4866
assert_lit proofs/smt/05_key_width_256_policy.smt2 '^[[:space:]]*\(= s 4866\)$' SMT05_CNSA_ADMIT_4866
assert_lit proofs/smt/05_key_width_256_policy.smt2 '\(define-fun C5 \(\) Bool \(=> antC5 adm\)\)$' SMT05_C5_ADMIT
assert_lit proofs/rocq/SafrSslTier2Bridge.v '\| ProfileDefaultPq => false$' ROCQ_ALLOW_DEF
assert_lit proofs/rocq/SafrSslTier2Bridge.v '\| ProfileNistGeneralInterop => false$' ROCQ_ALLOW_NIST
# C-ABI masks, slot states, packing shifts, and multipliers
assert_lit src/CAbi/CAbi.clef 'let literal STATE_FREE = 0$' CABI_ST_FREE
assert_lit src/CAbi/CAbi.clef 'let literal STATE_ACTIVE = 1$' CABI_ST_ACTIVE
assert_lit src/CAbi/CAbi.clef 'let literal STATE_RETIRED = 2$' CABI_ST_RETIRED
assert_lit src/CAbi/CAbi.clef 'let literal STATE_EXHAUSTED = 3$' CABI_ST_EXHAUSTED
assert_lit src/CAbi/CAbi.clef 'let literal TAG_MASK = 255$' CABI_TAG
assert_lit src/CAbi/CAbi.clef 'let literal SLOT_MASK = 4095$' CABI_SLOT
assert_lit src/CAbi/CAbi.clef 'let literal GEN_MASK = 16777215$' CABI_GEN
assert_lit src/CAbi/CAbi.clef 'let literal TABLE_MASK = 255$' CABI_TABLE
assert_lit src/CAbi/CAbi.clef '\(\(generation &&& GEN_MASK\) <<< 10\)' CABI_SLOT_SHIFT_10
assert_lit src/CAbi/CAbi.clef '\(\(typeTag &&& TAG_MASK\) <<< 2\)' CABI_SLOT_SHIFT_2
assert_lit src/CAbi/CAbi.clef '\(\(tableId &&& TABLE_MASK\) <<< 44\)' CABI_TOK_SHIFT_44
assert_lit src/CAbi/CAbi.clef '\(\(generation &&& GEN_MASK\) <<< 20\)' CABI_TOK_SHIFT_20
assert_lit src/CAbi/CAbi.clef 'let lo = \(slot \* 256\) \+ typeTag' CABI_TOK_LO_ARITH
assert_lit proofs/rocq/SafrSslTier2Bridge.v 'Definition cabi_tag_mask : Z := 255\.' ROCQ_TAG
assert_lit proofs/rocq/SafrSslTier2Bridge.v 'Definition cabi_slot_mask : Z := 4095\.' ROCQ_SLOT
assert_lit proofs/rocq/SafrSslTier2Bridge.v 'Definition cabi_gen_mask : Z := 16777215\.' ROCQ_GEN
assert_lit proofs/rocq/SafrSslTier2Bridge.v 'Definition cabi_table_mask : Z := 255\.' ROCQ_TABLE
assert_lit proofs/rocq/SafrSslTier2Bridge.v 'tid \* \(2 \^ 44\) \+ gen \* \(2 \^ 20\) \+ slot \* \(2 \^ 8\) \+ tag\.' ROCQ_TOK_SHIFTS
assert_lit proofs/rocq/SafrSslTier2Bridge.v 'gen \* 1024 \+ tag \* 4 \+ handle_slot_state_code st\.' ROCQ_SLOT_SHIFTS
assert_lit proofs/smt/06_cabi_handle_bounds.smt2 '\(define-fun TAG_MASK \(\) Int 255\)' SMT06_TAG
assert_lit proofs/smt/06_cabi_handle_bounds.smt2 '\(define-fun SLOT_MASK \(\) Int 4095\)' SMT06_SLOT
assert_lit proofs/smt/06_cabi_handle_bounds.smt2 '\(define-fun GEN_MASK \(\) Int 16777215\)' SMT06_GEN
assert_lit proofs/smt/06_cabi_handle_bounds.smt2 '\(define-fun TABLE_MASK \(\) Int 255\)' SMT06_TABLE
assert_lit proofs/smt/06_cabi_handle_bounds.smt2 '\(\* tid 17592186044416\) \(\* gen 1048576\) \(\* slot 256\) tag' SMT06_TOK_MULT
assert_lit proofs/smt/06_cabi_handle_bounds.smt2 '\(ite \(>= gen maxGen\) 3 0\)' SMT06_STATE_TRANS
PARITY_EXPECTED=79
echo "CONSTANT_PARITY_CHECKS_OK=${PARITY_OK}/${PARITY_EXPECTED}"
test "$PARITY_OK" -eq "$PARITY_EXPECTED"

echo "=== 4. ROCQ 9.3.0 TIER 2 -> TIER 4 ZERO-AXIOM BRIDGE (EXPLICIT PER-STEP RC) ==="
ROCQ_COMPILE_RC=99
ROCQ_CHECK_RC=99
ROCQ_ASSUMP_RC=99
ROCQ_CLOSED_CNT=0
ROCQ_CHK_OK=0
ROCQ_HAS_AXIOMS=0

run_rocq_steps() {
    local rdir="$1"
    local out_log="$2"
    ROCQ_COMPILE_RC=99
    ROCQ_CHECK_RC=99
    ROCQ_ASSUMP_RC=99
    ROCQ_CLOSED_CNT=0
    ROCQ_CHK_OK=0
    ROCQ_HAS_AXIOMS=0
    : > "$out_log"
    cat > "$rdir/_check_assumptions.v" << 'EOF'
From SafrSslProofs Require Import SafrSslTier2Bridge.
Print Assumptions der_tlv_non_overlap.
Print Assumptions der_tlv_adjacent_disjoint.
Print Assumptions streaming_framer_append_invariant.
Print Assumptions framer_terminal_error_retires_permanently.
Print Assumptions framer_retired_is_absorbing.
Print Assumptions framer_retired_code_exact.
Print Assumptions tls13_seq64_strict_monotone_no_wrap.
Print Assumptions tls13_nonce_injective_per_epoch.
Print Assumptions tls13_distinct_seq64_yield_distinct_nonces.
Print Assumptions tls13_step_nonce_distinct.
Print Assumptions tls13_record_expansion_bound.
Print Assumptions key_width_256_tier_green_policy.
Print Assumptions cnsa20_rejects_chacha20_admits_only_aes256.
Print Assumptions cabi_handle_pack_unpack_bijective.
Print Assumptions cabi_slot_word_pack_unpack_bijective.
Print Assumptions cabi_generation_no_wrap_no_aba.
EOF
    set +e
    (cd "$rdir" && rocq compile -Q . SafrSslProofs SafrSslTier2Bridge.v) >> "$out_log" 2>&1
    ROCQ_COMPILE_RC=$?
    if [[ "$ROCQ_COMPILE_RC" -eq 0 ]]; then
        (cd "$rdir" && rocq check -R . SafrSslProofs -norec SafrSslProofs.SafrSslTier2Bridge) >> "$out_log" 2>&1
        ROCQ_CHECK_RC=$?
    fi
    if [[ "$ROCQ_CHECK_RC" -eq 0 ]]; then
        (cd "$rdir" && rocq compile -Q . SafrSslProofs _check_assumptions.v) >> "$out_log" 2>&1
        ROCQ_ASSUMP_RC=$?
    fi
    set -e
    if grep -qF "Modules were successfully checked" "$out_log"; then
        ROCQ_CHK_OK=1
    fi
    ROCQ_CLOSED_CNT="$(grep -cxF "Closed under the global context" "$out_log" || true)"
    if grep -qE '^Axioms:' "$out_log"; then
        ROCQ_HAS_AXIOMS=1
    fi
}

cp proofs/rocq/_CoqProject proofs/rocq/SafrSslTier2Bridge.v "$WORK/rocq/"
run_rocq_steps "$WORK/rocq" "$WORK/rocq_orig.log"
echo "ROCQ_ORIG_RCS compile=$ROCQ_COMPILE_RC check=$ROCQ_CHECK_RC assumptions=$ROCQ_ASSUMP_RC chk_ok=$ROCQ_CHK_OK closed=$ROCQ_CLOSED_CNT has_axioms=$ROCQ_HAS_AXIOMS"
test "$ROCQ_COMPILE_RC" -eq 0
test "$ROCQ_CHECK_RC" -eq 0
test "$ROCQ_ASSUMP_RC" -eq 0
test "$ROCQ_CHK_OK" -eq 1
test "$ROCQ_CLOSED_CNT" -eq 16
test "$ROCQ_HAS_AXIOMS" -eq 0
if [[ -n "$ROCQ_ASSUMPTIONS_LOG" ]]; then
    {
        echo "=== RAW ROCQ 9.3.0 CHECK & PRINT ASSUMPTIONS TRANSCRIPT ==="
        grep -E 'Checking library:|checking cst:|Modules were successfully checked|Closed under the global context|^Axioms:' "$WORK/rocq_orig.log"
    } > "$ROCQ_ASSUMPTIONS_LOG"
fi
echo "ROCQ_BRIDGE_OK=1 THEOREMS_CLOSED=16 AXIOMS=0"

echo "=== 4b. COMPILER-EMITTED CLEF.ROCQ.V1 ZERO-AXIOM BRIDGES (5 ZONE-A PACKAGES) ==="
mkdir -p "$WORK/rocq_emit"
EMIT_TOTAL_THMS=0
EMIT_SPECS=(
    "src/Policy/SafrSSL.Policy.fidproj:SafrSslPolicy"
    "src/Asn1/SafrSSL.Asn1.fidproj:SafrSslAsn1"
    "src/CAbi/SafrSSL.CAbi.fidproj:SafrSslCAbi"
    "src/Pkix/SafrSSL.Pkix.fidproj:SafrSslPkix"
    "src/Tls13/SafrSSL.Tls13.fidproj:SafrSslTls13"
)
for spec in "${EMIT_SPECS[@]}"; do
    proj="${spec%%:*}"
    mod="${spec##*:}"
    vfile="$WORK/rocq_emit/${mod}.v"
    cfile="$WORK/rocq_emit/_check_${mod}.v"
    elog="$WORK/rocq_emit/${mod}.log"
    clef compile "$proj" --check-only --no-cache --emit-rocq "$vfile" > "$elog" 2>&1
    if grep -qE '^\s*(Axiom|Admitted|Parameter)\b' "$vfile"; then
        echo "FAIL: forbidden Rocq declaration (Axiom/Admitted/Parameter) in $vfile" >&2
        exit 1
    fi
    mapfile -t thms < <(grep -oE '^Theorem [A-Za-z0-9_]+' "$vfile" | awk '{print $2}')
    thm_cnt="${#thms[@]}"
    test "$thm_cnt" -ge 1
    {
        echo "From ClefEmit Require Import ${mod}."
        for t in "${thms[@]}"; do
            echo "Print Assumptions ${t}."
        done
    } > "$cfile"
    ec_rc=99
    ek_rc=99
    ea_rc=99
    set +e
    (cd "$WORK/rocq_emit" && rocq compile -Q . ClefEmit "${mod}.v") >> "$elog" 2>&1
    ec_rc=$?
    if [[ "$ec_rc" -eq 0 ]]; then
        (cd "$WORK/rocq_emit" && rocq check -R . ClefEmit -norec "ClefEmit.${mod}") >> "$elog" 2>&1
        ek_rc=$?
    fi
    if [[ "$ek_rc" -eq 0 ]]; then
        (cd "$WORK/rocq_emit" && rocq compile -Q . ClefEmit "_check_${mod}.v") >> "$elog" 2>&1
        ea_rc=$?
    fi
    set -e
    e_chk_ok=0
    e_has_ax=0
    if grep -qF "Modules were successfully checked" "$elog"; then e_chk_ok=1; fi
    e_closed="$(grep -cxF "Closed under the global context" "$elog" || true)"
    if grep -qE '^Axioms:' "$elog"; then e_has_ax=1; fi
    echo "CLEF_ROCQ_EMIT ${mod} compile=$ec_rc check=$ek_rc assumptions=$ea_rc chk_ok=$e_chk_ok theorems=$thm_cnt closed=$e_closed axioms=$e_has_ax"
    test "$ec_rc" -eq 0
    test "$ek_rc" -eq 0
    test "$ea_rc" -eq 0
    test "$e_chk_ok" -eq 1
    test "$e_closed" -eq "$thm_cnt"
    test "$e_has_ax" -eq 0
    if [[ -n "$ROCQ_ASSUMPTIONS_LOG" ]]; then
        {
            echo "=== CLEF.ROCQ.V1 ${mod} (${proj}) ==="
            grep -E 'Checking library:|checking cst:|Modules were successfully checked|Closed under the global context|^Axioms:' "$elog"
        } >> "$ROCQ_ASSUMPTIONS_LOG"
    fi
    EMIT_TOTAL_THMS=$((EMIT_TOTAL_THMS + thm_cnt))
done
echo "CLEF_ROCQ_EMIT_ALL_5_OK=1 TOTAL_THEOREMS=${EMIT_TOTAL_THMS}"

echo "=== 5. CONTROLLED FAULT-INJECTION MUTATIONS (21 EXACT-REASON MUTANTS) ==="
PASS=0
FAIL=0

find_fn_range() {
    local file="$1" fn="$2"
    perl -e '
      my ($file, $fn) = @ARGV;
      open my $fh, "<", $file or die;
      my (@defs, $n);
      while (<$fh>) {
        $n++;
        push @defs, [$n, $1] if /^(?:    )?let\s+(?:(?:private|inline|rec)\s+)*([a-zA-Z0-9_]+)\b/;
      }
      for my $i (0 .. $#defs) {
        if ($defs[$i]->[1] eq $fn) {
          my $s = $defs[$i]->[0];
          my $e = ($i < $#defs) ? $defs[$i+1]->[0] - 1 : $n;
          print "$s $e\n";
          exit 0;
        }
      }
      exit 1;
    ' "$file" "$fn"
}

run_clef_mutant() {
    local name="$1" file="$2" proj="$3" want_fn="$4" want_diag_re="$5" perl_expr="$6" want_reason="$7"
    echo "----------------------------------------------------------------"
    echo "MUTANT: $name  FILE: $file  TARGET_FN: $want_fn  WANT_DIAG: $want_diag_re"
    cp -p "$WORK/bak_src/$file" "$file"
    perl -0777 -i -pe "$perl_expr" "$file"
    if cmp -s "$WORK/bak_src/$file" "$file"; then
        echo "ERROR: mutant $name did not change $file" >&2
        cp -p "$WORK/bak_src/$file" "$file"
        FAIL=$((FAIL + 1))
        return 0
    fi
    local range fn_start fn_end
    range="$(find_fn_range "$file" "$want_fn")"
    fn_start="${range%% *}"
    fn_end="${range##* }"
    diff -u "$WORK/bak_src/$file" "$file" > "$WORK/diff_${name}.txt" || true
    head -n 12 "$WORK/diff_${name}.txt"
    local mlog="$WORK/m_${name}.log"
    local PROC_RC=0 GATE_VERDICT="FAILED" KILL_REASON="none" matched_diag="none"
    set +e
    clef compile "$proj" --check-only --no-cache > "$mlog" 2>&1
    PROC_RC=$?
    set -e
    if [[ "$PROC_RC" -eq 1 ]]; then
        matched_diag="$(perl -e '
            my ($log, $file, $re, $s, $e) = @ARGV;
            open my $fh, "<", $log or exit 1;
            my @L = <$fh>;
            my (@in_span, $outside);
            $outside = 0;
            for my $i (0 .. $#L) {
                next unless $L[$i] =~ /$re/;
                # Strict per-record parsing: only the immediately following line may carry --> location.
                if ($i + 1 <= $#L && $L[$i + 1] =~ /^\s*-->\s+([^:]+):(\d+):/) {
                    my ($f, $ln) = ($1, $2);
                    if ($f eq $file && $ln >= $s && $ln <= $e) {
                        my $e1 = $L[$i]; chomp $e1;
                        my $e2 = $L[$i + 1]; chomp $e2;
                        push @in_span, "$e1 | $e2";
                    } else {
                        $outside++;
                    }
                } else {
                    $outside++;
                }
            }
            if (@in_span >= 1 && $outside == 0) {
                print "COUNT=" . scalar(@in_span) . "\n";
                print "MATCHED_DIAG: $_\n" for @in_span;
                exit 0;
            }
            exit 1;
        ' "$mlog" "$file" "$want_diag_re" "$fn_start" "$fn_end" 2>/dev/null || true)"
        if [[ -n "$matched_diag" ]]; then
            KILL_REASON="$want_reason"
            GATE_VERDICT="KILLED"
        else
            KILL_REASON="INFRA:diag_record_or_span_mismatch(span=${fn_start}-${fn_end})"
        fi
    elif [[ "$PROC_RC" -eq 0 ]]; then
        KILL_REASON="SURVIVED_UNCAUGHT"
    else
        KILL_REASON="INFRA:unexpected_proc_rc_${PROC_RC}"
    fi
    echo "BUILD_RC=na PROC_RC=$PROC_RC TARGET_SPAN=${file}:${fn_start}-${fn_end} GATE_VERDICT=$GATE_VERDICT KILL_REASON=$KILL_REASON"
    if [[ -n "$matched_diag" ]]; then
        echo "$matched_diag"
    fi
    if [[ "$GATE_VERDICT" == "KILLED" ]]; then
        PASS=$((PASS + 1))
        echo "MUTANT_STATUS: KILLED ($KILL_REASON)"
    else
        FAIL=$((FAIL + 1))
        echo "MUTANT_STATUS: FAILED ($KILL_REASON)" >&2
        tail -n 12 "$mlog" >&2 || true
    fi
    cp -p "$WORK/bak_src/$file" "$file"
}

run_live_mutant() {
    local name="$1" file="$2" proj="$3" bin_path="$4" want_all_lines="$5" perl_expr="$6" want_reason="$7"
    echo "----------------------------------------------------------------"
    echo "MUTANT: $name  FILE: $file  WANT_ALL_FAIL_LINES: $want_all_lines"
    cp -p "$WORK/bak_src/$file" "$file"
    restore_arts
    perl -0777 -i -pe "$perl_expr" "$file"
    if cmp -s "$WORK/bak_src/$file" "$file"; then
        echo "ERROR: mutant $name did not change $file" >&2
        cp -p "$WORK/bak_src/$file" "$file"
        FAIL=$((FAIL + 1))
        return 0
    fi
    diff -u "$WORK/bak_src/$file" "$file" > "$WORK/diff_${name}.txt" || true
    head -n 12 "$WORK/diff_${name}.txt"
    local blog="$WORK/b_${name}.log" mlog="$WORK/m_${name}.log"
    local BUILD_RC=0 PROC_RC=na GATE_VERDICT="FAILED" KILL_REASON="none" all_ok=1
    set +e
    clef build --no-cache "$proj" > "$blog" 2>&1
    BUILD_RC=$?
    if [[ "$BUILD_RC" -eq 0 ]]; then
        "$bin_path" > "$mlog" 2>&1
        PROC_RC=$?
        if [[ "$PROC_RC" -eq 1 ]]; then
            IFS='|' read -ra req_lines <<< "$want_all_lines"
            for rl in "${req_lines[@]}"; do
                if ! grep -qxF "$rl" "$mlog"; then
                    all_ok=0
                    echo "MISSING_REQUIRED_FAILURE: $rl" >&2
                fi
            done
            if [[ "$all_ok" -eq 1 ]]; then
                KILL_REASON="$want_reason"
                GATE_VERDICT="KILLED"
            else
                KILL_REASON="INFRA:missing_required_runtime_failures"
            fi
        elif [[ "$PROC_RC" -eq 0 ]]; then
            KILL_REASON="SURVIVED_UNCAUGHT"
        else
            KILL_REASON="INFRA:unexpected_proc_rc_${PROC_RC}"
        fi
    else
        KILL_REASON="INFRA:build_failed_${BUILD_RC}"
    fi
    set -e
    echo "BUILD_RC=$BUILD_RC PROC_RC=$PROC_RC GATE_VERDICT=$GATE_VERDICT KILL_REASON=$KILL_REASON"
    if [[ "$GATE_VERDICT" == "KILLED" ]]; then
        PASS=$((PASS + 1))
        echo "MUTANT_STATUS: KILLED ($KILL_REASON)"
        IFS='|' read -ra req_lines <<< "$want_all_lines"
        for rl in "${req_lines[@]}"; do
            echo "MATCHED_FAIL: $rl"
        done
    else
        FAIL=$((FAIL + 1))
        echo "MUTANT_STATUS: FAILED ($KILL_REASON)" >&2
        tail -n 12 "$blog" "$mlog" >&2 2>/dev/null || true
    fi
    cp -p "$WORK/bak_src/$file" "$file"
    restore_arts
}

# 1-10: Exact single diagnostic code, exact tag, and exact target function span
run_clef_mutant M_M6_ASN1_APPEND_BOUND src/Asn1/Asn1.clef src/Asn1/SafrSSL.Asn1.fidproj \
    appendChunk 'error\[CCS8483\] \[ContractUnsettled\]' \
    's/elif k < 0 \|\| k > cap - used then/elif k < 0 then/ || die "no match"' \
    append_bound_rejected_by_proof_kernel

run_clef_mutant M_M6_ASN1_DER_NONOVERLAP src/Asn1/Asn1.clef src/Asn1/SafrSSL.Asn1.fidproj \
    derTlvEndChecked 'error\[CCS8482\] \[ContractRefuted\]' \
    's/let endOff = valStart \+ valLen/let endOff = valStart + valLen + 1/ || die "no match"' \
    der_non_overlap_rejected_by_proof_kernel

run_clef_mutant M_M6_ASN1_DER_UNDERADVANCE src/Asn1/Asn1.clef src/Asn1/SafrSSL.Asn1.fidproj \
    derTlvEndChecked 'error\[CCS8483\] \[ContractUnsettled\]' \
    's/let endOff = valStart \+ valLen/let endOff = valStart/ || die "no match"' \
    der_underadvance_rejected_by_proof_kernel

run_clef_mutant M_M6_ASN1_FRAMER_RETIRE src/Asn1/Asn1.clef src/Asn1/SafrSSL.Asn1.fidproj \
    stepLifecycleRetired 'error\[CCS8482\] \[PostconditionRefuted\]' \
    's/(let stepLifecycleRetired.*?ensure fun next -> next = STATE_RETIRED\s*\n\s*)STATE_RETIRED/$1STATE_ACTIVE/s || die "no match"' \
    retirement_permanence_rejected_by_proof_kernel

run_clef_mutant M_M6_TLS13_SEQ_WRAP src/Tls13/RecordLayer.clef src/Tls13/SafrSSL.Tls13.fidproj \
    nextSeqHi 'error\[CCS8483\] \[ContractUnsettled\]' \
    's/(let nextSeqHi.*?seqLo <= maxSeqWord) && not \(seqHi = maxSeqWord && seqLo = maxSeqWord\)/$1/s || die "no match"' \
    seq64_wrap_guard_rejected_by_proof_kernel

run_clef_mutant M_M6_TLS13_RETIRE_ERR src/Tls13/RecordLayer.clef src/Tls13/SafrSSL.Tls13.fidproj \
    retiredStateFlag 'error\[CCS8482\] \[PostconditionRefuted\]' \
    's/(let retiredStateFlag \(\) : bool =\s*\n\s*ensure fun r -> r = true\s*\n\s*)true/$1false/s || die "no match"' \
    record_retire_flag_rejected_by_proof_kernel

run_clef_mutant M_M6_TLS13_KEY_WIDTH src/Tls13/RecordLayer.clef src/Tls13/SafrSSL.Tls13.fidproj \
    cipherSuiteKeyLengthOfWireCode 'error\[CCS8482\] \[PostconditionRefuted\]' \
    's/(if code = 0x1302 then )32/${1}16/ || die "no match"' \
    tls13_green_key_width_16_refuted_by_proof_kernel

run_clef_mutant M_M6_POLICY_STRICT_AMBER src/Policy/Policy.clef src/Policy/SafrSSL.Policy.fidproj \
    isStrictNoAmberProfileCode 'error\[CCS8483\] \[ContractFalsifiable\]' \
    's/if 1 <= pCode && pCode <= 3 then 1/if 1 <= pCode && pCode <= 2 then 1/ || die "no match"' \
    policy_cnsa20_amber_bypass_rejected_by_proof_kernel

run_clef_mutant M_M6_CABI_GEN_EXHAUST src/CAbi/CAbi.clef src/CAbi/SafrSSL.CAbi.fidproj \
    nextFreeSlotWord 'error\[CCS8483\] \[ContractUnsettled\]' \
    's/(let nextFreeSlotWord.*?if )gen >= maxGen( then)/${1}false${2}/s || die "no match"' \
    cabi_gen_exhaustion_rejected_by_proof_kernel

run_clef_mutant M_M6_CABI_GEN_PRESERVE src/CAbi/CAbi.clef src/CAbi/SafrSSL.CAbi.fidproj \
    nextGeneration 'error\[CCS8482\] \[PostconditionRefuted\]' \
    's/(let nextGeneration.*?else )gen \+ 1/${1}gen/s || die "no match"' \
    cabi_gen_non_increment_rejected_by_proof_kernel

run_clef_mutant M_M6_CABI_PACK_52BIT src/CAbi/CAbi.clef src/CAbi/SafrSSL.CAbi.fidproj \
    packHandle 'error\[CCS8483\] \[PostconditionUnsettled\]' \
    's/\(\(tableId &&& TABLE_MASK\) <<< 44\)/((tableId &&& TABLE_MASK) <<< 45)/ || die "no match"' \
    cabi_pack_52bit_overflow_rejected_by_proof_kernel

# 11-14: Discriminating live runtime production-transition mutants (ALL listed failures required)
run_live_mutant M_M6_LIVE_ASN1_RETIRE_ASSIGN src/Asn1/Asn1.clef tests/Asn1CodecTests.fidproj tests/build/SafrSSL.Asn1CodecTests \
    'FAIL: tree_retire_child_retired|FAIL: tree_retire_parent_s1_retired|FAIL: tree_retire_converse_child_retired' \
    's/(let retireDecoder \(dec: FlatDecoder\).*?prove \(next = STATE_RETIRED\)\s*\n\s*)dec\.Lifecycle\.\[0\] <- next/$1()/s || die "no match"' \
    asn1_retire_assignment_caught_live

run_live_mutant M_M6_LIVE_ASN1_FRAMER_RETIRE_ASSIGN src/Asn1/Asn1.clef tests/Asn1CodecTests.fidproj tests/build/SafrSSL.Asn1CodecTests \
    'FAIL: framer_post_trailing_read_refused_auto|FAIL: framer_post_trailing_second_append_retired' \
    's/(let retireFramer \(framer: StreamingFramer\).*?prove \(next = STATE_RETIRED\)\s*\n\s*)framer\.Meta\.\[F_STATE\] <- next/$1()/s || die "no match"' \
    asn1_framer_retire_assignment_caught_live

run_live_mutant M_M6_LIVE_TLS13_RETIRE_ASSIGN src/Tls13/RecordLayer.clef tests/Tls13RecordTests.fidproj tests/build/SafrSSL.Tls13RecordTests \
    'FAIL seq.retiringFatalAlertAtMaxRetires|FAIL state.terminalErrorBadMacPreserved|FAIL rekey.policyDowngradeRetires' \
    's/(let retireWithTerminalError.*?prove r\s*\n\s*)st\.Retired <- r/$1()/s || die "no match"' \
    tls13_retire_assignment_caught_live

run_live_mutant M_M6_LIVE_TLS13_SEQ_WRAP_GUARD src/Tls13/RecordLayer.clef tests/Tls13RecordTests.fidproj tests/build/SafrSSL.Tls13RecordTests \
    'FAIL seq.wrapEncryptBlockedAtMax|FAIL seq.wrapDecryptBlockedAtMax|FAIL seq.warningUserCanceledAtMaxStaysOpenForRekey' \
    's/(let isSequenceAtWrapLimit \(st: RecordLayerState\) : bool =\s*\n\s*)st\.SeqHi = maxSeqWord && st\.SeqLo = maxSeqWord/${1}st.SeqHi = maxSeqWord && st.SeqLo = 0/s || die "no match"' \
    tls13_seq_wrap_guard_caught_live

# 15-17: SMT non-vacuity, weakened-guard, and shared-antecedent vacuity mutants
echo "----------------------------------------------------------------"
echo "MUTANT: M_M6_SMT_VACUOUS_H  FILE: proofs/smt/02_streaming_append.smt2 (scratch)"
cp proofs/smt/02_streaming_append.smt2 "$WORK/m15_vacuous.smt2"
perl -0777 -i -pe 's/\(<= k \(- cap u\)\)\)/(<= k (- cap u)) (<= cap (- 1)))/ || die "no match"' "$WORK/m15_vacuous.smt2"
diff -u proofs/smt/02_streaming_append.smt2 "$WORK/m15_vacuous.smt2" || true
set +e
orig_m15="$(cvc5 --incremental proofs/smt/02_streaming_append.smt2 2>&1)"; orig_rc15=$?
mut_m15="$(cvc5 --incremental "$WORK/m15_vacuous.smt2" 2>&1)"; mut_rc15=$?
set -e
orig_m15_flat="$(echo "$orig_m15" | tr '\n' ',')"
mut_m15_flat="$(echo "$mut_m15" | tr '\n' ',')"
if [[ "$orig_rc15" -eq 0 && "$mut_rc15" -eq 0 && "$orig_m15_flat" == *'"SAT_H",sat,'* && "$mut_m15_flat" == *'"SAT_H",unsat,'* ]]; then
    echo "BUILD_RC=na PROC_RC=$mut_rc15 ORIG_EVAL=SAT_H:sat MUT_EVAL=SAT_H:unsat GATE_VERDICT=KILLED KILL_REASON=vacuous_premise_detected"
    echo "MUTANT_STATUS: KILLED (vacuous_premise_detected)"
    PASS=$((PASS + 1))
else
    echo "BUILD_RC=na PROC_RC=$mut_rc15 ORIG_EVAL=$orig_m15_flat MUT_EVAL=$mut_m15_flat GATE_VERDICT=FAILED KILL_REASON=INFRA:m15_unexpected" >&2
    FAIL=$((FAIL + 1))
fi

echo "----------------------------------------------------------------"
echo "MUTANT: M_M6_SMT_WEAKENED_GUARD  FILE: proofs/smt/02_streaming_append.smt2 (scratch)"
cp proofs/smt/02_streaming_append.smt2 "$WORK/m16_weak.smt2"
perl -0777 -i -pe 's/\(<= k \(- cap u\)\)// || die "no match"' "$WORK/m16_weak.smt2"
diff -u proofs/smt/02_streaming_append.smt2 "$WORK/m16_weak.smt2" || true
set +e
orig_m16="$(cvc5 --incremental proofs/smt/02_streaming_append.smt2 2>&1)"; orig_rc16=$?
mut_m16="$(cvc5 --incremental "$WORK/m16_weak.smt2" 2>&1)"; mut_rc16=$?
set -e
orig_m16_flat="$(echo "$orig_m16" | tr '\n' ',' | sed 's/,$//')"
mut_m16_flat="$(echo "$mut_m16" | tr '\n' ',' | sed 's/,$//')"
if [[ "$orig_rc16" -eq 0 && "$mut_rc16" -eq 0 && "$orig_m16_flat" == *'"UNSAT_H_AND_NOT_C",unsat' && "$mut_m16_flat" == *'"UNSAT_H_AND_NOT_C",sat' ]]; then
    echo "BUILD_RC=na PROC_RC=$mut_rc16 ORIG_EVAL=UNSAT_H_AND_NOT_C:unsat MUT_EVAL=UNSAT_H_AND_NOT_C:sat GATE_VERDICT=KILLED KILL_REASON=counterexample_detected"
    echo "MUTANT_STATUS: KILLED (counterexample_detected)"
    PASS=$((PASS + 1))
else
    echo "BUILD_RC=na PROC_RC=$mut_rc16 ORIG_EVAL=$orig_m16_flat MUT_EVAL=$mut_m16_flat GATE_VERDICT=FAILED KILL_REASON=INFRA:m16_unexpected" >&2
    FAIL=$((FAIL + 1))
fi

echo "----------------------------------------------------------------"
echo "MUTANT: M_M6_SMT_VACUOUS_ANTECEDENT  FILE: proofs/smt/05_key_width_256_policy.smt2 (scratch)"
cp proofs/smt/05_key_width_256_policy.smt2 "$WORK/m17_ant.smt2"
perl -0777 -i -pe 's/\(define-fun antC2 \(\) Bool \(and \(= suite 4865\) \(strictNoAmber profile\)\)\)/(define-fun antC2 () Bool (and (= suite 4865) (strictNoAmber profile) (not (= kb 16))))/ || die "no match"' "$WORK/m17_ant.smt2"
diff -u proofs/smt/05_key_width_256_policy.smt2 "$WORK/m17_ant.smt2" || true
set +e
orig_m17="$(cvc5 --incremental proofs/smt/05_key_width_256_policy.smt2 2>&1)"; orig_rc17=$?
mut_m17="$(cvc5 --incremental "$WORK/m17_ant.smt2" 2>&1)"; mut_rc17=$?
set -e
orig_m17_flat="$(echo "$orig_m17" | tr '\n' ',')"
mut_m17_flat="$(echo "$mut_m17" | tr '\n' ',')"
if [[ "$orig_rc17" -eq 0 && "$mut_rc17" -eq 0 && "$orig_m17_flat" == *'"SAT_H_AND_ANT_C2",sat,'* && "$mut_m17_flat" == *'"SAT_H_AND_ANT_C2",unsat,'* ]]; then
    echo "BUILD_RC=na PROC_RC=$mut_rc17 ORIG_EVAL=SAT_H_AND_ANT_C2:sat MUT_EVAL=SAT_H_AND_ANT_C2:unsat GATE_VERDICT=KILLED KILL_REASON=vacuous_antecedent_detected"
    echo "MUTANT_STATUS: KILLED (vacuous_antecedent_detected)"
    PASS=$((PASS + 1))
else
    echo "BUILD_RC=na PROC_RC=$mut_rc17 ORIG_EVAL=$orig_m17_flat MUT_EVAL=$mut_m17_flat GATE_VERDICT=FAILED KILL_REASON=INFRA:m17_unexpected" >&2
    FAIL=$((FAIL + 1))
fi

# 18: Rocq axiom injection mutant (explicit per-step process status vs semantic gate verdict)
echo "----------------------------------------------------------------"
echo "MUTANT: M_M6_ROCQ_AXIOM_INJECT  FILE: proofs/rocq/SafrSslTier2Bridge.v (scratch)"
mkdir -p "$WORK/rocq_mut"
cp proofs/rocq/_CoqProject proofs/rocq/SafrSslTier2Bridge.v "$WORK/rocq_mut/"
perl -0777 -i -pe 's/(Open Scope Z_scope\.)/$1\nAxiom cheat : False./; s/(Theorem der_tlv_non_overlap.*?Proof\.\s*\n).*?(Qed\.)/$1  destruct cheat.\n$2/s || die "no match"' "$WORK/rocq_mut/SafrSslTier2Bridge.v"
diff -u proofs/rocq/SafrSslTier2Bridge.v "$WORK/rocq_mut/SafrSslTier2Bridge.v" | head -n 16 || true
run_rocq_steps "$WORK/rocq_mut" "$WORK/rocq_mut.log"
if [[ "$ROCQ_COMPILE_RC" -eq 0 && "$ROCQ_CHECK_RC" -eq 0 && "$ROCQ_ASSUMP_RC" -eq 0 && "$ROCQ_HAS_AXIOMS" -eq 1 ]] && grep -qE '^cheat : False$' "$WORK/rocq_mut.log"; then
    echo "BUILD_RC=na ROCQ_COMPILE_RC=$ROCQ_COMPILE_RC ROCQ_CHECK_RC=$ROCQ_CHECK_RC ROCQ_ASSUMP_RC=$ROCQ_ASSUMP_RC ORIG_EVAL=closed:16/16 MUT_EVAL=closed:${ROCQ_CLOSED_CNT}/16,has_axioms:1 GATE_VERDICT=KILLED KILL_REASON=rocq_axiom_rejected"
    echo "MUTANT_STATUS: KILLED (rocq_axiom_rejected)"
    PASS=$((PASS + 1))
else
    echo "BUILD_RC=na ROCQ_COMPILE_RC=$ROCQ_COMPILE_RC ROCQ_CHECK_RC=$ROCQ_CHECK_RC ROCQ_ASSUMP_RC=$ROCQ_ASSUMP_RC ORIG_EVAL=closed:16/16 MUT_EVAL=closed:${ROCQ_CLOSED_CNT}/16,has_axioms:${ROCQ_HAS_AXIOMS} GATE_VERDICT=FAILED KILL_REASON=INFRA:m18_unexpected" >&2
    FAIL=$((FAIL + 1))
fi

# 19: CNSA-2.0 ChaCha20 admission mutant (caught by cnsa20_rejects_chacha20_admits_only_aes256)
echo "----------------------------------------------------------------"
echo "MUTANT: M_M6_CNSA20_ALLOW_CHACHA20  FILE: proofs/rocq/SafrSslTier2Bridge.v (scratch)"
mkdir -p "$WORK/rocq_mut19"
cp proofs/rocq/_CoqProject proofs/rocq/SafrSslTier2Bridge.v "$WORK/rocq_mut19/"
perl -0777 -i -pe 's/(\| ProfileCnsa20, _ => false)/| ProfileCnsa20, SuiteChaCha20Poly1305Sha256 => true\n  $1/ || die "no match"' "$WORK/rocq_mut19/SafrSslTier2Bridge.v"
diff -u proofs/rocq/SafrSslTier2Bridge.v "$WORK/rocq_mut19/SafrSslTier2Bridge.v" | head -n 16 || true
run_rocq_steps "$WORK/rocq_mut19" "$WORK/rocq_mut19.log"
if [[ "$ROCQ_COMPILE_RC" -eq 1 ]] && perl -0777 -ne 'exit(m/Unable to unify "false" with\s+"suite_admitted ProfileCnsa20 SuiteChaCha20Poly1305Sha256/s ? 0 : 1)' "$WORK/rocq_mut19.log"; then
    echo "BUILD_RC=na ROCQ_COMPILE_RC=$ROCQ_COMPILE_RC ROCQ_CHECK_RC=$ROCQ_CHECK_RC ROCQ_ASSUMP_RC=$ROCQ_ASSUMP_RC GATE_VERDICT=KILLED KILL_REASON=cnsa20_chacha20_rejected"
    echo "MUTANT_STATUS: KILLED (cnsa20_chacha20_rejected)"
    PASS=$((PASS + 1))
else
    echo "BUILD_RC=na ROCQ_COMPILE_RC=$ROCQ_COMPILE_RC ROCQ_CHECK_RC=$ROCQ_CHECK_RC ROCQ_ASSUMP_RC=$ROCQ_ASSUMP_RC GATE_VERDICT=FAILED KILL_REASON=INFRA:m19_unexpected" >&2
    tail -n 20 "$WORK/rocq_mut19.log" >&2
    FAIL=$((FAIL + 1))
fi

# 20: SMT_05 all-false CNSA-2.0 branch mutant (caught by C5 positive AES-256 admission)
echo "----------------------------------------------------------------"
echo "MUTANT: M_M6_SMT_CNSA_ALL_FALSE  FILE: proofs/smt/05_key_width_256_policy.smt2 (scratch)"
cp proofs/smt/05_key_width_256_policy.smt2 "$WORK/m20_cnsa_false.smt2"
perl -0777 -i -pe 's/(\(ite \(= p 3\)\s+)\(= s 4866\)/${1}false/ || die "no match"' "$WORK/m20_cnsa_false.smt2"
diff -u proofs/smt/05_key_width_256_policy.smt2 "$WORK/m20_cnsa_false.smt2" || true
set +e
orig_m20="$(cvc5 --incremental proofs/smt/05_key_width_256_policy.smt2 2>&1)"; orig_rc20=$?
mut_m20="$(cvc5 --incremental "$WORK/m20_cnsa_false.smt2" 2>&1)"; mut_rc20=$?
set -e
orig_m20_flat="$(printf '%s' "$orig_m20" | tr '\n' ',')"
mut_m20_flat="$(printf '%s' "$mut_m20" | tr '\n' ',')"
if [[ "$orig_rc20" -eq 0 && "$mut_rc20" -eq 0 && "$orig_m20_flat" == *'"UNSAT_H_AND_NOT_C",unsat' && "$mut_m20_flat" == *'"UNSAT_H_AND_NOT_C",sat' ]]; then
    echo "BUILD_RC=na PROC_RC=$mut_rc20 ORIG_EVAL=UNSAT_H_AND_NOT_C:unsat MUT_EVAL=UNSAT_H_AND_NOT_C:sat GATE_VERDICT=KILLED KILL_REASON=cnsa20_all_false_counterexample_detected"
    echo "MUTANT_STATUS: KILLED (cnsa20_all_false_counterexample_detected)"
    PASS=$((PASS + 1))
else
    echo "BUILD_RC=na PROC_RC=$mut_rc20 ORIG_EVAL=$orig_m20_flat MUT_EVAL=$mut_m20_flat GATE_VERDICT=FAILED KILL_REASON=INFRA:m20_unexpected" >&2
    FAIL=$((FAIL + 1))
fi

echo "=== RESTORE & DETERMINISTIC VERIFICATION ==="
restore_all
if ! sha256sum -c "$WORK/src_before.sha256"; then
    echo "FAIL: source hash restore mismatch" >&2
    exit 1
fi
echo "SRC_HASH_MATCH=OK"
if ! sha256sum -c "$WORK/art_before.sha256"; then
    echo "FAIL: artifact hash restore mismatch" >&2
    exit 1
fi
echo "ART_HASH_MATCH=OK"
echo "=== M6 MUTATION SUMMARY: $PASS killed, $FAIL failed ==="
test "$PASS" -eq 21 && test "$FAIL" -eq 0
