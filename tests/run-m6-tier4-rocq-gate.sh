#!/usr/bin/env bash
# SafrSSL#18 Tranche 1 (M6): Zero-axiom Rocq 9.3.0 Tier 4 protocol & cryptographic proof gate.
# Verifies all 4 Rocq theories (54 closed theorems, 0 axioms, 0 Admitted) via clean scratch
# compilation, rocq check -norec, theorem-qualified unfiltered Print Assumptions, 135/135
# definition-/arm-scoped operational source-to-proof parity checks (zero file-wide grep),
# and 10 discriminating controlled fault-injection mutants (requiring exact expected failing
# module, exact semantic Rocq error diagnostic isolated to that module, retained failure
# lines, and explicit skipped sentinels).
# - Scratch directory lives strictly under repo-local build/.tmp-m6-t4.XXXXXX.
# - proofs/rocq/ stays strictly source-only (zero .vo/.glob/.aux/.lia.cache artifacts).
# - Zero Python anywhere in this harness.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BUILD_DIR="$ROOT_DIR/build"
ROCQ_T4_ASSUMPTIONS_LOG="${ROCQ_T4_ASSUMPTIONS_LOG:-}"
cd "$ROOT_DIR"

command -v rocq >/dev/null || { echo "FAIL: missing rocq" >&2; exit 1; }
command -v sha256sum >/dev/null || { echo "FAIL: missing sha256sum" >&2; exit 1; }

mkdir -p "$BUILD_DIR"
WORK="$(mktemp -d "$BUILD_DIR/.tmp-m6-t4.XXXXXX")"
ROCQ_SRC=(
    proofs/rocq/_CoqProject
    proofs/rocq/SafrSslTier2Bridge.v
    proofs/rocq/SafrSslTls13KeySchedule.v
    proofs/rocq/SafrSslCombinerDowngrade.v
    proofs/rocq/SafrSslHandshakeFsm.v
)
MODULES=(
    SafrSslTier2Bridge
    SafrSslTls13KeySchedule
    SafrSslCombinerDowngrade
    SafrSslHandshakeFsm
)
THEOREMS=(
    der_tlv_non_overlap
    der_tlv_adjacent_disjoint
    streaming_framer_append_invariant
    framer_terminal_error_retires_permanently
    framer_retired_is_absorbing
    framer_retired_code_exact
    tls13_seq64_strict_monotone_no_wrap
    tls13_nonce_injective_per_epoch
    tls13_distinct_seq64_yield_distinct_nonces
    tls13_step_nonce_distinct
    tls13_record_expansion_bound
    key_width_256_tier_green_policy
    cnsa20_rejects_chacha20_admits_only_aes256
    cabi_handle_pack_unpack_bijective
    cabi_slot_word_pack_unpack_bijective
    cabi_generation_no_wrap_no_aba
    hkdf_label_encoding_injective
    tls13_all_15_labels_pairwise_distinct
    tls13_hkdf_label_domain_separation
    tls13_traffic_key_role_and_epoch_independence
    tls13_epoch_rank_monotone_and_retired_absorbing
    tls13_key_update_distinct_generations
    tls13_key_schedule_hypotheses_satisfiable
    tls13_key_update_forward_secrecy_reduction
    tls13_forward_secrecy_reduction_nontrivial_witness
    tls13_multi_epoch_aead_key_nonce_uniqueness
    tls13_consecutive_record_key_nonce_distinct
    tls13_ratcheted_stream_aead_key_nonce_uniqueness
    rfc10024_combiner_length_and_injective
    x25519mlkem768_ind_cca2_either_hard
    x25519mlkem768_survives_broken_component
    pure_mlkem_ind_cca2_kdf_preservation
    hybrid_and_pure_mlkem_game_hops_nontrivial_witness
    pure_mlkem_policy_and_lengths
    retired_groups_unconditionally_rejected
    cert_verify_server_client_context_disjoint
    downgrade_sentinel_and_legacy_version_rejected
    downgraded_or_classical_transcript_rejected
    no_downgraded_or_classical_transcript_accepted
    transcript_auth_hypotheses_non_vacuous
    server_hello_accept_and_downgrade_non_vacuous
    client_retired_is_absorbing
    server_retired_is_absorbing
    client_fatal_alert_or_error_retires_permanently
    server_fatal_alert_or_error_retires_permanently
    duplicate_hrr_retires_permanently
    server_client_auth_policy_immutable
    optional_client_cert_invalid_retires_permanently
    connected_unexpected_message_retires_permanently
    client_connected_requires_full_rfc8446_authentication
    server_connected_requires_rfc8446_and_mtls_completeness
    client_full_1rtt_reachable
    server_mtls_required_reachable
    server_psk_resumption_reachable
)
EXPECTED_THEOREMS="${#THEOREMS[@]}"
test "$EXPECTED_THEOREMS" -eq 54

mkdir -p "$WORK/rocq"
sha256sum "${ROCQ_SRC[@]}" > "$WORK/rocq_before.sha256"

cleanup() {
    rm -rf "$WORK"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

echo "=== SAFRSSL#18 TRANCHE 1 (M6) TIER 4 ZERO-AXIOM ROCQ GATE ==="
echo "REPO_HEAD=$(git rev-parse HEAD)"
echo "ROCQ_VERSION=$(rocq --version 2>&1 | head -n 1)"
echo "=== PRE-RUN SOURCE SHA-256 ==="
cat "$WORK/rocq_before.sha256"

# Reject any stray compiled Rocq artifacts in proofs/rocq/
STRAY="$(find proofs/rocq \( -name '*.vo' -o -name '*.glob' -o -name '*.aux' -o -name '*.lia.cache' -o -name '*.vos' -o -name '*.vok' \) -print)"
if [[ -n "$STRAY" ]]; then
    echo "FAIL: stray Rocq build artifacts in proofs/rocq/: $STRAY" >&2
    exit 1
fi

run_rocq_t4_steps() {
    local rdir="$1"
    local out_log="$2"
    MOD_COMPILE_RCS=""
    MOD_CHECK_RCS=""
    ANY_COMPILE_FAIL=0
    ANY_CHECK_FAIL=0
    ASSUMP_RC="skipped_compile_failed"
    CHECKED_OK_CNT=0
    CLOSED_CNT=0
    HAS_AXIOMS=0
    HAS_ADMITTED=0
    : > "$out_log"

    if grep -rnE '^[[:space:]]*(Admitted\.|Axiom[[:space:]]|Parameter[[:space:]]|Conjecture[[:space:]])' "$rdir"/*.v >> "$out_log" 2>&1; then
        HAS_ADMITTED=1
    fi

    {
        echo "From SafrSslProofs Require Import"
        echo "  SafrSslTier2Bridge"
        echo "  SafrSslTls13KeySchedule"
        echo "  SafrSslCombinerDowngrade"
        echo "  SafrSslHandshakeFsm."
        for thm in "${THEOREMS[@]}"; do
            echo "Check ${thm}."
            echo "Print Assumptions ${thm}."
        done
    } > "$rdir/_check_all_54.v"

    set +e
    for m in "${MODULES[@]}"; do
        echo "--- rocq compile ${m}.v ---" >> "$out_log"
        (cd "$rdir" && rocq compile -Q . SafrSslProofs "${m}.v") >> "$out_log" 2>&1
        local crc=$?
        MOD_COMPILE_RCS="${MOD_COMPILE_RCS} ${m}=${crc}"
        if [[ "$crc" -ne 0 ]]; then ANY_COMPILE_FAIL=1; fi
    done
    if [[ "$ANY_COMPILE_FAIL" -eq 0 ]]; then
        ASSUMP_RC="skipped_check_failed"
        for m in "${MODULES[@]}"; do
            echo "--- rocq check -norec SafrSslProofs.${m} ---" >> "$out_log"
            (cd "$rdir" && rocq check -R . SafrSslProofs -norec "SafrSslProofs.${m}") >> "$out_log" 2>&1
            local krc=$?
            MOD_CHECK_RCS="${MOD_CHECK_RCS} ${m}=${krc}"
            if [[ "$krc" -ne 0 ]]; then ANY_CHECK_FAIL=1; fi
        done
    else
        MOD_CHECK_RCS=" skipped_compile_failed"
    fi
    if [[ "$ANY_COMPILE_FAIL" -eq 0 && "$ANY_CHECK_FAIL" -eq 0 ]]; then
        echo "--- rocq compile _check_all_54.v ---" >> "$out_log"
        (cd "$rdir" && rocq compile -Q . SafrSslProofs _check_all_54.v) >> "$out_log" 2>&1
        ASSUMP_RC=$?
    fi
    set -e

    CHECKED_OK_CNT="$(grep -cF "Modules were successfully checked" "$out_log" || true)"
    CLOSED_CNT="$(grep -cxF "Closed under the global context" "$out_log" || true)"
    if grep -qE '^Axioms:' "$out_log"; then
        HAS_AXIOMS=1
    fi
}

echo "=== 1. CLEAN SCRATCH COMPILE, ROCQ CHECK -NOREC & PRINT ASSUMPTIONS (4 MODULES, 54 THEOREMS) ==="
cp "${ROCQ_SRC[@]}" "$WORK/rocq/"
run_rocq_t4_steps "$WORK/rocq" "$WORK/rocq_orig.log"
echo "ROCQ_T4_COMPILE_RCS:${MOD_COMPILE_RCS}"
echo "ROCQ_T4_CHECK_RCS:${MOD_CHECK_RCS}"
echo "ROCQ_T4_ASSUMP_RC=$ASSUMP_RC CHECKED_MODULES=$CHECKED_OK_CNT/4 CLOSED=$CLOSED_CNT/$EXPECTED_THEOREMS HAS_AXIOMS=$HAS_AXIOMS HAS_ADMITTED=$HAS_ADMITTED"
test "$ANY_COMPILE_FAIL" -eq 0
test "$ANY_CHECK_FAIL" -eq 0
test "$ASSUMP_RC" = "0"
test "$CHECKED_OK_CNT" -eq 4
test "$CLOSED_CNT" -eq "$EXPECTED_THEOREMS"
test "$HAS_AXIOMS" -eq 0
test "$HAS_ADMITTED" -eq 0
if [[ -n "$ROCQ_T4_ASSUMPTIONS_LOG" ]]; then
    {
        echo "=== UNFILTERED ROCQ 9.3.0 TIER 4 COMPILE, CHECK & THEOREM-QUALIFIED PRINT ASSUMPTIONS TRANSCRIPT ==="
        cat "$WORK/rocq_orig.log"
    } > "$ROCQ_T4_ASSUMPTIONS_LOG"
fi
echo "ROCQ_T4_ORIG_OK=1"

echo "=== 2. 100% DEFINITION-/ARM-SCOPED OPERATIONAL SOURCE-TO-PROOF PARITY (135 CHECKS) ==="
PARITY_OK=0
PARITY_EXPECTED=135
assert_fn_lit() {
    local file="$1" start_pat="$2" end_pat="$3" pat="$4" label="$5"
    local body
    body="$(SP="$start_pat" EP="$end_pat" awk '
        $0 ~ ENVIRON["SP"] { in_fn = 1 }
        in_fn { print }
        in_fn && $0 ~ ENVIRON["EP"] { exit }
    ' "$file")"
    if [[ -z "$body" ]]; then
        echo "FAIL: definition scope not found ($label) in $file (start=/$start_pat/ end=/$end_pat/)" >&2
        return 1
    fi
    if ! printf '%s\n' "$body" | grep -qE "$pat"; then
        echo "FAIL: scoped parity mismatch ($label) in $file (expected /$pat/ inside /$start_pat/../$end_pat/)" >&2
        return 1
    fi
    PARITY_OK=$((PARITY_OK + 1))
}
assert_arm_lit() {
    local file="$1" fn_sp="$2" fn_ep="$3" arm_sp="$4" arm_ep="$5" pat="$6" label="$7"
    local arm_body
    arm_body="$(FN_SP="$fn_sp" FN_EP="$fn_ep" ARM_SP="$arm_sp" ARM_EP="$arm_ep" awk '
        $0 ~ ENVIRON["FN_SP"] { in_fn = 1; next }
        in_fn && $0 ~ ENVIRON["FN_EP"] { in_fn = 0; in_arm = 0; exit }
        in_fn && !in_arm && $0 ~ ENVIRON["ARM_SP"] { in_arm = 1; next }
        in_arm && $0 ~ ENVIRON["ARM_EP"] { in_arm = 0; exit }
        in_arm { print }
    ' "$file")"
    if [[ -z "$arm_body" ]]; then
        echo "FAIL: arm scope not found ($label) in $file (fn=/$fn_sp/../$fn_ep/ arm=/$arm_sp/../$arm_ep/)" >&2
        return 1
    fi
    if ! printf '%s\n' "$arm_body" | grep -qE "$pat"; then
        echo "FAIL: arm-scoped parity mismatch ($label) in $file (expected /$pat/ inside arm /$arm_sp/../$arm_ep/)" >&2
        return 1
    fi
    PARITY_OK=$((PARITY_OK + 1))
}

KS_LBL_SP='let lblDerived : int array'
KS_LBL_EP='let lblResBinder : int array'
RK_LBL_SP='^Definition lbl_derived '
RK_LBL_EP='^Definition lbl_res_binder '

# 15 RFC 8446 / RFC 9001 HKDF labels (30 definition-scoped checks)
assert_fn_lit src/Tls13/KeySchedule.clef "$KS_LBL_SP" "$KS_LBL_EP" 'lblDerived : int array = \[ 100; 101; 114; 105; 118; 101; 100 \]' KS_DERIVED
assert_fn_lit proofs/rocq/SafrSslTls13KeySchedule.v "$RK_LBL_SP" "$RK_LBL_EP" 'lbl_derived : list Z := \[ 100; 101; 114; 105; 118; 101; 100 \]\.' R_DERIVED
assert_fn_lit src/Tls13/KeySchedule.clef "$KS_LBL_SP" "$KS_LBL_EP" 'lblClientHsTraffic : int array = \[ 99; 32; 104; 115; 32; 116; 114; 97; 102; 102; 105; 99 \]' KS_CHS
assert_fn_lit proofs/rocq/SafrSslTls13KeySchedule.v "$RK_LBL_SP" "$RK_LBL_EP" 'lbl_c_hs_traffic : list Z := \[ 99; 32; 104; 115; 32; 116; 114; 97; 102; 102; 105; 99 \]\.' R_CHS
assert_fn_lit src/Tls13/KeySchedule.clef "$KS_LBL_SP" "$KS_LBL_EP" 'lblServerHsTraffic : int array = \[ 115; 32; 104; 115; 32; 116; 114; 97; 102; 102; 105; 99 \]' KS_SHS
assert_fn_lit proofs/rocq/SafrSslTls13KeySchedule.v "$RK_LBL_SP" "$RK_LBL_EP" 'lbl_s_hs_traffic : list Z := \[ 115; 32; 104; 115; 32; 116; 114; 97; 102; 102; 105; 99 \]\.' R_SHS
assert_fn_lit src/Tls13/KeySchedule.clef "$KS_LBL_SP" "$KS_LBL_EP" 'lblClientApTraffic : int array = \[ 99; 32; 97; 112; 32; 116; 114; 97; 102; 102; 105; 99 \]' KS_CAP
assert_fn_lit proofs/rocq/SafrSslTls13KeySchedule.v "$RK_LBL_SP" "$RK_LBL_EP" 'lbl_c_ap_traffic : list Z := \[ 99; 32; 97; 112; 32; 116; 114; 97; 102; 102; 105; 99 \]\.' R_CAP
assert_fn_lit src/Tls13/KeySchedule.clef "$KS_LBL_SP" "$KS_LBL_EP" 'lblServerApTraffic : int array = \[ 115; 32; 97; 112; 32; 116; 114; 97; 102; 102; 105; 99 \]' KS_SAP
assert_fn_lit proofs/rocq/SafrSslTls13KeySchedule.v "$RK_LBL_SP" "$RK_LBL_EP" 'lbl_s_ap_traffic : list Z := \[ 115; 32; 97; 112; 32; 116; 114; 97; 102; 102; 105; 99 \]\.' R_SAP
assert_fn_lit src/Tls13/KeySchedule.clef "$KS_LBL_SP" "$KS_LBL_EP" 'lblExpMaster : int array = \[ 101; 120; 112; 32; 109; 97; 115; 116; 101; 114 \]' KS_EXPM
assert_fn_lit proofs/rocq/SafrSslTls13KeySchedule.v "$RK_LBL_SP" "$RK_LBL_EP" 'lbl_exp_master : list Z := \[ 101; 120; 112; 32; 109; 97; 115; 116; 101; 114 \]\.' R_EXPM
assert_fn_lit src/Tls13/KeySchedule.clef "$KS_LBL_SP" "$KS_LBL_EP" 'lblResMaster : int array = \[ 114; 101; 115; 32; 109; 97; 115; 116; 101; 114 \]' KS_RESM
assert_fn_lit proofs/rocq/SafrSslTls13KeySchedule.v "$RK_LBL_SP" "$RK_LBL_EP" 'lbl_res_master : list Z := \[ 114; 101; 115; 32; 109; 97; 115; 116; 101; 114 \]\.' R_RESM
assert_fn_lit src/Tls13/KeySchedule.clef "$KS_LBL_SP" "$KS_LBL_EP" 'lblTrafficUpd : int array = \[ 116; 114; 97; 102; 102; 105; 99; 32; 117; 112; 100 \]' KS_TUPD
assert_fn_lit proofs/rocq/SafrSslTls13KeySchedule.v "$RK_LBL_SP" "$RK_LBL_EP" 'lbl_traffic_upd : list Z := \[ 116; 114; 97; 102; 102; 105; 99; 32; 117; 112; 100 \]\.' R_TUPD
assert_fn_lit src/Tls13/KeySchedule.clef "$KS_LBL_SP" "$KS_LBL_EP" 'lblQuicKu : int array = \[ 113; 117; 105; 99; 32; 107; 117 \]' KS_QKU
assert_fn_lit proofs/rocq/SafrSslTls13KeySchedule.v "$RK_LBL_SP" "$RK_LBL_EP" 'lbl_quic_ku : list Z := \[ 113; 117; 105; 99; 32; 107; 117 \]\.' R_QKU
assert_fn_lit src/Tls13/KeySchedule.clef "$KS_LBL_SP" "$KS_LBL_EP" 'lblFinished : int array = \[ 102; 105; 110; 105; 115; 104; 101; 100 \]' KS_FIN
assert_fn_lit proofs/rocq/SafrSslTls13KeySchedule.v "$RK_LBL_SP" "$RK_LBL_EP" 'lbl_finished : list Z := \[ 102; 105; 110; 105; 115; 104; 101; 100 \]\.' R_FIN
assert_fn_lit src/Tls13/KeySchedule.clef "$KS_LBL_SP" "$KS_LBL_EP" 'lblKey : int array = \[ 107; 101; 121 \]' KS_KEY
assert_fn_lit proofs/rocq/SafrSslTls13KeySchedule.v "$RK_LBL_SP" "$RK_LBL_EP" 'lbl_key : list Z := \[ 107; 101; 121 \]\.' R_KEY
assert_fn_lit src/Tls13/KeySchedule.clef "$KS_LBL_SP" "$KS_LBL_EP" 'lblIv : int array = \[ 105; 118 \]' KS_IV
assert_fn_lit proofs/rocq/SafrSslTls13KeySchedule.v "$RK_LBL_SP" "$RK_LBL_EP" 'lbl_iv : list Z := \[ 105; 118 \]\.' R_IV
assert_fn_lit src/Tls13/KeySchedule.clef "$KS_LBL_SP" "$KS_LBL_EP" 'lblExporter : int array = \[ 101; 120; 112; 111; 114; 116; 101; 114 \]' KS_EXP
assert_fn_lit proofs/rocq/SafrSslTls13KeySchedule.v "$RK_LBL_SP" "$RK_LBL_EP" 'lbl_exporter : list Z := \[ 101; 120; 112; 111; 114; 116; 101; 114 \]\.' R_EXP
assert_fn_lit src/Tls13/KeySchedule.clef "$KS_LBL_SP" "$KS_LBL_EP" 'lblResumption : int array = \[ 114; 101; 115; 117; 109; 112; 116; 105; 111; 110 \]' KS_RES
assert_fn_lit proofs/rocq/SafrSslTls13KeySchedule.v "$RK_LBL_SP" "$RK_LBL_EP" 'lbl_resumption : list Z := \[ 114; 101; 115; 117; 109; 112; 116; 105; 111; 110 \]\.' R_RES
assert_fn_lit src/Tls13/KeySchedule.clef "$KS_LBL_SP" "$KS_LBL_EP" 'lblResBinder : int array = \[ 114; 101; 115; 32; 98; 105; 110; 100; 101; 114 \]' KS_BIND
assert_fn_lit proofs/rocq/SafrSslTls13KeySchedule.v "$RK_LBL_SP" "$RK_LBL_EP" 'lbl_res_binder : list Z := \[ 114; 101; 115; 32; 98; 105; 110; 100; 101; 114 \]\.' R_BIND

# TLS version and active PQ groups (8 definition-scoped checks)
assert_fn_lit src/Tls13/Tls13.clef '^module Tls13 : gradeZero =' 'let literal GROUP_SECP256R1' 'let tlsVersion13 : int = 0x0304$' SRC_TLS13
assert_fn_lit proofs/rocq/SafrSslCombinerDowngrade.v '^Definition tls_version_13 ' '^Definition tls_version_10 ' 'Definition tls_version_13 : Z := 772\.' R_TLS13
assert_fn_lit src/Tls13/Tls13.clef '^module Tls13 : gradeZero =' 'let literal GROUP_SECP256R1' 'let groupX25519MlKem768 : int = 0x11EC$' SRC_GHYB
assert_fn_lit proofs/rocq/SafrSslCombinerDowngrade.v '^Definition group_x25519_mlkem768 ' '^Definition group_mlkem1024 ' 'Definition group_x25519_mlkem768 : Z := 4588\.' R_GHYB
assert_fn_lit src/Tls13/Tls13.clef '^module Tls13 : gradeZero =' 'let literal GROUP_SECP256R1' 'let groupMlKem768 : int = 0x0201$' SRC_GK768
assert_fn_lit proofs/rocq/SafrSslCombinerDowngrade.v '^Definition group_x25519_mlkem768 ' '^Definition group_mlkem1024 ' 'Definition group_mlkem768 : Z := 513\.' R_GK768
assert_fn_lit src/Tls13/Tls13.clef '^module Tls13 : gradeZero =' 'let literal GROUP_SECP256R1' 'let groupMlKem1024 : int = 0x0202$' SRC_GK1024
assert_fn_lit proofs/rocq/SafrSslCombinerDowngrade.v '^Definition group_x25519_mlkem768 ' '^Definition group_mlkem1024 ' 'Definition group_mlkem1024 : Z := 514\.' R_GK1024

# Retired classical/non-PQ groups (16 definition-scoped checks)
HC_RET_SP='let literal GROUP_SECP256R1 = 0x0017$'
HC_RET_EP='let literal GROUP_SECP384R1_MLKEM1024 = 0x11ED$'
CD_RET_SP='^Definition group_secp256r1 '
CD_RET_EP='^Definition group_secp384r1_mlkem1024 '
assert_fn_lit src/Tls13/HandshakeCodec.clef "$HC_RET_SP" "$HC_RET_EP" 'let literal GROUP_SECP256R1 = 0x0017$' SRC_P256
assert_fn_lit proofs/rocq/SafrSslCombinerDowngrade.v "$CD_RET_SP" "$CD_RET_EP" 'Definition group_secp256r1 : Z := 23\.' R_P256
assert_fn_lit src/Tls13/HandshakeCodec.clef "$HC_RET_SP" "$HC_RET_EP" 'let literal GROUP_SECP384R1 = 0x0018$' SRC_P384
assert_fn_lit proofs/rocq/SafrSslCombinerDowngrade.v "$CD_RET_SP" "$CD_RET_EP" 'Definition group_secp384r1 : Z := 24\.' R_P384
assert_fn_lit src/Tls13/HandshakeCodec.clef "$HC_RET_SP" "$HC_RET_EP" 'let literal GROUP_SECP521R1 = 0x0019$' SRC_P521
assert_fn_lit proofs/rocq/SafrSslCombinerDowngrade.v "$CD_RET_SP" "$CD_RET_EP" 'Definition group_secp521r1 : Z := 25\.' R_P521
assert_fn_lit src/Tls13/HandshakeCodec.clef "$HC_RET_SP" "$HC_RET_EP" 'let literal GROUP_X25519 = 0x001D$' SRC_X25519
assert_fn_lit proofs/rocq/SafrSslCombinerDowngrade.v "$CD_RET_SP" "$CD_RET_EP" 'Definition group_x25519 : Z := 29\.' R_X25519
assert_fn_lit src/Tls13/HandshakeCodec.clef "$HC_RET_SP" "$HC_RET_EP" 'let literal GROUP_X448 = 0x001E$' SRC_X448
assert_fn_lit proofs/rocq/SafrSslCombinerDowngrade.v "$CD_RET_SP" "$CD_RET_EP" 'Definition group_x448 : Z := 30\.' R_X448
assert_fn_lit src/Tls13/HandshakeCodec.clef "$HC_RET_SP" "$HC_RET_EP" 'let literal GROUP_MLKEM512 = 0x0200$' SRC_MLK512
assert_fn_lit proofs/rocq/SafrSslCombinerDowngrade.v "$CD_RET_SP" "$CD_RET_EP" 'Definition group_mlkem512 : Z := 512\.' R_MLK512
assert_fn_lit src/Tls13/HandshakeCodec.clef "$HC_RET_SP" "$HC_RET_EP" 'let literal GROUP_SECP256R1_MLKEM768 = 0x11EB$' SRC_P256K
assert_fn_lit proofs/rocq/SafrSslCombinerDowngrade.v "$CD_RET_SP" "$CD_RET_EP" 'Definition group_secp256r1_mlkem768 : Z := 4587\.' R_P256K
assert_fn_lit src/Tls13/HandshakeCodec.clef "$HC_RET_SP" "$HC_RET_EP" 'let literal GROUP_SECP384R1_MLKEM1024 = 0x11ED$' SRC_P384K
assert_fn_lit proofs/rocq/SafrSslCombinerDowngrade.v "$CD_RET_SP" "$CD_RET_EP" 'Definition group_secp384r1_mlkem1024 : Z := 4589\.' R_P384K

# Key-share and shared-secret lengths (19 definition-scoped checks)
assert_fn_lit src/Tls13/HandshakeCodec.clef 'let keyShareClientLength ' 'else Error HsNoMutualGroup$' 'groupX25519MlKem768 then Ok 1216$' SRC_CL_HYB
assert_fn_lit src/Tls13/HandshakeCodec.clef 'let keyShareClientLength ' 'else Error HsNoMutualGroup$' 'groupMlKem1024 then Ok 1568$' SRC_CL_1024
assert_fn_lit src/Tls13/HandshakeCodec.clef 'let keyShareClientLength ' 'else Error HsNoMutualGroup$' 'groupMlKem768 then Ok 1184$' SRC_CL_768
assert_fn_lit src/Tls13/HandshakeCodec.clef 'let keyShareServerLength ' 'else Error HsNoMutualGroup$' 'groupX25519MlKem768 then Ok 1120$' SRC_SL_HYB
assert_fn_lit src/Tls13/HandshakeCodec.clef 'let keyShareServerLength ' 'else Error HsNoMutualGroup$' 'groupMlKem1024 then Ok 1568$' SRC_SL_1024
assert_fn_lit src/Tls13/HandshakeCodec.clef 'let keyShareServerLength ' 'else Error HsNoMutualGroup$' 'groupMlKem768 then Ok 1088$' SRC_SL_768
assert_fn_lit src/Tls13/HandshakeCodec.clef 'let keyShareSecretLength ' 'else Error HsNoMutualGroup$' 'groupX25519MlKem768 then Ok 64$' SRC_SS_HYB
assert_fn_lit src/Tls13/HandshakeCodec.clef 'let keyShareSecretLength ' 'else Error HsNoMutualGroup$' 'groupMlKem1024 then Ok 32$' SRC_SS_1024
assert_fn_lit src/Tls13/HandshakeCodec.clef 'let keyShareSecretLength ' 'else Error HsNoMutualGroup$' 'groupMlKem768 then Ok 32$' SRC_SS_768
assert_fn_lit src/Tls13/HandshakeCodec.clef 'let generateClientKeyShareCore$' 'let generateClientKeyShareWithWipe' 'View\.length outClientShare < 1568' SRC_CL_1024_ENC
assert_fn_lit proofs/rocq/SafrSslCombinerDowngrade.v '^Definition client_share_len ' 'else 0\.$' 'if Z\.eqb g group_x25519_mlkem768 then 1216$' R_CL_HYB
assert_fn_lit proofs/rocq/SafrSslCombinerDowngrade.v '^Definition client_share_len ' 'else 0\.$' 'else if Z\.eqb g group_mlkem1024 then 1568$' R_CL_1024
assert_fn_lit proofs/rocq/SafrSslCombinerDowngrade.v '^Definition client_share_len ' 'else 0\.$' 'else if Z\.eqb g group_mlkem768 then 1184$' R_CL_768
assert_fn_lit proofs/rocq/SafrSslCombinerDowngrade.v '^Definition server_share_len ' 'else 0\.$' 'if Z\.eqb g group_x25519_mlkem768 then 1120$' R_SL_HYB
assert_fn_lit proofs/rocq/SafrSslCombinerDowngrade.v '^Definition server_share_len ' 'else 0\.$' 'else if Z\.eqb g group_mlkem1024 then 1568$' R_SL_1024
assert_fn_lit proofs/rocq/SafrSslCombinerDowngrade.v '^Definition server_share_len ' 'else 0\.$' 'else if Z\.eqb g group_mlkem768 then 1088$' R_SL_768
assert_fn_lit proofs/rocq/SafrSslCombinerDowngrade.v '^Definition shared_secret_len ' 'else 0\.$' 'if Z\.eqb g group_x25519_mlkem768 then 64$' R_SS_HYB
assert_fn_lit proofs/rocq/SafrSslCombinerDowngrade.v '^Definition shared_secret_len ' 'else 0\.$' 'else if Z\.eqb g group_mlkem1024 then 32$' R_SS_1024
assert_fn_lit proofs/rocq/SafrSslCombinerDowngrade.v '^Definition shared_secret_len ' 'else 0\.$' 'else if Z\.eqb g group_mlkem768 then 32$' R_SS_768

# Downgrade prefix and CertVerify contexts (6 definition-scoped checks)
assert_fn_lit src/Tls13/HandshakeCodec.clef 'let downgradePrefix : int array' 'let downgradePrefix : int array' '\[ 0x44; 0x4F; 0x57; 0x4E; 0x47; 0x52; 0x44 \]' SRC_DG
assert_fn_lit proofs/rocq/SafrSslCombinerDowngrade.v '^Definition downgrade_prefix ' '^Definition downgrade_prefix ' '\[ 68; 79; 87; 78; 71; 82; 68 \]\.' R_DG
assert_fn_lit src/Tls13/HandshakeCodec.clef 'let serverCertVerifyCtx : int array' 'let clientCertVerifyCtx : int array' '84; 76; 83; 32; 49; 46; 51; 44; 32; 115; 101; 114; 118; 101; 114; 32' SRC_SCV_HEAD
assert_fn_lit src/Tls13/HandshakeCodec.clef 'let clientCertVerifyCtx : int array' '67; 101; 114; 116; 105; 102; 105; 99; 97; 116; 101; 86; 101; 114; 105; 102; 121 \]' '67; 101; 114; 116; 105; 102; 105; 99; 97; 116; 101; 86; 101; 114; 105; 102; 121 \]' SRC_CV_TAIL
assert_fn_lit proofs/rocq/SafrSslCombinerDowngrade.v '^Definition server_cert_verify_ctx ' '^Definition client_cert_verify_ctx ' '84; 76; 83; 32; 49; 46; 51; 44; 32; 115; 101; 114; 118; 101; 114; 32;' R_SCV_HEAD
assert_fn_lit proofs/rocq/SafrSslCombinerDowngrade.v '^Definition client_cert_verify_ctx ' '121 \]\.' '84; 76; 83; 32; 49; 46; 51; 44; 32; 99; 108; 105; 101; 110; 116; 32;' R_CCV_HEAD

# CNSA-2.0 / strict cipher suite policy parity (5 definition-scoped checks)
assert_fn_lit src/Policy/Policy.clef 'let isCnsa20Allowed ' '\| _ -> false$' '\| PrimAes256Gcm -> true$' SRC_CNSA_AES256
assert_fn_lit src/Policy/Policy.clef 'let admitAmber ' 'errAmberOptIn$' 'isStrictNoAmberProfile opts\.Profile' SRC_STRICT_NO_AMBER
assert_fn_lit proofs/rocq/SafrSslCombinerDowngrade.v '^Definition suite_admitted ' '^  end\.$' '\| ProfileCnsa20 => Z\.eqb s 4866$' R_CNSA_SUITE
assert_fn_lit proofs/rocq/SafrSslCombinerDowngrade.v '^Definition suite_admitted ' '^  end\.$' '\| ProfilePurePq => Z\.eqb s 4866 \|\| Z\.eqb s 4867$' R_PUREPQ_SUITE
assert_fn_lit proofs/rocq/SafrSslCombinerDowngrade.v '^Definition suite_admitted ' '^  end\.$' '\| ProfilePqStrict => Z\.eqb s 4866 \|\| Z\.eqb s 4867$' R_STRICT_SUITE

# PhaseConnected post-handshake restriction parity (8 definition-scoped checks)
assert_fn_lit src/Tls13/Handshake.clef 'let dispatchSingleHandshakeMessage$' 'let mustEndOnRecordBoundary ' '\| TlsClient, StConnected \(ks, _, _\), HsMsgNewSessionTicket ->' SRC_CONN_C_NST
assert_fn_lit src/Tls13/Handshake.clef 'let dispatchSingleHandshakeMessage$' 'let mustEndOnRecordBoundary ' '\| TlsClient, StConnected \(ks, _, traffic\), HsMsgKeyUpdate ->' SRC_CONN_C_KU
assert_fn_lit src/Tls13/Handshake.clef 'let dispatchSingleHandshakeMessage$' 'let mustEndOnRecordBoundary ' '\| TlsServer, StConnected \(ks, _, traffic\), HsMsgKeyUpdate ->' SRC_CONN_S_KU
assert_fn_lit src/Tls13/Handshake.clef 'let dispatchSingleHandshakeMessage$' 'let mustEndOnRecordBoundary ' '\| _ -> Error HsUnexpectedMessage$' SRC_CONN_REJ
assert_fn_lit proofs/rocq/SafrSslHandshakeFsm.v '^Definition step_client ' '^  end\.$' '\| PhaseConnected, EvRecvNewSessionTicket true => st$' R_CONN_C_NST
assert_fn_lit proofs/rocq/SafrSslHandshakeFsm.v '^Definition step_client ' '^  end\.$' '\| PhaseConnected, EvRecvKeyUpdate true => st$' R_CONN_C_KU
assert_fn_lit proofs/rocq/SafrSslHandshakeFsm.v '^Definition step_server ' '^  end\.$' '\| PhaseConnected, EvRecvKeyUpdate true => st$' R_CONN_S_KU
assert_fn_lit proofs/rocq/SafrSslHandshakeFsm.v '^Definition step_server ' '^  end\.$' '\| _, _ => retire_server st$' R_CONN_S_REJ

# Server PSK ticket admissibility (strict arm-scoped), optional client cert separation, & 8B CertVerify header (15 checks)
TK_FN_SP='let serverTicketAdmissibleForClientAuth '
TK_FN_EP='let readU24Arr '
assert_arm_lit src/Tls13/Handshake.clef "$TK_FN_SP" "$TK_FN_EP" '^        \| ClientAuthNone ->$' '^        \| |^$' '^            not slot\.HasClientTrustCtx && not slot\.PeerCertValidated$' SRC_TK_NONE
assert_arm_lit src/Tls13/Handshake.clef "$TK_FN_SP" "$TK_FN_EP" '^        \| ClientAuthOptional ->$' '^        \| |^$' '^            digestMatches$' SRC_TK_OPT_DIG
assert_arm_lit src/Tls13/Handshake.clef "$TK_FN_SP" "$TK_FN_EP" '^        \| ClientAuthOptional ->$' '^        \| |^$' '^            && \(not slot\.PeerCertValidated \|\| slot\.HasPeerLeafFingerprint\)$' SRC_TK_OPT_CERT
assert_arm_lit src/Tls13/Handshake.clef "$TK_FN_SP" "$TK_FN_EP" '^        \| ClientAuthRequired ->$' '^        \| |^$' '^            slot\.PeerCertValidated$' SRC_TK_REQ_CERT
assert_arm_lit src/Tls13/Handshake.clef "$TK_FN_SP" "$TK_FN_EP" '^        \| ClientAuthRequired ->$' '^        \| |^$' '^            && slot\.HasPeerLeafFingerprint$' SRC_TK_REQ_FP
assert_arm_lit src/Tls13/Handshake.clef "$TK_FN_SP" "$TK_FN_EP" '^        \| ClientAuthRequired ->$' '^        \| |^$' '^            && digestMatches$' SRC_TK_REQ_DIG
assert_fn_lit src/Tls13/Handshake.clef 'let serverHandleClientCertificate$' 'let serverHandleClientCertVerify$' 'elif pcm\.EntryCount = 0 then' SRC_CC_EMPTY
assert_fn_lit src/Tls13/Handshake.clef 'let serverHandleClientCertificate$' 'let serverHandleClientCertVerify$' 'match validatePeerCertificateMessage conn PurposeClientAuth' SRC_CC_VAL
assert_fn_lit src/Tls13/HandshakeCodec.clef 'let parseCertificateVerify ' 'let encodeFinishedInto ' 'SigOffset = 8$' SRC_CV_SIGOFF
assert_fn_lit proofs/rocq/SafrSslHandshakeFsm.v '^Definition ticket_admissible_for_client_auth ' '^  end\.$' 'negb tk\.\(tk_has_client_trust_ctx\) && negb tk\.\(tk_peer_cert_validated\)' R_TK_NONE
assert_fn_lit proofs/rocq/SafrSslHandshakeFsm.v '^Definition ticket_admissible_for_client_auth ' '^  end\.$' 'tk\.\(tk_digest_matches\) && \(negb tk\.\(tk_peer_cert_validated\) \|\| tk\.\(tk_has_peer_leaf_fp\)\)' R_TK_OPT
assert_fn_lit proofs/rocq/SafrSslHandshakeFsm.v '^Definition ticket_admissible_for_client_auth ' '^  end\.$' 'tk\.\(tk_peer_cert_validated\) && tk\.\(tk_has_peer_leaf_fp\) && tk\.\(tk_digest_matches\)' R_TK_REQ
assert_fn_lit proofs/rocq/SafrSslHandshakeFsm.v '^Definition step_server ' '^  end\.$' '\| PhaseWaitClientCert, EvRecvClientCert ClientCertEmpty =>' R_CC_EMPTY
assert_fn_lit proofs/rocq/SafrSslHandshakeFsm.v '^Definition step_server ' '^  end\.$' '\| PhaseWaitClientCert, EvRecvClientCert ClientCertInvalid =>' R_CC_INV
assert_fn_lit proofs/rocq/SafrSslCombinerDowngrade.v '^Definition encode_cert_verify_msg ' 'sl mod 256 \] \+\+ sig\.$' 'body_len / 65536' R_CV_HDR8

# All 14 HandshakePhase constructors (28 definition-scoped checks)
for ph in \
    PhaseStart PhaseWaitServerHello PhaseWaitServerHelloAfterHrr PhaseWaitClientHello2 \
    PhaseWaitEncryptedExtensions PhaseWaitCertOrCr PhaseWaitCertificate PhaseWaitCertVerify \
    PhaseWaitFinished PhaseWaitClientCert PhaseWaitClientCertVerify PhaseWaitClientFinished \
    PhaseConnected PhaseRetired; do
    assert_fn_lit src/Tls13/Handshake.clef '^type HandshakePhase =' '^type QuicEncryptionLevel =' "^    \| ${ph}$" "SRC_PH_${ph}"
    assert_fn_lit proofs/rocq/SafrSslHandshakeFsm.v '^Inductive HandshakePhase : Type :=' '^Inductive ClientAuthPolicy : Type :=' "^  \| ${ph}\.?$" "R_PH_${ph}"
done
echo "CONSTANT_PARITY_CHECKS_OK=${PARITY_OK}/${PARITY_EXPECTED}"
test "$PARITY_OK" -eq "$PARITY_EXPECTED"

echo "=== 3. DISCRIMINATING CONTROLLED FAULT-INJECTION MUTANTS (10 SCRATCH MUTANTS) ==="
PASS=0
FAIL=0

run_compile_mutant() {
    local name="$1" file="$2" perl_expr="$3" exp_mod="$4" exp_err_pat="$5" want_reason="$6"
    local mdir="$WORK/mut_${name}"
    echo "----------------------------------------------------------------"
    echo "MUTANT: $name  FILE: $file (scratch)  EXPECT_MOD: $exp_mod"
    mkdir -p "$mdir"
    cp "${ROCQ_SRC[@]}" "$mdir/"
    perl -0777 -i -pe "$perl_expr" "$mdir/$file"
    if cmp -s "proofs/rocq/$file" "$mdir/$file"; then
        echo "ERROR: mutant $name did not change $file" >&2
        FAIL=$((FAIL + 1))
        return 0
    fi
    diff -u "proofs/rocq/$file" "$mdir/$file" | head -n 12 || true
    run_rocq_t4_steps "$mdir" "$WORK/log_${name}.log"
    echo "ROCQ_T4_COMPILE_RCS:${MOD_COMPILE_RCS} CHECK_RCS:${MOD_CHECK_RCS} ASSUMP_RC=$ASSUMP_RC CLOSED=$CLOSED_CNT/$EXPECTED_THEOREMS HAS_AXIOMS=$HAS_AXIOMS HAS_ADMITTED=$HAS_ADMITTED"
    echo "--- RETAINED DIAGNOSTIC ---"
    local mod_log="$WORK/moddiag_${name}.log"
    awk -v hdr="--- rocq compile ${exp_mod}.v ---" '
        $0 == hdr { f = 1; next }
        /^--- rocq (compile|check)/ { f = 0 }
        f { print }
    ' "$WORK/log_${name}.log" > "$mod_log"
    grep -A 16 -E "^File \"\\./${exp_mod}\\.v\"" "$mod_log" | head -n 20 || tail -n 16 "$mod_log"
    if [[ "$ANY_COMPILE_FAIL" -eq 1 ]] \
        && [[ "$MOD_COMPILE_RCS" == *" ${exp_mod}=1"* ]] \
        && [[ "$MOD_COMPILE_RCS" == *" SafrSslTier2Bridge=0"* ]] \
        && PAT="$exp_err_pat" perl -0777 -ne 'exit(m/$ENV{PAT}/s ? 0 : 1)' "$mod_log"; then
        echo "GATE_VERDICT=KILLED KILL_REASON=$want_reason"
        echo "MUTANT_STATUS: KILLED ($want_reason)"
        PASS=$((PASS + 1))
    else
        echo "GATE_VERDICT=FAILED KILL_REASON=NON_DISCRIMINATING_OR_SURVIVED" >&2
        FAIL=$((FAIL + 1))
    fi
}

run_compile_mutant M_T4_LABEL_COLLISION SafrSslTls13KeySchedule.v \
    's/(lbl_c_ap_traffic : list Z := \[ )99(; 32; 97; 112;)/${1}115${2}/ || die "no match"' \
    SafrSslTls13KeySchedule \
    'File "\./SafrSslTls13KeySchedule\.v", line 152, characters 13-27:\nError: Not a discriminable equality\.' \
    label_collision_rejected

run_compile_mutant M_T4_DOWNGRADE_ALLOW_TLS12 SafrSslCombinerDowngrade.v \
    's/Z\.eqb sh\.\(sh_supported_version\) tls_version_13/(Z.eqb sh.(sh_supported_version) tls_version_13 || Z.eqb sh.(sh_supported_version) tls_version_12)/ || die "no match"' \
    SafrSslCombinerDowngrade \
    'Unable to unify "false" with\s+"accept_server_hello ProfileDefaultPq false.*tls_version_12' \
    tls12_downgrade_rejected

run_compile_mutant M_T4_CNSA20_ALLOW_AES128 SafrSslCombinerDowngrade.v \
    's/(\| ProfileCnsa20 => )Z\.eqb s 4866$/${1}Z.eqb s 4866 || Z.eqb s 4865/m || die "no match"' \
    SafrSslCombinerDowngrade \
    'Unable to unify "false" with\s+"suite_admitted ProfileCnsa20 true 4865"' \
    cnsa20_aes128_rejected

run_compile_mutant M_T4_CLASSICAL_GROUP_ADMIT SafrSslCombinerDowngrade.v \
    's/(\| ProfileDefaultPq =>\s*\n\s*)(Z\.eqb g group_x25519_mlkem768)/${1}Z.eqb g group_x25519 || ${2}/s || die "no match"' \
    SafrSslCombinerDowngrade \
    'Unable to unify "false" with\s+"group_admitted ProfileDefaultPq group_x25519"' \
    classical_group_admit_rejected

run_compile_mutant M_T4_COMBINER_DROP_MLKEM SafrSslCombinerDowngrade.v \
    's/ss_mlkem \+\+ ss_x25519/ss_x25519 ++ ss_x25519/ || die "no match"' \
    SafrSslCombinerDowngrade \
    'Found no subterm matching "length m1"' \
    combiner_drop_mlkem_rejected

run_compile_mutant M_T4_FSM_SKIP_CERTVERIFY SafrSslHandshakeFsm.v \
    's/(\| PhaseWaitCertificate, EvRecvCert true =>\s*\n\s*\{\| cs_phase := )PhaseWaitCertVerify/${1}PhaseWaitFinished/s || die "no match"' \
    SafrSslHandshakeFsm \
    'in proof step_client_preserves_inv\): Attempt to save an incomplete proof' \
    fsm_certverify_bypass_rejected

run_compile_mutant M_T4_FSM_UNRETIRE SafrSslHandshakeFsm.v \
    's/(\| PhaseRetired, _ => )st/${1}init_client_state/ || die "no match"' \
    SafrSslHandshakeFsm \
    'cs_phase init_client_state = PhaseRetired' \
    fsm_unretire_rejected

run_compile_mutant M_T4_FSM_CONNECTED_IGNORE_UNEXPECTED SafrSslHandshakeFsm.v \
    's/(\| PhaseConnected, EvRecvKeyUpdate true => st\n)(  \| _, _ => retire_client st)/${1}  | PhaseConnected, _ => st\n${2}/ || die "no match"' \
    SafrSslHandshakeFsm \
    'Unable to unify "PhaseRetired" with\s+"cs_phase' \
    fsm_connected_unexpected_rejected

# 9: Axiom injection (Rocq compiles and checks cleanly, caught by Print Assumptions + Axiom scan)
echo "----------------------------------------------------------------"
echo "MUTANT: M_T4_AXIOM_INJECT  FILE: SafrSslTls13KeySchedule.v (scratch)"
mkdir -p "$WORK/mut_axiom"
cp "${ROCQ_SRC[@]}" "$WORK/mut_axiom/"
perl -0777 -i -pe 's/(Open Scope Z_scope\.)/$1\nAxiom cheat : False./; s/(Theorem tls13_all_15_labels_pairwise_distinct.*?Proof\.\s*\n).*?(Qed\.)/$1  destruct cheat.\n$2/s || die "no match"' "$WORK/mut_axiom/SafrSslTls13KeySchedule.v"
diff -u proofs/rocq/SafrSslTls13KeySchedule.v "$WORK/mut_axiom/SafrSslTls13KeySchedule.v" | head -n 14 || true
run_rocq_t4_steps "$WORK/mut_axiom" "$WORK/log_axiom.log"
echo "ROCQ_T4_COMPILE_RCS:${MOD_COMPILE_RCS} CHECK_RCS:${MOD_CHECK_RCS} ASSUMP_RC=$ASSUMP_RC CLOSED=$CLOSED_CNT/$EXPECTED_THEOREMS HAS_AXIOMS=$HAS_AXIOMS HAS_ADMITTED=$HAS_ADMITTED"
echo "--- RETAINED DIAGNOSTIC ---"
grep -E '^cheat : False$' "$WORK/log_axiom.log" | head -n 6
if [[ "$ANY_COMPILE_FAIL" -eq 0 && "$ANY_CHECK_FAIL" -eq 0 && "$ASSUMP_RC" = "0" && "$HAS_AXIOMS" -eq 1 && "$HAS_ADMITTED" -eq 1 ]] && grep -qE '^cheat : False$' "$WORK/log_axiom.log"; then
    echo "GATE_VERDICT=KILLED KILL_REASON=rocq_axiom_rejected"
    echo "MUTANT_STATUS: KILLED (rocq_axiom_rejected)"
    PASS=$((PASS + 1))
else
    echo "GATE_VERDICT=FAILED KILL_REASON=INFRA:axiom_unexpected" >&2
    FAIL=$((FAIL + 1))
fi

# 10: Admitted injection (caught by Admitted scan + Print Assumptions)
echo "----------------------------------------------------------------"
echo "MUTANT: M_T4_ADMITTED_INJECT  FILE: SafrSslHandshakeFsm.v (scratch)"
mkdir -p "$WORK/mut_admitted"
cp "${ROCQ_SRC[@]}" "$WORK/mut_admitted/"
perl -0777 -i -pe 's/(Theorem client_retired_is_absorbing.*?Proof\.\s*\n).*?(Qed\.)/$1Admitted./s || die "no match"' "$WORK/mut_admitted/SafrSslHandshakeFsm.v"
diff -u proofs/rocq/SafrSslHandshakeFsm.v "$WORK/mut_admitted/SafrSslHandshakeFsm.v" | head -n 14 || true
run_rocq_t4_steps "$WORK/mut_admitted" "$WORK/log_admitted.log"
echo "ROCQ_T4_COMPILE_RCS:${MOD_COMPILE_RCS} CHECK_RCS:${MOD_CHECK_RCS} ASSUMP_RC=$ASSUMP_RC CLOSED=$CLOSED_CNT/$EXPECTED_THEOREMS HAS_AXIOMS=$HAS_AXIOMS HAS_ADMITTED=$HAS_ADMITTED"
echo "--- RETAINED DIAGNOSTIC ---"
grep -E '^client_retired_is_absorbing :' "$WORK/log_admitted.log" | head -n 6
if [[ "$ANY_COMPILE_FAIL" -eq 0 && "$ANY_CHECK_FAIL" -eq 0 && "$ASSUMP_RC" = "0" && "$HAS_AXIOMS" -eq 1 && "$HAS_ADMITTED" -eq 1 ]] && grep -qE '^client_retired_is_absorbing :' "$WORK/log_admitted.log"; then
    echo "GATE_VERDICT=KILLED KILL_REASON=rocq_admitted_rejected"
    echo "MUTANT_STATUS: KILLED (rocq_admitted_rejected)"
    PASS=$((PASS + 1))
else
    echo "GATE_VERDICT=FAILED KILL_REASON=INFRA:admitted_unexpected" >&2
    FAIL=$((FAIL + 1))
fi

echo "=== RESTORE & SOURCE-ONLY CHECK ==="
if ! sha256sum -c "$WORK/rocq_before.sha256"; then
    echo "FAIL: proofs/rocq source hash changed!" >&2
    exit 1
fi
STRAY_POST="$(find proofs/rocq \( -name '*.vo' -o -name '*.glob' -o -name '*.aux' -o -name '*.lia.cache' -o -name '*.vos' -o -name '*.vok' \) -print)"
if [[ -n "$STRAY_POST" ]]; then
    echo "FAIL: stray Rocq build artifacts left behind: $STRAY_POST" >&2
    exit 1
fi
echo "ROCQ_SRC_HASH_MATCH=OK"
echo "=== M6 TIER 4 MUTATION SUMMARY: $PASS killed, $FAIL failed ==="
test "$PASS" -eq 10 && test "$FAIL" -eq 0
