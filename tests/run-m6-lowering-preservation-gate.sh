#!/usr/bin/env bash
# SafrSSL#19 Tranche 1 (M6): Linux x86_64 ELF LLVM lowering preservation gate,
# offline dossier bundle/portal integrity verifier, live PQ-signed dossier verify,
# 2 gate negative controls, and 5 discriminating controlled fault-injection mutants.
# - Scratch directory lives strictly under repo-local build/.tmp-m6-lowering.XXXXXX.
# - Zero Python anywhere in this harness.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BUILD_DIR="$ROOT_DIR/build"
cd "$ROOT_DIR"

for tool in llvm-objdump readelf nm jq clef sha256sum; do
    command -v "$tool" >/dev/null || { echo "FAIL: missing required tool '$tool'" >&2; exit 1; }
done

ELF_LIBCRYPTO="build/libcrypto.so.3"
ELF_LIBSSL="build/libssl.so.3"
ELF_CLI="src/Cli/build/SafrSSL.Cli"
ELF_HS="tests/build/SafrSSL.Tls13HandshakeTests"
ELF_KS="tests/build/SafrSSL.Tls13KeyScheduleTests"
ELF_REC="tests/build/SafrSSL.Tls13RecordTests"
ALL_4_ELFS=("$ELF_LIBCRYPTO" "$ELF_LIBSSL" "$ELF_CLI" "$ELF_HS")

for f in "${ALL_4_ELFS[@]}" "$ELF_KS" "$ELF_REC"; do
    [[ -f "$f" ]] || { echo "FAIL: missing ELF artifact '$f'" >&2; exit 1; }
done

mkdir -p "$BUILD_DIR"
WORK="$(mktemp -d "$BUILD_DIR/.tmp-m6-lowering.XXXXXX")"
mkdir -p "$WORK/bak"

SRC_HS="src/Tls13/Handshake.clef"
SRC_KS="src/Tls13/KeySchedule.clef"
SRC_REC="src/Tls13/RecordLayer.clef"
MUT_SRCS=("$SRC_HS" "$SRC_KS" "$SRC_REC")
MUT_BINS=("$ELF_HS" "$ELF_KS" "$ELF_REC")

sha256sum "${MUT_SRCS[@]}" "${MUT_BINS[@]}" > "$WORK/before.sha256"
cp "$SRC_HS" "$WORK/bak/Handshake.clef"
cp "$SRC_KS" "$WORK/bak/KeySchedule.clef"
cp "$SRC_REC" "$WORK/bak/RecordLayer.clef"
cp "$ELF_HS" "$WORK/bak/SafrSSL.Tls13HandshakeTests"
cp "$ELF_KS" "$WORK/bak/SafrSSL.Tls13KeyScheduleTests"
cp "$ELF_REC" "$WORK/bak/SafrSSL.Tls13RecordTests"

restore_all() {
    cp "$WORK/bak/Handshake.clef" "$SRC_HS"
    cp "$WORK/bak/KeySchedule.clef" "$SRC_KS"
    cp "$WORK/bak/RecordLayer.clef" "$SRC_REC"
    cp "$WORK/bak/SafrSSL.Tls13HandshakeTests" "$ELF_HS"
    cp "$WORK/bak/SafrSSL.Tls13KeyScheduleTests" "$ELF_KS"
    cp "$WORK/bak/SafrSSL.Tls13RecordTests" "$ELF_REC"
}
cleanup() {
    restore_all || true
    rm -rf "$WORK"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

require_disasm_nonempty() {
    INSN_CNT=0
    local dfile="$1" sym="$2" elf="$3"
    if ! grep -qF "<${sym}>:" "$dfile"; then
        echo "MISSING_SYMBOL_OR_EMPTY_BODY: missing header <${sym}>: in $elf" >&2
        echo "MISSING_SYMBOL_OR_EMPTY_BODY: missing header <${sym}>: in $elf"
        return 1
    fi
    local insn_cnt
    insn_cnt="$(grep -Ec '^[[:space:]]*[0-9a-f]+:' "$dfile" || true)"
    if [[ "$insn_cnt" -lt 1 ]]; then
        echo "MISSING_SYMBOL_OR_EMPTY_BODY: empty instruction body for $sym in $elf" >&2
        echo "MISSING_SYMBOL_OR_EMPTY_BODY: empty instruction body for $sym in $elf"
        return 1
    fi
    INSN_CNT="$insn_cnt"
}

check_no_forbidden_imports() {
    local sym_file="$1"
    if grep -qE '[[:space:]](dlopen|dlsym|dlmopen|dlclose|ENGINE_)' "$sym_file"; then
        echo "FORBIDDEN_DYNAMIC_LOADER_SYMBOL:" >&2
        grep -E '[[:space:]](dlopen|dlsym|dlmopen|dlclose|ENGINE_)' "$sym_file" >&2
        echo "FORBIDDEN_DYNAMIC_LOADER_SYMBOL"
        return 1
    fi
}

check_no_indexed_loads() {
    local dfile="$1"
    local hits
    hits="$(grep -E '^[[:space:]]*[0-9a-f]+:' "$dfile" | grep -E '\([^,)]*,[[:space:]]*%[a-z0-9]+' || true)"
    if [[ -n "$hits" ]]; then
        echo "INDEXED_MEMORY_OPERAND_DETECTED:" >&2
        printf '%s\n' "$hits" >&2
        echo "INDEXED_MEMORY_OPERAND_DETECTED"
        return 1
    fi
}

check_sbox_branchless() {
    local elf="$1" sym="$2"
    local dfile="$WORK/sbox_${sym}.asm"
    llvm-objdump -d --disassemble-symbols="$sym" "$elf" > "$dfile" || return 1
    require_disasm_nonempty "$dfile" "$sym" "$elf" || return 1
    local sbox_jc
    sbox_jc="$(grep -Ec '[[:space:]](j[a-z]+|callq?)[[:space:]]' "$dfile" || true)"
    test "$sbox_jc" -eq 0 || { echo "FAIL: $sym in $elf has jumps/calls=$sbox_jc" >&2; return 1; }
    check_no_indexed_loads "$dfile" || return 1
    echo "AES_SBOX_BRANCHLESS_OK $elf $sym insns=$INSN_CNT jcc=0 jmp=0 call=0 idx_loads=0"
}

check_ghash_loop_only() {
    local elf="$1" sym="$2"
    local dfile="$WORK/ghash_${sym}.asm"
    llvm-objdump -d --disassemble-symbols="$sym" "$elf" > "$dfile" || return 1
    require_disasm_nonempty "$dfile" "$sym" "$elf" || return 1
    local gh_jcc gh_xorq gh_orq
    gh_jcc="$(grep -Ec '[[:space:]](je|jne|jg|jge|jl|jle|ja|jae|jb|jbe|jz|jnz|js|jns)[[:space:]]' "$dfile" || true)"
    gh_xorq="$(grep -Ec '[[:space:]]xorq[[:space:]]' "$dfile" || true)"
    gh_orq="$(grep -Ec '[[:space:]]orq[[:space:]]' "$dfile" || true)"
    test "$gh_jcc" -eq 2 || { echo "FAIL: $sym in $elf expected jcc=2 got $gh_jcc" >&2; return 1; }
    test "$gh_xorq" -ge 1 || { echo "FAIL: missing xorq in $sym ($elf)" >&2; return 1; }
    test "$gh_orq" -ge 1 || { echo "FAIL: missing orq in $sym ($elf)" >&2; return 1; }
    echo "AES_GHASH_BRANCHLESS_OK $elf $sym insns=$INSN_CNT jcc=$gh_jcc xorq=$gh_xorq orq=$gh_orq"
}

echo "=== SAFRSSL#19 TRANCHE 1 (M6) LINUX ELF LOWERING PRESERVATION GATE ==="
echo "REPO_HEAD=$(git rev-parse HEAD)"
echo "TARGET=x86_64-unknown-linux-gnu"
echo "=== PRE-RUN ARTIFACT SHA-256 ==="
sha256sum "${ALL_4_ELFS[@]}" "$ELF_KS" "$ELF_REC"

# =========================================================================
# 1. ELF64 x86-64 Linkage & Zero dlopen/ENGINE Injection
# =========================================================================
echo "=== 1. ELF LINKAGE & ZERO DLOPEN/ENGINE INJECTION ==="
for elf in "${ALL_4_ELFS[@]}"; do
    readelf -h "$elf" > "$WORK/eh.txt"
    grep -qE 'Class:[[:space:]]+ELF64' "$WORK/eh.txt" || { echo "FAIL: not ELF64: $elf" >&2; exit 1; }
    grep -qE 'Machine:[[:space:]]+Advanced Micro Devices X86-64' "$WORK/eh.txt" || { echo "FAIL: not x86-64: $elf" >&2; exit 1; }
    needed="$(readelf -d "$elf" | awk -F'[][]' '/\(NEEDED\)/{print $2}' | LC_ALL=C sort | paste -sd, -)"
    if [[ "$elf" == "$ELF_LIBSSL" ]]; then
        test "$needed" = "libc.so.6,libcrypto.so.3" || { echo "FAIL: unexpected DT_NEEDED for $elf: $needed" >&2; exit 1; }
    else
        test "$needed" = "libc.so.6" || { echo "FAIL: unexpected DT_NEEDED for $elf: $needed" >&2; exit 1; }
    fi
    nm -u "$elf" 2>/dev/null > "$WORK/nmu.txt"
    check_no_forbidden_imports "$WORK/nmu.txt"
    echo "ELF_LINK_OK $elf needed=[$needed] dlopen_engine=0"
done

# =========================================================================
# 2. Constant-Time Lowering Preservation (Zero Secret-Dependent Branches)
# =========================================================================
echo "=== 2. CONSTANT-TIME LOWERING PRESERVATION ==="

check_ct_loop_no_inner_branch() {
    local elf="$1" sym="$2"
    local dfile="$WORK/ct_$(basename "$elf")_${sym}.asm"
    llvm-objdump -d --disassemble-symbols="$sym" "$elf" > "$dfile" || return 1
    require_disasm_nonempty "$dfile" "$sym" "$elf" || return 1
    grep -qE '[[:space:]]xorq[[:space:]]' "$dfile" || { echo "FAIL: missing xorq in $sym ($elf)" >&2; return 1; }
    grep -qE '[[:space:]]orq[[:space:]]' "$dfile" || { echo "FAIL: missing orq in $sym ($elf)" >&2; return 1; }
    grep -qE '[[:space:]]sete[[:space:]]' "$dfile" || { echo "FAIL: missing sete in $sym ($elf)" >&2; return 1; }
    awk '
        BEGIN { n = 0 }
        /^[[:space:]]*[0-9a-f]+:/ { lines[++n] = $0 }
        END {
            acc = 0
            for (i = 1; i <= n; i++) {
                if (lines[i] ~ /[[:space:]]xorq[[:space:]]/) {
                    for (j = i + 1; j <= i + 4 && j <= n; j++) {
                        if (lines[j] ~ /[[:space:]]orq[[:space:]]/) { acc = i; break }
                    }
                    if (acc > 0) break
                }
            }
            if (acc == 0) { print "MISSING_XORQ_ORQ_ACCUM" > "/dev/stderr"; print "MISSING_XORQ_ORQ_ACCUM"; exit 2 }
            start = 0
            for (i = acc - 1; i >= 1; i--) {
                if (lines[i] ~ /[[:space:]]jge[[:space:]]/) { start = i; break }
            }
            if (start == 0) { print "MISSING_LOOP_JGE" > "/dev/stderr"; print "MISSING_LOOP_JGE"; exit 2 }
            end = 0
            for (i = acc + 1; i <= n; i++) {
                if (lines[i] ~ /[[:space:]]jmp[[:space:]]+0x/) { end = i; break }
            }
            if (end == 0) { print "MISSING_LOOP_BACKEDGE" > "/dev/stderr"; print "MISSING_LOOP_BACKEDGE"; exit 2 }
            inner_jcc = 0
            for (i = start + 1; i < end; i++) {
                if (lines[i] ~ /[[:space:]](je|jne|jg|jge|jl|jle|ja|jae|jb|jbe|jz|jnz|js|jns)[[:space:]]/) {
                    inner_jcc++
                    print "CT_INNER_BRANCH_DETECTED: " lines[i] > "/dev/stderr"
                    print "CT_INNER_BRANCH_DETECTED: " lines[i]
                }
            }
            if (inner_jcc > 0) exit 1
            print "CT_LOOP_BRANCHLESS_OK inner_jcc=0 lines=" (end - start - 1)
        }
    ' "$dfile"
}

sym_of_suffix() {
    local elf="$1" suf="$2"
    nm "$elf" | awk -v s="_${suf}$" '$3 ~ s {if (r == "") r = $3} END {print r}'
}

for elf in "${ALL_4_ELFS[@]}"; do
    res="$(check_ct_loop_no_inner_branch "$elf" clef_m0_constantTimeEqual)"
    echo "CT_CHECK $elf clef_m0_constantTimeEqual: $res"
done

for elf in "$ELF_LIBSSL" "$ELF_CLI" "$ELF_HS"; do
    sym="$(sym_of_suffix "$elf" ctEqualArrAndRo)"
    test -n "$sym" || { echo "FAIL: missing ctEqualArrAndRo in $elf" >&2; exit 1; }
    res="$(check_ct_loop_no_inner_branch "$elf" "$sym")"
    echo "CT_CHECK $elf $sym: $res"
done

for elf in "$ELF_LIBSSL" "$ELF_CLI"; do
    pfx="$(nm "$elf" | awk '/_aes256EncryptBlockWithRks$/{sub(/_aes256EncryptBlockWithRks$/,"",$3); print $3; exit}')"
    test -n "$pfx" || { echo "FAIL: missing AES-256 prefix in $elf" >&2; exit 1; }
    check_sbox_branchless "$elf" "${pfx}_bitsliceSboxInPlace"
    check_ghash_loop_only "$elf" "${pfx}_ghashMulInPlace"
done

# =========================================================================
# 3. Volatile Secret Zeroization Barrier Preservation (Zero DSE)
# =========================================================================
echo "=== 3. VOLATILE SECRET ZEROIZATION BARRIER PRESERVATION ==="

for elf in "${ALL_4_ELFS[@]}"; do
    llvm-objdump -d --disassemble-symbols=clef_m0_zeroize "$elf" > "$WORK/zero.asm"
    require_disasm_nonempty "$WORK/zero.asm" "clef_m0_zeroize" "$elf"
    grep -Eq 'movq[[:space:]]+\$0x0,[[:space:]]*\(%[a-z0-9]+,%[a-z0-9]+,8\)' "$WORK/zero.asm" \
        || { echo "FAIL: missing indexed zero store in clef_m0_zeroize ($elf)" >&2; exit 1; }
    echo "ZEROIZE_STORE_OK $elf clef_m0_zeroize insns=$INSN_CNT"
done

for elf in "$ELF_LIBSSL" "$ELF_CLI" "$ELF_HS"; do
    sym="$(sym_of_suffix "$elf" zeroizeAllSecrets)"
    test -n "$sym" || { echo "FAIL: missing zeroizeAllSecrets in $elf" >&2; exit 1; }
    llvm-objdump -d --disassemble-symbols="$sym" "$elf" > "$WORK/zas.asm"
    require_disasm_nonempty "$WORK/zas.asm" "$sym" "$elf"
    for callee in zeroizeEarlySecrets zeroizeHandshakeSecrets zeroizeMasterAndAppSecrets zeroizeScratch; do
        grep -qE "callq?[[:space:]].*_${callee}>" "$WORK/zas.asm" \
            || { echo "FAIL: $sym ($elf) missing call to $callee" >&2; exit 1; }
    done
    echo "ZEROIZE_ALL_SECRETS_OK $elf $sym insns=$INSN_CNT"
done

check_ratchet_wipes() {
    local elf="$1"
    local sym
    sym="$(sym_of_suffix "$elf" ratchetAppSecretWithLabel)"
    test -n "$sym" || { echo "FAIL: missing ratchetAppSecretWithLabel in $elf" >&2; return 1; }
    local dfile="$WORK/ratchet_$(basename "$elf").asm"
    llvm-objdump -d --disassemble-symbols="$sym" "$elf" > "$dfile" || return 1
    require_disasm_nonempty "$dfile" "$sym" "$elf" || return 1
    local c_apply c_scr c_ret
    c_apply="$(grep -Ec 'callq?[[:space:]].*<__clef_apply_0>' "$dfile" || true)"
    c_scr="$(grep -Ec 'callq?[[:space:]].*_zeroizeScratch>' "$dfile" || true)"
    c_ret="$(grep -Ec 'callq?[[:space:]].*_retireWithError>' "$dfile" || true)"
    if [[ "$c_scr" -lt 1 ]]; then
        echo "MISSING_ZEROIZE_SCRATCH_IN_RATCHET ($elf $sym: zeroizeScratch=$c_scr)"
        return 1
    fi
    if [[ "$c_apply" -lt 1 || "$c_ret" -lt 4 ]]; then
        echo "FAIL: $sym ($elf) wipe counts too low apply=$c_apply scratch=$c_scr retire=$c_ret" >&2
        return 1
    fi
    echo "RATCHET_WIPES_OK $elf $sym insns=$INSN_CNT apply=$c_apply scratch=$c_scr retire=$c_ret"
}

for elf in "$ELF_LIBSSL" "$ELF_CLI" "$ELF_HS" "$ELF_KS"; do
    check_ratchet_wipes "$elf"
done

check_record_zeroize_all() {
    local elf="$1"
    local sym
    sym="$(sym_of_suffix "$elf" zeroizeAllState)"
    test -n "$sym" || { echo "FAIL: missing zeroizeAllState in $elf" >&2; return 1; }
    local dfile="$WORK/recz_$(basename "$elf").asm"
    llvm-objdump -d --disassemble-symbols="$sym" "$elf" > "$dfile" || return 1
    require_disasm_nonempty "$dfile" "$sym" "$elf" || return 1
    local c_apply c_scr
    c_apply="$(grep -Ec 'callq?[[:space:]].*<__clef_apply_0>' "$dfile" || true)"
    c_scr="$(grep -Ec 'callq?[[:space:]].*_zeroizeScratch>' "$dfile" || true)"
    if [[ "$c_scr" -lt 1 ]]; then
        echo "MISSING_ZEROIZE_SCRATCH_IN_RECORD ($elf $sym: zeroizeScratch=$c_scr)"
        return 1
    fi
    if [[ "$c_apply" -ne 2 ]]; then
        echo "FAIL: $sym ($elf) expected apply=2 got $c_apply" >&2
        return 1
    fi
    echo "RECORD_ZEROIZE_ALL_OK $elf $sym insns=$INSN_CNT apply=$c_apply scratch=$c_scr"
}

for elf in "$ELF_LIBSSL" "$ELF_CLI" "$ELF_HS" "$ELF_REC"; do
    check_record_zeroize_all "$elf"
done

rc_sym="$(sym_of_suffix "$ELF_HS" retireConnection)"
llvm-objdump -d --disassemble-symbols="$rc_sym" "$ELF_HS" > "$WORK/retconn.asm"
require_disasm_nonempty "$WORK/retconn.asm" "$rc_sym" "$ELF_HS"
rc_wipes="$(grep -Ec 'callq?[[:space:]].*<(__clef_apply_0|clef_m0_zeroize)>' "$WORK/retconn.asm" || true)"
test "$rc_wipes" -ge 10 || { echo "FAIL: retireConnection wipes=$rc_wipes < 10" >&2; exit 1; }
for callee in retireKeySchedule retireRecordState retireTranscript zeroizeTransientSecrets; do
    grep -qE "callq?[[:space:]].*_${callee}>" "$WORK/retconn.asm" \
        || { echo "FAIL: retireConnection missing call to $callee" >&2; exit 1; }
done
echo "RETIRE_CONNECTION_OK $ELF_HS $rc_sym insns=$INSN_CNT wipes=$rc_wipes"

ts_sym="$(sym_of_suffix "$ELF_HS" retireServerTicketStore)"
llvm-objdump -d --disassemble-symbols="$ts_sym" "$ELF_HS" > "$WORK/retts.asm"
require_disasm_nonempty "$WORK/retts.asm" "$ts_sym" "$ELF_HS"
ts_wipes="$(grep -Ec 'callq?[[:space:]].*<__clef_apply_0>' "$WORK/retts.asm" || true)"
test "$ts_wipes" -eq 5 || { echo "FAIL: retireServerTicketStore wipes=$ts_wipes != 5" >&2; exit 1; }
echo "RETIRE_TICKET_STORE_OK $ELF_HS $ts_sym insns=$INSN_CNT wipes=$ts_wipes"

lc_rd="$(sym_of_suffix "$ELF_LIBCRYPTO" retireDecoderWith)"
lc_zw="$(sym_of_suffix "$ELF_LIBCRYPTO" zeroizeWriterWith)"
lc_pd="$(sym_of_suffix "$ELF_LIBCRYPTO" pemDecodeIntoWithWipe)"
lc_dr="$(sym_of_suffix "$ELF_LIBCRYPTO" zeroizeDrbg)"
llvm-objdump -d --disassemble-symbols="$lc_rd" "$ELF_LIBCRYPTO" > "$WORK/lc_rd.asm"
require_disasm_nonempty "$WORK/lc_rd.asm" "$lc_rd" "$ELF_LIBCRYPTO"
grep -q '<__clef_apply_1>' "$WORK/lc_rd.asm" || { echo "FAIL: $lc_rd missing __clef_apply_1" >&2; exit 1; }
llvm-objdump -d --disassemble-symbols="$lc_zw" "$ELF_LIBCRYPTO" > "$WORK/lc_zw.asm"
require_disasm_nonempty "$WORK/lc_zw.asm" "$lc_zw" "$ELF_LIBCRYPTO"
grep -q '<__clef_apply_1>' "$WORK/lc_zw.asm" || { echo "FAIL: $lc_zw missing __clef_apply_1" >&2; exit 1; }
llvm-objdump -d --disassemble-symbols="$lc_pd" "$ELF_LIBCRYPTO" > "$WORK/lc_pd.asm"
require_disasm_nonempty "$WORK/lc_pd.asm" "$lc_pd" "$ELF_LIBCRYPTO"
pd_z="$(grep -Ec 'callq?[[:space:]].*<clef_m0_zeroize>' "$WORK/lc_pd.asm" || true)"
pd_f="$(grep -Ec 'callq?[[:space:]].*<free@plt>' "$WORK/lc_pd.asm" || true)"
test "$pd_z" -ge 3
test "$pd_f" -ge 2
llvm-objdump -d --disassemble-symbols="$lc_dr" "$ELF_LIBCRYPTO" > "$WORK/lc_dr.asm"
require_disasm_nonempty "$WORK/lc_dr.asm" "$lc_dr" "$ELF_LIBCRYPTO"
grep -q '_zeroizeUnderlying>' "$WORK/lc_dr.asm" || { echo "FAIL: $lc_dr missing zeroizeUnderlying" >&2; exit 1; }
echo "LIBCRYPTO_WIPES_OK rd=$lc_rd zw=$lc_zw pd_zero=$pd_z pd_free=$pd_f drbg=$lc_dr"

# =========================================================================
# 4. Offline Dossier Bundle, Portal Integrity, Parity & Negative Controls
# =========================================================================
echo "=== 4. DOSSIER BUNDLE, PORTAL INTEGRITY, PARITY & NEGATIVE CONTROLS ==="
MANIFEST="proofs/dossier/manifest.json"
APPENDIX="proofs/dossier/vulnerability-class-appendix.md"
PORTAL="proofs/dossier/index.html"

jq empty "$MANIFEST"
echo "MANIFEST_JSON_VALID=OK"

for p in $(jq -r '.tier12Packages[], .smtFamilies[], .rocqModules[], .gates[], .elfTargets[]' "$MANIFEST"); do
    [[ -e "$p" ]] || { echo "FAIL: manifest path missing: $p" >&2; exit 1; }
done
echo "MANIFEST_PATHS_EXIST=OK"

uniq_thms="$(jq '[.vulnerabilityClasses[].rocqTheorems[]] | unique | length' "$MANIFEST")"
test "$uniq_thms" -eq 54 || { echo "FAIL: expected 54 unique Rocq theorems in manifest, got $uniq_thms" >&2; exit 1; }
thm_ok=0
for thm in $(jq -r '.vulnerabilityClasses[].rocqTheorems[]' "$MANIFEST" | sort -u); do
    grep -qE "^Theorem ${thm} :" proofs/rocq/*.v || { echo "FAIL: manifest theorem missing from proofs/rocq/*.v: $thm" >&2; exit 1; }
    grep -qF "$thm" "$APPENDIX" || { echo "FAIL: manifest theorem missing from $APPENDIX: $thm" >&2; exit 1; }
    grep -qF "$thm" "$PORTAL" || { echo "FAIL: manifest theorem missing from $PORTAL: $thm" >&2; exit 1; }
    thm_ok=$((thm_ok + 1))
done
echo "MANIFEST_PORTAL_THEOREM_PARITY=${thm_ok}/54"

for mut in $(jq -r '.vulnerabilityClasses[].mutants[]?, .dossierIntegrityControls[].mutants[]?' "$MANIFEST" | sort -u); do
    grep -qF "$mut" tests/run-m6-tier12-proof-gate.sh tests/run-m6-tier4-rocq-gate.sh tests/run-m6-lowering-preservation-gate.sh \
        || { echo "FAIL: manifest mutant not found in any M6 gate: $mut" >&2; exit 1; }
done
echo "MANIFEST_MUTANTS_VERIFIED=OK"

for neg in $(jq -r '.vulnerabilityClasses[].negativeControls[]?, .dossierIntegrityControls[].negativeControls[]?' "$MANIFEST" | sort -u); do
    grep -qF "$neg" tests/run-m6-lowering-preservation-gate.sh \
        || { echo "FAIL: manifest negative control not found in lowering gate: $neg" >&2; exit 1; }
done
echo "MANIFEST_NEG_CONTROLS_VERIFIED=OK"

for cid in OSSL-01 OSSL-02 OSSL-03 OSSL-04 OSSL-05 OSSL-06 OSSL-07 OSSL-08 WOLF-01 WOLF-02 WOLF-03; do
    jq -e --arg id "$cid" '.vulnerabilityClasses[] | select(.id == $id)' "$MANIFEST" >/dev/null || { echo "FAIL: missing $cid in $MANIFEST" >&2; exit 1; }
    grep -qF "$cid" "$APPENDIX" || { echo "FAIL: missing $cid in $APPENDIX" >&2; exit 1; }
    grep -qF "$cid" "$PORTAL" || { echo "FAIL: missing $cid in $PORTAL" >&2; exit 1; }
done
echo "ALL_11_VULN_CLASSES_PRESENT=OK"

if grep -Eqi '<script[^>]+src=["'\'']https?:|<link[^>]+href=["'\'']https?:' "$PORTAL"; then
    echo "FAIL: external HTTP dependency detected in $PORTAL" >&2
    exit 1
fi
echo "PORTAL_OFFLINE_SELF_CONTAINED=OK"

# Raw Gate Negative Control 1: missing symbol must fail check_sbox_branchless
set +e
neg1_out="$(check_sbox_branchless "$ELF_LIBSSL" clef_nonexistent_sbox_symbol 2>&1)"
neg1_rc=$?
set -e
if [[ "$neg1_rc" -ne 1 || "$neg1_out" != *"MISSING_SYMBOL_OR_EMPTY_BODY"* ]]; then
    echo "FAIL: NEG_LWR_MISSING_SBOX_SYM rc=$neg1_rc out=$neg1_out" >&2
    exit 1
fi
echo "NEG_LWR_MISSING_SBOX_SYM=OK"

# Raw Gate Negative Control 2: synthetic U dlopen must fail check_no_forbidden_imports
printf '                 U dlopen\n' > "$WORK/fake_dlopen.txt"
set +e
neg2_out="$(check_no_forbidden_imports "$WORK/fake_dlopen.txt" 2>&1)"
neg2_rc=$?
set -e
if [[ "$neg2_rc" -ne 1 || "$neg2_out" != *"FORBIDDEN_DYNAMIC_LOADER_SYMBOL"* ]]; then
    echo "FAIL: NEG_LWR_FORBIDDEN_DLOPEN_SYM rc=$neg2_rc out=$neg2_out" >&2
    exit 1
fi
echo "NEG_LWR_FORBIDDEN_DLOPEN_SYM=OK"

# Raw Gate Negative Control 3: baseless and base+index memory operands must fail check_no_indexed_loads
printf '  1000: 48 8b 0c c5 00 00 00 00\tmovq\t0x402000(,%%rax,8), %%rcx\n' > "$WORK/fake_idx_baseless.asm"
printf '  1008: 48 8b 0c d8\tmovq\t(%%rax,%%rbx,8), %%rcx\n' > "$WORK/fake_idx_base.asm"
set +e
neg3a_out="$(check_no_indexed_loads "$WORK/fake_idx_baseless.asm" 2>&1)"
neg3a_rc=$?
neg3b_out="$(check_no_indexed_loads "$WORK/fake_idx_base.asm" 2>&1)"
neg3b_rc=$?
set -e
if [[ "$neg3a_rc" -ne 1 || "$neg3a_out" != *"INDEXED_MEMORY_OPERAND_DETECTED"* || "$neg3b_rc" -ne 1 || "$neg3b_out" != *"INDEXED_MEMORY_OPERAND_DETECTED"* ]]; then
    echo "FAIL: NEG_LWR_BASELESS_INDEXED_LOAD a=($neg3a_rc,$neg3a_out) b=($neg3b_rc,$neg3b_out)" >&2
    exit 1
fi
echo "NEG_LWR_BASELESS_INDEXED_LOAD=OK"

clef compile src/Policy/SafrSSL.Policy.fidproj --check-only --no-cache --emit-dossier "$WORK/policy.dossier.json" > /dev/null 2>&1
"$ELF_CLI" genpkey -algorithm ML-DSA-87 -out "$WORK/mldsa87.key" -outpubkey "$WORK/mldsa87.pub" > /dev/null
"$ELF_CLI" genpkey -algorithm SLH-DSA-SHA2-256f -out "$WORK/slh256f.key" -outpubkey "$WORK/slh256f.pub" > /dev/null
"$ELF_CLI" pkeyutl -sign -inkey "$WORK/mldsa87.key" -in "$WORK/policy.dossier.json" -out "$WORK/policy.mldsa87.sig" > /dev/null
"$ELF_CLI" pkeyutl -sign -inkey "$WORK/slh256f.key" -in "$WORK/policy.dossier.json" -out "$WORK/policy.slh256f.sig" > /dev/null

"$ELF_CLI" dossier verify "$WORK/policy.dossier.json" --strict --sig "$WORK/policy.mldsa87.sig" --pubkey "$WORK/mldsa87.pub" > "$WORK/ver_mldsa.txt"
grep -q "Dossier Cryptographically Verified OK" "$WORK/ver_mldsa.txt" || { cat "$WORK/ver_mldsa.txt" >&2; exit 1; }
"$ELF_CLI" dossier verify "$WORK/policy.dossier.json" --strict --sig "$WORK/policy.slh256f.sig" --pubkey "$WORK/slh256f.pub" > "$WORK/ver_slh.txt"
grep -q "Dossier Cryptographically Verified OK" "$WORK/ver_slh.txt" || { cat "$WORK/ver_slh.txt" >&2; exit 1; }
echo "LIVE_DOSSIER_PQ_VERIFY_OK (ML-DSA-87 + SLH-DSA-SHA2-256f --strict)"

# =========================================================================
# 5. 5 Discriminating Controlled Fault-Injection Mutants
# =========================================================================
echo "=== 5. CONTROLLED FAULT-INJECTION MUTANTS (5 MUTANTS) ==="
PASS=0
FAIL=0

CLEAN_HS_SHA="$(sha256sum "$WORK/bak/SafrSSL.Tls13HandshakeTests" | awk '{print $1}')"
CLEAN_KS_SHA="$(sha256sum "$WORK/bak/SafrSSL.Tls13KeyScheduleTests" | awk '{print $1}')"
CLEAN_REC_SHA="$(sha256sum "$WORK/bak/SafrSSL.Tls13RecordTests" | awk '{print $1}')"

# Mutant 1: M_LWR_CT_EARLY_EXIT
echo "----------------------------------------------------------------"
echo "MUTANT: M_LWR_CT_EARLY_EXIT  FILE: $SRC_HS"
perl -0777 -i -pe 's/(let ctEqualArrAndRo.*?diff <- diff \|\|\| \(\(a\.\[i\] &&& 255\) \^\^\^ \(b\.\[bOff \+ i\] &&& 255\)\)\n                )i <- i \+ 1/${1}if (a.[i] &&& 255) <> (b.[bOff + i] &&& 255) then i <- aLen else i <- i + 1/s || die "no match"' "$SRC_HS"
diff -u "$WORK/bak/Handshake.clef" "$SRC_HS" || true
rm -f "$ELF_HS"
clef build --no-cache tests/Tls13HandshakeTests.fidproj > "$WORK/mut1_build.log" 2>&1
MUT1_SHA="$(sha256sum "$ELF_HS" | awk '{print $1}')"
test "$MUT1_SHA" != "$CLEAN_HS_SHA"
m1_sym="$(sym_of_suffix "$ELF_HS" ctEqualArrAndRo)"
set +e
m1_out="$(check_ct_loop_no_inner_branch "$ELF_HS" "$m1_sym" 2>&1)"
m1_rc=$?
set -e
echo "MUT1_BIN_SHA256=$MUT1_SHA MUT1_RC=$m1_rc"
echo "$m1_out"
if [[ "$m1_rc" -eq 1 && "$m1_out" == *"CT_INNER_BRANCH_DETECTED"* ]]; then
    echo "MUTANT_STATUS: KILLED (ct_early_exit_branch_detected)"
    PASS=$((PASS + 1))
else
    echo "MUTANT_STATUS: FAILED" >&2
    FAIL=$((FAIL + 1))
fi
cp "$WORK/bak/Handshake.clef" "$SRC_HS"
cp "$WORK/bak/SafrSSL.Tls13HandshakeTests" "$ELF_HS"

# Mutant 2: M_LWR_KEYUPDATE_DROP_WIPE
echo "----------------------------------------------------------------"
echo "MUTANT: M_LWR_KEYUPDATE_DROP_WIPE  FILE: $SRC_KS"
awk 'NR==1328 { sub(/zeroizeScratch ks/, "// zeroizeScratch ks") } { print }' "$WORK/bak/KeySchedule.clef" > "$SRC_KS"
diff -u "$WORK/bak/KeySchedule.clef" "$SRC_KS" || true
rm -f "$ELF_KS"
clef build --no-cache tests/Tls13KeyScheduleTests.fidproj > "$WORK/mut2_build.log" 2>&1
MUT2_SHA="$(sha256sum "$ELF_KS" | awk '{print $1}')"
test "$MUT2_SHA" != "$CLEAN_KS_SHA"
set +e
m2_out="$(check_ratchet_wipes "$ELF_KS" 2>&1)"
m2_rc=$?
set -e
echo "MUT2_BIN_SHA256=$MUT2_SHA MUT2_RC=$m2_rc"
echo "$m2_out"
if [[ "$m2_rc" -eq 1 && "$m2_out" == *"MISSING_ZEROIZE_SCRATCH_IN_RATCHET"* ]]; then
    echo "MUTANT_STATUS: KILLED (keyupdate_missing_zeroize_scratch)"
    PASS=$((PASS + 1))
else
    echo "MUTANT_STATUS: FAILED" >&2
    FAIL=$((FAIL + 1))
fi
cp "$WORK/bak/KeySchedule.clef" "$SRC_KS"
cp "$WORK/bak/SafrSSL.Tls13KeyScheduleTests" "$ELF_KS"

# Mutant 3: M_LWR_RETIRE_DROP_WIPE
echo "----------------------------------------------------------------"
echo "MUTANT: M_LWR_RETIRE_DROP_WIPE  FILE: $SRC_REC"
awk 'NR==508 { sub(/zeroizeScratch st/, "// zeroizeScratch st") } { print }' "$WORK/bak/RecordLayer.clef" > "$SRC_REC"
diff -u "$WORK/bak/RecordLayer.clef" "$SRC_REC" || true
rm -f "$ELF_REC"
clef build --no-cache tests/Tls13RecordTests.fidproj > "$WORK/mut3_build.log" 2>&1
MUT3_SHA="$(sha256sum "$ELF_REC" | awk '{print $1}')"
test "$MUT3_SHA" != "$CLEAN_REC_SHA"
set +e
m3_out="$(check_record_zeroize_all "$ELF_REC" 2>&1)"
m3_rc=$?
set -e
echo "MUT3_BIN_SHA256=$MUT3_SHA MUT3_RC=$m3_rc"
echo "$m3_out"
if [[ "$m3_rc" -eq 1 && "$m3_out" == *"MISSING_ZEROIZE_SCRATCH_IN_RECORD"* ]]; then
    echo "MUTANT_STATUS: KILLED (record_retire_missing_zeroize_scratch)"
    PASS=$((PASS + 1))
else
    echo "MUTANT_STATUS: FAILED" >&2
    FAIL=$((FAIL + 1))
fi
cp "$WORK/bak/RecordLayer.clef" "$SRC_REC"
cp "$WORK/bak/SafrSSL.Tls13RecordTests" "$ELF_REC"

# Mutant 4: M_LWR_DOSSIER_TAMPER (both ML-DSA-87 and SLH-DSA-SHA2-256f)
echo "----------------------------------------------------------------"
echo "MUTANT: M_LWR_DOSSIER_TAMPER"
sed 's/"obligationsStatic":/"obligationsStatic": /' "$WORK/policy.dossier.json" > "$WORK/policy_tampered.json"
! cmp -s "$WORK/policy.dossier.json" "$WORK/policy_tampered.json"
set +e
m4a_out="$("$ELF_CLI" dossier verify "$WORK/policy_tampered.json" --strict --sig "$WORK/policy.mldsa87.sig" --pubkey "$WORK/mldsa87.pub" 2>&1)"
m4a_rc=$?
m4b_out="$("$ELF_CLI" dossier verify "$WORK/policy_tampered.json" --strict --sig "$WORK/policy.slh256f.sig" --pubkey "$WORK/slh256f.pub" 2>&1)"
m4b_rc=$?
set -e
echo "MUT4_MLDSA87_RC=$m4a_rc OUT=$m4a_out"
echo "MUT4_SLH256F_RC=$m4b_rc OUT=$m4b_out"
if [[ "$m4a_rc" -eq 1 && "$m4a_out" == *"PQ signature verification FAILED"* && "$m4b_rc" -eq 1 && "$m4b_out" == *"PQ signature verification FAILED"* ]]; then
    echo "MUTANT_STATUS: KILLED (dossier_tamper_mldsa87_and_slh256f_rejected)"
    PASS=$((PASS + 1))
else
    echo "MUTANT_STATUS: FAILED" >&2
    FAIL=$((FAIL + 1))
fi

# Mutant 5: M_LWR_DOSSIER_VIOLATED
echo "----------------------------------------------------------------"
echo "MUTANT: M_LWR_DOSSIER_VIOLATED"
jq '.summary.obligationsTotal += 1 | .summary.obligationsViolated = 1' "$WORK/policy.dossier.json" > "$WORK/policy_violated.json"
! cmp -s "$WORK/policy.dossier.json" "$WORK/policy_violated.json"
set +e
m5_out="$("$ELF_CLI" dossier verify "$WORK/policy_violated.json" 2>&1)"
m5_rc=$?
set -e
echo "MUT5_RC=$m5_rc"
echo "$m5_out"
if [[ "$m5_rc" -eq 1 && "$m5_out" == *"1 violated obligations"* ]]; then
    echo "MUTANT_STATUS: KILLED (dossier_violated_rejected)"
    PASS=$((PASS + 1))
else
    echo "MUTANT_STATUS: FAILED" >&2
    FAIL=$((FAIL + 1))
fi

# =========================================================================
# 6. Post-Run Restore & Hash Verification
# =========================================================================
echo "=== 6. POST-RUN RESTORE & HASH VERIFICATION ==="
restore_all
trap - EXIT
sha256sum -c "$WORK/before.sha256"
rm -rf "$WORK"
echo "M6_LOWERING_MUTATION_SUMMARY: $PASS killed, $FAIL failed"
test "$PASS" -eq 5
test "$FAIL" -eq 0
echo "ALL_M6_LOWERING_PRESERVATION_OK=1"
