#!/usr/bin/env bash
# SafrSSL#19 Tranche 2 (M6): Linux x86_64 ELF LLVM lowering preservation gate,
# offline dossier bundle/portal integrity verifier, live PQ-signed dossier verify,
# 6 gate negative controls, and 10 discriminating controlled fault-injection mutants.
# - Scratch directory lives strictly under repo-local build/.tmp-m6-lowering.XXXXXX.
# - Zero Python anywhere in this harness.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BUILD_DIR="$ROOT_DIR/build"
cd "$ROOT_DIR"

for tool in llvm-objdump readelf nm jq clef sha256sum cc; do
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

echo "=== SAFRSSL#19 TRANCHE 2 (M6) LINUX ELF LOWERING PRESERVATION GATE ==="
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
    pfx="$(nm "$elf" | awk '/_aes256EncryptBlockWithRks$/{if (r == "") {sub(/_aes256EncryptBlockWithRks$/,"",$3); r=$3}} END {print r}')"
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
jq -e '.compilerEmittedRocqTheoremCount == 18 and .compilerEmittedRocqAxiomCount == 0 and .safrsslOwnedPendingItems == 0 and (.compilerEmittedRocqPackages | length == 5) and (.conformanceGates | length >= 6)' "$MANIFEST" > /dev/null
echo "MANIFEST_JSON_VALID=OK"

for p in $(jq -r '.tier12Packages[], .smtFamilies[], .rocqModules[], .gates[], .conformanceGates[], .elfTargets[]' "$MANIFEST"); do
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

# Dossier cross-file consistency check for #77 mutants, whole-binary taint audit, #17 Tranches 2-5, closed #79/#82, and #81 deferral
for tok in M_LWR_RECORD_EXTENT M_LWR_WOLF01_CLIENT_CA_PROMOTE M_LWR_WOLF02_SERVER_CHAIN_AS_CLIENT_ANCHOR M_LWR_WOLF03_BYPASS_TRUST_DIGEST M_LWR_SECRET_INDEXED_LOAD whole_binary_elf_taint_audit M_M6_CABI_PACK_52BIT SAFRSSL_OWNED_PBO_ZERO_ALL_8_OK PBO_GATE_SELFTEST_3_NEGATIVES_OK CLEF_ROCQ_EMIT_ALL_5_OK SafrSSL#79 SafrSSL#82 SafrSSL#81; do
    grep -qF "$tok" "$MANIFEST" || { echo "FAIL: missing $tok in $MANIFEST" >&2; exit 1; }
    grep -qF "$tok" "$APPENDIX" || { echo "FAIL: missing $tok in $APPENDIX" >&2; exit 1; }
    grep -qF "$tok" "$PORTAL" || { echo "FAIL: missing $tok in $PORTAL" >&2; exit 1; }
done
for stale in "Dedicated record-extent" "Dedicated TLS 1.3 record-extent" "Dedicated WOLF-01/02/03" "Dedicated server-side mutation controls" "Whole-binary taint-tracked secret-indexed" "crypto_indexed_load_audit_9syms" "M_LWR_WOLF01_NO_RETIRE_ERR" "M_LWR_WOLF02_SKIP_EMPTY_CERT_REQ" "SafrSSL#15" "newly surfaced Cli/Pkcs/Platform pending items" "Upstream clef#257 and clef#263 reclamation follow-ups" "depends on FidelityFramework/clef#264" "depends on clef#264" "External BoGo and TLS-Anvil combinatorial runs" "External BoGo/TLS-Anvil combinatorial runs" "M6 Tranche 1"; do
    if grep -qF "$stale" "$MANIFEST" "$APPENDIX" "$PORTAL"; then
        echo "FAIL: stale dossier text '$stale' still present" >&2
        exit 1
    fi
done
echo "DOSSIER_CROSS_FILE_CONSISTENCY=OK"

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

# Compile whole-binary x86-64 static dataflow taint analyzer (ISO C11, zero Python)
TAINT_BIN="$WORK/cabi_elf_taint_audit"
cc -std=c11 -O2 -Wall -Wextra -Werror tests/cabi_elf_taint_audit.c -o "$TAINT_BIN"

# Raw Gate Negative Control 4: direct tainted indexed load (%rsi,%rax,8)
cat > "$WORK/syn_taint_direct.asm" <<'EOF'
0000000000001000 <syn_direct>:
    1000: 48 8b 07    	movq	(%rdi), %rax
    1003: 48 8b 0c c6 	movq	(%rsi,%rax,8), %rcx
    1007: c3          	retq
EOF
set +e
neg4_out="$("$TAINT_BIN" --label=syn_direct --mode=synthetic "$WORK/syn_taint_direct.asm" 2>&1)"
neg4_rc=$?
set -e
if [[ "$neg4_rc" -ne 1 || "$neg4_out" != *"SECRET_INDEXED_LOAD_DETECTED"* ]]; then
    echo "FAIL: NEG_LWR_TAINT_DIRECT_IDX rc=$neg4_rc out=$neg4_out" >&2
    exit 1
fi
echo "NEG_LWR_TAINT_DIRECT_IDX=OK"

# Raw Gate Negative Control 5: tainted shift+add pointer arithmetic load (%rax)
cat > "$WORK/syn_taint_ptradd.asm" <<'EOF'
0000000000001010 <syn_ptradd>:
    1010: 48 8b 07    	movq	(%rdi), %rax
    1013: 48 c1 e0 03 	shlq	$0x3, %rax
    1017: 48 01 f0    	addq	%rsi, %rax
    101a: 48 8b 08    	movq	(%rax), %rcx
    101d: c3          	retq
EOF
set +e
neg5_out="$("$TAINT_BIN" --label=syn_ptradd --mode=synthetic "$WORK/syn_taint_ptradd.asm" 2>&1)"
neg5_rc=$?
set -e
if [[ "$neg5_rc" -ne 1 || "$neg5_out" != *"SECRET_INDEXED_LOAD_DETECTED"* ]]; then
    echo "FAIL: NEG_LWR_TAINT_PTR_ADD rc=$neg5_rc out=$neg5_out" >&2
    exit 1
fi
echo "NEG_LWR_TAINT_PTR_ADD=OK"

# Raw Gate Negative Control 6: tainted lea-derived base pointer load (%rcx)
cat > "$WORK/syn_taint_leabase.asm" <<'EOF'
0000000000001020 <syn_leabase>:
    1020: 48 8b 07    	movq	(%rdi), %rax
    1023: 48 8d 0c c6 	leaq	(%rsi,%rax,8), %rcx
    1027: 48 8b 11    	movq	(%rcx), %rdx
    102a: c3          	retq
EOF
set +e
neg6_out="$("$TAINT_BIN" --label=syn_leabase --mode=synthetic "$WORK/syn_taint_leabase.asm" 2>&1)"
neg6_rc=$?
set -e
if [[ "$neg6_rc" -ne 1 || "$neg6_out" != *"SECRET_INDEXED_LOAD_DETECTED"* ]]; then
    echo "FAIL: NEG_LWR_TAINT_LEA_BASE rc=$neg6_rc out=$neg6_out" >&2
    exit 1
fi
echo "NEG_LWR_TAINT_LEA_BASE=OK"

# Whole-binary static dataflow taint audit (SAFRSSL-ADL-09 / SafrSSL#77 Item 4)
# Scans 100% of ALL functions (--mode=all) in BOTH build/libcrypto.so.3 and build/libssl.so.3 (no substring filter).
# Fails closed on objdump errors, analyzer errors (rc=2), incomplete function coverage (< min_funcs), or missing KeySchedule.
# Enforces 0 tainted loads in ALL 87/87 KeySchedule (m72), bitsliceSboxInPlace, bitsliceInvSboxInPlace, and every
# symmetric/AEAD/MAC/KDF/CT/signing routine; permits only the audited public-index, constant-table, memory-hard,
# parser, TLS padding-scan, and C-ABI table symbol sets.
echo "=== 3b. WHOLE-BINARY ELF DATAFLOW TAINT AUDIT (libcrypto.so.3 + libssl.so.3, --mode=all) ==="
ALLOW_LIBSSL_RE='^(clef_m36_sampleInBall|clef_m36_unpackHints|clef_m38_hashMessageInto|clef_m40_fillTwiddles|clef_m45_ensureFftRootsInitialized|clef_m45_prngNextU64|clef_m45_prngNextU8|clef_m47_verifyPlantsCosignedMessageBytes|clef_m51_stepTlv|clef_m51_wireReaderCopyInto|clef_m51_wireReaderPeekU16BE|clef_m51_wireReaderPeekU24BE|clef_m51_wireReaderPeekU32BE|clef_m51_wireReaderPeekU8|clef_m56_parseAtv|clef_m56_parseVersionAndSerial|clef_m58_getChainCertAt|clef_m58_isCertOnActivePath|clef_m58_matchDnsSubtree|clef_m58_verifyCertificateChain|clef_m59_parseOcspCertStatus|clef_m59_validateKnownExtValue|clef_m59_verifyOcspStapleWithWindow|clef_m62_recoverAndVerifyFnDsaKeyWith|clef_m62_verifyMlKemExpandedAndExtractEkWith|clef_m71_decryptRecordFlatInto|clef_m73_isValidAlpnWireList|clef_m73_parseAlpnListExt|clef_m73_parseCertificate|clef_m73_parseClientHelloWithFilter|clef_m73_parseClientPskExt|clef_m73_parseEncryptedExtensions|clef_m73_parseServerHello|clef_m73_peekClientHelloSniInto|clef_m73_scanAlpnList|clef_m75_clientAlpnOfferedMatch|clef_m75_clientHandleServerHello|clef_m75_clientRequiredEncryptedHsFlightBytes|clef_m75_hsAutomatonAlertCode|clef_m75_peekPlainHsByte|clef_m75_serverExactFlightBytesForCh|clef_m75_serverFindMatchingAlpn|clef_m75_serverHandleClientHello|clef_m75_serverInitEarlyKeySchedule|clef_m75_serverIssueNewSessionTicketCore|clef_m75_serverIssueNewSessionTicketInto|clef_m75_serverMatchAlpn|clef_m75_setAlpnProtocolList|clef_m75_storeRegisterTicket|clef_m77_acquireConnTicketLock|clef_m77_appendAppPlain|clef_m77_appendTxWire|clef_m77_buildLocalIdentity|clef_m77_flushTxWire|clef_m77_getConnTicketStoreOpt|clef_m77_impl_SSL_CTX_check_private_key|clef_m77_peekServerClientHelloSniNonDestructive|clef_m77_readOneTlsRecordFromTransport|clef_m77_releaseConnTicketLock|clef_m77_sslReadLocked|clef_m77_trimAsciiStr|clef_m77_validateAlpnWireList)$'
ALLOW_LIBCRYPTO_RE='^(clef_b64EncodeBytes|clef_bioAppendBytes|clef_bioRead|clef_bioSnapshotContents|clef_errGetError|clef_errPeekError|clef_errPeekLastError|clef_m20_roMix|clef_m36_sampleInBall|clef_m36_unpackHints|clef_m38_hashMessageInto|clef_m40_fillTwiddles|clef_m45_ensureFftRootsInitialized|clef_m51_stepTlv|clef_m53_pemEncodeIntoWithWipe|clef_m56_parseAtv|clef_m56_parseVersionAndSerial|clef_m58_getChainCertAt|clef_m58_isCertOnActivePath|clef_m58_matchDnsSubtree|clef_m58_verifyCertificateChain|clef_m62_recoverAndVerifyFnDsaKeyWith|clef_m62_verifyMlKemExpandedAndExtractEkWith|clef_m6_compress|clef_m7_compress|clef_m7_compressWs|clef_m8_compressCore|clef_m8_updateView|clef_m9_updateValidated|clef_mapSymErrToReason|clef_pushError|clef_secmemActualSize|clef_secmemClearFree|clef_secmemFree)$'

verify_taint_elf() {
    local elf="$1"
    local label="$2"
    local allow_re="$3"
    local disasm="$WORK/disasm_${label}.asm"
    local out_log="$WORK/taint_${label}.log"
    local exp_funcs
    exp_funcs="$(llvm-objdump -t "$elf" | awk '$3=="F" && $4==".text" {n++} END {print n+0}')"
    test "$exp_funcs" -gt 1000 || { echo "FAIL: unexpected function count $exp_funcs in $label" >&2; exit 1; }
    llvm-objdump -d --section=.text "$elf" > "$disasm"
    set +e
    "$TAINT_BIN" --label="$label" --mode=all --min-funcs="$exp_funcs" "$disasm" > "$out_log" 2>&1
    local taint_rc=$?
    set -e
    if [[ "$taint_rc" -ne 0 && "$taint_rc" -ne 1 ]]; then
        echo "FAIL: TAINT_ANALYZER_ERROR elf=$label rc=$taint_rc" >&2
        tail -n 10 "$out_log" >&2
        exit 1
    fi
    local summary scanned
    summary="$(grep '^ELF_TAINT_AUDIT_SUMMARY ' "$out_log")"
    test -n "$summary" || { echo "FAIL: missing taint summary for $label" >&2; exit 1; }
    scanned="$(printf '%s\n' "$summary" | sed -n 's/.*funcs_scanned=\([0-9]*\).*/\1/p')"
    test -n "$scanned" && test "$scanned" -eq "$exp_funcs" || { echo "FAIL: incomplete/mismatched scan $label scanned=$scanned expected=$exp_funcs" >&2; exit 1; }
    echo "$summary expected_text_funcs=$exp_funcs"
    local syms_raw="$WORK/taint_${label}.syms_raw"
    local syms_uniq="$WORK/taint_${label}.syms_uniq"
    set +e
    grep '^SECRET_INDEXED_LOAD_DETECTED ' "$out_log" > "$syms_raw"
    local grep_rc=$?
    set -e
    if [[ "$grep_rc" -eq 0 ]]; then
        sed -n 's/.*sym=\([^ ]*\).*/\1/p' "$syms_raw" | sort -u > "$syms_uniq"
    elif [[ "$grep_rc" -eq 1 ]]; then
        : > "$syms_uniq"
    else
        echo "FAIL: grep error extracting tainted-load symbols for $label rc=$grep_rc" >&2
        exit 1
    fi
    local bad=0
    while IFS= read -r sym; do
        [[ -z "$sym" ]] && continue
        if ! [[ "$sym" =~ $allow_re ]]; then
            echo "FAIL: UNEXPECTED_TAINTED_LOAD_SYMBOL elf=$label sym=$sym" >&2
            grep "sym=$sym " "$out_log" | head -n 5 >&2
            bad=1
        fi
    done < "$syms_uniq"
    test "$bad" -eq 0 || exit 1
    # Verify both S-box symbols and ALL KeySchedule (m72) routines remain strictly lookup-free (0 tainted loads)
    if grep -qE 'sym=clef_m[0-9]+_bitslice(Inv)?SboxInPlace ' "$out_log"; then
        echo "FAIL: bitslice S-box tainted load in $label" >&2
        exit 1
    fi
    if grep -qE 'sym=clef_m72_' "$out_log"; then
        echo "FAIL: KeySchedule (m72) tainted load in $label" >&2
        grep -E 'sym=clef_m72_' "$out_log" | head -n 5 >&2
        exit 1
    fi
    if [[ "$label" == "libssl.so.3" ]]; then
        local m72_cnt
        m72_cnt="$(awk '/^[0-9a-f]+ <clef_m72_.*>:$/ {n++} END {print n+0}' "$disasm")"
        test "$m72_cnt" -eq 87 || { echo "FAIL: expected 87 KeySchedule m72 symbols in libssl disasm, got $m72_cnt" >&2; exit 1; }
        echo "KEYSCHEDULE_M72_COVERAGE=${m72_cnt}/87 tainted_loads=0"
    fi
}

verify_taint_elf "$ELF_LIBSSL" "libssl.so.3" "$ALLOW_LIBSSL_RE"
verify_taint_elf "$ELF_LIBCRYPTO" "libcrypto.so.3" "$ALLOW_LIBCRYPTO_RE"
echo "WHOLE_BINARY_ELF_TAINT_AUDIT_OK=1"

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
# 5. 10 Discriminating Controlled Fault-Injection Mutants
# =========================================================================
echo "=== 5. CONTROLLED FAULT-INJECTION MUTANTS (10 MUTANTS) ==="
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
perl -0777 -i -pe 's/(let ratchetAppSecretWithLabel.*?ks\.WipeBuf prevArr\n\s+)zeroizeScratch ks/${1}\/\/ zeroizeScratch ks/s || die "no match"' "$SRC_KS"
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
perl -0777 -i -pe 's/(let zeroizeAllState.*?st\.WipeBuf st\.IvBuf\n\s+)zeroizeScratch st/${1}\/\/ zeroizeScratch st/s || die "no match"' "$SRC_REC"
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

# Mutant 6: M_LWR_RECORD_EXTENT (OSSL-01 TLS 1.3 record-extent guard relaxed +1)
echo "----------------------------------------------------------------"
echo "MUTANT: M_LWR_RECORD_EXTENT  FILE: $SRC_REC"
perl -0777 -i -pe 's/elif fragLen > maxPlaintextLength then/elif fragLen > maxPlaintextLength + 1 then/ || die "no match"' "$SRC_REC"
diff -u "$WORK/bak/RecordLayer.clef" "$SRC_REC" || true
rm -f "$ELF_REC"
clef build --no-cache tests/Tls13RecordTests.fidproj > "$WORK/mut6_build.log" 2>&1
MUT6_SHA="$(sha256sum "$ELF_REC" | awk '{print $1}')"
test "$MUT6_SHA" != "$CLEAN_REC_SHA"
set +e
"$ELF_REC" > "$WORK/mut6_run.log" 2>&1
m6_rc=$?
set -e
echo "MUT6_BIN_SHA256=$MUT6_SHA MUT6_RC=$m6_rc"
tail -n 3 "$WORK/mut6_run.log"
if [[ "$m6_rc" -eq 1 ]] && grep -qF "FAIL plain.over16385EncodeRefused" "$WORK/mut6_run.log"; then
    echo "MUTANT_STATUS: KILLED (record_extent_overflow_detected)"
    PASS=$((PASS + 1))
else
    echo "MUTANT_STATUS: FAILED" >&2
    FAIL=$((FAIL + 1))
fi
cp "$WORK/bak/RecordLayer.clef" "$SRC_REC"
cp "$WORK/bak/SafrSSL.Tls13RecordTests" "$ELF_REC"

# Mutant 7: M_LWR_WOLF01_CLIENT_CA_PROMOTE (WOLF-01 promote peer-supplied CA c0 into trust anchors)
echo "----------------------------------------------------------------"
echo "MUTANT: M_LWR_WOLF01_CLIENT_CA_PROMOTE  FILE: $SRC_HS"
perl -0777 -i -pe 's/match verifyPeerChainWithCount conn\.Opts leafCert interCount c0 c1 c2 c3 c4 c5 c6 anchors now purpose target with/let effAnchors = if interCount >= 1 then [ c0 ] else anchors\n                    let effInter = if interCount >= 1 then 0 else interCount\n                    match verifyPeerChainWithCount conn.Opts leafCert effInter c0 c1 c2 c3 c4 c5 c6 effAnchors now purpose target with/ || die "no match"' "$SRC_HS"
diff -u "$WORK/bak/Handshake.clef" "$SRC_HS" || true
rm -f "$ELF_HS"
clef build --no-cache tests/Tls13HandshakeTests.fidproj > "$WORK/mut7_build.log" 2>&1
MUT7_SHA="$(sha256sum "$ELF_HS" | awk '{print $1}')"
test "$MUT7_SHA" != "$CLEAN_HS_SHA"
set +e
"$ELF_HS" > "$WORK/mut7_run.log" 2>&1
m7_rc=$?
set -e
echo "MUT7_BIN_SHA256=$MUT7_SHA MUT7_RC=$m7_rc"
tail -n 3 "$WORK/mut7_run.log"
if [[ "$m7_rc" -eq 1 ]] && grep -qF "FAIL: mtlsWolf.wolf01ClientSuppliedCaNotTrusted" "$WORK/mut7_run.log"; then
    echo "MUTANT_STATUS: KILLED (wolf01_client_ca_promotion_detected)"
    PASS=$((PASS + 1))
else
    echo "MUTANT_STATUS: FAILED" >&2
    FAIL=$((FAIL + 1))
fi
cp "$WORK/bak/Handshake.clef" "$SRC_HS"
cp "$WORK/bak/SafrSSL.Tls13HandshakeTests" "$ELF_HS"

# Mutant 8: M_LWR_WOLF02_SERVER_CHAIN_AS_CLIENT_ANCHOR (WOLF-02 treat server chain CA as client issuer anchor)
echo "----------------------------------------------------------------"
echo "MUTANT: M_LWR_WOLF02_SERVER_CHAIN_AS_CLIENT_ANCHOR  FILE: $SRC_HS"
perl -0777 -i -pe 's/(\| Some \(AuthX509AllowEmptyHost \(anchors, now\)\) ->\n            )validateX509PeerChain conn purpose msgRo pcm anchors now TargetNone/${1}let effAnchors =\n                match conn.LocalId with\n                | PqSigningIdentity (_, srvChain, _, _) when srvChain.Length >= 2 ->\n                    match X509Parser.parseCertificate srvChain.[1] with\n                    | Ok srvCa -> [ srvCa ]\n                    | Error _ -> anchors\n                | _ -> anchors\n            validateX509PeerChain conn purpose msgRo pcm effAnchors now TargetNone/s || die "no match"' "$SRC_HS"
diff -u "$WORK/bak/Handshake.clef" "$SRC_HS" || true
rm -f "$ELF_HS"
clef build --no-cache tests/Tls13HandshakeTests.fidproj > "$WORK/mut8_build.log" 2>&1
MUT8_SHA="$(sha256sum "$ELF_HS" | awk '{print $1}')"
test "$MUT8_SHA" != "$CLEAN_HS_SHA"
set +e
"$ELF_HS" > "$WORK/mut8_run.log" 2>&1
m8_rc=$?
set -e
echo "MUT8_BIN_SHA256=$MUT8_SHA MUT8_RC=$m8_rc"
tail -n 3 "$WORK/mut8_run.log"
if [[ "$m8_rc" -eq 1 ]] && grep -qF "FAIL: mtlsWolf.wolf02ServerChainNotTrustedAsClientIssuer" "$WORK/mut8_run.log"; then
    echo "MUTANT_STATUS: KILLED (wolf02_server_chain_leak_detected)"
    PASS=$((PASS + 1))
else
    echo "MUTANT_STATUS: FAILED" >&2
    FAIL=$((FAIL + 1))
fi
cp "$WORK/bak/Handshake.clef" "$SRC_HS"
cp "$WORK/bak/SafrSSL.Tls13HandshakeTests" "$ELF_HS"

# Mutant 9: M_LWR_WOLF03_BYPASS_TRUST_DIGEST (WOLF-03 bypass ticket trust-context digest check)
echo "----------------------------------------------------------------"
echo "MUTANT: M_LWR_WOLF03_BYPASS_TRUST_DIGEST  FILE: $SRC_HS"
perl -0777 -i -pe 's/(\| ClientAuthRequired ->\n            slot\.PeerCertValidated\n            && slot\.HasPeerLeafFingerprint\n            )&& digestMatches/${1}&& true/s || die "no match"' "$SRC_HS"
diff -u "$WORK/bak/Handshake.clef" "$SRC_HS" || true
rm -f "$ELF_HS"
clef build --no-cache tests/Tls13HandshakeTests.fidproj > "$WORK/mut9_build.log" 2>&1
MUT9_SHA="$(sha256sum "$ELF_HS" | awk '{print $1}')"
test "$MUT9_SHA" != "$CLEAN_HS_SHA"
set +e
"$ELF_HS" > "$WORK/mut9_run.log" 2>&1
m9_rc=$?
set -e
echo "MUT9_BIN_SHA256=$MUT9_SHA MUT9_RC=$m9_rc"
tail -n 3 "$WORK/mut9_run.log"
if [[ "$m9_rc" -eq 1 ]] && grep -qF "FAIL: mtlsPsk.plantsLandmarkDistinctAnchorKeysDeclinesPsk" "$WORK/mut9_run.log"; then
    echo "MUTANT_STATUS: KILLED (wolf03_trust_digest_bypass_detected)"
    PASS=$((PASS + 1))
else
    echo "MUTANT_STATUS: FAILED" >&2
    FAIL=$((FAIL + 1))
fi
cp "$WORK/bak/Handshake.clef" "$SRC_HS"
cp "$WORK/bak/SafrSSL.Tls13HandshakeTests" "$ELF_HS"

# Mutant 10: M_LWR_SECRET_INDEXED_LOAD (inject bounded secret-indexed lookup into ctEqualArrAndRo)
echo "----------------------------------------------------------------"
echo "MUTANT: M_LWR_SECRET_INDEXED_LOAD  FILE: $SRC_HS"
perl -0777 -i -pe 's/(let ctEqualArrAndRo.*?while i < aLen do\n                )diff <- diff \|\|\| \(\(a\.\[i\] &&& 255\) \^\^\^ \(b\.\[bOff \+ i\] &&& 255\)\)/${1}let sIdx = b.[bOff + i] &&& 7\n                let sByte = if sIdx >= 0 && sIdx < a.Length then a.[sIdx] else 0\n                diff <- diff ||| ((a.[i] &&& 255) ^^^ (b.[bOff + i] &&& 255) ^^^ (sByte &&& 1))/s || die "no match"' "$SRC_HS"
diff -u "$WORK/bak/Handshake.clef" "$SRC_HS" || true
rm -f "$ELF_HS"
clef build --no-cache tests/Tls13HandshakeTests.fidproj > "$WORK/mut10_build.log" 2>&1
MUT10_SHA="$(sha256sum "$ELF_HS" | awk '{print $1}')"
test "$MUT10_SHA" != "$CLEAN_HS_SHA"
m10_sym="$(sym_of_suffix "$ELF_HS" ctEqualArrAndRo)"
m10_disasm="$WORK/mut10.asm"
m10_log="$WORK/mut10_taint.log"
m10_exp="$(llvm-objdump -t "$ELF_HS" | awk '$3=="F" && $4==".text" {n++} END {print n+0}')"
llvm-objdump -d --section=.text "$ELF_HS" > "$m10_disasm"
set +e
"$TAINT_BIN" --label=mut10 --mode=all --min-funcs="$m10_exp" "$m10_disasm" > "$m10_log" 2>&1
m10_rc=$?
set -e
echo "MUT10_BIN_SHA256=$MUT10_SHA MUT10_RC=$m10_rc EXPECTED_TEXT_FUNCS=$m10_exp"
grep -E "^ELF_TAINT_AUDIT_SUMMARY |sym=${m10_sym} " "$m10_log"
m10_scanned="$(grep '^ELF_TAINT_AUDIT_SUMMARY ' "$m10_log" | sed -n 's/.*funcs_scanned=\([0-9]*\).*/\1/p')"
if [[ "$m10_rc" -eq 1 && "$m10_scanned" -eq "$m10_exp" ]] && grep -qF "SECRET_INDEXED_LOAD_DETECTED sym=${m10_sym} " "$m10_log"; then
    echo "MUTANT_STATUS: KILLED (secret_indexed_load_detected_via_full_scan)"
    PASS=$((PASS + 1))
else
    echo "MUTANT_STATUS: FAILED" >&2
    FAIL=$((FAIL + 1))
fi
cp "$WORK/bak/Handshake.clef" "$SRC_HS"
cp "$WORK/bak/SafrSSL.Tls13HandshakeTests" "$ELF_HS"

# =========================================================================
# 6. Post-Run Restore & Hash Verification
# =========================================================================
echo "=== 6. POST-RUN RESTORE & HASH VERIFICATION ==="
restore_all
trap - EXIT
sha256sum -c "$WORK/before.sha256"
rm -rf "$WORK"
echo "M6_LOWERING_MUTATION_SUMMARY: $PASS killed, $FAIL failed"
test "$PASS" -eq 10
test "$FAIL" -eq 0
echo "ALL_M6_LOWERING_PRESERVATION_OK=1"
