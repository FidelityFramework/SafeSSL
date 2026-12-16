#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
THREAD_BIN="$REPO_ROOT/tests/build/SafeSSL.CAbiThreadTests"
PASS=0
FAIL=0

pass() { PASS=$((PASS + 1)); echo "  [PASS] $1"; }
fail() { FAIL=$((FAIL + 1)); echo "  [FAIL] $1" >&2; exit 1; }

echo "=== SafeSSL#22 Hardware Atomics, 90-test_threads, & Compile-Fail Sealing Gate ==="
echo "THREAD_BIN=$THREAD_BIN"
echo "THREAD_BIN_SHA256=$(sha256sum "$THREAD_BIN" | awk '{print $1}')"

# 1. Verify zero cExtern/jsExtern in production src/CAbi/CAbi.clef
if grep -qE "FidelityExtern|cExtern|jsExtern" "$REPO_ROOT/src/CAbi/CAbi.clef"; then
    fail "1a. src/CAbi/CAbi.clef must stay pure gradeZero with zero extern declarations"
fi
pass "1a. src/CAbi/CAbi.clef contains zero cExtern/jsExtern declarations"

WORKDIR="$(mktemp -d)"
trap 'rm -rf "$WORKDIR"' EXIT

# 2. Verify real x86-64 hardware atomic instructions in ELF disassembly
DISASM_FILE="$WORKDIR/disasm.txt"
objdump -d "$THREAD_BIN" > "$DISASM_FILE"

for fn in createTableBoundedGen allocHandle retireHandle freeHandle; do
    if ! awk -v pat="$fn" '/<.*>:$/{p=($0 ~ pat)} p && /__clef_atomic_cmpxchg_/{f=1} END{exit !f}' "$DISASM_FILE"; then
        fail "2a. CAbi.$fn missing __clef_atomic_cmpxchg_ hardware atomic call in ELF disassembly"
    fi
done
pass "2a. ELF disassembly confirms CAbi.{createTableBoundedGen,allocHandle,retireHandle,freeHandle} invoke __clef_atomic_cmpxchg_*"

if ! awk '/<__clef_atomic_cmpxchg_acqrel_at_i64>:$/{p=1;next} /^[0-9a-f]+ <.*>:$/{p=0} p && /lock cmpxchg/{f=1} END{exit !f}' "$DISASM_FILE"; then
    fail "2b. __clef_atomic_cmpxchg_acqrel_at_i64 missing hardware 'lock cmpxchg' instruction"
fi
if ! awk '/<__clef_atomic_cmpxchg_seqcst_at_i64>:$/{p=1;next} /^[0-9a-f]+ <.*>:$/{p=0} p && /lock cmpxchg/{f=1} END{exit !f}' "$DISASM_FILE"; then
    fail "2b. __clef_atomic_cmpxchg_seqcst_at_i64 missing hardware 'lock cmpxchg' instruction"
fi
pass "2b. ELF disassembly confirms hardware 'lock cmpxchg' in both acqrel and seqcst CAS helpers"

if ! awk '/<__clef_atomic_fetch_add_seqcst_at_i64>:$/{p=1;next} /^[0-9a-f]+ <.*>:$/{p=0} p && /lock xadd/{f=1} END{exit !f}' "$DISASM_FILE"; then
    fail "2c. __clef_atomic_fetch_add_seqcst_at_i64 missing hardware 'lock xadd' instruction"
fi
pass "2c. ELF disassembly confirms hardware 'lock xadd' in seqcst fetchAddAt helper"

if ! awk '/<.*validateHandle.*>:$/{p=1;next} /^[0-9a-f]+ <.*>:$/{p=0} p && /__clef_atomic_load_acquire_at_i64/{f=1} END{exit !f}' "$DISASM_FILE"; then
    fail "2d. CAbi.validateHandle missing __clef_atomic_load_acquire_at_i64 call"
fi
pass "2d. ELF disassembly confirms CAbi.validateHandle uses __clef_atomic_load_acquire_at_i64"

# 3. Run 90-test_threads multi-threaded stress suite (3 consecutive runs with 15s timeout!)
for run_idx in 1 2 3; do
    OUT="$(timeout 15 "$THREAD_BIN")"
    echo "$OUT"
    if ! printf '%s\n' "$OUT" | grep -q "17 passed, 0 failed, expected=17"; then
        fail "3. 90-test_threads run #$run_idx failed"
    fi
    pass "3. 90-test_threads 8-thread contention stress run #$run_idx passed (17/17)"
done

# 4. Compile-fail sealing & AccessLattice negative controls + positive control

run_sealing_fixture() {
    local name="$1" code="$2" expect_rc="$3" expect_diag="$4"
    local dir="$WORKDIR/$name"
    mkdir -p "$dir"
    cat > "$dir/$name.fidproj" <<EOF
[package]
name = "$name"
version = "0.1.0"

[compilation]
target = "executable"

[platform]
word_size = 64

[dependencies]
SafeSSL.CAbi = { path = "$REPO_ROOT/src/CAbi/SafeSSL.CAbi.fidproj" }
SafeSSL.Asn1 = { path = "$REPO_ROOT/src/Asn1/SafeSSL.Asn1.fidproj" }

[build]
output_kind = "executable"
sources = ["Main.clef"]
EOF
    printf '%s\n' "$code" > "$dir/Main.clef"
    set +e
    clef compile "$dir/$name.fidproj" --check-only --no-cache > "$dir/out.txt" 2>&1
    local rc=$?
    set -e
    if [ "$rc" -ne "$expect_rc" ]; then
        cat "$dir/out.txt" >&2
        fail "4. fixture $name expected rc=$expect_rc got rc=$rc"
    fi
    if [ -n "$expect_diag" ]; then
        if ! grep -qF "$expect_diag" "$dir/out.txt"; then
            cat "$dir/out.txt" >&2
            fail "4. fixture $name missing expected diagnostic '$expect_diag'"
        fi
    fi
    pass "4. compile control $name (rc=$rc${expect_diag:+, diag=$expect_diag})"
}

# Positive control: external caller using public sealed APIs + writable Atomic.SeqCst.compareExchangeAt
run_sealing_fixture "PosSealedApi" '
module PosSealedApi
open SafeSSL.CAbi.CAbi
open SafeSSL.Asn1.Asn1

[<EntryPoint>]
let main (_args: string array) : int =
    let cell : int array = Array.zeroCreate 1
    let prev = Atomic.SeqCst.compareExchangeAt cell 0 0 1
    match CAbi.createTable 2 with
    | Ok tbl ->
        let _ = CAbi.tableIdentity tbl
        let buf : int array = Array.zeroCreate 2
        match Asn1.initDecoderForSlice (View.asReadOnly (View.ofArray buf)) with
        | Ok dec ->
            match Asn1.remaining dec with
            | Ok n -> if prev = 0 && n = 2 then 0 else 1
            | Error _ -> 1
        | Error _ -> 1
    | Error _ -> 1
' 0 ""

# Negative S1: direct field access t.TableId on sealed HandleTable -> CCS8461
run_sealing_fixture "NegHandleTableId" '
module NegHandleTableId
open SafeSSL.CAbi.CAbi

[<EntryPoint>]
let main (_args: string array) : int =
    match CAbi.createTable 2 with
    | Ok tbl -> tbl.TableId
    | Error _ -> 0
' 1 "CCS8461"

# Negative S2: direct field access t.SlotWords on sealed HandleTable -> CCS8461
run_sealing_fixture "NegHandleSlotWords" '
module NegHandleSlotWords
open SafeSSL.CAbi.CAbi

[<EntryPoint>]
let main (_args: string array) : int =
    match CAbi.createTable 2 with
    | Ok tbl -> tbl.SlotWords.Length
    | Error _ -> 0
' 1 "CCS8461"

# Negative S3: fabricating zeroed HandleTable array outside defining module -> CCS8461
run_sealing_fixture "NegHandleZeroCreate" '
module NegHandleZeroCreate
open SafeSSL.CAbi.CAbi

[<EntryPoint>]
let main (_args: string array) : int =
    let a : HandleTable array = Array.zeroCreate 1
    a.Length
' 1 "CCS8461"

# Negative S4: direct field access dec.Slot on sealed Asn1.FlatDecoder -> CCS8461
run_sealing_fixture "NegFlatDecoderSlot" '
module NegFlatDecoderSlot
open SafeSSL.Asn1.Asn1

[<EntryPoint>]
let main (_args: string array) : int =
    let buf : int array = Array.zeroCreate 4
    match Asn1.initDecoderForSlice (View.asReadOnly (View.ofArray buf)) with
    | Ok dec -> dec.Slot.[0]
    | Error _ -> 0
' 1 "CCS8461"

# Negative S5: direct field access dec.Lifecycle on sealed Asn1.FlatDecoder -> CCS8461
run_sealing_fixture "NegFlatDecoderLifecycle" '
module NegFlatDecoderLifecycle
open SafeSSL.Asn1.Asn1

[<EntryPoint>]
let main (_args: string array) : int =
    let buf : int array = Array.zeroCreate 4
    match Asn1.initDecoderForSlice (View.asReadOnly (View.ofArray buf)) with
    | Ok dec -> dec.Lifecycle.[0]
    | Error _ -> 0
' 1 "CCS8461"

# Negative S6: fabricating zeroed FlatDecoder array outside defining module -> CCS8461
run_sealing_fixture "NegFlatDecoderZeroCreate" '
module NegFlatDecoderZeroCreate
open SafeSSL.Asn1.Asn1

[<EntryPoint>]
let main (_args: string array) : int =
    let a : FlatDecoder array = Array.zeroCreate 1
    a.Length
' 1 "CCS8461"

# Negative S7a-c: CCS8020 on ReadOnlyView<int> for all 3 new indexed atomic RMW ops
run_sealing_fixture "NegAtomicRoViewCas" '
module NegAtomicRoViewCas

[<EntryPoint>]
let main (_args: string array) : int =
    let arr : int array = Array.zeroCreate 2
    let ro = View.asReadOnly (View.ofArray arr)
    Atomic.SeqCst.compareExchangeAt ro 0 0 1
' 1 "CCS8020"

run_sealing_fixture "NegAtomicRoViewFetchAdd" '
module NegAtomicRoViewFetchAdd

[<EntryPoint>]
let main (_args: string array) : int =
    let arr : int array = Array.zeroCreate 2
    let ro = View.asReadOnly (View.ofArray arr)
    Atomic.SeqCst.fetchAddAt ro 0 1
' 1 "CCS8020"

run_sealing_fixture "NegAtomicRoViewExchange" '
module NegAtomicRoViewExchange

[<EntryPoint>]
let main (_args: string array) : int =
    let arr : int array = Array.zeroCreate 2
    let ro = View.asReadOnly (View.ofArray arr)
    Atomic.SeqCst.exchangeAt ro 0 1
' 1 "CCS8020"

# Negative S8a-c: CCS8021 on WriteOnlyView<int> for all 3 new indexed atomic RMW ops
run_sealing_fixture "NegAtomicWoViewCas" '
module NegAtomicWoViewCas

let f (wo: WriteOnlyView<int>) : int =
    Atomic.SeqCst.compareExchangeAt wo 0 0 1

[<EntryPoint>]
let main (_args: string array) : int = 0
' 1 "CCS8021"

run_sealing_fixture "NegAtomicWoViewFetchAdd" '
module NegAtomicWoViewFetchAdd

let f (wo: WriteOnlyView<int>) : int =
    Atomic.SeqCst.fetchAddAt wo 0 1

[<EntryPoint>]
let main (_args: string array) : int = 0
' 1 "CCS8021"

run_sealing_fixture "NegAtomicWoViewExchange" '
module NegAtomicWoViewExchange

let f (wo: WriteOnlyView<int>) : int =
    Atomic.SeqCst.exchangeAt wo 0 1

[<EntryPoint>]
let main (_args: string array) : int = 0
' 1 "CCS8021"

# Negative S9a-c: CCS8480 contract impurity for all 3 new indexed atomic RMW ops
run_sealing_fixture "NegAtomicImpureCas" '
module NegAtomicImpureCas

let f (arr: int array) : int =
    require (arr.Length >= 1 && Atomic.SeqCst.compareExchangeAt arr 0 0 1 = 0)
    0

[<EntryPoint>]
let main (_args: string array) : int = 0
' 1 "CCS8480"

run_sealing_fixture "NegAtomicImpureFetchAdd" '
module NegAtomicImpureFetchAdd

let f (arr: int array) : int =
    require (arr.Length >= 1 && Atomic.SeqCst.fetchAddAt arr 0 1 = 0)
    0

[<EntryPoint>]
let main (_args: string array) : int = 0
' 1 "CCS8480"

run_sealing_fixture "NegAtomicImpureExchange" '
module NegAtomicImpureExchange

let f (arr: int array) : int =
    require (arr.Length >= 1 && Atomic.SeqCst.exchangeAt arr 0 1 = 0)
    0

[<EntryPoint>]
let main (_args: string array) : int = 0
' 1 "CCS8480"

# Negative S10a: Static negative-index ArrBounds hard compile error (CCS8350)
run_sealing_fixture "NegAtomicNegIndexBounds" '
module NegAtomicNegIndexBounds

[<EntryPoint>]
let main (_args: string array) : int =
    let arr : int array = Array.zeroCreate 2
    Atomic.SeqCst.compareExchangeAt arr (-1) 0 1
' 1 "CCS8350"

# Positive + Negative S10b: Contract write-havoc non-vacuity (proves CAS havocs pre-CAS array fact)
run_sealing_fixture "PosPreCasArrayFact" '
module PosPreCasArrayFact

let f (arr: int array) : int =
    require (arr.Length >= 2)
    ensure (arr.[0] = 0)
    arr.[0] <- 0
    0

[<EntryPoint>]
let main (_args: string array) : int = 0
' 0 ""

run_sealing_fixture "NegAtomicWriteHavoc" '
module NegAtomicWriteHavoc

let f (arr: int array) : int =
    require (arr.Length >= 2)
    ensure (arr.[0] = 0)
    arr.[0] <- 0
    let _ = Atomic.SeqCst.compareExchangeAt arr 0 0 1
    0

[<EntryPoint>]
let main (_args: string array) : int = 0
' 1 "CCS8483"

# 5. Live OpenSSL 4.1.1 TCP wire-rejection oracle for newly classified retired TLS 1.3 groups
OPENSSL_BIN="$(command -v openssl)"
SAFESSL_BIN="$REPO_ROOT/src/Cli/build/SafeSSL.Cli"
echo "OPENSSL_BIN=$OPENSSL_BIN"
echo "OPENSSL_BIN_SHA256=$(sha256sum "$OPENSSL_BIN" | awk '{print $1}')"
echo "OPENSSL_VERSION=$("$OPENSSL_BIN" version)"
echo "SAFESSL_CLI_BIN_SHA256=$(sha256sum "$SAFESSL_BIN" | awk '{print $1}')"

"$SAFESSL_BIN" genpkey -algorithm ML-DSA-65 -out "$WORKDIR/ca65.key"
"$SAFESSL_BIN" genpkey -algorithm ML-DSA-65 -out "$WORKDIR/leaf65.key"
"$OPENSSL_BIN" req -x509 -new -key "$WORKDIR/ca65.key" -subj "/CN=SafeSSL22CA" -not_before 20260101000000Z -not_after 20301231235959Z -out "$WORKDIR/ca65.pem" 2>/dev/null
"$OPENSSL_BIN" req -new -key "$WORKDIR/leaf65.key" -subj "/CN=safessl.local" -out "$WORKDIR/leaf65.csr" 2>/dev/null
"$OPENSSL_BIN" x509 -req -in "$WORKDIR/leaf65.csr" -CA "$WORKDIR/ca65.pem" -CAkey "$WORKDIR/ca65.key" -CAcreateserial -not_before 20260101000000Z -not_after 20301231235959Z -out "$WORKDIR/leaf65.pem" 2>/dev/null

for grp in P-521 X448 ffdhe2048 SecP384r1MLKEM1024; do
    "$SAFESSL_BIN" s_server -accept 127.0.0.1:0 -cert "$WORKDIR/leaf65.pem" -key "$WORKDIR/leaf65.key" -naccept 1 > "$WORKDIR/srv_$grp.log" 2>&1 &
    SRVPID=$!
    PORT=""
    for _ in $(seq 1 40); do
        if grep -q '^ACCEPT 127.0.0.1:' "$WORKDIR/srv_$grp.log" 2>/dev/null; then
            PORT="$(grep '^ACCEPT 127.0.0.1:' "$WORKDIR/srv_$grp.log" | head -n 1 | awk -F: '{print $2}')"
            break
        fi
        sleep 0.05
    done
    [ -n "$PORT" ] || { kill "$SRVPID" 2>/dev/null || true; fail "5. s_server did not emit ACCEPT port for $grp"; }
    set +e
    printf '' | "$OPENSSL_BIN" s_client -connect "127.0.0.1:$PORT" -groups "$grp" -CAfile "$WORKDIR/ca65.pem" > "$WORKDIR/cli_$grp.out" 2> "$WORKDIR/cli_$grp.err"; orc=$?
    wait "$SRVPID"; src=$?
    set -e
    if [ "$orc" -eq 0 ] || [ "$src" -eq 0 ] || ! grep -qF "HS_CLASSICAL_GROUP_REJECTED, alert=71)" "$WORKDIR/srv_$grp.log" || ! grep -qF "SSL alert number 71" "$WORKDIR/cli_$grp.err"; then
        cat "$WORKDIR/srv_$grp.log" "$WORKDIR/cli_$grp.err" >&2
        fail "5. live OpenSSL 4.1.1 s_client -groups $grp not rejected with HS_CLASSICAL_GROUP_REJECTED alert=71 (orc=$orc src=$src)"
    fi
    pass "5. live OpenSSL 4.1.1 TCP s_client -groups $grp rejected on wire with HS_CLASSICAL_GROUP_REJECTED alert=71 (OpenSSL received SSL alert number 71)"
done

EXPECTED_PASS=31
echo "=== SafeSSL#22 Gate Summary: $PASS passed, $FAIL failed (expected=$EXPECTED_PASS) ==="
[ "$FAIL" -eq 0 ] && [ "$PASS" -eq "$EXPECTED_PASS" ]
