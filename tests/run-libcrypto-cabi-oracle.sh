#!/usr/bin/env bash
# SafrSSL#11 end-to-end verification gate:
#   1. Regenerates Farscape export thin-shim from curated OpenSSL 3.5+ headers and checks zero drift
#   2. Builds libcrypto.so.3 (PIC ELF + OPENSSL_3.0.0 version script) & libcrypto.a (deterministic archive)
#   3. 01-test_symbol_presence: exact 192 versioned exports, 0 leaks, SONAME, NEEDED=libc.so.6, BIND_NOW, 0 TCP imports, .ver/.def/.exports parity
#   4. Compiles real ISO C11 consumer (-Wall -Wextra -Werror) dynamically (-lcrypto) AND statically (libcrypto.a)
#   5. Runs live OpenSSL 4.1.1 oracle fixtures (ML-DSA-65 cert chain, P-256 cert refusal, CBC migration, HMAC, ML-DSA-65 cross-verify)
#   6. Executes both dynamic and static C consumers covering 02-test_errstr, 30-test_evp*, 90-test_bio_*, 90-test_secmem, 90-test_threads, active snapshotting, opaque-handle safety
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
FARSCAPE_BIN="${FARSCAPE_BIN:-/home/hhh/repos/Farscape/clef/build/Farscape}"
OSSL_BIN="${OSSL_BIN:-$(command -v openssl)}"
LOG_DIR="${SAFRSSL_ORACLE_LOG_DIR:-}"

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

WORK="$(mktemp -d /tmp/safrssl-11-oracle.XXXXXX)"
trap 'rm -rf "$WORK"' EXIT

cd "$ROOT_DIR"

echo "=== 1. Farscape export thin-shim reproducibility & zero-drift check ==="
"$FARSCAPE_BIN" export exports/libcrypto.farscape.toml \
    --out "$WORK/LibCryptoExports.clef" \
    --bare-out "$WORK/libcrypto.fbare" \
    --ver-out "$WORK/libcrypto.ver" \
    --def-out "$WORK/libcrypto.def" \
    --macho-out "$WORK/libcrypto.exports" \
    --impl-module SafrSSL.CAbi.LibCryptoCore \
    --marshal-module SafrSSL.CAbi.BoundaryMem \
    --symver OPENSSL_3.0.0 \
    --dll-name libcrypto-3-x64.dll >/dev/null
check "$(cmp -s "$WORK/LibCryptoExports.clef" src/CAbi/LibCryptoExports.clef && echo 1 || echo 0)" "Farscape generated LibCryptoExports.clef reproducible byte-for-byte"
check "$(cmp -s "$WORK/libcrypto.fbare" exports/libcrypto.fbare && echo 1 || echo 0)" "Farscape generated libcrypto.fbare reproducible byte-for-byte"
check "$(cmp -s "$WORK/libcrypto.ver" exports/libcrypto.ver && echo 1 || echo 0)" "Farscape generated libcrypto.ver reproducible byte-for-byte"
check "$(cmp -s "$WORK/libcrypto.def" exports/libcrypto.def && echo 1 || echo 0)" "Farscape generated libcrypto.def reproducible byte-for-byte"
check "$(cmp -s "$WORK/libcrypto.exports" exports/libcrypto.exports && echo 1 || echo 0)" "Farscape generated libcrypto.exports reproducible byte-for-byte"

echo "=== 2. Build libcrypto.so.3 & libcrypto.a via native Composer ==="
mkdir -p build
clef compile --no-cache --analysis \
    --shared \
    --soname libcrypto.so.3 \
    --version-script exports/libcrypto.ver \
    --export-bare exports/libcrypto.fbare \
    src/CAbi/SafrSSL.LibCrypto.fidproj \
    -o build/libcrypto.so.3
clef compile --no-cache \
    --static \
    --export-bare exports/libcrypto.fbare \
    src/CAbi/SafrSSL.LibCrypto.fidproj \
    -o "$WORK/libcrypto_raw.a"
mkdir -p "$WORK/seal_crypto"
(cd "$WORK/seal_crypto" && llvm-ar x "$WORK/libcrypto_raw.a")
ld.lld -r "$WORK/seal_crypto"/*.o -o "$WORK/libcrypto_merged.o"
grep -E '^        [A-Za-z0-9_]+;$' exports/libcrypto.ver | sed 's/^        //; s/;$//' > "$WORK/keep_crypto_syms.txt"
llvm-objcopy --keep-global-symbols="$WORK/keep_crypto_syms.txt" "$WORK/libcrypto_merged.o" "$WORK/libcrypto_sealed.o"
rm -f build/libcrypto.a
llvm-ar rcsD build/libcrypto.a "$WORK/libcrypto_sealed.o"
ln -sf libcrypto.so.3 build/libcrypto.so

echo "=== 3. 01-test_symbol_presence: ELF dynamic symbol table, SAFRSSL_1.0.0 version node & sealed libcrypto.a ==="
EXP_CNT="$(nm -D --defined-only build/libcrypto.so.3 | grep -c ' T ')"
VER_300="$(nm -D --defined-only build/libcrypto.so.3 | grep ' T ' | grep -c '@@OPENSSL_3\.0\.0$' || true)"
VER_SAFE="$(nm -D --defined-only build/libcrypto.so.3 | grep ' T ' | grep -c '@@SAFRSSL_1\.0\.0$' || true)"
NON_VER="$(nm -D --defined-only build/libcrypto.so.3 | grep ' T ' | grep -vcE '@@(OPENSSL_3\.0\.0|SAFRSSL_1\.0\.0)$' || true)"
STATIC_EXP_CNT="$(nm --defined-only -g build/libcrypto.a | grep -c ' T ')"
STATIC_ALL_CNT="$(nm --defined-only -g build/libcrypto.a | awk 'NF>=3' | wc -l)"
STATIC_LEAK="$(nm --defined-only -g build/libcrypto.a | grep -cE 'clef_|__phg_' || true)"
nm -D --defined-only build/libcrypto.so.3 | awk '$2=="T" && $3 ~ /@@SAFRSSL_1\.0\.0$/ { sub(/@@SAFRSSL_1\.0\.0$/, "", $3); print $3 }' | sort > "$WORK/syms_so_safe.txt"
awk '/^SAFRSSL_1\.0\.0 \{/{in_s=1; next} in_s && /^\}/{in_s=0} in_s && /^        [A-Za-z0-9_]+;$/{gsub(/^        |;$/, ""); print}' exports/libcrypto.ver | sort > "$WORK/syms_ver_safe.txt"
SAFE_VER_EQ="$(cmp -s "$WORK/syms_so_safe.txt" "$WORK/syms_ver_safe.txt" && echo 1 || echo 0)"
INTERNAL_LEAK="$(nm -D --defined-only build/libcrypto.so.3 | grep -cE 'clef_|__phg_' || true)"
RED_LEAK="$(nm -D --defined-only build/libcrypto.so.3 | grep -cE ' (RSA_new|EC_KEY_new|DSA_new|ENGINE_by_id)@@' || true)"
SONAME_OK="$(readelf -d build/libcrypto.so.3 | grep -c 'Library soname: \[libcrypto.so.3\]' || true)"
NEEDED_CNT="$(readelf -d build/libcrypto.so.3 | grep -c '(NEEDED)' || true)"
NEEDED_LIBC="$(readelf -d build/libcrypto.so.3 | grep -c 'Shared library: \[libc.so.6\]' || true)"
VER_CNT="$(grep -cE '^        [A-Za-z0-9_]+;$' exports/libcrypto.ver)"
DEF_CNT="$(grep -cE '^    [A-Za-z0-9_]+$' exports/libcrypto.def)"
MACHO_CNT="$(wc -l < exports/libcrypto.exports)"
BZERO_CALLS="$(objdump -d build/libcrypto.so.3 | grep -c 'explicit_bzero' || true)"
BIND_NOW_OK="$(readelf -d build/libcrypto.so.3 | grep -c 'BIND_NOW' || true)"
TCP_LEAK="$(nm -D build/libcrypto.so.3 | grep -cE ' (socket|connect|listen|bind|accept4|poll)@' || true)"

check "$([[ "$EXP_CNT" -eq 192 ]] && echo 1 || echo 0)" "01-test_symbol_presence: exact 192 exported T symbols ($EXP_CNT)"
check "$([[ "$NON_VER" -eq 0 && "$VER_300" -eq 175 && "$VER_SAFE" -eq 17 && "$SAFE_VER_EQ" -eq 1 ]] && echo 1 || echo 0)" "01-test_symbol_presence: exact ELF version split (175 OPENSSL_3.0.0 + 17 SAFRSSL_1.0.0, set_eq=$SAFE_VER_EQ, unversioned=$NON_VER)"
check "$([[ "$STATIC_EXP_CNT" -eq 192 && "$STATIC_ALL_CNT" -eq 192 && "$STATIC_LEAK" -eq 0 ]] && echo 1 || echo 0)" "01-test_symbol_presence: sealed libcrypto.a exposes exact 192 globals (T=$STATIC_EXP_CNT, all=$STATIC_ALL_CNT) & 0 clef_/__phg_ leaks ($STATIC_LEAK)"
check "$([[ "$INTERNAL_LEAK" -eq 0 ]] && echo 1 || echo 0)" "01-test_symbol_presence: zero leaked clef_/__phg_ symbols ($INTERNAL_LEAK)"
check "$([[ "$RED_LEAK" -eq 0 ]] && echo 1 || echo 0)" "01-test_symbol_presence: Tier Red RSA/EC_KEY/DSA/ENGINE omitted ($RED_LEAK)"
check "$([[ "$SONAME_OK" -eq 1 ]] && echo 1 || echo 0)" "01-test_symbol_presence: SONAME == libcrypto.so.3"
check "$([[ "$NEEDED_CNT" -eq 1 && "$NEEDED_LIBC" -eq 1 ]] && echo 1 || echo 0)" "01-test_symbol_presence: single NEEDED=[libc.so.6] (zero .NET/OpenSSL)"
check "$([[ "$BIND_NOW_OK" -ge 1 ]] && echo 1 || echo 0)" "01-test_symbol_presence: ELF hardened with BIND_NOW ($BIND_NOW_OK)"
check "$([[ "$TCP_LEAK" -eq 0 ]] && echo 1 || echo 0)" "01-test_symbol_presence: CExport library reachability pruned all TCP imports ($TCP_LEAK)"
check "$([[ "$VER_CNT" -eq 192 && "$DEF_CNT" -eq 192 && "$MACHO_CNT" -eq 192 ]] && echo 1 || echo 0)" "01-test_symbol_presence: .ver/.def/.exports parity == 192"
nm -D --defined-only build/libcrypto.so.3 | awk '$2 == "T" { sub(/@@.*/, "", $3); print $3 }' | sort > "$WORK/syms_so.txt"
grep -E '^        [A-Za-z0-9_]+;$' exports/libcrypto.ver | sed 's/^        //; s/;$//' | sort > "$WORK/syms_ver.txt"
grep -E '^    [A-Za-z0-9_]+$' exports/libcrypto.def | sed 's/^    //' | sort > "$WORK/syms_def.txt"
sed 's/^_//' exports/libcrypto.exports | sort > "$WORK/syms_macho.txt"
check "$(cmp -s "$WORK/syms_so.txt" "$WORK/syms_ver.txt" && cmp -s "$WORK/syms_so.txt" "$WORK/syms_def.txt" && cmp -s "$WORK/syms_so.txt" "$WORK/syms_macho.txt" && echo 1 || echo 0)" \
    "01-test_symbol_presence: exact 192-symbol set equality across ELF/.ver/.def/.exports"
check "$([[ "$BZERO_CALLS" -ge 1 ]] && echo 1 || echo 0)" "01-test_symbol_presence: explicit_bzero volatile erasure present in ELF ($BZERO_CALLS)"

# SafrSSL#44 item 1: Cross-library PKCS#8 / ASN.1 / PEM volatile erasure chain on BOTH build/libcrypto.so.3 AND build/libcrypto.a
objdump -d build/libcrypto.so.3 > "$WORK/libcrypto.disasm"
objdump -dr build/libcrypto.a > "$WORK/libcrypto_a.disasm"
LC_SO_ZTAG="$(awk '/<__clef_apply_[0-9]+>:/{p=1; t=""} /^[0-9a-f]+ </ && !/__clef_apply_/{p=0} p && /cmp[[:space:]]+\$0x[0-9a-f]+,%rax/{ match($0, /\$0x[0-9a-f]+/); t=substr($0, RSTART, RLENGTH) } p && /call.*<clef_zeroizeIntBuf>/{print t; exit}' "$WORK/libcrypto.disasm")"
LC_A_ZTAG="$(awk '/<__clef_apply_[0-9]+>:/{p=1; t=""} /^[0-9a-f]+ </ && !/__clef_apply_/{p=0} p && /cmp[[:space:]]+\$0x[0-9a-f]+,%rax/{ match($0, /\$0x[0-9a-f]+/); t=substr($0, RSTART, RLENGTH) } p && /R_X86_64_PLT32[[:space:]]+clef_zeroizeIntBuf/{print t; exit}' "$WORK/libcrypto_a.disasm")"
LC_SO_DER_WIRE="$(awk -v want="$LC_SO_ZTAG" '/<clef_decodePkcs8DerToPkey>:/{p=1; tag=""; next} /^[0-9a-f]+ </{p=0} p && /movq[[:space:]]+\$0x[0-9a-f]+,-0x10\(/{ match($0, /\$0x[0-9a-f]+/); tag=substr($0, RSTART, RLENGTH) } p && /call.*<clef_m[0-9]+_decodePkcs8DerIntoWithWipe>/{ if (want != "" && tag == want) c++; tag="" } END{print c+0}' "$WORK/libcrypto.disasm")"
LC_A_DER_WIRE="$(awk -v want="$LC_A_ZTAG" '/<clef_decodePkcs8DerToPkey>:/{p=1; tag=""; next} /^[0-9a-f]+ </{p=0} p && /movq[[:space:]]+\$0x[0-9a-f]+,-0x10\(/{ match($0, /\$0x[0-9a-f]+/); tag=substr($0, RSTART, RLENGTH) } p && /R_X86_64_PLT32[[:space:]]+clef_m[0-9]+_decodePkcs8DerIntoWithWipe/{ if (want != "" && tag == want) c++; tag="" } END{print c+0}' "$WORK/libcrypto_a.disasm")"
LC_SO_PEM_WIRE="$(awk -v want="$LC_SO_ZTAG" '/<clef_pemReadBioPrivateKey>:/{p=1; tag=""; next} /^[0-9a-f]+ </{p=0} p && /movq[[:space:]]+\$0x[0-9a-f]+,-0x10\(/{ match($0, /\$0x[0-9a-f]+/); tag=substr($0, RSTART, RLENGTH) } p && /call.*<clef_m[0-9]+_decodePkcs8PemIntoWithWipe>/{ if (want != "" && tag == want) c++; tag="" } END{print c+0}' "$WORK/libcrypto.disasm")"
LC_A_PEM_WIRE="$(awk -v want="$LC_A_ZTAG" '/<clef_pemReadBioPrivateKey>:/{p=1; tag=""; next} /^[0-9a-f]+ </{p=0} p && /movq[[:space:]]+\$0x[0-9a-f]+,-0x10\(/{ match($0, /\$0x[0-9a-f]+/); tag=substr($0, RSTART, RLENGTH) } p && /R_X86_64_PLT32[[:space:]]+clef_m[0-9]+_decodePkcs8PemIntoWithWipe/{ if (want != "" && tag == want) c++; tag="" } END{print c+0}' "$WORK/libcrypto_a.disasm")"
LC_SO_INNER="$(awk '/<clef_m[0-9]+_decodePkcs8DerIntoWithWipe>:/{p=1; next} /^[0-9a-f]+ </{p=0} p && /call.*<clef_m[0-9]+_(dispatchInnerDecodeIntoWithWipe|retireDecoderWith)>/{c++} END{print c+0}' "$WORK/libcrypto.disasm")"
LC_A_INNER="$(awk '/<clef_m[0-9]+_decodePkcs8DerIntoWithWipe>:/{p=1; next} /^[0-9a-f]+ </{p=0} p && /R_X86_64_PLT32[[:space:]]+clef_m[0-9]+_(dispatchInnerDecodeIntoWithWipe|retireDecoderWith)/{c++} END{print c+0}' "$WORK/libcrypto_a.disasm")"
LC_SO_VOL="$(awk '/<clef_m[0-9]+_(decodePkcs8PemIntoWithWipe|decodePkcs8DerIntoWithWipe|pemDecodeIntoWithWipe|retireDecoderWith)>:/{p=1; next} /^[0-9a-f]+ </{p=0} p && /call.*<__clef_apply_[0-9]+>/{c++} END{print c+0}' "$WORK/libcrypto.disasm")"
LC_A_VOL="$(awk '/<clef_m[0-9]+_(decodePkcs8PemIntoWithWipe|decodePkcs8DerIntoWithWipe|pemDecodeIntoWithWipe|retireDecoderWith)>:/{p=1; next} /^[0-9a-f]+ </{p=0} p && /R_X86_64_PLT32[[:space:]]+__clef_apply_[0-9]+/{c++} END{print c+0}' "$WORK/libcrypto_a.disasm")"
LC_SO_NONVOL="$(awk '/<clef_m[0-9]+_(decodePkcs8PemIntoWithWipe|retireDecoderWith)>:/{p=1; next} /^[0-9a-f]+ </{p=0} p && /call.*<clef_m0_zeroize>/{c++} END{print c+0}' "$WORK/libcrypto.disasm")"
LC_A_NONVOL="$(awk '/<clef_m[0-9]+_(decodePkcs8PemIntoWithWipe|retireDecoderWith)>:/{p=1; next} /^[0-9a-f]+ </{p=0} p && /R_X86_64_PLT32[[:space:]]+clef_m0_zeroize/{c++} END{print c+0}' "$WORK/libcrypto_a.disasm")"
LC_ZINT_PLT="$(awk '/<clef_c_explicit_bzero_words>:/{p=1; next} /^[0-9a-f]+ </{p=0} p && /call.*<explicit_bzero@plt>/{c++} END{print c+0}' "$WORK/libcrypto.disasm")"
# SafrSSL#44 item 1 (Codex Cycle-2 B1): per-function inner-decoder ELF volatile erasure checks (exact symbol def == 1, exact vol count, 0 nonvol) on BOTH .so and .a
check_lc_inner_fn_elf() {
    local dis="$1" mode="$2" fn="$3" want_vol="$4"
    awk -v fn="$fn" -v mode="$mode" -v wv="$want_vol" '
        $0 ~ ("<clef_m[0-9]+_" fn ">:") { defs++; p=1; next }
        /^[0-9a-f]+ </ { p=0 }
        p && mode == "so" && /call.*<__clef_apply_[0-9]+>/ { vol++ }
        p && mode == "a"  && /R_X86_64_PLT32[[:space:]]+__clef_apply_[0-9]+/ { vol++ }
        p && mode == "so" && /call.*<clef_m0_zeroize>/ { nonvol++ }
        p && mode == "a"  && /R_X86_64_PLT32[[:space:]]+clef_m0_zeroize/ { nonvol++ }
        END { printf "%d:%d:%d", defs+0, vol+0, nonvol+0; exit !(defs==1 && vol==wv && nonvol==0) }
    ' "$dis"
}
LC_INNER_OK=1
LC_SO_MLKEM_IN="$(check_lc_inner_fn_elf "$WORK/libcrypto.disasm" so decodeMlKemInnerIntoWithWipe 10)" || LC_INNER_OK=0
LC_A_MLKEM_IN="$(check_lc_inner_fn_elf "$WORK/libcrypto_a.disasm" a decodeMlKemInnerIntoWithWipe 10)" || LC_INNER_OK=0
LC_SO_MLDSA_IN="$(check_lc_inner_fn_elf "$WORK/libcrypto.disasm" so decodeMlDsaInnerIntoWithWipe 9)" || LC_INNER_OK=0
LC_A_MLDSA_IN="$(check_lc_inner_fn_elf "$WORK/libcrypto_a.disasm" a decodeMlDsaInnerIntoWithWipe 9)" || LC_INNER_OK=0
LC_SO_SLHDSA_IN="$(check_lc_inner_fn_elf "$WORK/libcrypto.disasm" so decodeSlhDsaInnerIntoWithWipe 2)" || LC_INNER_OK=0
LC_A_SLHDSA_IN="$(check_lc_inner_fn_elf "$WORK/libcrypto_a.disasm" a decodeSlhDsaInnerIntoWithWipe 2)" || LC_INNER_OK=0
LC_SO_FNDSA_IN="$(check_lc_inner_fn_elf "$WORK/libcrypto.disasm" so decodeFnDsaInnerIntoWithWipe 4)" || LC_INNER_OK=0
LC_A_FNDSA_IN="$(check_lc_inner_fn_elf "$WORK/libcrypto_a.disasm" a decodeFnDsaInnerIntoWithWipe 4)" || LC_INNER_OK=0
check "$([[ "$LC_SO_DER_WIRE" -ge 1 && "$LC_A_DER_WIRE" -ge 1 && "$LC_SO_PEM_WIRE" -ge 1 && "$LC_A_PEM_WIRE" -ge 1 && "$LC_SO_INNER" -eq 2 && "$LC_A_INNER" -eq 2 && "$LC_SO_VOL" -ge 20 && "$LC_A_VOL" -ge 20 && "$LC_SO_NONVOL" -eq 0 && "$LC_A_NONVOL" -eq 0 && "$LC_INNER_OK" -eq 1 && "$LC_ZINT_PLT" -ge 1 ]] && echo 1 || echo 0)" \
    "libcrypto.so.3+libcrypto.a: exact symbol-level PKCS#8/ASN.1/PEM + inner-decoders volatile erasure chain verified (der=$LC_SO_DER_WIRE/$LC_A_DER_WIRE, pem=$LC_SO_PEM_WIRE/$LC_A_PEM_WIRE, inner=$LC_SO_INNER/$LC_A_INNER, mlkem_in=$LC_SO_MLKEM_IN|$LC_A_MLKEM_IN, mldsa_in=$LC_SO_MLDSA_IN|$LC_A_MLDSA_IN, slhdsa_in=$LC_SO_SLHDSA_IN|$LC_A_SLHDSA_IN, fndsa_in=$LC_SO_FNDSA_IN|$LC_A_FNDSA_IN, vol=$LC_SO_VOL/$LC_A_VOL, nonvol=$LC_SO_NONVOL/$LC_A_NONVOL, plt=$LC_ZINT_PLT)"
# SafrSSL#56 / clef#257: verify PemCodec.pemDecodeIntoWithWipe retains exact 2 free@plt calls (lblCopy + pemCopy) on BOTH .so and .a
check_pem_free_elf() {
    local dis="$1" mode="$2"
    awk -v mode="$mode" '
        /<clef_m[0-9]+_pemDecodeIntoWithWipe>:/ { defs++; p=1; prev_call=0; next }
        /^[0-9a-f]+ </ { p=0; prev_call=0 }
        p && mode == "so" && /callq?[[:space:]].*<free@plt>/ { cnt++ }
        p && mode == "a"  && /R_X86_64_PLT32[[:space:]]+free([[:space:]+-]|$)/ { if (prev_call) cnt++; prev_call=0; next }
        p && mode == "a"  { prev_call = ($0 ~ /[[:space:]]callq?[[:space:]]/) }
        END { printf "%d:%d", defs+0, cnt+0; exit !(defs==1 && cnt==2) }
    ' "$dis"
}
LC_PEM_FREE_OK=1
LC_SO_PEM_FREE="$(check_pem_free_elf "$WORK/libcrypto.disasm" so)" || LC_PEM_FREE_OK=0
LC_A_PEM_FREE="$(check_pem_free_elf "$WORK/libcrypto_a.disasm" a)" || LC_PEM_FREE_OK=0
check "$([[ "$LC_PEM_FREE_OK" -eq 1 ]] && echo 1 || echo 0)" \
    "libcrypto.so.3+libcrypto.a: PemCodec.pemDecodeIntoWithWipe retains exact 2 free@plt DMM calls (SafrSSL#56/clef#257: so=$LC_SO_PEM_FREE, a=$LC_A_PEM_FREE)"

# Full-scope Zone-A CAbi hygiene gate (Codex B1 + Claude B1):
# 1. ZERO c_* externs, raw C memory helpers, static C-string address helpers, or Zone-B memory primitive entrypoints outside BoundaryMem.clef
RAW_C_LEAKS="$(grep -rnE 'snapshotBytesFromC|writeBytesToC|writeViewToC|writeCStringToBuf|readCStringBounded|cStrLenBounded|readU32FromC|writeU32ToC|readU64FromC|writeU64ToC|readOsslParamEntry|readOsslParamUIntVal|readOsslParamStrVal|boundary[A-Z]|rodataStaticAlgNamePtr|fsMarshalStaticCStrPtr|impl_OPENSSL_cleanse|impl_CRYPTO_malloc|impl_CRYPTO_zalloc|impl_CRYPTO_free|impl_CRYPTO_clear_free|impl_CRYPTO_secure_|c_rodata_cstr_ptr|c_memcpy|c_explicit_bzero|c_strnlen|c_mmap|c_munmap|c_mprotect|c_madvise|c_xpg_strerror_r|c_sysconf|c_mlock|c_calloc|c_realloc|c_malloc|c_free|c_gettid|c_pthread_' src/CAbi/CAbi.clef src/CAbi/LibCryptoBio.clef src/CAbi/LibCryptoEvp.clef src/CAbi/LibCryptoPkeyX509.clef src/CAbi/LibCryptoCore.clef | wc -l || true)"
check "$([[ "$RAW_C_LEAKS" -eq 0 ]] && echo 1 || echo 0)" "Zone-A CAbi hygiene: zero raw C addresses, c_* externs, or Zone-B memory primitives outside BoundaryMem.clef ($RAW_C_LEAKS)"
# 2. marshal_raw = true strictly restricted to Zone-B memory primitives (OPENSSL_cleanse + CRYPTO_{malloc,zalloc,free,clear_free} + CRYPTO_secure_*, exact 15)
MARSHAL_RAW_TOTAL="$(grep -c 'marshal_raw = true' exports/libcrypto.farscape.toml || true)"
MARSHAL_RAW_NONMEM="$(awk '/^\[functions\./ { sec=$0 } /marshal_raw = true/ { if (sec !~ /OPENSSL_cleanse|CRYPTO_malloc|CRYPTO_zalloc|CRYPTO_free|CRYPTO_clear_free|CRYPTO_secure_/) print sec }' exports/libcrypto.farscape.toml | wc -l || true)"
check "$([[ "$MARSHAL_RAW_TOTAL" -eq 15 && "$MARSHAL_RAW_NONMEM" -eq 0 ]] && echo 1 || echo 0)" "Zone-A overlay hygiene: marshal_raw strictly limited to 15 Zone-B memory primitive params (total=$MARSHAL_RAW_TOTAL, non_mem=$MARSHAL_RAW_NONMEM)"

echo "=== 4. Generate live OpenSSL oracle fixtures ($("$OSSL_BIN" version)) ==="
"$OSSL_BIN" genpkey -algorithm ML-DSA-65 -out "$WORK/root.key" 2>/dev/null
"$OSSL_BIN" req -x509 -new -key "$WORK/root.key" -subj "/CN=SafrSSL-CAbi-Root" -days 365 \
    -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -out "$WORK/mldsa65_root.pem" 2>/dev/null
"$OSSL_BIN" genpkey -algorithm ML-DSA-65 -out "$WORK/leaf.key" 2>/dev/null
"$OSSL_BIN" req -new -key "$WORK/leaf.key" -subj "/CN=leaf.safrssl.test" \
    -out "$WORK/leaf.csr" 2>/dev/null
"$OSSL_BIN" x509 -req -in "$WORK/leaf.csr" -CA "$WORK/mldsa65_root.pem" -CAkey "$WORK/root.key" \
    -CAcreateserial -days 365 -out "$WORK/mldsa65_leaf.pem" 2>/dev/null
# 3-cert chain (root -> inter -> leaf2) for X509_STORE_CTX_init untrusted intermediate verification (Codex B6)
"$OSSL_BIN" genpkey -algorithm ML-DSA-65 -out "$WORK/inter.key" 2>/dev/null
"$OSSL_BIN" req -new -key "$WORK/inter.key" -subj "/CN=SafrSSL-CAbi-Inter" \
    -out "$WORK/inter.csr" 2>/dev/null
cat > "$WORK/inter_ext.cnf" << 'EOF'
basicConstraints=critical,CA:TRUE,pathlen:0
keyUsage=critical,keyCertSign,cRLSign
EOF
"$OSSL_BIN" x509 -req -in "$WORK/inter.csr" -CA "$WORK/mldsa65_root.pem" -CAkey "$WORK/root.key" \
    -CAcreateserial -days 365 -extfile "$WORK/inter_ext.cnf" -out "$WORK/mldsa65_inter.pem" 2>/dev/null
"$OSSL_BIN" genpkey -algorithm ML-DSA-65 -out "$WORK/leaf2.key" 2>/dev/null
"$OSSL_BIN" req -new -key "$WORK/leaf2.key" -subj "/CN=leaf2.safrssl.test" \
    -out "$WORK/leaf2.csr" 2>/dev/null
"$OSSL_BIN" x509 -req -in "$WORK/leaf2.csr" -CA "$WORK/mldsa65_inter.pem" -CAkey "$WORK/inter.key" \
    -CAcreateserial -days 365 -out "$WORK/mldsa65_leaf2.pem" 2>/dev/null
# Classical P-256 cert for zero-classical negative control
"$OSSL_BIN" ecparam -name prime256v1 -genkey -noout -out "$WORK/p256.key" 2>/dev/null
"$OSSL_BIN" req -x509 -new -key "$WORK/p256.key" -subj "/CN=Legacy-P256" -days 365 \
    -out "$WORK/p256_cert.pem" 2>/dev/null
# OpenSSL 4.1.1 AES-256-CBC ciphertext for Tier Amber migration decrypt
printf 'OpenSSL-4.1.1-CBC-Migrate!' | "$OSSL_BIN" enc -aes-256-cbc \
    -K 000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f \
    -iv a0a1a2a3a4a5a6a7a8a9aaabacadaeaf \
    -out "$WORK/ossl_cbc.bin" 2>/dev/null
# OpenSSL 4.1.1 HMAC-SHA256 oracle
printf 'abc' | "$OSSL_BIN" mac -digest SHA256 -macopt key:0123456789abcdef HMAC | tr 'A-F' 'a-f' > "$WORK/ossl_hmac_sha256.hex"

echo "=== 5. Compile & run real ISO C11 consumer (dynamic libcrypto.so.3 & static libcrypto.a) ==="
cc -std=c11 -Wall -Wextra -Werror -I"$ROOT_DIR/include" \
    tests/cabi_libcrypto_consumer.c \
    -L"$ROOT_DIR/build" -Wl,-rpath,"$ROOT_DIR/build" -lcrypto -lpthread \
    -o "$WORK/consumer_dyn"
check "$([[ -x "$WORK/consumer_dyn" ]] && echo 1 || echo 0)" "ISO C11 consumer compiled cleanly against include/openssl/*.h + libcrypto.so.3"

cc -std=c11 -Wall -Wextra -Werror -I"$ROOT_DIR/include" \
    tests/cabi_libcrypto_consumer.c \
    "$ROOT_DIR/build/libcrypto.a" -lpthread \
    -o "$WORK/consumer_static"
check "$([[ -x "$WORK/consumer_static" ]] && echo 1 || echo 0)" "ISO C11 consumer compiled cleanly statically against libcrypto.a"

cat > "$WORK/consumer.expected" <<'EOF'
[PASS] 61-test_bio_socketsigpipe: MSG_NOSIGNAL returns -1/EPIPE under SIG_DFL
cabi_libcrypto_consumer: passed=281, failed=0
EOF
"$WORK/consumer_dyn" "$WORK" > "$WORK/consumer_dyn.log"
cat "$WORK/consumer_dyn.log"
check "$(cmp -s "$WORK/consumer.expected" "$WORK/consumer_dyn.log" && echo 1 || echo 0)" "Dynamic libcrypto.so.3 consumer suite passed exact count and socket control"

# Cross-verify SafrSSL's ML-DSA-65 public key & signature with LIVE OpenSSL 4.1.1!
printf 'abc' > "$WORK/abc.bin"
OSSL_VER_OK="$("$OSSL_BIN" pkeyutl -verify -pubin -inkey "$WORK/safrssl_mldsa65_pub.pem" -rawin -in "$WORK/abc.bin" -sigfile "$WORK/safrssl_mldsa65.sig" 2>&1 | grep -c 'Signature Verified Successfully' || true)"
check "$([[ "$OSSL_VER_OK" -eq 1 ]] && echo 1 || echo 0)" "Live OpenSSL 4.1.1 pkeyutl -verify accepts SafrSSL libcrypto.so.3 ML-DSA-65 signature"

"$WORK/consumer_static" "$WORK" > "$WORK/consumer_static.log"
echo "  static:  $(tail -n 1 "$WORK/consumer_static.log")"
check "$(cmp -s "$WORK/consumer.expected" "$WORK/consumer_static.log" && echo 1 || echo 0)" "Static libcrypto.a consumer suite passed exact count and socket control"

# SafrSSL#44 + Composer#221: ASan + LSan zero-error / zero-leak gate on cabi_libcrypto_consumer
cc -std=c11 -Wall -Wextra -Werror -g -O1 -fsanitize=address,leak -fno-omit-frame-pointer -I"$ROOT_DIR/include" \
    tests/cabi_libcrypto_consumer.c \
    "$ROOT_DIR/build/libcrypto.a" -lpthread \
    -o "$WORK/consumer_asan_lsan"
set +e
LSAN_OPTIONS=detect_leaks=1 ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 "$WORK/consumer_asan_lsan" "$WORK" > "$WORK/libcrypto_asan_lsan.log" 2>&1
LC_ASAN_RC=$?
set -e
if [[ -n "$LOG_DIR" ]]; then
    mkdir -p "$LOG_DIR"
    cp "$WORK/libcrypto_asan_lsan.log" "$LOG_DIR/cabi_libcrypto_asan_lsan.log"
fi
LC_ASAN_SUM="$(tail -n 1 "$WORK/libcrypto_asan_lsan.log" || true)"
LC_ASAN_LEAKS="$(grep -cE '^(Direct|Indirect) leak' "$WORK/libcrypto_asan_lsan.log" || true)"
echo "  asan+lsan: $LC_ASAN_SUM (rc=$LC_ASAN_RC, leak_groups=$LC_ASAN_LEAKS)"
check "$([[ "$LC_ASAN_RC" -eq 0 && "$LC_ASAN_LEAKS" -eq 0 ]] && cmp -s "$WORK/consumer.expected" "$WORK/libcrypto_asan_lsan.log" && echo 1 || echo 0)" \
    "ASan+LSan libcrypto.a consumer passed exact 281/0 with 0 memory errors and EXACT 0 bytes leaked (rc=$LC_ASAN_RC, leak_groups=$LC_ASAN_LEAKS, Composer#221 + SafrSSL#44 + SafrSSL#54 + SafrSSL#55)"

echo "=== 6. True binary drop-in (compiled & linked against stock OpenSSL 3.5 /usr/lib/libcrypto.so.3, swapped via LD_LIBRARY_PATH) ==="
cc -std=c11 -Wall -Wextra -Werror \
    -I/usr/include/openssl-3 \
    tests/cabi_upstream_openssl_abi_test.c \
    /usr/lib/libcrypto.so.3 \
    -o "$WORK/upstream_abi_test"
check "$([[ -x "$WORK/upstream_abi_test" ]] && echo 1 || echo 0)" "True binary drop-in test compiled & linked strictly against stock OpenSSL 3.5 (/usr/include/openssl-3 + /usr/lib/libcrypto.so.3)"

UP_STOCK_OUT="$("$WORK/upstream_abi_test" /home/hhh/repos/openssl-oracle/test/recipes/30-test_evp_data "$WORK")"
echo "$UP_STOCK_OUT"
UP_STOCK_LAST="$(echo "$UP_STOCK_OUT" | tail -n 1)"
check "$([[ "$UP_STOCK_LAST" == "cabi_upstream_openssl_abi_test: passed=151, failed=0" ]] && echo 1 || echo 0)" "Unmodified OpenSSL 3.5 binary passes against stock /usr/lib/libcrypto.so.3 ($UP_STOCK_LAST)"

UP_SAFE_OUT="$(LD_LIBRARY_PATH="$ROOT_DIR/build" "$WORK/upstream_abi_test" /home/hhh/repos/openssl-oracle/test/recipes/30-test_evp_data "$WORK")"
echo "$UP_SAFE_OUT"
UP_SAFE_LAST="$(echo "$UP_SAFE_OUT" | tail -n 1)"
check "$([[ "$UP_SAFE_LAST" == "cabi_upstream_openssl_abi_test: passed=154, failed=0" ]] && echo 1 || echo 0)" "EXACT SAME unmodified OpenSSL 3.5 binary passes via LD_LIBRARY_PATH against SafrSSL libcrypto.so.3 ($UP_SAFE_LAST)"

echo "=== 6c. Upstream OpenSSL 4.1.1 header (/usr/include/openssl) compilation & KAT execution (Farscape#242 criterion 4) ==="
cc -std=c11 -Wall -Wextra -Werror -DSAFRSSL_OSSL4_HEADERS \
    tests/cabi_upstream_openssl_abi_test.c \
    -L"$ROOT_DIR/build" -Wl,-rpath,"$ROOT_DIR/build" -lcrypto \
    -o "$WORK/upstream_ossl4_hdr_test"
UP4_OUT="$("$WORK/upstream_ossl4_hdr_test" /home/hhh/repos/openssl-oracle/test/recipes/30-test_evp_data "$WORK")"
UP4_LAST="$(echo "$UP4_OUT" | tail -n 1)"
echo "  ossl4-hdr: $UP4_LAST"
check "$([[ "$UP4_LAST" == "cabi_upstream_openssl_abi_test: passed=152, failed=0" ]] && echo 1 || echo 0)" "Upstream OpenSSL 4.1.1 headers (/usr/include/openssl) compile & pass all 121 KAT vectors against SafrSSL libcrypto.so.3 ($UP4_LAST)"

echo "=== 6b. Verbatim upstream OpenSSL 90-test_secmem (openssl-oracle/test/secmemtest.c) binary drop-in ==="
mkdir -p "$WORK/ossl_shim/internal"
: > "$WORK/ossl_shim/internal/e_os.h"
cat > "$WORK/ossl_shim/testutil.h" << 'EOF'
#ifndef SAFRSSL_OSSL_TESTUTIL_SHIM_H
#define SAFRSSL_OSSL_TESTUTIL_SHIM_H
#include <stdio.h>
#include <stddef.h>
static int g_tu_n = 0;
static int (*g_tu_fns[16])(void);
static const char *g_tu_names[16];
static inline int tu_bool(int c) { return c != 0; }
#define ADD_TEST(fn) do { g_tu_fns[g_tu_n] = (fn); g_tu_names[g_tu_n] = #fn; g_tu_n++; } while (0)
#define TEST_info(...) ((void)0)
#define TEST_ptr(p) tu_bool((p) != NULL)
#define TEST_ptr_null(p) tu_bool((p) == NULL)
#define TEST_true(x) tu_bool((x) != 0)
#define TEST_false(x) tu_bool((x) == 0)
#define TEST_size_t_eq(a, b) tu_bool((size_t)(a) == (size_t)(b))
#define TEST_uchar_eq(a, b) tu_bool((unsigned char)(a) == (unsigned char)(b))
const char *OpenSSL_version(int type);
int setup_tests(void);
int main(void) {
    printf("secmem_loaded=%s\n", OpenSSL_version(0));
    if (!setup_tests()) return 1;
    int pass = 0, fail = 0;
    for (int i = 0; i < g_tu_n; i++) {
        if (g_tu_fns[i]()) pass++;
        else { fail++; fprintf(stderr, "  [SECMEM-FAIL] %s\n", g_tu_names[i]); }
    }
    printf("upstream_secmemtest: passed=%d, failed=%d\n", pass, fail);
    return fail == 0 ? 0 : 1;
}
#endif
EOF
cp /home/hhh/repos/openssl-oracle/test/secmemtest.c "$WORK/ossl_shim/secmemtest.c"
cmp -s /home/hhh/repos/openssl-oracle/test/secmemtest.c "$WORK/ossl_shim/secmemtest.c"
cc -std=c11 -Wall -Wextra \
    -I"$WORK/ossl_shim" -I/usr/include/openssl-3 \
    "$WORK/ossl_shim/secmemtest.c" \
    /usr/lib/libcrypto.so.3 \
    -o "$WORK/upstream_secmemtest"
SECMEM_STOCK="$("$WORK/upstream_secmemtest")"
SECMEM_SAFE="$(LD_LIBRARY_PATH="$ROOT_DIR/build" "$WORK/upstream_secmemtest")"
echo "  stock:   $(echo "$SECMEM_STOCK" | tr '\n' ' ')"
echo "  safrssl: $(echo "$SECMEM_SAFE" | tr '\n' ' ')"
check "$(echo "$SECMEM_STOCK" | grep -q '^secmem_loaded=OpenSSL 3\.5' && echo "$SECMEM_STOCK" | grep -q '^upstream_secmemtest: passed=2, failed=0$' && echo "$SECMEM_SAFE" | grep -q '^secmem_loaded=SafrSSL 3\.5' && echo "$SECMEM_SAFE" | grep -q '^upstream_secmemtest: passed=2, failed=0$' && echo 1 || echo 0)" \
    "Verbatim upstream OpenSSL secmemtest.c (90-test_secmem) passes identically on stock OpenSSL 3.5 & SafrSSL via LD_LIBRARY_PATH (loaded library verified)"

echo "=== 6d. Live mprotect(PROT_NONE) guard-page & RLIMIT_MEMLOCK=0 rc=2 probe (dynamic & static) + EVP_R_NO_DIGEST_SET differential ==="
cc -std=c11 -Wall -Wextra -Werror \
    -I"$ROOT_DIR/include" \
    tests/cabi_secmem_guard_probe.c \
    -L"$ROOT_DIR/build" -Wl,-rpath,"$ROOT_DIR/build" -lcrypto \
    -o "$WORK/secmem_guard_dyn"
cc -std=c11 -Wall -Wextra -Werror \
    -I"$ROOT_DIR/include" \
    tests/cabi_secmem_guard_probe.c \
    "$ROOT_DIR/build/libcrypto.a" -lpthread \
    -o "$WORK/secmem_guard_stat"
SG_DYN_OUT="$("$WORK/secmem_guard_dyn")"
echo "$SG_DYN_OUT"
check "$(echo "$SG_DYN_OUT" | grep -qxF 'cabi_secmem_guard_probe: passed=12, failed=0' && echo 1 || echo 0)" \
    "Dynamic libcrypto.so.3 secmem mprotect(PROT_NONE) guards, smaps dd+wf, wipeonfork, teardown & RLIMIT_MEMLOCK=0 rc=2 probe passed (12/12)"
SG_STAT_OUT="$("$WORK/secmem_guard_stat")"
echo "$SG_STAT_OUT"
check "$(echo "$SG_STAT_OUT" | grep -qxF 'cabi_secmem_guard_probe: passed=12, failed=0' && echo 1 || echo 0)" \
    "Static sealed libcrypto.a secmem mprotect(PROT_NONE) guards, smaps dd+wf, wipeonfork, teardown & RLIMIT_MEMLOCK=0 rc=2 probe passed (12/12)"

# Live LD_PRELOAD fault injection for BOTH mprotect(PROT_NONE) calls (gp1=call 1, gp2=call 2):
# proves fail-closed return 0, initialized==0, exact munmap(mapBase, totalMapSz), and 0 residual VMA in /proc/self/maps
cat > "$WORK/fail_mprotect.c" << 'EOF'
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>

static int g_mprot_calls = 0;
static int g_mmap_calls = 0;
static int g_munmap_matched = 0;
static void *g_last_mmap = MAP_FAILED;
static size_t g_last_mmap_len = 0;

void *mmap(void *addr, size_t len, int prot, int flags, int fd, off_t off) {
    static void *(*real_mmap)(void *, size_t, int, int, int, off_t) = NULL;
    if (!real_mmap) real_mmap = dlsym(RTLD_NEXT, "mmap");
    void *res = real_mmap(addr, len, prot, flags, fd, off);
    if ((flags & MAP_ANONYMOUS) && len >= 65536 && res != MAP_FAILED) {
        g_mmap_calls++;
        g_last_mmap = res;
        g_last_mmap_len = len;
    }
    return res;
}

int mprotect(void *addr, size_t len, int prot) {
    static int (*real_mprotect)(void *, size_t, int) = NULL;
    if (!real_mprotect) real_mprotect = dlsym(RTLD_NEXT, "mprotect");
    const char *env = getenv("SAFRSSL_FAIL_MPROTECT_CALL");
    int fail_on = env ? atoi(env) : 0;
    if (prot == PROT_NONE && fail_on > 0) {
        g_mprot_calls++;
        if (g_mprot_calls == fail_on) {
            errno = EACCES;
            return -1;
        }
    }
    return real_mprotect(addr, len, prot);
}

int madvise(void *addr, size_t len, int advice) {
    static int (*real_madvise)(void *, size_t, int) = NULL;
    if (!real_madvise) real_madvise = dlsym(RTLD_NEXT, "madvise");
    const char *env = getenv("SAFRSSL_FAIL_MADVISE_ADVICE");
    int fail_adv = env ? atoi(env) : 0;
    if (fail_adv > 0 && advice == fail_adv) {
        errno = EINVAL;
        return -1;
    }
    return real_madvise(addr, len, advice);
}

int munmap(void *addr, size_t len) {
    static int (*real_munmap)(void *, size_t) = NULL;
    if (!real_munmap) real_munmap = dlsym(RTLD_NEXT, "munmap");
    const char *fail_cnt_env = getenv("SAFRSSL_FAIL_MUNMAP_COUNT");
    const char *fail_once_env = getenv("SAFRSSL_FAIL_MUNMAP_ONCE");
    int fail_limit = fail_cnt_env ? atoi(fail_cnt_env) : (fail_once_env && atoi(fail_once_env) == 1 ? 1 : 0);
    static int g_munmap_failed_cnt = 0;
    if (fail_limit > 0 && g_munmap_failed_cnt < fail_limit &&
        g_last_mmap != MAP_FAILED && addr == g_last_mmap && len == g_last_mmap_len) {
        g_munmap_failed_cnt++;
        errno = EINVAL;
        return -1;
    }
    if (g_last_mmap != MAP_FAILED && addr == g_last_mmap && len == g_last_mmap_len) {
        g_munmap_matched++;
    }
    return real_munmap(addr, len);
}

int safrssl_test_get_mmap_calls(void) { return g_mmap_calls; }
int safrssl_test_get_munmap_matched(void) { return g_munmap_matched; }
uintptr_t safrssl_test_get_last_mmap_lo(void) { return g_last_mmap == MAP_FAILED ? 0 : (uintptr_t)g_last_mmap; }
uintptr_t safrssl_test_get_last_mmap_hi(void) { return g_last_mmap == MAP_FAILED ? 0 : (uintptr_t)g_last_mmap + g_last_mmap_len; }
EOF
cc -std=c11 -Wall -Wextra -Werror -shared -fPIC "$WORK/fail_mprotect.c" -ldl -o "$WORK/fail_mprotect.so"

cat > "$WORK/mprotect_fault_probe.c" << 'EOF'
#define _POSIX_C_SOURCE 200809L
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <openssl/crypto.h>

static int maps_unmapped(uintptr_t lo, uintptr_t hi) {
    FILE *f = fopen("/proc/self/maps", "r");
    if (!f || lo == 0 || hi <= lo) return 0;
    char line[512];
    int overlap = 0;
    while (fgets(line, sizeof(line), f)) {
        unsigned long long a = 0, b = 0;
        if (sscanf(line, "%llx-%llx", &a, &b) == 2) {
            if ((uintptr_t)a < hi && (uintptr_t)b > lo) { overlap = 1; break; }
        }
    }
    fclose(f);
    return overlap ? 0 : 1;
}

int main(void) {
    int (*get_mm)(void) = dlsym(RTLD_DEFAULT, "safrssl_test_get_munmap_matched");
    uintptr_t (*get_lo)(void) = dlsym(RTLD_DEFAULT, "safrssl_test_get_last_mmap_lo");
    uintptr_t (*get_hi)(void) = dlsym(RTLD_DEFAULT, "safrssl_test_get_last_mmap_hi");
    int rc = CRYPTO_secure_malloc_init(65536, 16);
    int inited = CRYPTO_secure_malloc_initialized();
    int mm = get_mm ? get_mm() : -1;
    uintptr_t lo = get_lo ? get_lo() : 0;
    uintptr_t hi = get_hi ? get_hi() : 0;
    int gone = maps_unmapped(lo, hi);
    printf("rc=%d inited=%d munmap_matched=%d maps_unmapped=%d\n", rc, inited, mm, gone);
    return (rc == 0 && inited == 0 && mm == 1 && gone == 1) ? 0 : 1;
}
EOF
cc -std=c11 -Wall -Wextra -Werror -I"$ROOT_DIR/include" "$WORK/mprotect_fault_probe.c" \
    -L"$ROOT_DIR/build" -Wl,-rpath,"$ROOT_DIR/build" -lcrypto -ldl -o "$WORK/mprotect_fault_probe"

MP_F1_OUT="$(SAFRSSL_FAIL_MPROTECT_CALL=1 LD_PRELOAD="$WORK/fail_mprotect.so" "$WORK/mprotect_fault_probe")"
MP_F2_OUT="$(SAFRSSL_FAIL_MPROTECT_CALL=2 LD_PRELOAD="$WORK/fail_mprotect.so" "$WORK/mprotect_fault_probe")"
echo "  mprotect fault gp1: $MP_F1_OUT"
echo "  mprotect fault gp2: $MP_F2_OUT"
check "$([[ "$MP_F1_OUT" == "rc=0 inited=0 munmap_matched=1 maps_unmapped=1" && "$MP_F2_OUT" == "rc=0 inited=0 munmap_matched=1 maps_unmapped=1" ]] && echo 1 || echo 0)" \
    "Live LD_PRELOAD mprotect(PROT_NONE) fault injection (gp1 & gp2): both fail closed (rc=0, inited=0, exact full-span munmap, 0 residual VMA)"

# Live LD_PRELOAD munmap fault injection on secmemDone: failed munmap returns 0 and RETAINS initialized=1 ownership until retry succeeds
cat > "$WORK/munmap_fault_probe.c" << 'EOF'
#define _POSIX_C_SOURCE 200809L
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <openssl/crypto.h>
static int maps_unmapped(uintptr_t lo, uintptr_t hi) {
    FILE *f = fopen("/proc/self/maps", "r");
    if (!f || lo == 0 || hi <= lo) return 0;
    char line[512];
    int overlap = 0;
    while (fgets(line, sizeof(line), f)) {
        unsigned long long a = 0, b = 0;
        if (sscanf(line, "%llx-%llx", &a, &b) == 2) {
            if ((uintptr_t)a < hi && (uintptr_t)b > lo) { overlap = 1; break; }
        }
    }
    fclose(f);
    return overlap ? 0 : 1;
}
int main(void) {
    uintptr_t (*get_lo)(void) = dlsym(RTLD_DEFAULT, "safrssl_test_get_last_mmap_lo");
    uintptr_t (*get_hi)(void) = dlsym(RTLD_DEFAULT, "safrssl_test_get_last_mmap_hi");
    int init_rc = CRYPTO_secure_malloc_init(65536, 16);
    uintptr_t lo = get_lo ? get_lo() : 0;
    uintptr_t hi = get_hi ? get_hi() : 0;
    int done1 = CRYPTO_secure_malloc_done();
    int inited1 = CRYPTO_secure_malloc_initialized();
    int done2 = CRYPTO_secure_malloc_done();
    int inited2 = CRYPTO_secure_malloc_initialized();
    int gone = maps_unmapped(lo, hi);
    printf("init=%d done1=%d inited1=%d done2=%d inited2=%d gone=%d\n", init_rc, done1, inited1, done2, inited2, gone);
    return ((init_rc == 1 || init_rc == 2) && done1 == 0 && inited1 == 1 && done2 == 1 && inited2 == 0 && gone == 1) ? 0 : 1;
}
EOF
cc -std=c11 -Wall -Wextra -Werror -I"$ROOT_DIR/include" "$WORK/munmap_fault_probe.c" \
    -L"$ROOT_DIR/build" -Wl,-rpath,"$ROOT_DIR/build" -lcrypto -ldl -o "$WORK/munmap_fault_probe"
MM_FAIL_OUT="$(SAFRSSL_FAIL_MUNMAP_ONCE=1 LD_PRELOAD="$WORK/fail_mprotect.so" "$WORK/munmap_fault_probe")"
echo "  munmap fault retry: $MM_FAIL_OUT"
check "$(echo "$MM_FAIL_OUT" | grep -qE '^init=(1|2) done1=0 inited1=1 done2=1 inited2=0 gone=1$' && echo 1 || echo 0)" \
    "Live LD_PRELOAD munmap fault injection on secmemDone: retains ownership on failure (done1=0, inited1=1) and unmaps cleanly on retry (done2=1, inited2=0, gone=1)"

# Combined LD_PRELOAD fault injection: mprotect(PROT_NONE) fails AND cleanup munmap ALSO fails once ->
# init returns 0, initialized stays 0, ownership is retained independently, and retry secmemDone reclaims the full span with 0 residual VMAs
cat > "$WORK/combined_init_cleanup_fault_probe.c" << 'EOF'
#define _POSIX_C_SOURCE 200809L
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <openssl/crypto.h>
static int maps_unmapped(uintptr_t lo, uintptr_t hi) {
    FILE *f = fopen("/proc/self/maps", "r");
    if (!f || lo == 0 || hi <= lo) return 0;
    char line[512];
    int overlap = 0;
    while (fgets(line, sizeof(line), f)) {
        unsigned long long a = 0, b = 0;
        if (sscanf(line, "%llx-%llx", &a, &b) == 2) {
            if ((uintptr_t)a < hi && (uintptr_t)b > lo) { overlap = 1; break; }
        }
    }
    fclose(f);
    return overlap ? 0 : 1;
}
int main(void) {
    int (*get_mm)(void) = dlsym(RTLD_DEFAULT, "safrssl_test_get_munmap_matched");
    uintptr_t (*get_lo)(void) = dlsym(RTLD_DEFAULT, "safrssl_test_get_last_mmap_lo");
    uintptr_t (*get_hi)(void) = dlsym(RTLD_DEFAULT, "safrssl_test_get_last_mmap_hi");
    int init_rc = CRYPTO_secure_malloc_init(65536, 16);
    int inited0 = CRYPTO_secure_malloc_initialized();
    uintptr_t lo = get_lo ? get_lo() : 0;
    uintptr_t hi = get_hi ? get_hi() : 0;
    int gone0 = maps_unmapped(lo, hi);
    int done_retry = CRYPTO_secure_malloc_done();
    int inited1 = CRYPTO_secure_malloc_initialized();
    int mm = get_mm ? get_mm() : -1;
    int gone1 = maps_unmapped(lo, hi);
    printf("init=%d inited0=%d gone0=%d done_retry=%d inited1=%d munmap_matched=%d gone1=%d\n",
           init_rc, inited0, gone0, done_retry, inited1, mm, gone1);
    return (init_rc == 0 && inited0 == 0 && gone0 == 0 && done_retry == 1 && inited1 == 0 && mm == 1 && gone1 == 1) ? 0 : 1;
}
EOF
cc -std=c11 -Wall -Wextra -Werror -I"$ROOT_DIR/include" "$WORK/combined_init_cleanup_fault_probe.c" \
    -L"$ROOT_DIR/build" -Wl,-rpath,"$ROOT_DIR/build" -lcrypto -ldl -o "$WORK/combined_init_cleanup_fault_probe"
COMB_OUT="$(SAFRSSL_FAIL_MPROTECT_CALL=1 SAFRSSL_FAIL_MUNMAP_ONCE=1 LD_PRELOAD="$WORK/fail_mprotect.so" "$WORK/combined_init_cleanup_fault_probe")"
echo "  combined mprotect+munmap fault: $COMB_OUT"
check "$([[ "$COMB_OUT" == "init=0 inited0=0 gone0=0 done_retry=1 inited1=0 munmap_matched=1 gone1=1" ]] && echo 1 || echo 0)" \
    "Combined LD_PRELOAD mprotect+munmap failure retains mapping ownership independently of usability and reclaims full span on retry (0 residual VMAs)"

# Combined fault retry via CRYPTO_secure_malloc_init(): reclaims retained stale mapping first, then initializes cleanly and tears down with 0 residual VMAs
cat > "$WORK/combined_reinit_probe.c" << 'EOF'
#define _POSIX_C_SOURCE 200809L
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <openssl/crypto.h>
static int maps_unmapped(uintptr_t lo, uintptr_t hi) {
    FILE *f = fopen("/proc/self/maps", "r");
    if (!f || lo == 0 || hi <= lo) return 0;
    char line[512];
    int overlap = 0;
    while (fgets(line, sizeof(line), f)) {
        unsigned long long a = 0, b = 0;
        if (sscanf(line, "%llx-%llx", &a, &b) == 2) {
            if ((uintptr_t)a < hi && (uintptr_t)b > lo) { overlap = 1; break; }
        }
    }
    fclose(f);
    return overlap ? 0 : 1;
}
int main(void) {
    int (*get_mm)(void) = dlsym(RTLD_DEFAULT, "safrssl_test_get_munmap_matched");
    uintptr_t (*get_lo)(void) = dlsym(RTLD_DEFAULT, "safrssl_test_get_last_mmap_lo");
    uintptr_t (*get_hi)(void) = dlsym(RTLD_DEFAULT, "safrssl_test_get_last_mmap_hi");
    int init1 = CRYPTO_secure_malloc_init(65536, 16);
    uintptr_t lo1 = get_lo ? get_lo() : 0;
    uintptr_t hi1 = get_hi ? get_hi() : 0;
    int gone1_before = maps_unmapped(lo1, hi1);
    int init2 = CRYPTO_secure_malloc_init(65536, 16);
    int mm_after_init2 = get_mm ? get_mm() : -1;
    uintptr_t lo2 = get_lo ? get_lo() : 0;
    uintptr_t hi2 = get_hi ? get_hi() : 0;
    int inited2 = CRYPTO_secure_malloc_initialized();
    int done2 = CRYPTO_secure_malloc_done();
    int mm_after_done2 = get_mm ? get_mm() : -1;
    int gone1_after = maps_unmapped(lo1, hi1);
    int gone2_after = maps_unmapped(lo2, hi2);
    printf("init1=%d gone1_before=%d init2=%d mm1=%d inited2=%d done2=%d mm2=%d gone1=%d gone2=%d\n",
           init1, gone1_before, init2, mm_after_init2, inited2, done2, mm_after_done2, gone1_after, gone2_after);
    return (init1 == 0 && gone1_before == 0 && (init2 == 1 || init2 == 2) && mm_after_init2 == 1 &&
            inited2 == 1 && done2 == 1 && mm_after_done2 == 2 && gone1_after == 1 && gone2_after == 1) ? 0 : 1;
}
EOF
cc -std=c11 -Wall -Wextra -Werror -I"$ROOT_DIR/include" "$WORK/combined_reinit_probe.c" \
    -L"$ROOT_DIR/build" -Wl,-rpath,"$ROOT_DIR/build" -lcrypto -ldl -o "$WORK/combined_reinit_probe"
REINIT_OUT="$(SAFRSSL_FAIL_MPROTECT_CALL=1 SAFRSSL_FAIL_MUNMAP_ONCE=1 LD_PRELOAD="$WORK/fail_mprotect.so" "$WORK/combined_reinit_probe")"
echo "  combined mprotect+munmap reinit: $REINIT_OUT"
check "$(echo "$REINIT_OUT" | grep -qE '^init1=0 gone1_before=0 init2=(1|2) mm1=1 inited2=1 done2=1 mm2=2 gone1=1 gone2=1$' && echo 1 || echo 0)" \
    "Combined LD_PRELOAD mprotect+munmap retry via CRYPTO_secure_malloc_init reclaims retained mapping before reinitializing (mm1=1, mm2=2, 0 residual VMAs)"

# Repeated reclamation refusal control (SAFRSSL_FAIL_MUNMAP_COUNT=3):
#   1. init1 fails mprotect + munmap #1 -> rc=0, mmap_calls=1, retains mapping
#   2. init2 retries reclaim -> munmap #2 fails -> rc=0, STILL mmap_calls=1 (refuses second mmap!)
#   3. done1 retries reclaim -> munmap #3 fails -> rc=0, STILL retains mapping (gone_mid=0)
#   4. done2 retries reclaim -> munmap #4 succeeds -> rc=1, gone_end=1, inited=0
cat > "$WORK/repeated_reclaim_fault_probe.c" << 'EOF'
#define _POSIX_C_SOURCE 200809L
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <openssl/crypto.h>
static int maps_unmapped(uintptr_t lo, uintptr_t hi) {
    FILE *f = fopen("/proc/self/maps", "r");
    if (!f || lo == 0 || hi <= lo) return 0;
    char line[512];
    int overlap = 0;
    while (fgets(line, sizeof(line), f)) {
        unsigned long long a = 0, b = 0;
        if (sscanf(line, "%llx-%llx", &a, &b) == 2) {
            if ((uintptr_t)a < hi && (uintptr_t)b > lo) { overlap = 1; break; }
        }
    }
    fclose(f);
    return overlap ? 0 : 1;
}
int main(void) {
    int (*get_mmaps)(void) = dlsym(RTLD_DEFAULT, "safrssl_test_get_mmap_calls");
    int (*get_mm)(void) = dlsym(RTLD_DEFAULT, "safrssl_test_get_munmap_matched");
    uintptr_t (*get_lo)(void) = dlsym(RTLD_DEFAULT, "safrssl_test_get_last_mmap_lo");
    uintptr_t (*get_hi)(void) = dlsym(RTLD_DEFAULT, "safrssl_test_get_last_mmap_hi");
    int init1 = CRYPTO_secure_malloc_init(65536, 16);
    uintptr_t lo = get_lo ? get_lo() : 0;
    uintptr_t hi = get_hi ? get_hi() : 0;
    int mmaps1 = get_mmaps ? get_mmaps() : -1;
    int init2 = CRYPTO_secure_malloc_init(65536, 16);
    int mmaps2 = get_mmaps ? get_mmaps() : -1;
    int done1 = CRYPTO_secure_malloc_done();
    int gone_mid = maps_unmapped(lo, hi);
    int done2 = CRYPTO_secure_malloc_done();
    int inited_end = CRYPTO_secure_malloc_initialized();
    int mm = get_mm ? get_mm() : -1;
    int gone_end = maps_unmapped(lo, hi);
    printf("init1=%d mmaps1=%d init2=%d mmaps2=%d done1=%d gone_mid=%d done2=%d inited=%d mm=%d gone_end=%d\n",
           init1, mmaps1, init2, mmaps2, done1, gone_mid, done2, inited_end, mm, gone_end);
    return (init1 == 0 && mmaps1 == 1 && init2 == 0 && mmaps2 == 1 &&
            done1 == 0 && gone_mid == 0 && done2 == 1 && inited_end == 0 && mm == 1 && gone_end == 1) ? 0 : 1;
}
EOF
cc -std=c11 -Wall -Wextra -Werror -I"$ROOT_DIR/include" "$WORK/repeated_reclaim_fault_probe.c" \
    -L"$ROOT_DIR/build" -Wl,-rpath,"$ROOT_DIR/build" -lcrypto -ldl -o "$WORK/repeated_reclaim_fault_probe"
REP_OUT="$(SAFRSSL_FAIL_MPROTECT_CALL=1 SAFRSSL_FAIL_MUNMAP_COUNT=3 LD_PRELOAD="$WORK/fail_mprotect.so" "$WORK/repeated_reclaim_fault_probe")"
echo "  repeated reclaim fault: $REP_OUT"
check "$([[ "$REP_OUT" == "init1=0 mmaps1=1 init2=0 mmaps2=1 done1=0 gone_mid=0 done2=1 inited=0 mm=1 gone_end=1" ]] && echo 1 || echo 0)" \
    "Repeated LD_PRELOAD munmap failures (count=3): secmemInit refuses second mmap & secmemDone retains ownership until 4th munmap succeeds"

# SafrSSL#55: Live LD_PRELOAD madvise(MADV_DONTDUMP=16) and madvise(MADV_WIPEONFORK=18) fault injection ->
# both return OpenSSL rc=2 (initialized=1, unaffected advisory still set in /proc/self/smaps, clean full-span teardown)
cat > "$WORK/madvise_fault_probe.c" << 'EOF'
#define _POSIX_C_SOURCE 200809L
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <openssl/crypto.h>
static int smaps_has_vmflag(uintptr_t addr, size_t len, const char *flag) {
    FILE *f = fopen("/proc/self/smaps", "r");
    if (!f) return -1;
    char line[512];
    int in_vma = 0, found = 0;
    uintptr_t end = addr + len;
    size_t flen = strlen(flag);
    while (fgets(line, sizeof(line), f)) {
        unsigned long long lo = 0, hi = 0;
        char perms[8] = {0};
        if (sscanf(line, "%llx-%llx %7s", &lo, &hi, perms) == 3 && strlen(perms) == 4 && strchr(line, '-') != NULL) {
            in_vma = ((uintptr_t)lo <= addr && (uintptr_t)hi >= end) ? 1 : 0;
        } else if (in_vma && strncmp(line, "VmFlags:", 8) == 0) {
            const char *p = line + 8;
            while (*p) {
                while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r') p++;
                if (!*p) break;
                const char *tok = p;
                while (*p && *p != ' ' && *p != '\t' && *p != '\n' && *p != '\r') p++;
                if ((size_t)(p - tok) == flen && memcmp(tok, flag, flen) == 0) { found = 1; break; }
            }
            break;
        }
    }
    fclose(f);
    return found;
}
static int maps_unmapped(uintptr_t lo, uintptr_t hi) {
    FILE *f = fopen("/proc/self/maps", "r");
    if (!f || lo == 0 || hi <= lo) return 0;
    char line[512];
    int overlap = 0;
    while (fgets(line, sizeof(line), f)) {
        unsigned long long a = 0, b = 0;
        if (sscanf(line, "%llx-%llx", &a, &b) == 2) {
            if ((uintptr_t)a < hi && (uintptr_t)b > lo) { overlap = 1; break; }
        }
    }
    fclose(f);
    return overlap ? 0 : 1;
}
int main(void) {
    uintptr_t (*get_lo)(void) = dlsym(RTLD_DEFAULT, "safrssl_test_get_last_mmap_lo");
    uintptr_t (*get_hi)(void) = dlsym(RTLD_DEFAULT, "safrssl_test_get_last_mmap_hi");
    int rc = CRYPTO_secure_malloc_init(65536, 16);
    int inited = CRYPTO_secure_malloc_initialized();
    unsigned char *p = (unsigned char *)CRYPTO_secure_malloc(16, __FILE__, __LINE__);
    int has_dd = p ? smaps_has_vmflag((uintptr_t)p, 65536U, "dd") : -1;
    int has_wf = p ? smaps_has_vmflag((uintptr_t)p, 65536U, "wf") : -1;
    if (p) CRYPTO_secure_clear_free(p, 16, __FILE__, __LINE__);
    uintptr_t lo = get_lo ? get_lo() : 0;
    uintptr_t hi = get_hi ? get_hi() : 0;
    int done = CRYPTO_secure_malloc_done();
    int gone = maps_unmapped(lo, hi);
    printf("rc=%d inited=%d dd=%d wf=%d done=%d gone=%d\n", rc, inited, has_dd, has_wf, done, gone);
    return (rc == 2 && inited == 1 && done == 1 && gone == 1) ? 0 : 1;
}
EOF
cc -std=c11 -Wall -Wextra -Werror -I"$ROOT_DIR/include" "$WORK/madvise_fault_probe.c" \
    -L"$ROOT_DIR/build" -Wl,-rpath,"$ROOT_DIR/build" -lcrypto -ldl -o "$WORK/madvise_fault_probe"
MADV_DD_OUT="$(SAFRSSL_FAIL_MADVISE_ADVICE=16 LD_PRELOAD="$WORK/fail_mprotect.so" "$WORK/madvise_fault_probe")"
MADV_WF_OUT="$(SAFRSSL_FAIL_MADVISE_ADVICE=18 LD_PRELOAD="$WORK/fail_mprotect.so" "$WORK/madvise_fault_probe")"
echo "  madvise fault MADV_DONTDUMP:   $MADV_DD_OUT"
echo "  madvise fault MADV_WIPEONFORK: $MADV_WF_OUT"
check "$([[ "$MADV_DD_OUT" == "rc=2 inited=1 dd=0 wf=1 done=1 gone=1" && "$MADV_WF_OUT" == "rc=2 inited=1 dd=1 wf=0 done=1 gone=1" ]] && echo 1 || echo 0)" \
    "SafrSSL#55: LD_PRELOAD madvise(MADV_DONTDUMP/MADV_WIPEONFORK) failures each return rc=2 with isolated VmFlags (dd/wf) and clean full-span teardown"

cat > "$WORK/evp_nodig_diff.c" << 'EOF'
#include <stdio.h>
#include <openssl/evp.h>
#include <openssl/err.h>
static void probe_one(const char *tag, int r) {
    unsigned long e = ERR_get_error();
    const char *s = ERR_reason_error_string(e);
    printf("%s:ret=%d lib=%d reason=%d str=%s\n", tag, r, ERR_GET_LIB(e), ERR_GET_REASON(e), s ? s : "(null)");
}
static void probe_pack(const char *tag, int lib, int reason) {
    unsigned long e = ERR_PACK(lib, 0, reason);
    const char *ls = ERR_lib_error_string(e);
    const char *s = ERR_reason_error_string(e);
    char buf[160];
    ERR_error_string_n(e, buf, sizeof(buf));
    printf("%s:lib=%s|reason=%s|full=%s\n", tag, ls ? ls : "(null)", s ? s : "(null)", buf);
}
static void probe_raw(const char *tag, unsigned long e) {
    const char *ls = ERR_lib_error_string(e);
    const char *s = ERR_reason_error_string(e);
    char buf[160];
    ERR_error_string_n(e, buf, sizeof(buf));
    printf("%s:lib=%s|reason=%s|full=%s\n", tag, ls ? ls : "(null)", s ? s : "(null)", buf);
}
int main(void) {
    /* Independent fresh and reset contexts for EVP_DigestInit_ex vs EVP_DigestInit_ex2 */
    EVP_MD_CTX *c1 = EVP_MD_CTX_new();
    probe_one("fresh_ex", EVP_DigestInit_ex(c1, NULL, NULL));
    EVP_MD_CTX_free(c1);

    EVP_MD_CTX *c2 = EVP_MD_CTX_new();
    probe_one("fresh_ex2", EVP_DigestInit_ex2(c2, NULL, NULL));
    EVP_MD_CTX_free(c2);

    EVP_MD_CTX *c3 = EVP_MD_CTX_new();
    int s3 = EVP_DigestInit_ex(c3, EVP_sha256(), NULL);
    int r3 = EVP_MD_CTX_reset(c3);
    printf("reset_prep_ex:%d:%d\n", s3, r3);
    probe_one("reset_ex", EVP_DigestInit_ex(c3, NULL, NULL));
    EVP_MD_CTX_free(c3);

    EVP_MD_CTX *c4 = EVP_MD_CTX_new();
    int s4 = EVP_DigestInit_ex2(c4, EVP_sha256(), NULL);
    int r4 = EVP_MD_CTX_reset(c4);
    printf("reset_prep_ex2:%d:%d\n", s4, r4);
    probe_one("reset_ex2", EVP_DigestInit_ex2(c4, NULL, NULL));
    EVP_MD_CTX_free(c4);

    /* Cross-library qualification across ALL 9 declared ERR_LIB_* libraries + lib=0/99/200 + common 264/265 + ERR_SYSTEM_FLAG */
    probe_pack("pack_none_139", ERR_LIB_NONE, 139);
    probe_pack("pack_sys_139", ERR_LIB_SYS, 139);
    probe_pack("pack_evp_139", ERR_LIB_EVP, 139);
    probe_pack("pack_x509_139", ERR_LIB_X509, 139);
    probe_pack("pack_crypto_139", ERR_LIB_CRYPTO, 139);
    probe_pack("pack_ssl_139", ERR_LIB_SSL, 139);
    probe_pack("pack_bio_139", ERR_LIB_BIO, 139);
    probe_pack("pack_rand_139", ERR_LIB_RAND, 139);
    probe_pack("pack_cms_139", ERR_LIB_CMS, 139);
    probe_pack("pack_lib0_139", 0, 139);
    probe_pack("pack_lib99_139", 99, 139);
    probe_pack("pack_lib200_139", 200, 139);
    probe_pack("pack_crypto_264", ERR_LIB_CRYPTO, ERR_R_INVALID_PROVIDER_FUNCTIONS);
    probe_pack("pack_crypto_265", ERR_LIB_CRYPTO, ERR_R_INTERRUPTED_OR_CANCELLED);
    probe_pack("pack_evp_264", ERR_LIB_EVP, ERR_R_INVALID_PROVIDER_FUNCTIONS);
    probe_pack("pack_evp_265", ERR_LIB_EVP, ERR_R_INTERRUPTED_OR_CANCELLED);
    probe_pack("pack_none_264", ERR_LIB_NONE, ERR_R_INVALID_PROVIDER_FUNCTIONS);
    probe_pack("pack_sys_264", ERR_LIB_SYS, ERR_R_INVALID_PROVIDER_FUNCTIONS);
    probe_pack("pack_lib99_264", 99, ERR_R_INVALID_PROVIDER_FUNCTIONS);
    probe_pack("pack_lib99_265", 99, ERR_R_INTERRUPTED_OR_CANCELLED);
    probe_pack("pack_264_badflag", ERR_LIB_CRYPTO, 264 | ERR_RFLAG_COMMON);
    probe_pack("pack_265_badflag", ERR_LIB_CRYPTO, 265 | ERR_R_FATAL);
    probe_raw("raw_sysflag_264", ERR_SYSTEM_FLAG | (unsigned long)ERR_R_INVALID_PROVIDER_FUNCTIONS);
    probe_raw("raw_sysflag_265", ERR_SYSTEM_FLAG | (unsigned long)ERR_R_INTERRUPTED_OR_CANCELLED);
    probe_raw("raw_sys_eacces", ERR_SYSTEM_FLAG | 13UL);
    probe_raw("raw_sys_enoent", ERR_SYSTEM_FLAG | 2UL);
    probe_raw("raw_sys_eacces_flag", ERR_SYSTEM_FLAG | 13UL | (unsigned long)ERR_RFLAG_FATAL);
    probe_raw("raw_sys_hi24", ERR_SYSTEM_FLAG | 0x01000001UL);
    probe_raw("raw_sys_hi24_flag", ERR_SYSTEM_FLAG | 0x01040001UL);
    probe_raw("raw_sys_max", 0xFFFFFFFFUL);
    /* Short-buffer (32B) + exact-fit OpenSSL 3.5 boundaries across declared, system & unknown libs */
    char s32_evp[32], s32_crypto[32], f55[55], f56[56], f57[57], c54[54], c55[55];
    char r67[67], r68[68], m45[45], m46[46], cf54[54], cf55[55], cf160[160];
    char n44[44], n45[45], nf44[44], nf45[45], sy43[43], sy44[44], u36[36], u37[37], p69[69], p70[70], q67[67], q68[68];
    char ea49[49], ea50[50], en57[57], en58[58], hi48[48], hi49[49];
    ERR_error_string_n(ERR_PACK(ERR_LIB_EVP, 0, 139), s32_evp, sizeof(s32_evp));
    ERR_error_string_n(ERR_PACK(ERR_LIB_CRYPTO, 0, 139), s32_crypto, sizeof(s32_crypto));
    ERR_error_string_n(ERR_PACK(ERR_LIB_EVP, 0, 139), f55, sizeof(f55));
    ERR_error_string_n(ERR_PACK(ERR_LIB_EVP, 0, 139), f56, sizeof(f56));
    ERR_error_string_n(ERR_PACK(ERR_LIB_EVP, 0, 139), f57, sizeof(f57));
    ERR_error_string_n(ERR_PACK(ERR_LIB_CRYPTO, 0, 139), c54, sizeof(c54));
    ERR_error_string_n(ERR_PACK(ERR_LIB_CRYPTO, 0, 139), c55, sizeof(c55));
    ERR_error_string_n(ERR_PACK(ERR_LIB_RAND, 0, 139), r67, sizeof(r67));
    ERR_error_string_n(ERR_PACK(ERR_LIB_RAND, 0, 139), r68, sizeof(r68));
    ERR_error_string_n(ERR_PACK(ERR_LIB_CMS, 0, 139), m45, sizeof(m45));
    ERR_error_string_n(ERR_PACK(ERR_LIB_CMS, 0, 139), m46, sizeof(m46));
    unsigned long ef = ERR_PACK(ERR_LIB_CRYPTO, 0, 139 | ERR_RFLAG_FATAL);
    ERR_error_string_n(ef, cf54, sizeof(cf54));
    ERR_error_string_n(ef, cf55, sizeof(cf55));
    ERR_error_string_n(ef, cf160, sizeof(cf160));
    ERR_error_string_n(ERR_PACK(ERR_LIB_NONE, 0, 139), n44, sizeof(n44));
    ERR_error_string_n(ERR_PACK(ERR_LIB_NONE, 0, 139), n45, sizeof(n45));
    ERR_error_string_n(ERR_PACK(ERR_LIB_NONE, 0, 139 | ERR_RFLAG_FATAL), nf44, sizeof(nf44));
    ERR_error_string_n(ERR_PACK(ERR_LIB_NONE, 0, 139 | ERR_RFLAG_FATAL), nf45, sizeof(nf45));
    ERR_error_string_n(ERR_PACK(ERR_LIB_SYS, 0, 139), sy43, sizeof(sy43));
    ERR_error_string_n(ERR_PACK(ERR_LIB_SYS, 0, 139), sy44, sizeof(sy44));
    ERR_error_string_n(ERR_PACK(99, 0, 139), u36, sizeof(u36));
    ERR_error_string_n(ERR_PACK(99, 0, 139), u37, sizeof(u37));
    ERR_error_string_n(ERR_PACK(ERR_LIB_CRYPTO, 0, ERR_R_INVALID_PROVIDER_FUNCTIONS), p69, sizeof(p69));
    ERR_error_string_n(ERR_PACK(ERR_LIB_CRYPTO, 0, ERR_R_INVALID_PROVIDER_FUNCTIONS), p70, sizeof(p70));
    ERR_error_string_n(ERR_PACK(ERR_LIB_CRYPTO, 0, ERR_R_INTERRUPTED_OR_CANCELLED), q67, sizeof(q67));
    ERR_error_string_n(ERR_PACK(ERR_LIB_CRYPTO, 0, ERR_R_INTERRUPTED_OR_CANCELLED), q68, sizeof(q68));
    ERR_error_string_n(ERR_SYSTEM_FLAG | 13UL, ea49, sizeof(ea49));
    ERR_error_string_n(ERR_SYSTEM_FLAG | 13UL, ea50, sizeof(ea50));
    ERR_error_string_n(ERR_SYSTEM_FLAG | 2UL, en57, sizeof(en57));
    ERR_error_string_n(ERR_SYSTEM_FLAG | 2UL, en58, sizeof(en58));
    ERR_error_string_n(ERR_SYSTEM_FLAG | 0x01000001UL, hi48, sizeof(hi48));
    ERR_error_string_n(ERR_SYSTEM_FLAG | 0x01000001UL, hi49, sizeof(hi49));
    printf("short32_evp=%s\nshort32_crypto=%s\nfit55_evp=%s\nfit56_evp=%s\nfit57_evp=%s\nfit54_crypto=%s\nfit55_crypto=%s\nfit67_rand=%s\nfit68_rand=%s\nfit45_cms=%s\nfit46_cms=%s\ncflag54=%s\ncflag55=%s\ncflag160=%s\nnone44=%s\nnone45=%s\nnonef44=%s\nnonef45=%s\nsys43=%s\nsys44=%s\nunk36=%s\nunk37=%s\np264_69=%s\np264_70=%s\np265_67=%s\np265_68=%s\nea49=%s\nea50=%s\nen57=%s\nen58=%s\nhi48=%s\nhi49=%s\n",
           s32_evp, s32_crypto, f55, f56, f57, c54, c55, r67, r68, m45, m46, cf54, cf55, cf160,
           n44, n45, nf44, nf45, sy43, sy44, u36, u37, p69, p70, q67, q68,
           ea49, ea50, en57, en58, hi48, hi49);
    return 0;
}
EOF
cc -std=c11 -Wall -Wextra -Werror -I/usr/include/openssl-3 "$WORK/evp_nodig_diff.c" /usr/lib/libcrypto.so.3 -o "$WORK/evp_nodig_diff"
NODIG_STOCK="$(LC_ALL=C "$WORK/evp_nodig_diff")"
NODIG_SAFE="$(LC_ALL=C LD_LIBRARY_PATH="$ROOT_DIR/build" "$WORK/evp_nodig_diff")"
echo "  evp_nodig stock:   $(echo "$NODIG_STOCK" | tr '\n' ' ')"
echo "  evp_nodig safrssl: $(echo "$NODIG_SAFE" | tr '\n' ' ')"
check "$(echo "$NODIG_STOCK" | grep -qxF 'fresh_ex:ret=0 lib=6 reason=139 str=no digest set' && \
    echo "$NODIG_STOCK" | grep -qxF 'fresh_ex2:ret=0 lib=6 reason=139 str=no digest set' && \
    echo "$NODIG_STOCK" | grep -qxF 'reset_ex:ret=0 lib=6 reason=139 str=no digest set' && \
    echo "$NODIG_STOCK" | grep -qxF 'reset_ex2:ret=0 lib=6 reason=139 str=no digest set' && \
    echo "$NODIG_STOCK" | grep -qxF 'pack_none_139:lib=unknown library|reason=(null)|full=error:0080008B:unknown library::reason(139)' && \
    echo "$NODIG_STOCK" | grep -qxF 'pack_crypto_264:lib=common libcrypto routines|reason=invalid provider functions|full=error:078C0108:common libcrypto routines::invalid provider functions' && \
    echo "$NODIG_STOCK" | grep -qxF 'pack_crypto_265:lib=common libcrypto routines|reason=interrupted or cancelled|full=error:07880109:common libcrypto routines::interrupted or cancelled' && \
    echo "$NODIG_STOCK" | grep -qxF 'pack_lib99_139:lib=(null)|reason=(null)|full=error:3180008B:lib(99)::reason(139)' && \
    echo "$NODIG_STOCK" | grep -qxF 'raw_sys_eacces:lib=system library|reason=(null)|full=error:8000000D:system library::Permission denied' && \
    echo "$NODIG_STOCK" | grep -qxF 'raw_sys_hi24:lib=system library|reason=(null)|full=error:81000001:system library::reason(16777217)' && \
    echo "$NODIG_STOCK" | grep -qxF 'ea49=err:8000000d:2:0:d' && \
    echo "$NODIG_STOCK" | grep -qxF 'ea50=error:8000000D:system library::Permission denied' && \
    [[ "$NODIG_SAFE" == "$NODIG_STOCK" ]] && echo 1 || echo 0)" \
    "Differential EVP_DigestInit_ex/ex2 + ALL 9 ERR_LIB_* + unknown lib(N) + common 264/265 + ERR_SYSTEM_FLAG strerror_r/high-bit matches stock OpenSSL 3.5 byte-exact"

echo "=== 7. Fail-closed Composer .fbare manifest rejection controls (status + CCS8424 + exact reason + no output) ==="
run_fbare_neg() {
    local bare="$1" proj="$2" out="$3" reason="$4" desc="$5"
    local log="$WORK/neg_$(basename "$out").log"
    set +e
    clef compile --no-cache --shared --export-bare "$bare" "$proj" -o "$out" > "$log" 2>&1
    local rc=$?
    set -e
    check "$([[ "$rc" -ne 0 && ! -e "$out" ]] && grep -q 'CCS8424' "$log" && grep -qF "$reason" "$log" && echo 1 || echo 0)" \
        "Negative: $desc (rc=$rc, CCS8424 + '$reason', no artifact)"
}

# 7a. Bad magic
cp exports/libcrypto.fbare "$WORK/bad_magic.fbare"
printf '\x00\x00\x00\x00' | dd of="$WORK/bad_magic.fbare" bs=1 count=4 conv=notrunc 2>/dev/null
run_fbare_neg "$WORK/bad_magic.fbare" src/CAbi/SafrSSL.LibCrypto.fidproj "$WORK/bad_magic.so" "invalid .fbare magic" "corrupt .fbare magic rejected fail-closed"

# 7b. Trailing garbage bytes
cp exports/libcrypto.fbare "$WORK/trailing.fbare"
printf '\xde\xad\xbe\xef' >> "$WORK/trailing.fbare"
run_fbare_neg "$WORK/trailing.fbare" src/CAbi/SafrSSL.LibCrypto.fidproj "$WORK/trailing.so" "trailing bytes" "trailing bytes in .fbare rejected fail-closed"

# 7c. Truncated manifest (10 bytes: after magic+version, before exports table)
head -c 10 exports/libcrypto.fbare > "$WORK/trunc.fbare"
run_fbare_neg "$WORK/trunc.fbare" src/CAbi/SafrSSL.LibCrypto.fidproj "$WORK/trunc.so" "truncated .fbare descriptor before exports table" "truncated .fbare rejected fail-closed"

# 7d. Semantic manifest mismatch: valid framing & magic, unknown exported symbol name
sed 's/OpenSSL_version_num/NoSuchCExportSym_xx/g' exports/libcrypto.fbare > "$WORK/bad_sym.fbare"
run_fbare_neg "$WORK/bad_sym.fbare" src/CAbi/SafrSSL.LibCrypto.fidproj "$WORK/bad_sym.so" "export symbol not found in Clef module: NoSuchCExportSym_xx" "semantic unknown symbol in .fbare rejected fail-closed"

# 7e-7j. Binary mutation helper covering AccessTag, CountedBy ordinal/carrier, format version, ExtentTag, NullabilityTag
cat > "$WORK/corrupt_fbare.c" << 'EOF'
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
static size_t read_uv(const uint8_t *b, size_t n, size_t off, uint64_t *v) {
    uint64_t r = 0; unsigned s = 0;
    while (off < n) { uint8_t c = b[off++]; r |= (uint64_t)(c & 0x7f) << s; if (!(c & 0x80)) { *v = r; return off; } s += 7; }
    return n + 1;
}
int main(int argc, char **argv) {
    if (argc != 4) return 2;
    int mode = atoi(argv[1]);
    FILE *f = fopen(argv[2], "rb"); if (!f) return 2;
    fseek(f, 0, SEEK_END); long sz = ftell(f); fseek(f, 0, SEEK_SET);
    uint8_t *buf = malloc((size_t)sz); size_t n = fread(buf, 1, (size_t)sz, f); fclose(f);
    if (mode == 4) {
        buf[4] = 9;                   /* unsupported .fbare format version != 2 */
    } else {
        const char *needle = "CRYPTO_memcmp"; size_t nl = strlen(needle);
        size_t pos = 0, found = 0;
        for (size_t i = 0; i + nl + 16 < n; i++) {
            if (memcmp(buf + i, needle, nl) == 0 && i > 0 && buf[i - 1] == nl) { pos = i + nl; found = 1; break; }
        }
        if (!found) return 3;
        uint64_t tmp = 0;
        pos = read_uv(buf, n, pos, &tmp); /* ClefParamCount */
        pos = read_uv(buf, n, pos, &tmp); /* ParamCount */
        /* Param 0 (in_a): ct(u8), aux(zigzag), rt(u8), at(u8), et(u8), ea(zigzag), nt(u8) */
        pos += 1;                         /* ct */
        pos = read_uv(buf, n, pos, &tmp); /* aux */
        pos += 1;                         /* rt */
        size_t at_off = pos; pos += 1;
        size_t et_off = pos; pos += 1;
        size_t ea_off = pos; pos = read_uv(buf, n, pos, &tmp);
        size_t nt_off = pos;
        if (mode == 1) {
            buf[at_off] = 7;              /* invalid AccessTag > 2 */
        } else if (mode == 2) {
            if (buf[et_off] != 2) return 4;
            buf[ea_off] = 18;             /* zigzag(+9): out-of-range CountedBy target ordinal (>= 3) */
        } else if (mode == 3) {
            if (buf[et_off] != 2) return 4;
            buf[ea_off] = 2;              /* zigzag(+1): points to non-integer pointer param in_b */
        } else if (mode == 5) {
            buf[et_off] = 9;              /* invalid ExtentTag > 3 */
        } else if (mode == 6) {
            buf[nt_off] = 5;              /* invalid NullabilityTag > 1 */
        }
    }
    FILE *o = fopen(argv[3], "wb"); if (!o) return 2;
    fwrite(buf, 1, n, o); fclose(o); free(buf); return 0;
}
EOF
cc -std=c11 -Wall -Wextra -Werror "$WORK/corrupt_fbare.c" -o "$WORK/corrupt_fbare"

"$WORK/corrupt_fbare" 1 exports/libcrypto.fbare "$WORK/bad_acc.fbare"
run_fbare_neg "$WORK/bad_acc.fbare" src/CAbi/SafrSSL.LibCrypto.fidproj "$WORK/bad_acc.so" "invalid boundary access tag in .fbare" "invalid AccessTag (>2) in .fbare rejected fail-closed"

"$WORK/corrupt_fbare" 2 exports/libcrypto.fbare "$WORK/bad_ord.fbare"
run_fbare_neg "$WORK/bad_ord.fbare" src/CAbi/SafrSSL.LibCrypto.fidproj "$WORK/bad_ord.so" "invalid CountedBy target ordinal in .fbare" "out-of-range CountedBy ordinal in .fbare rejected fail-closed"

"$WORK/corrupt_fbare" 3 exports/libcrypto.fbare "$WORK/bad_car.fbare"
run_fbare_neg "$WORK/bad_car.fbare" src/CAbi/SafrSSL.LibCrypto.fidproj "$WORK/bad_car.so" "CountedBy target parameter is not an integer carrier" "non-integer CountedBy target carrier in .fbare rejected fail-closed"

"$WORK/corrupt_fbare" 4 exports/libcrypto.fbare "$WORK/bad_ver.fbare"
run_fbare_neg "$WORK/bad_ver.fbare" src/CAbi/SafrSSL.LibCrypto.fidproj "$WORK/bad_ver.so" "unsupported .fbare format version (expected 2 or 3)" "unsupported .fbare format version (!=2,3) rejected fail-closed"

"$WORK/corrupt_fbare" 5 exports/libcrypto.fbare "$WORK/bad_ext.fbare"
run_fbare_neg "$WORK/bad_ext.fbare" src/CAbi/SafrSSL.LibCrypto.fidproj "$WORK/bad_ext.so" "invalid boundary extent tag in .fbare" "invalid ExtentTag (>3) in .fbare rejected fail-closed"

"$WORK/corrupt_fbare" 6 exports/libcrypto.fbare "$WORK/bad_null.fbare"
run_fbare_neg "$WORK/bad_null.fbare" src/CAbi/SafrSSL.LibCrypto.fidproj "$WORK/bad_null.so" "invalid boundary nullability tag in .fbare" "invalid NullabilityTag (>1) in .fbare rejected fail-closed"

# 7k-7p. Composer semantic validation paths (arity, [<Abi>] mismatch, non-int param, void/non-void ret, duplicate, ambiguous)
cat > "$WORK/mini_neg.h" << 'EOF'
int mini_add(int a, int b);
void mini_noop(int x);
EOF
cat > "$WORK/mini_neg.toml" << 'EOF'
[library]
module = "MiniNeg"
name = "mini"
headers = ["mini_neg.h"]
functions = ["mini_add", "mini_noop"]
EOF
"$FARSCAPE_BIN" export "$WORK/mini_neg.toml" --header "$WORK/mini_neg.h" \
    --out "$WORK/MiniOk.clef" --bare-out "$WORK/mini_ok.fbare" --impl-module MiniImpl >/dev/null

# Arity mismatch
cat > "$WORK/mini_arity.clef" << 'EOF'
module MiniNeg
let mini_add ([<Abi(Sint32)>] a: int) : int = a
let mini_noop ([<Abi(Sint32)>] x: int) : unit = ()
EOF
run_fbare_neg "$WORK/mini_ok.fbare" "$WORK/mini_arity.clef" "$WORK/mini_arity.so" "C-ABI export arity mismatch for mini_add" "wrong parameter count in Clef export rejected fail-closed"

# [<Abi(...)>] mismatch
cat > "$WORK/mini_abi.clef" << 'EOF'
module MiniNeg
let mini_add ([<Abi(Uint64)>] a: int) ([<Abi(Sint32)>] b: int) : int = a + b
let mini_noop ([<Abi(Sint32)>] x: int) : unit = ()
EOF
run_fbare_neg "$WORK/mini_ok.fbare" "$WORK/mini_abi.clef" "$WORK/mini_abi.so" "mismatch against .fbare for mini_add" "[<Abi(...)>] mismatch against .fbare rejected fail-closed"

# Non-int Clef parameter
cat > "$WORK/mini_nonint.clef" << 'EOF'
module MiniNeg
let mini_add (a: string) ([<Abi(Sint32)>] b: int) : int = a.Length + b
let mini_noop ([<Abi(Sint32)>] x: int) : unit = ()
EOF
run_fbare_neg "$WORK/mini_ok.fbare" "$WORK/mini_nonint.clef" "$WORK/mini_nonint.so" "C-ABI export parameter must have Clef type int: mini_add" "non-int Clef export parameter rejected fail-closed"

# Non-void return type mismatch (returns unit instead of int)
cat > "$WORK/mini_ret.clef" << 'EOF'
module MiniNeg
let mini_add ([<Abi(Sint32)>] a: int) ([<Abi(Sint32)>] b: int) : unit = ()
let mini_noop ([<Abi(Sint32)>] x: int) : unit = ()
EOF
run_fbare_neg "$WORK/mini_ok.fbare" "$WORK/mini_ret.clef" "$WORK/mini_ret.so" "C-ABI non-void export must return int: mini_add" "non-void export returning unit rejected fail-closed"

# Duplicate export symbol in .fbare (patch second symbol name 'mini_noop' -> 'mini_add' of same length via small C patcher)
cat > "$WORK/dup_fbare.c" << 'EOF'
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
int main(int argc, char **argv) {
    if (argc != 3) return 2;
    FILE *f = fopen(argv[1], "rb"); if (!f) return 2;
    fseek(f, 0, SEEK_END); long sz = ftell(f); fseek(f, 0, SEEK_SET);
    unsigned char *b = malloc((size_t)sz); size_t n = fread(b, 1, (size_t)sz, f); fclose(f);
    /* Replace length-prefixed "mini_noop" (9 bytes) with length-prefixed "mini_add" (8 bytes) by shifting tail left 1 byte */
    const char *src = "mini_noop", *dst = "mini_add";
    for (size_t i = 1; i + 9 <= n; i++) {
        if (b[i - 1] == 9 && memcmp(b + i, src, 9) == 0) {
            b[i - 1] = 8;
            memcpy(b + i, dst, 8);
            memmove(b + i + 8, b + i + 9, n - (i + 9));
            n -= 1;
            break;
        }
    }
    FILE *o = fopen(argv[2], "wb"); if (!o) return 2;
    fwrite(b, 1, n, o); fclose(o); free(b); return 0;
}
EOF
cc -std=c11 -Wall -Wextra -Werror "$WORK/dup_fbare.c" -o "$WORK/dup_fbare"
"$WORK/dup_fbare" "$WORK/mini_ok.fbare" "$WORK/mini_dup.fbare"
cat > "$WORK/mini_good.clef" << 'EOF'
module MiniNeg
let mini_add ([<Abi(Sint32)>] a: int) ([<Abi(Sint32)>] b: int) : int = a + b
let mini_noop ([<Abi(Sint32)>] x: int) : unit = ()
EOF
run_fbare_neg "$WORK/mini_dup.fbare" "$WORK/mini_good.clef" "$WORK/mini_dup.so" "duplicate export symbol in .fbare manifest: mini_add" "duplicate export symbol in .fbare rejected fail-closed"

# Ambiguous export symbol across two modules
cat > "$WORK/mini_amb_a.clef" << 'EOF'
module MiniAmbA
let mini_add ([<Abi(Sint32)>] a: int) ([<Abi(Sint32)>] b: int) : int = a + b
let mini_noop ([<Abi(Sint32)>] x: int) : unit = ()
EOF
cat > "$WORK/mini_amb_b.clef" << 'EOF'
module MiniAmbB
let mini_add ([<Abi(Sint32)>] a: int) ([<Abi(Sint32)>] b: int) : int = a - b
EOF
cat > "$WORK/mini_amb.fidproj" << 'EOF'
[package]
name = "MiniAmb"
version = "0.1.0"
[build]
sources = ["mini_amb_a.clef", "mini_amb_b.clef"]
EOF
run_fbare_neg "$WORK/mini_ok.fbare" "$WORK/mini_amb.fidproj" "$WORK/mini_amb.so" "ambiguous export symbol across multiple modules" "ambiguous export symbol across multiple modules rejected fail-closed"

echo "=== Artifact SHA-256 Binding ==="
sha256sum build/libcrypto.so.3 build/libcrypto.a exports/libcrypto.fbare
echo "=== SafrSSL#11 Gate Summary: passed=$PASS, failed=$FAIL ==="
[[ "$FAIL" -eq 0 ]]
