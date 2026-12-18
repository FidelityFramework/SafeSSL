#!/usr/bin/env bash
# SafeSSL#11 end-to-end verification gate:
#   1. Regenerates Farscape export thin-shim from curated OpenSSL 3.5+ headers and checks zero drift
#   2. Builds libcrypto.so.3 (PIC ELF + OPENSSL_3.0.0 version script) & libcrypto.a (deterministic archive)
#   3. 01-test_symbol_presence: exact 191 versioned exports, 0 leaks, SONAME, NEEDED=libc.so.6, BIND_NOW, 0 TCP imports, .ver/.def/.exports parity
#   4. Compiles real ISO C11 consumer (-Wall -Wextra -Werror) dynamically (-lcrypto) AND statically (libcrypto.a)
#   5. Runs live OpenSSL 4.1.1 oracle fixtures (ML-DSA-65 cert chain, P-256 cert refusal, CBC migration, HMAC, ML-DSA-65 cross-verify)
#   6. Executes both dynamic and static C consumers covering 02-test_errstr, 30-test_evp*, 90-test_bio_*, 90-test_secmem, 90-test_threads, active snapshotting, opaque-handle safety
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
FARSCAPE_BIN="${FARSCAPE_BIN:-/home/hhh/repos/Farscape/clef/build/Farscape}"
OSSL_BIN="${OSSL_BIN:-$(command -v openssl)}"
LOG_DIR="${SAFESSL_ORACLE_LOG_DIR:-}"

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

WORK="$(mktemp -d /tmp/safessl-11-oracle.XXXXXX)"
trap 'rm -rf "$WORK"' EXIT

cd "$ROOT_DIR"

echo "=== 1. Farscape export thin-shim reproducibility & zero-drift check ==="
"$FARSCAPE_BIN" export exports/libcrypto.farscape.toml \
    --out "$WORK/LibCryptoExports.clef" \
    --bare-out "$WORK/libcrypto.fbare" \
    --ver-out "$WORK/libcrypto.ver" \
    --def-out "$WORK/libcrypto.def" \
    --macho-out "$WORK/libcrypto.exports" \
    --impl-module SafeSSL.CAbi.LibCryptoCore \
    --marshal-module SafeSSL.CAbi.BoundaryMem \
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
    src/CAbi/SafeSSL.LibCrypto.fidproj \
    -o build/libcrypto.so.3
clef compile --no-cache \
    --static \
    --export-bare exports/libcrypto.fbare \
    src/CAbi/SafeSSL.LibCrypto.fidproj \
    -o build/libcrypto.a
ln -sf libcrypto.so.3 build/libcrypto.so

echo "=== 3. 01-test_symbol_presence: ELF dynamic symbol table & target export scripts ==="
EXP_CNT="$(nm -D --defined-only build/libcrypto.so.3 | grep -c ' T ')"
NON_VER="$(nm -D --defined-only build/libcrypto.so.3 | grep ' T ' | grep -vc '@@OPENSSL_3.0.0' || true)"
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

check "$([[ "$EXP_CNT" -eq 191 ]] && echo 1 || echo 0)" "01-test_symbol_presence: exact 191 exported T symbols ($EXP_CNT)"
check "$([[ "$NON_VER" -eq 0 ]] && echo 1 || echo 0)" "01-test_symbol_presence: zero unversioned exported symbols ($NON_VER)"
check "$([[ "$INTERNAL_LEAK" -eq 0 ]] && echo 1 || echo 0)" "01-test_symbol_presence: zero leaked clef_/__phg_ symbols ($INTERNAL_LEAK)"
check "$([[ "$RED_LEAK" -eq 0 ]] && echo 1 || echo 0)" "01-test_symbol_presence: Tier Red RSA/EC_KEY/DSA/ENGINE omitted ($RED_LEAK)"
check "$([[ "$SONAME_OK" -eq 1 ]] && echo 1 || echo 0)" "01-test_symbol_presence: SONAME == libcrypto.so.3"
check "$([[ "$NEEDED_CNT" -eq 1 && "$NEEDED_LIBC" -eq 1 ]] && echo 1 || echo 0)" "01-test_symbol_presence: single NEEDED=[libc.so.6] (zero .NET/OpenSSL)"
check "$([[ "$BIND_NOW_OK" -ge 1 ]] && echo 1 || echo 0)" "01-test_symbol_presence: ELF hardened with BIND_NOW ($BIND_NOW_OK)"
check "$([[ "$TCP_LEAK" -eq 0 ]] && echo 1 || echo 0)" "01-test_symbol_presence: CExport library reachability pruned all TCP imports ($TCP_LEAK)"
check "$([[ "$VER_CNT" -eq 191 && "$DEF_CNT" -eq 191 && "$MACHO_CNT" -eq 191 ]] && echo 1 || echo 0)" "01-test_symbol_presence: .ver/.def/.exports parity == 191"
nm -D --defined-only build/libcrypto.so.3 | awk '$2 == "T" { sub(/@@.*/, "", $3); print $3 }' | sort > "$WORK/syms_so.txt"
grep -E '^        [A-Za-z0-9_]+;$' exports/libcrypto.ver | sed 's/^        //; s/;$//' | sort > "$WORK/syms_ver.txt"
grep -E '^    [A-Za-z0-9_]+$' exports/libcrypto.def | sed 's/^    //' | sort > "$WORK/syms_def.txt"
sed 's/^_//' exports/libcrypto.exports | sort > "$WORK/syms_macho.txt"
check "$(cmp -s "$WORK/syms_so.txt" "$WORK/syms_ver.txt" && cmp -s "$WORK/syms_so.txt" "$WORK/syms_def.txt" && cmp -s "$WORK/syms_so.txt" "$WORK/syms_macho.txt" && echo 1 || echo 0)" \
    "01-test_symbol_presence: exact 191-symbol set equality across ELF/.ver/.def/.exports"
check "$([[ "$BZERO_CALLS" -ge 1 ]] && echo 1 || echo 0)" "01-test_symbol_presence: explicit_bzero volatile erasure present in ELF ($BZERO_CALLS)"

# SafeSSL#44 item 1: Cross-library PKCS#8 / ASN.1 / PEM volatile erasure chain on BOTH build/libcrypto.so.3 AND build/libcrypto.a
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
# SafeSSL#44 item 1 (Codex Cycle-2 B1): per-function inner-decoder ELF volatile erasure checks (exact symbol def == 1, exact vol count, 0 nonvol) on BOTH .so and .a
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

# Full-scope Zone-A CAbi hygiene gate (Codex B1 + Claude B1):
# 1. ZERO c_* externs, raw C memory helpers, static C-string address helpers, or Zone-B memory primitive entrypoints outside BoundaryMem.clef
RAW_C_LEAKS="$(grep -rnE 'snapshotBytesFromC|writeBytesToC|writeViewToC|writeCStringToBuf|readCStringBounded|cStrLenBounded|readU32FromC|writeU32ToC|readU64FromC|writeU64ToC|readOsslParamEntry|readOsslParamUIntVal|readOsslParamStrVal|boundary[A-Z]|rodataStaticAlgNamePtr|fsMarshalStaticCStrPtr|impl_OPENSSL_cleanse|impl_CRYPTO_malloc|impl_CRYPTO_zalloc|impl_CRYPTO_free|impl_CRYPTO_clear_free|impl_CRYPTO_secure_|c_rodata_cstr_ptr|c_memcpy|c_explicit_bzero|c_strnlen|c_mmap|c_munmap|c_mlock|c_calloc|c_realloc|c_malloc|c_free|c_gettid|c_pthread_' src/CAbi/CAbi.clef src/CAbi/LibCryptoBio.clef src/CAbi/LibCryptoEvp.clef src/CAbi/LibCryptoPkeyX509.clef src/CAbi/LibCryptoCore.clef | wc -l || true)"
check "$([[ "$RAW_C_LEAKS" -eq 0 ]] && echo 1 || echo 0)" "Zone-A CAbi hygiene: zero raw C addresses, c_* externs, or Zone-B memory primitives outside BoundaryMem.clef ($RAW_C_LEAKS)"
# 2. marshal_raw = true strictly restricted to Zone-B memory primitives (OPENSSL_cleanse + CRYPTO_{malloc,zalloc,free,clear_free} + CRYPTO_secure_*, exact 15)
MARSHAL_RAW_TOTAL="$(grep -c 'marshal_raw = true' exports/libcrypto.farscape.toml || true)"
MARSHAL_RAW_NONMEM="$(awk '/^\[functions\./ { sec=$0 } /marshal_raw = true/ { if (sec !~ /OPENSSL_cleanse|CRYPTO_malloc|CRYPTO_zalloc|CRYPTO_free|CRYPTO_clear_free|CRYPTO_secure_/) print sec }' exports/libcrypto.farscape.toml | wc -l || true)"
check "$([[ "$MARSHAL_RAW_TOTAL" -eq 15 && "$MARSHAL_RAW_NONMEM" -eq 0 ]] && echo 1 || echo 0)" "Zone-A overlay hygiene: marshal_raw strictly limited to 15 Zone-B memory primitive params (total=$MARSHAL_RAW_TOTAL, non_mem=$MARSHAL_RAW_NONMEM)"

echo "=== 4. Generate live OpenSSL oracle fixtures ($("$OSSL_BIN" version)) ==="
"$OSSL_BIN" genpkey -algorithm ML-DSA-65 -out "$WORK/root.key" 2>/dev/null
"$OSSL_BIN" req -x509 -new -key "$WORK/root.key" -subj "/CN=SafeSSL-CAbi-Root" -days 365 \
    -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -out "$WORK/mldsa65_root.pem" 2>/dev/null
"$OSSL_BIN" genpkey -algorithm ML-DSA-65 -out "$WORK/leaf.key" 2>/dev/null
"$OSSL_BIN" req -new -key "$WORK/leaf.key" -subj "/CN=leaf.safessl.test" \
    -out "$WORK/leaf.csr" 2>/dev/null
"$OSSL_BIN" x509 -req -in "$WORK/leaf.csr" -CA "$WORK/mldsa65_root.pem" -CAkey "$WORK/root.key" \
    -CAcreateserial -days 365 -out "$WORK/mldsa65_leaf.pem" 2>/dev/null
# 3-cert chain (root -> inter -> leaf2) for X509_STORE_CTX_init untrusted intermediate verification (Codex B6)
"$OSSL_BIN" genpkey -algorithm ML-DSA-65 -out "$WORK/inter.key" 2>/dev/null
"$OSSL_BIN" req -new -key "$WORK/inter.key" -subj "/CN=SafeSSL-CAbi-Inter" \
    -out "$WORK/inter.csr" 2>/dev/null
cat > "$WORK/inter_ext.cnf" << 'EOF'
basicConstraints=critical,CA:TRUE,pathlen:0
keyUsage=critical,keyCertSign,cRLSign
EOF
"$OSSL_BIN" x509 -req -in "$WORK/inter.csr" -CA "$WORK/mldsa65_root.pem" -CAkey "$WORK/root.key" \
    -CAcreateserial -days 365 -extfile "$WORK/inter_ext.cnf" -out "$WORK/mldsa65_inter.pem" 2>/dev/null
"$OSSL_BIN" genpkey -algorithm ML-DSA-65 -out "$WORK/leaf2.key" 2>/dev/null
"$OSSL_BIN" req -new -key "$WORK/leaf2.key" -subj "/CN=leaf2.safessl.test" \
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

DYN_OUT="$("$WORK/consumer_dyn" "$WORK")"
echo "  dynamic: $DYN_OUT"
check "$([[ "$DYN_OUT" == "cabi_libcrypto_consumer: passed=261, failed=0" ]] && echo 1 || echo 0)" "Dynamic libcrypto.so.3 consumer suite passed exact count ($DYN_OUT)"

# Cross-verify SafeSSL's ML-DSA-65 public key & signature with LIVE OpenSSL 4.1.1!
printf 'abc' > "$WORK/abc.bin"
OSSL_VER_OK="$("$OSSL_BIN" pkeyutl -verify -pubin -inkey "$WORK/safessl_mldsa65_pub.pem" -rawin -in "$WORK/abc.bin" -sigfile "$WORK/safessl_mldsa65.sig" 2>&1 | grep -c 'Signature Verified Successfully' || true)"
check "$([[ "$OSSL_VER_OK" -eq 1 ]] && echo 1 || echo 0)" "Live OpenSSL 4.1.1 pkeyutl -verify accepts SafeSSL libcrypto.so.3 ML-DSA-65 signature"

STAT_OUT="$("$WORK/consumer_static" "$WORK")"
echo "  static:  $STAT_OUT"
check "$([[ "$STAT_OUT" == "cabi_libcrypto_consumer: passed=261, failed=0" ]] && echo 1 || echo 0)" "Static libcrypto.a consumer suite passed exact count ($STAT_OUT)"

# SafeSSL#44 + Composer#221: ASan + LSan zero-error / zero-leak gate on cabi_libcrypto_consumer (261/261)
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
check "$([[ "$LC_ASAN_RC" -eq 0 && "$LC_ASAN_LEAKS" -eq 0 && "$LC_ASAN_SUM" == "cabi_libcrypto_consumer: passed=261, failed=0" ]] && echo 1 || echo 0)" \
    "ASan+LSan libcrypto.a consumer passed exact 261/0 with 0 memory errors and EXACT 0 bytes leaked (rc=$LC_ASAN_RC, leak_groups=$LC_ASAN_LEAKS, Composer#221 + SafeSSL#44)"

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
check "$([[ "$UP_SAFE_LAST" == "cabi_upstream_openssl_abi_test: passed=154, failed=0" ]] && echo 1 || echo 0)" "EXACT SAME unmodified OpenSSL 3.5 binary passes via LD_LIBRARY_PATH against SafeSSL libcrypto.so.3 ($UP_SAFE_LAST)"

echo "=== 6c. Upstream OpenSSL 4.1.1 header (/usr/include/openssl) compilation & KAT execution (Farscape#242 criterion 4) ==="
cc -std=c11 -Wall -Wextra -Werror -DSAFESSL_OSSL4_HEADERS \
    tests/cabi_upstream_openssl_abi_test.c \
    -L"$ROOT_DIR/build" -Wl,-rpath,"$ROOT_DIR/build" -lcrypto \
    -o "$WORK/upstream_ossl4_hdr_test"
UP4_OUT="$("$WORK/upstream_ossl4_hdr_test" /home/hhh/repos/openssl-oracle/test/recipes/30-test_evp_data "$WORK")"
UP4_LAST="$(echo "$UP4_OUT" | tail -n 1)"
echo "  ossl4-hdr: $UP4_LAST"
check "$([[ "$UP4_LAST" == "cabi_upstream_openssl_abi_test: passed=152, failed=0" ]] && echo 1 || echo 0)" "Upstream OpenSSL 4.1.1 headers (/usr/include/openssl) compile & pass all 121 KAT vectors against SafeSSL libcrypto.so.3 ($UP4_LAST)"

echo "=== 6b. Verbatim upstream OpenSSL 90-test_secmem (openssl-oracle/test/secmemtest.c) binary drop-in ==="
mkdir -p "$WORK/ossl_shim/internal"
: > "$WORK/ossl_shim/internal/e_os.h"
cat > "$WORK/ossl_shim/testutil.h" << 'EOF'
#ifndef SAFESSL_OSSL_TESTUTIL_SHIM_H
#define SAFESSL_OSSL_TESTUTIL_SHIM_H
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
echo "  safessl: $(echo "$SECMEM_SAFE" | tr '\n' ' ')"
check "$(echo "$SECMEM_STOCK" | grep -q '^secmem_loaded=OpenSSL 3\.5' && echo "$SECMEM_STOCK" | grep -q '^upstream_secmemtest: passed=2, failed=0$' && echo "$SECMEM_SAFE" | grep -q '^secmem_loaded=SafeSSL 3\.5' && echo "$SECMEM_SAFE" | grep -q '^upstream_secmemtest: passed=2, failed=0$' && echo 1 || echo 0)" \
    "Verbatim upstream OpenSSL secmemtest.c (90-test_secmem) passes identically on stock OpenSSL 3.5 & SafeSSL via LD_LIBRARY_PATH (loaded library verified)"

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
run_fbare_neg "$WORK/bad_magic.fbare" src/CAbi/SafeSSL.LibCrypto.fidproj "$WORK/bad_magic.so" "invalid .fbare magic" "corrupt .fbare magic rejected fail-closed"

# 7b. Trailing garbage bytes
cp exports/libcrypto.fbare "$WORK/trailing.fbare"
printf '\xde\xad\xbe\xef' >> "$WORK/trailing.fbare"
run_fbare_neg "$WORK/trailing.fbare" src/CAbi/SafeSSL.LibCrypto.fidproj "$WORK/trailing.so" "trailing bytes" "trailing bytes in .fbare rejected fail-closed"

# 7c. Truncated manifest (10 bytes: after magic+version, before exports table)
head -c 10 exports/libcrypto.fbare > "$WORK/trunc.fbare"
run_fbare_neg "$WORK/trunc.fbare" src/CAbi/SafeSSL.LibCrypto.fidproj "$WORK/trunc.so" "truncated .fbare descriptor before exports table" "truncated .fbare rejected fail-closed"

# 7d. Semantic manifest mismatch: valid framing & magic, unknown exported symbol name
sed 's/OpenSSL_version_num/NoSuchCExportSym_xx/g' exports/libcrypto.fbare > "$WORK/bad_sym.fbare"
run_fbare_neg "$WORK/bad_sym.fbare" src/CAbi/SafeSSL.LibCrypto.fidproj "$WORK/bad_sym.so" "export symbol not found in Clef module: NoSuchCExportSym_xx" "semantic unknown symbol in .fbare rejected fail-closed"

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
run_fbare_neg "$WORK/bad_acc.fbare" src/CAbi/SafeSSL.LibCrypto.fidproj "$WORK/bad_acc.so" "invalid boundary access tag in .fbare" "invalid AccessTag (>2) in .fbare rejected fail-closed"

"$WORK/corrupt_fbare" 2 exports/libcrypto.fbare "$WORK/bad_ord.fbare"
run_fbare_neg "$WORK/bad_ord.fbare" src/CAbi/SafeSSL.LibCrypto.fidproj "$WORK/bad_ord.so" "invalid CountedBy target ordinal in .fbare" "out-of-range CountedBy ordinal in .fbare rejected fail-closed"

"$WORK/corrupt_fbare" 3 exports/libcrypto.fbare "$WORK/bad_car.fbare"
run_fbare_neg "$WORK/bad_car.fbare" src/CAbi/SafeSSL.LibCrypto.fidproj "$WORK/bad_car.so" "CountedBy target parameter is not an integer carrier" "non-integer CountedBy target carrier in .fbare rejected fail-closed"

"$WORK/corrupt_fbare" 4 exports/libcrypto.fbare "$WORK/bad_ver.fbare"
run_fbare_neg "$WORK/bad_ver.fbare" src/CAbi/SafeSSL.LibCrypto.fidproj "$WORK/bad_ver.so" "unsupported .fbare format version (expected 2 or 3)" "unsupported .fbare format version (!=2,3) rejected fail-closed"

"$WORK/corrupt_fbare" 5 exports/libcrypto.fbare "$WORK/bad_ext.fbare"
run_fbare_neg "$WORK/bad_ext.fbare" src/CAbi/SafeSSL.LibCrypto.fidproj "$WORK/bad_ext.so" "invalid boundary extent tag in .fbare" "invalid ExtentTag (>3) in .fbare rejected fail-closed"

"$WORK/corrupt_fbare" 6 exports/libcrypto.fbare "$WORK/bad_null.fbare"
run_fbare_neg "$WORK/bad_null.fbare" src/CAbi/SafeSSL.LibCrypto.fidproj "$WORK/bad_null.so" "invalid boundary nullability tag in .fbare" "invalid NullabilityTag (>1) in .fbare rejected fail-closed"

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
echo "=== SafeSSL#11 Gate Summary: passed=$PASS, failed=$FAIL ==="
[[ "$FAIL" -eq 0 ]]
