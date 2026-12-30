#!/usr/bin/env bash
# SafrSSL#12 end-to-end verification gate (SAFRSSL-ADL-02, ADL-04, ADL-07, ADL-08, ADL-10, ADL-13):
#   1. Regenerates Farscape export thin-shim from curated include/openssl/ssl.h and checks zero drift
#   2. Rebuilds libcrypto & libssl (PIC ELF + OPENSSL_3.0.0/3.2.0 version script) & sealed libssl.a (74 globals, 0 leaks)
#   3. Symbol presence, ELF hardening, Zone-A hygiene (signature-sealed gradeZero), zero marshal_raw,
#      and strict C11 header redeclaration compatibility against stock /usr/include/openssl-3
#   4. Generates live OpenSSL 4.1.1 ML-DSA-65 PKI (Root CA, Server SAN, Client mTLS, P-256 negative)
#   5. Compiles & executes ISO C11 consumer (-Wall -Wextra -Werror) dynamically (-lssl -lcrypto),
#      statically (libssl.a + libcrypto.a), AND under AddressSanitizer+LeakSanitizer (-fsanitize=address,leak)
#      enforcing exact pass count on all three runs and retaining full transcripts when LOG_DIR is set
#   6. Live TCP TLS 1.3 interop against stock OpenSSL 4.1.1 in BOTH directions across X25519MLKEM768,
#      MLKEM768, MLKEM1024, AND live mutual-TLS (mTLS) client-cert interop
#   7. Zero-recompile upstream OpenSSL 3.5.10 binary drop-in verification (compiled strictly against
#      /usr/include/openssl-3 + /usr/lib/openssl-3/libssl.so.3 + libcrypto.so.3, verifying identical
#      SSL_get_negotiated_group NID 0x010011ec on stock OpenSSL 3.5.10 and SafrSSL via LD_LIBRARY_PATH)
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
FARSCAPE_BIN="${FARSCAPE_BIN:-/home/hhh/repos/Farscape/clef/build/Farscape}"
OSSL_BIN="${OSSL_BIN:-$(command -v openssl)}"
LOG_DIR="${SAFRSSL_ORACLE_LOG_DIR:-}"
EXPECTED_CONSUMER_PASSES=271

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

WORK="$(mktemp -d /tmp/safrssl-12-oracle.XXXXXX)"
BG_PIDS=()
cleanup() {
    for p in "${BG_PIDS[@]}"; do
        kill "$p" 2>/dev/null || true
    done
    rm -rf "$WORK"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

cd "$ROOT_DIR"

echo "=== 1. Farscape libssl export thin-shim reproducibility & zero-drift check ==="
"$FARSCAPE_BIN" export exports/libssl.farscape.toml \
    --out "$WORK/LibSslExports.clef" \
    --bare-out "$WORK/libssl.fbare" \
    --ver-out "$WORK/libssl.ver" \
    --def-out "$WORK/libssl.def" \
    --macho-out "$WORK/libssl.exports" \
    --impl-module SafrSSL.CAbi.LibSslCore \
    --marshal-module SafrSSL.CAbi.SslBoundaryMem \
    --symver OPENSSL_3.0.0 \
    --dll-name libssl-3-x64.dll >/dev/null
check "$(cmp -s "$WORK/LibSslExports.clef" src/CAbi/LibSslExports.clef && echo 1 || echo 0)" "Farscape generated LibSslExports.clef reproducible byte-for-byte"
check "$(cmp -s "$WORK/libssl.fbare" exports/libssl.fbare && echo 1 || echo 0)" "Farscape generated libssl.fbare reproducible byte-for-byte"
check "$(cmp -s "$WORK/libssl.ver" exports/libssl.ver && echo 1 || echo 0)" "Farscape generated libssl.ver reproducible byte-for-byte"
check "$(cmp -s "$WORK/libssl.def" exports/libssl.def && echo 1 || echo 0)" "Farscape generated libssl.def reproducible byte-for-byte"
check "$(cmp -s "$WORK/libssl.exports" exports/libssl.exports && echo 1 || echo 0)" "Farscape generated libssl.exports reproducible byte-for-byte"

echo "=== 2. Build fresh libcrypto & libssl.so.3 & sealed libssl.a via native Composer ==="
mkdir -p build
clef compile --no-cache \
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

clef compile --no-cache --analysis \
    --shared \
    --soname libssl.so.3 \
    --version-script exports/libssl.ver \
    --export-bare exports/libssl.fbare \
    src/CAbi/SafrSSL.LibSsl.fidproj \
    -o build/libssl.so.3
ln -sf libssl.so.3 build/libssl.so

clef compile --no-cache \
    --static \
    --export-bare exports/libssl.fbare \
    src/CAbi/SafrSSL.LibSsl.fidproj \
    -o "$WORK/libssl_raw.a"
mkdir -p "$WORK/seal"
(cd "$WORK/seal" && llvm-ar x "$WORK/libssl_raw.a")
ld.lld -r "$WORK/seal"/*.o -o "$WORK/libssl_merged.o"
grep -E '^        [A-Za-z0-9_]+;$' exports/libssl.ver | sed 's/^        //; s/;$//' > "$WORK/keep_syms.txt"
llvm-objcopy --keep-global-symbols="$WORK/keep_syms.txt" "$WORK/libssl_merged.o" "$WORK/libssl_sealed.o"
rm -f build/libssl.a
llvm-ar rcsD build/libssl.a "$WORK/libssl_sealed.o"

echo "=== 3. Symbol presence, ELF hardening, Zone-A hygiene & OpenSSL 3.5 header compatibility ==="
EXP_CNT="$(nm -D --defined-only build/libssl.so.3 | grep -c ' T ')"
VER_300="$(nm -D --defined-only build/libssl.so.3 | grep ' T ' | grep -c '@@OPENSSL_3\.0\.0$' || true)"
VER_320="$(nm -D --defined-only build/libssl.so.3 | grep ' T ' | grep -c 'SSL_is_quic@@OPENSSL_3\.2\.0$' || true)"
VER_SAFE="$(nm -D --defined-only build/libssl.so.3 | grep ' T ' | grep -c '@@SAFRSSL_1\.0\.0$' || true)"
NON_VER="$(nm -D --defined-only build/libssl.so.3 | grep ' T ' | grep -vcE '@@(OPENSSL_3\.(0|2)\.0|SAFRSSL_1\.0\.0)$' || true)"
INTERNAL_LEAK="$(nm -D --defined-only build/libssl.so.3 | grep -cE 'clef_|__phg_' || true)"
STATIC_EXP_CNT="$(nm --defined-only -g build/libssl.a | grep -c ' T ')"
STATIC_ALL_CNT="$(nm --defined-only -g build/libssl.a | awk 'NF>=3' | wc -l)"
STATIC_LEAK="$(nm --defined-only -g build/libssl.a | grep -cE 'clef_|__phg_' || true)"
CRYPTO_STATIC_EXP_CNT="$(nm --defined-only -g build/libcrypto.a | grep -c ' T ')"
CRYPTO_STATIC_ALL_CNT="$(nm --defined-only -g build/libcrypto.a | awk 'NF>=3' | wc -l)"
CRYPTO_STATIC_LEAK="$(nm --defined-only -g build/libcrypto.a | grep -cE 'clef_|__phg_' || true)"
nm -D --defined-only build/libssl.so.3 | awk '$2=="T" && $3 ~ /@@SAFRSSL_1\.0\.0$/ { sub(/@@SAFRSSL_1\.0\.0$/, "", $3); print $3 }' | sort > "$WORK/syms_ssl_safe.txt"
awk '/^SAFRSSL_1\.0\.0 \{/{in_s=1; next} in_s && /^\}/{in_s=0} in_s && /^        [A-Za-z0-9_]+;$/{gsub(/^        |;$/, ""); print}' exports/libssl.ver | sort > "$WORK/syms_ssl_ver_safe.txt"
SSL_SAFE_VER_EQ="$(cmp -s "$WORK/syms_ssl_safe.txt" "$WORK/syms_ssl_ver_safe.txt" && echo 1 || echo 0)"
SSL_VERNEED_SAFE="$(readelf -V build/libssl.so.3 | awk '/Version needs section/{in_vn=1} in_vn && /Name: SAFRSSL_1\.0\.0/{c++} END{print c+0}')"
SSL_IMP_SAFE="$(nm -D -u build/libssl.so.3 | grep -c '@SAFRSSL_1\.0\.0$' || true)"
SONAME_OK="$(readelf -d build/libssl.so.3 | grep -c 'Library soname: \[libssl.so.3\]' || true)"
NEEDED_CNT="$(readelf -d build/libssl.so.3 | grep -c '(NEEDED)' || true)"
NEEDED_CRYPTO="$(readelf -d build/libssl.so.3 | grep -c 'Shared library: \[libcrypto.so.3\]' || true)"
NEEDED_LIBC="$(readelf -d build/libssl.so.3 | grep -c 'Shared library: \[libc.so.6\]' || true)"
BIND_NOW_OK="$(readelf -d build/libssl.so.3 | grep -c 'BIND_NOW' || true)"
BZERO_CALLS="$(objdump -d build/libssl.so.3 | grep -c 'call.*explicit_bzero' || true)"
VER_CNT="$(grep -cE '^        [A-Za-z0-9_]+;$' exports/libssl.ver)"
DEF_CNT="$(grep -cE '^    [A-Za-z0-9_]+$' exports/libssl.def)"
MACHO_CNT="$(wc -l < exports/libssl.exports)"

check "$([[ "$EXP_CNT" -eq 78 ]] && echo 1 || echo 0)" "libssl.so.3: exact 78 exported T symbols ($EXP_CNT)"
check "$([[ "$NON_VER" -eq 0 && "$VER_300" -eq 63 && "$VER_320" -eq 1 && "$VER_SAFE" -eq 14 && "$SSL_SAFE_VER_EQ" -eq 1 && "$SSL_VERNEED_SAFE" -ge 1 && "$SSL_IMP_SAFE" -ge 1 ]] && echo 1 || echo 0)" "libssl.so.3: exact ELF versions (63 OPENSSL_3.0.0 + SSL_is_quic@@OPENSSL_3.2.0 + 14 SAFRSSL_1.0.0, set_eq=$SSL_SAFE_VER_EQ, verneed_safe=$SSL_VERNEED_SAFE, imp_safe=$SSL_IMP_SAFE, unversioned=$NON_VER)"
check "$([[ "$INTERNAL_LEAK" -eq 0 ]] && echo 1 || echo 0)" "libssl.so.3: zero leaked clef_/__phg_ symbols ($INTERNAL_LEAK)"
check "$([[ "$STATIC_EXP_CNT" -eq 78 && "$STATIC_ALL_CNT" -eq 78 && "$STATIC_LEAK" -eq 0 ]] && echo 1 || echo 0)" "libssl.a: sealed static archive exposes exact 78 globals (T=$STATIC_EXP_CNT, all=$STATIC_ALL_CNT) & 0 leaks ($STATIC_LEAK)"
check "$([[ "$CRYPTO_STATIC_EXP_CNT" -eq 192 && "$CRYPTO_STATIC_ALL_CNT" -eq 192 && "$CRYPTO_STATIC_LEAK" -eq 0 ]] && echo 1 || echo 0)" "libcrypto.a: sealed static archive exposes exact 192 globals (T=$CRYPTO_STATIC_EXP_CNT, all=$CRYPTO_STATIC_ALL_CNT) & 0 leaks ($CRYPTO_STATIC_LEAK)"
check "$([[ "$SONAME_OK" -eq 1 ]] && echo 1 || echo 0)" "libssl.so.3: SONAME == libssl.so.3"
check "$([[ "$NEEDED_CNT" -eq 2 && "$NEEDED_CRYPTO" -eq 1 && "$NEEDED_LIBC" -eq 1 ]] && echo 1 || echo 0)" "libssl.so.3: exact NEEDED=[libcrypto.so.3, libc.so.6]"
check "$([[ "$BIND_NOW_OK" -ge 1 ]] && echo 1 || echo 0)" "libssl.so.3: ELF hardened with BIND_NOW ($BIND_NOW_OK)"
# Claude M-2 + Codex B1/B2/B5/B6: Exact symbol-level ELF call-chain verification on BOTH build/libssl.so.3 AND build/libssl.a
# from Zone-A secret retirement and live connection creation (setConnectionVolatileWipe -> zeroizeIntBuf -> explicit_bzero@plt)
objdump -d build/libssl.so.3 > "$WORK/libssl.disasm"
objdump -dr build/libssl.a > "$WORK/libssl_a.disasm"
WIPE_Z_CALLS="$(awk '/<clef_m[0-9]+_wipeSslSecrets>:/{p=1; next} /^[0-9a-f]+ </{p=0} p && /call.*<clef_zeroizeIntBuf>/{c++} END{print c+0}' "$WORK/libssl.disasm")"
STATIC_WIPE_Z_CALLS="$(awk '/<clef_m[0-9]+_wipeSslSecrets>:/{p=1; next} /^[0-9a-f]+ </{p=0} p && /R_X86_64_PLT32[[:space:]]+clef_zeroizeIntBuf/{c++} END{print c+0}' "$WORK/libssl_a.disasm")"
STATIC_W_PLT_CALLS="$(awk '/<clef_c_explicit_bzero_words>:/{p=1; next} /^[0-9a-f]+ </{p=0} p && /R_X86_64_PLT32[[:space:]]+explicit_bzero/{c++} END{print c+0}' "$WORK/libssl_a.disasm")"
STATIC_SET_WIPE="$(awk '/<clef_m[0-9]+_ensureTlsConnection>:/{p=1; next} /^[0-9a-f]+ </{p=0} p && /R_X86_64_PLT32[[:space:]]+clef_m[0-9]+_setConnectionVolatileWipe/{c++} END{print c+0}' "$WORK/libssl_a.disasm")"
STATIC_RET_KS="$(awk '/<clef_m[0-9]+_retireConnectionWith>:/{p=1; next} /^[0-9a-f]+ </{p=0} p && /R_X86_64_PLT32[[:space:]]+clef_m[0-9]+_retireKeyScheduleWith/{c++} END{print c+0}' "$WORK/libssl_a.disasm")"
STATIC_RET_REC="$(awk '/<clef_m[0-9]+_retireConnectionWith>:/{p=1; next} /^[0-9a-f]+ </{p=0} p && /R_X86_64_PLT32[[:space:]]+clef_m[0-9]+_retireRecordStateWith/{c++} END{print c+0}' "$WORK/libssl_a.disasm")"
STATIC_RET_KSEC="$(awk '/<clef_m[0-9]+_retireConnectionWith>:/{p=1; next} /^[0-9a-f]+ </{p=0} p && /R_X86_64_PLT32[[:space:]]+clef_m[0-9]+_retireKeyShareSecretWith/{c++} END{print c+0}' "$WORK/libssl_a.disasm")"
STATIC_RET_TICK="$(awk '/<clef_m[0-9]+_retireConnectionWith>:/{p=1; next} /^[0-9a-f]+ </{p=0} p && /R_X86_64_PLT32[[:space:]]+clef_m[0-9]+_retirePskTicketWith/{c++} END{print c+0}' "$WORK/libssl_a.disasm")"
STATIC_RESET_Z="$(awk '/<clef_m[0-9]+_resetCtxSlot>:/{p=1; next} /^[0-9a-f]+ </{p=0} p && /R_X86_64_PLT32[[:space:]]+clef_zeroizeIntBuf/{c++} END{print c+0}' "$WORK/libssl_a.disasm")"
WIPE_RET_CALLS="$(awk '/<clef_m[0-9]+_wipeSslSecrets>:/{p=1; next} /^[0-9a-f]+ </{p=0} p && /call.*<clef_m[0-9]+_retireConnectionWith>/{c++} END{print c+0}' "$WORK/libssl.disasm")"
SET_WIPE_CALLS="$(awk '/<clef_m[0-9]+_ensureTlsConnection>:/{p=1; next} /^[0-9a-f]+ </{p=0} p && /call.*<clef_m[0-9]+_setConnectionVolatileWipe>/{c++} END{print c+0}' "$WORK/libssl.disasm")"
RET_KS_CALLS="$(awk '/<clef_m[0-9]+_retireConnectionWith>:/{p=1; next} /^[0-9a-f]+ </{p=0} p && /call.*<clef_m[0-9]+_retireKeyScheduleWith>/{c++} END{print c+0}' "$WORK/libssl.disasm")"
RET_REC_CALLS="$(awk '/<clef_m[0-9]+_retireConnectionWith>:/{p=1; next} /^[0-9a-f]+ </{p=0} p && /call.*<clef_m[0-9]+_retireRecordStateWith>/{c++} END{print c+0}' "$WORK/libssl.disasm")"
RET_KSEC_CALLS="$(awk '/<clef_m[0-9]+_retireConnectionWith>:/{p=1; next} /^[0-9a-f]+ </{p=0} p && /call.*<clef_m[0-9]+_retireKeyShareSecretWith>/{c++} END{print c+0}' "$WORK/libssl.disasm")"
RET_TICK_CALLS="$(awk '/<clef_m[0-9]+_retireConnectionWith>:/{p=1; next} /^[0-9a-f]+ </{p=0} p && /call.*<clef_m[0-9]+_retirePskTicketWith>/{c++} END{print c+0}' "$WORK/libssl.disasm")"
RESET_Z_CALLS="$(awk '/<clef_m[0-9]+_resetCtxSlot>:/{p=1; next} /^[0-9a-f]+ </{p=0} p && /call.*<clef_zeroizeIntBuf>/{c++} END{print c+0}' "$WORK/libssl.disasm")"
ZINT_VOL_CALLS="$(awk '/<clef_zeroizeIntBuf>:/{p=1; next} /^[0-9a-f]+ </{p=0} p && /call.*<clef_m[0-9]+_zeroizeArrayVolatile>/{c++} END{print c+0}' "$WORK/libssl.disasm")"
VOL_CHK_CALLS="$(awk '/<clef_m[0-9]+_zeroizeArrayVolatile>:/{p=1; next} /^[0-9a-f]+ </{p=0} p && /call.*<clef_m[0-9]+_explicitBzeroWordsChecked>/{c++} END{print c+0}' "$WORK/libssl.disasm")"
CHK_W_CALLS="$(awk '/<clef_m[0-9]+_explicitBzeroWordsChecked>:/{p=1; next} /^[0-9a-f]+ </{p=0} p && /call.*<clef_c_explicit_bzero_words>/{c++} END{print c+0}' "$WORK/libssl.disasm")"
W_PLT_CALLS="$(awk '/<clef_c_explicit_bzero_words>:/{p=1; next} /^[0-9a-f]+ </{p=0} p && /call.*<explicit_bzero@plt>/{c++} END{print c+0}' "$WORK/libssl.disasm")"
# Codex B1-B3 + SafrSSL#44: BOTH zero non-volatile clef_m0_zeroize AND positive volatile-wipe (__clef_apply_* / WithWipe)
# counts in intermediate TLS 1.3 transitions, PSK ticket retirement, key-share encapsulation/error cleanup,
# half-close direction traffic secret wipe, and cross-library PKCS#8/ASN.1/PEM decoding in BOTH .so and .a!
SO_INTERMED_NONVOL="$(awk '/<clef_m[0-9]+_(advanceToHandshakeSecret|advanceToMasterSecret|deriveResumptionMasterSecret|rekeyRecordState|retirePskTicketWith|decodePkcs8PemIntoWithWipe|retireDecoderWith|zeroizeDirectionAppSecret)>:/{p=1; next} /^[0-9a-f]+ </{p=0} p && /call.*<clef_m0_zeroize>/{c++} END{print c+0}' "$WORK/libssl.disasm")"
A_INTERMED_NONVOL="$(awk '/<clef_m[0-9]+_(advanceToHandshakeSecret|advanceToMasterSecret|deriveResumptionMasterSecret|rekeyRecordState|retirePskTicketWith|decodePkcs8PemIntoWithWipe|retireDecoderWith|zeroizeDirectionAppSecret)>:/{p=1; next} /^[0-9a-f]+ </{p=0} p && /R_X86_64_PLT32[[:space:]]+clef_m0_zeroize/{c++} END{print c+0}' "$WORK/libssl_a.disasm")"
SO_INTERMED_VOL="$(awk '/<clef_m[0-9]+_(advanceToHandshakeSecret|advanceToMasterSecret|deriveResumptionMasterSecret|rekeyRecordState)>:/{p=1; next} /^[0-9a-f]+ </{p=0} p && /call.*<__clef_apply_[0-9]+>/{c++} END{print c+0}' "$WORK/libssl.disasm")"
A_INTERMED_VOL="$(awk '/<clef_m[0-9]+_(advanceToHandshakeSecret|advanceToMasterSecret|deriveResumptionMasterSecret|rekeyRecordState)>:/{p=1; next} /^[0-9a-f]+ </{p=0} p && /R_X86_64_PLT32[[:space:]]+__clef_apply_[0-9]+/{c++} END{print c+0}' "$WORK/libssl_a.disasm")"
SO_B1B3_VOL="$(awk '/<clef_m[0-9]+_(retirePskTicketWith|generateClientKeyShareCore|encapsulateServerKeyShareWithWipe|zeroizeDirectionAppSecret|decodePkcs8PemIntoWithWipe|decodePkcs8DerIntoWithWipe|pemDecodeIntoWithWipe|retireDecoderWith)>:/{p=1; next} /^[0-9a-f]+ </{p=0} p && /call.*<__clef_apply_[0-9]+>/{c++} END{print c+0}' "$WORK/libssl.disasm")"
A_B1B3_VOL="$(awk '/<clef_m[0-9]+_(retirePskTicketWith|generateClientKeyShareCore|encapsulateServerKeyShareWithWipe|zeroizeDirectionAppSecret|decodePkcs8PemIntoWithWipe|decodePkcs8DerIntoWithWipe|pemDecodeIntoWithWipe|retireDecoderWith)>:/{p=1; next} /^[0-9a-f]+ </{p=0} p && /R_X86_64_PLT32[[:space:]]+__clef_apply_[0-9]+/{c++} END{print c+0}' "$WORK/libssl_a.disasm")"
SO_ZTAG="$(awk '/<__clef_apply_[0-9]+>:/{p=1; t=""} /^[0-9a-f]+ </ && !/__clef_apply_/{p=0} p && /cmp[[:space:]]+\$0x[0-9a-f]+,%rax/{ match($0, /\$0x[0-9a-f]+/); t=substr($0, RSTART, RLENGTH) } p && /call.*<clef_zeroizeIntBuf>/{print t; exit}' "$WORK/libssl.disasm")"
A_ZTAG="$(awk '/<__clef_apply_[0-9]+>:/{p=1; t=""} /^[0-9a-f]+ </ && !/__clef_apply_/{p=0} p && /cmp[[:space:]]+\$0x[0-9a-f]+,%rax/{ match($0, /\$0x[0-9a-f]+/); t=substr($0, RSTART, RLENGTH) } p && /R_X86_64_PLT32[[:space:]]+clef_zeroizeIntBuf/{print t; exit}' "$WORK/libssl_a.disasm")"
SO_PKCS8_WIRE="$(awk -v want="$SO_ZTAG" '/<clef_m[0-9]+_loadPrivKeyBytesIntoCtx>:/{p=1; tag=""; next} /^[0-9a-f]+ </{p=0} p && /movq[[:space:]]+\$0x[0-9a-f]+,-0x10\(/{ match($0, /\$0x[0-9a-f]+/); tag=substr($0, RSTART, RLENGTH) } p && /call.*<clef_m[0-9]+_(decodePkcs8PemIntoWithWipe|decodePkcs8DerIntoWithWipe)>/{ if (want != "" && tag == want) c++; tag="" } END{print c+0}' "$WORK/libssl.disasm")"
A_PKCS8_WIRE="$(awk -v want="$A_ZTAG" '/<clef_m[0-9]+_loadPrivKeyBytesIntoCtx>:/{p=1; tag=""; next} /^[0-9a-f]+ </{p=0} p && /movq[[:space:]]+\$0x[0-9a-f]+,-0x10\(/{ match($0, /\$0x[0-9a-f]+/); tag=substr($0, RSTART, RLENGTH) } p && /R_X86_64_PLT32[[:space:]]+clef_m[0-9]+_(decodePkcs8PemIntoWithWipe|decodePkcs8DerIntoWithWipe)/{ if (want != "" && tag == want) c++; tag="" } END{print c+0}' "$WORK/libssl_a.disasm")"
SO_PKCS8_INNER="$(awk '/<clef_m[0-9]+_decodePkcs8DerIntoWithWipe>:/{p=1; next} /^[0-9a-f]+ </{p=0} p && /call.*<clef_m[0-9]+_(dispatchInnerDecodeIntoWithWipe|retireDecoderWith)>/{c++} END{print c+0}' "$WORK/libssl.disasm")"
A_PKCS8_INNER="$(awk '/<clef_m[0-9]+_decodePkcs8DerIntoWithWipe>:/{p=1; next} /^[0-9a-f]+ </{p=0} p && /R_X86_64_PLT32[[:space:]]+clef_m[0-9]+_(dispatchInnerDecodeIntoWithWipe|retireDecoderWith)/{c++} END{print c+0}' "$WORK/libssl_a.disasm")"
# SafrSSL#44 item 1 (Codex Cycle-2 B1): per-function inner-decoder ELF volatile erasure checks (exact symbol def == 1, exact vol count, 0 nonvol) on BOTH .so and .a
check_inner_fn_elf() {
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
SSL_INNER_OK=1
SO_MLKEM_IN="$(check_inner_fn_elf "$WORK/libssl.disasm" so decodeMlKemInnerIntoWithWipe 10)" || SSL_INNER_OK=0
A_MLKEM_IN="$(check_inner_fn_elf "$WORK/libssl_a.disasm" a decodeMlKemInnerIntoWithWipe 10)" || SSL_INNER_OK=0
SO_MLDSA_IN="$(check_inner_fn_elf "$WORK/libssl.disasm" so decodeMlDsaInnerIntoWithWipe 9)" || SSL_INNER_OK=0
A_MLDSA_IN="$(check_inner_fn_elf "$WORK/libssl_a.disasm" a decodeMlDsaInnerIntoWithWipe 9)" || SSL_INNER_OK=0
SO_SLHDSA_IN="$(check_inner_fn_elf "$WORK/libssl.disasm" so decodeSlhDsaInnerIntoWithWipe 2)" || SSL_INNER_OK=0
A_SLHDSA_IN="$(check_inner_fn_elf "$WORK/libssl_a.disasm" a decodeSlhDsaInnerIntoWithWipe 2)" || SSL_INNER_OK=0
SO_FNDSA_IN="$(check_inner_fn_elf "$WORK/libssl.disasm" so decodeFnDsaInnerIntoWithWipe 4)" || SSL_INNER_OK=0
A_FNDSA_IN="$(check_inner_fn_elf "$WORK/libssl_a.disasm" a decodeFnDsaInnerIntoWithWipe 4)" || SSL_INNER_OK=0
SO_HALFCLOSE_WIRE="$(awk '/<clef_m[0-9]+_processIncomingRecordHalfCloseInto>:/{p=1; next} /^[0-9a-f]+ </{p=0} p && /call.*<clef_m[0-9]+_zeroizeDirectionAppSecret>/{c++} END{print c+0}' "$WORK/libssl.disasm")"
A_HALFCLOSE_WIRE="$(awk '/<clef_m[0-9]+_processIncomingRecordHalfCloseInto>:/{p=1; next} /^[0-9a-f]+ </{p=0} p && /R_X86_64_PLT32[[:space:]]+clef_m[0-9]+_zeroizeDirectionAppSecret/{c++} END{print c+0}' "$WORK/libssl_a.disasm")"
SO_EARLY_SRV_VOL="$(awk '/<clef_m[0-9]+_deriveEarlyServerAppKeyIvIntoWithWipe>:/{p=1; next} /^[0-9a-f]+ </{p=0} p && /call.*<__clef_apply_[0-9]+>/{c++} END{print c+0}' "$WORK/libssl.disasm")"
A_EARLY_SRV_VOL="$(awk '/<clef_m[0-9]+_deriveEarlyServerAppKeyIvIntoWithWipe>:/{p=1; next} /^[0-9a-f]+ </{p=0} p && /R_X86_64_PLT32[[:space:]]+__clef_apply_[0-9]+/{c++} END{print c+0}' "$WORK/libssl_a.disasm")"
SO_EARLY_INST_VOL="$(awk '/<clef_m[0-9]+_installEarlyServerWriteAppKey>:/{p=1; next} /^[0-9a-f]+ </{p=0} p && /call.*<__clef_apply_[0-9]+>/{c++} END{print c+0}' "$WORK/libssl.disasm")"
A_EARLY_INST_VOL="$(awk '/<clef_m[0-9]+_installEarlyServerWriteAppKey>:/{p=1; next} /^[0-9a-f]+ </{p=0} p && /R_X86_64_PLT32[[:space:]]+__clef_apply_[0-9]+/{c++} END{print c+0}' "$WORK/libssl_a.disasm")"
SO_EARLY_INST_NONVOL="$(awk '/<clef_m[0-9]+_installEarlyServerWriteAppKey>:/{p=1; next} /^[0-9a-f]+ </{p=0} p && /call.*<clef_m0_zeroize>/{c++} END{print c+0}' "$WORK/libssl.disasm")"
A_EARLY_INST_NONVOL="$(awk '/<clef_m[0-9]+_installEarlyServerWriteAppKey>:/{p=1; next} /^[0-9a-f]+ </{p=0} p && /R_X86_64_PLT32[[:space:]]+clef_m0_zeroize/{c++} END{print c+0}' "$WORK/libssl_a.disasm")"
check "$([[ "$BZERO_CALLS" -ge 10 && "$WIPE_Z_CALLS" -eq 15 && "$STATIC_WIPE_Z_CALLS" -eq 15 && "$STATIC_W_PLT_CALLS" -ge 1 && "$STATIC_SET_WIPE" -ge 2 && "$STATIC_RET_KS" -ge 2 && "$STATIC_RET_REC" -ge 2 && "$STATIC_RET_KSEC" -ge 1 && "$STATIC_RET_TICK" -eq 2 && "$STATIC_RESET_Z" -ge 1 && "$WIPE_RET_CALLS" -ge 1 && "$SET_WIPE_CALLS" -ge 2 && "$RET_KS_CALLS" -ge 2 && "$RET_REC_CALLS" -ge 2 && "$RET_KSEC_CALLS" -ge 1 && "$RET_TICK_CALLS" -eq 2 && "$RESET_Z_CALLS" -ge 1 && "$ZINT_VOL_CALLS" -ge 1 && "$VOL_CHK_CALLS" -ge 1 && "$CHK_W_CALLS" -ge 1 && "$W_PLT_CALLS" -ge 1 && "$SO_INTERMED_NONVOL" -eq 0 && "$A_INTERMED_NONVOL" -eq 0 && "$SO_INTERMED_VOL" -eq 12 && "$A_INTERMED_VOL" -eq 12 && "$SO_B1B3_VOL" -ge 30 && "$A_B1B3_VOL" -ge 30 && "$SO_PKCS8_WIRE" -eq 2 && "$A_PKCS8_WIRE" -eq 2 && "$SO_PKCS8_INNER" -eq 2 && "$A_PKCS8_INNER" -eq 2 && "$SSL_INNER_OK" -eq 1 && "$SO_HALFCLOSE_WIRE" -ge 1 && "$A_HALFCLOSE_WIRE" -ge 1 && "$SO_EARLY_SRV_VOL" -ge 3 && "$A_EARLY_SRV_VOL" -ge 3 && "$SO_EARLY_INST_VOL" -ge 2 && "$A_EARLY_INST_VOL" -ge 2 && "$SO_EARLY_INST_NONVOL" -eq 0 && "$A_EARLY_INST_NONVOL" -eq 0 ]] && echo 1 || echo 0)" \
    "libssl.so.3+libssl.a: exact symbol-level explicit_bzero chain + PKCS#8/ASN.1/PEM + inner-decoders + TLS 1.3 half-close/encaps/early-srv-app volatile wipes verified (so_wipe=$WIPE_Z_CALLS, a_wipe=$STATIC_WIPE_Z_CALLS, a_bzero=$STATIC_W_PLT_CALLS, setWipe=$SET_WIPE_CALLS/$STATIC_SET_WIPE, retireWith=$WIPE_RET_CALLS->ks=$RET_KS_CALLS/$STATIC_RET_KS+rec=$RET_REC_CALLS/$STATIC_RET_REC+ksec=$RET_KSEC_CALLS/$STATIC_RET_KSEC+tick=$RET_TICK_CALLS/$STATIC_RET_TICK, resetCtxSlot=$RESET_Z_CALLS/$STATIC_RESET_Z, intermed_vol=$SO_INTERMED_VOL/$A_INTERMED_VOL, b1b3_vol=$SO_B1B3_VOL/$A_B1B3_VOL, pkcs8_wire=$SO_PKCS8_WIRE/$A_PKCS8_WIRE, pkcs8_inner=$SO_PKCS8_INNER/$A_PKCS8_INNER, mlkem_in=$SO_MLKEM_IN|$A_MLKEM_IN, mldsa_in=$SO_MLDSA_IN|$A_MLDSA_IN, slhdsa_in=$SO_SLHDSA_IN|$A_SLHDSA_IN, fndsa_in=$SO_FNDSA_IN|$A_FNDSA_IN, halfclose_dirwipe=$SO_HALFCLOSE_WIRE/$A_HALFCLOSE_WIRE, early_srv_vol=$SO_EARLY_SRV_VOL/$A_EARLY_SRV_VOL, early_inst_vol=$SO_EARLY_INST_VOL/$A_EARLY_INST_VOL, early_inst_nonvol=$SO_EARLY_INST_NONVOL/$A_EARLY_INST_NONVOL, intermed_nonvol=$SO_INTERMED_NONVOL/$A_INTERMED_NONVOL, zeroizeIntBuf->volatile->checked->words->plt=$ZINT_VOL_CALLS/$VOL_CHK_CALLS/$CHK_W_CALLS/$W_PLT_CALLS, total=$BZERO_CALLS)"
check "$([[ "$VER_CNT" -eq 78 && "$DEF_CNT" -eq 78 && "$MACHO_CNT" -eq 78 ]] && echo 1 || echo 0)" "libssl: .ver/.def/.exports parity == 78"

nm -D --defined-only build/libssl.so.3 | awk '$2 == "T" { sub(/@@.*/, "", $3); print $3 }' | sort > "$WORK/syms_so.txt"
grep -E '^        [A-Za-z0-9_]+;$' exports/libssl.ver | sed 's/^        //; s/;$//' | sort > "$WORK/syms_ver.txt"
grep -E '^    [A-Za-z0-9_]+$' exports/libssl.def | sed 's/^    //' | sort > "$WORK/syms_def.txt"
sed 's/^_//' exports/libssl.exports | sort > "$WORK/syms_macho.txt"
check "$(cmp -s "$WORK/syms_so.txt" "$WORK/syms_ver.txt" && cmp -s "$WORK/syms_so.txt" "$WORK/syms_def.txt" && cmp -s "$WORK/syms_so.txt" "$WORK/syms_macho.txt" && echo 1 || echo 0)" \
    "libssl: exact 78-symbol set equality across ELF/.ver/.def/.exports"

# Zone-A hygiene: signature-sealed gradeZero, zero FidelityExtern/raw C helpers, zero anonymous View.ofArray (Array.zeroCreate 0), zero marshal_raw
SSL_ZONE_A_LEAKS="$(grep -nE 'FidelityExtern|snapshotBytesFromC|writeBytesToC|readU32FromC|writeU32ToC|writeU64ToC|cStrLenBounded|fsMarshalStaticCStrPtr|c_memcpy|c_explicit_bzero|c_strnlen|c_calloc|c_realloc|c_free|c_posix_|c_crypto_|c_ssl_errno' src/CAbi/LibSslCore.clef | wc -l || true)"
SSL_GRADE0_SEAL="$(grep -c '^module SslCore : gradeZero =' src/CAbi/LibSslCore.clef || true)"
SSL_ANON_VIEW="$(grep -c 'View\.ofArray (Array\.zeroCreate' src/CAbi/LibSslCore.clef || true)"
SSL_MARSHAL_RAW="$(grep -c 'marshal_raw = true' exports/libssl.farscape.toml || true)"
check "$([[ "$SSL_ZONE_A_LEAKS" -eq 0 && "$SSL_GRADE0_SEAL" -eq 1 && "$SSL_ANON_VIEW" -eq 0 ]] && echo 1 || echo 0)" \
    "Zone-A LibSslCore hygiene: signature-sealed gradeZero, zero FidelityExtern/raw C helpers, zero anonymous View.ofArray (leaks=$SSL_ZONE_A_LEAKS, seal=$SSL_GRADE0_SEAL, anon=$SSL_ANON_VIEW)"
check "$([[ "$SSL_MARSHAL_RAW" -eq 0 ]] && echo 1 || echo 0)" "libssl.farscape.toml hygiene: zero marshal_raw entries ($SSL_MARSHAL_RAW)"

# Stock OpenSSL 3.5 C11 redeclaration compatibility check (mandatory — never silently skipped)
if [[ ! -f /usr/include/openssl-3/openssl/ssl.h || ! -d /usr/lib/openssl-3 ]]; then
    echo "ERROR: /usr/include/openssl-3 and /usr/lib/openssl-3 are required for OpenSSL 3.5 compatibility verification" >&2
    exit 1
fi
{
  echo '#include <openssl/ssl.h>'
  sed -n '/^const SSL_METHOD \*TLS_method/,/^int SSL_session_reused/p' include/openssl/ssl.h
  echo 'int main(void) { return 0; }'
} > "$WORK/compat_check.c"
cc -std=c11 -Wall -Wextra -Werror -I/usr/include/openssl-3 -fsyntax-only "$WORK/compat_check.c"
check "1" "include/openssl/ssl.h: all 64 stock prototypes match /usr/include/openssl-3/openssl/ssl.h (-Wall -Wextra -Werror)"

echo "=== 4. Generate live OpenSSL 4.1.1 ML-DSA-65 PKI fixtures ($("$OSSL_BIN" version)) ==="
"$OSSL_BIN" genpkey -algorithm ML-DSA-65 -out "$WORK/ca.key" 2>/dev/null
"$OSSL_BIN" req -x509 -new -key "$WORK/ca.key" -subj "/CN=SafrSSL-TLS13-Root" -days 365 \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -out "$WORK/ca.pem" 2>/dev/null

cat > "$WORK/srv_ext.cnf" << 'EOF'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectAltName=DNS:server.safrssl.test,DNS:localhost,IP:127.0.0.1
EOF
"$OSSL_BIN" genpkey -algorithm ML-DSA-65 -out "$WORK/srv.key" 2>/dev/null
"$OSSL_BIN" req -new -key "$WORK/srv.key" -subj "/CN=server.safrssl.test" -out "$WORK/srv.csr" 2>/dev/null
"$OSSL_BIN" x509 -req -in "$WORK/srv.csr" -CA "$WORK/ca.pem" -CAkey "$WORK/ca.key" \
    -CAcreateserial -days 365 -extfile "$WORK/srv_ext.cnf" -out "$WORK/srv.pem" 2>/dev/null

cat > "$WORK/cli_ext.cnf" << 'EOF'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=clientAuth
subjectAltName=DNS:client.safrssl.test
EOF
"$OSSL_BIN" genpkey -algorithm ML-DSA-65 -out "$WORK/cli.key" 2>/dev/null
"$OSSL_BIN" req -new -key "$WORK/cli.key" -subj "/CN=client.safrssl.test" -out "$WORK/cli.csr" 2>/dev/null
"$OSSL_BIN" x509 -req -in "$WORK/cli.csr" -CA "$WORK/ca.pem" -CAkey "$WORK/ca.key" \
    -CAcreateserial -days 365 -extfile "$WORK/cli_ext.cnf" -out "$WORK/cli.pem" 2>/dev/null

"$OSSL_BIN" ecparam -name prime256v1 -genkey -noout -out "$WORK/p256.key" 2>/dev/null
"$OSSL_BIN" req -x509 -new -key "$WORK/p256.key" -subj "/CN=Legacy-P256" -days 365 -out "$WORK/p256.pem" 2>/dev/null

# Large (>16 KiB DER) SLH-DSA-SHA2-256f Root CA + SLH-DSA-256f-signed ML-DSA-65 server leaf for peer-cert retention control
"$OSSL_BIN" genpkey -algorithm SLH-DSA-SHA2-256f -out "$WORK/slh_ca.key" 2>/dev/null
"$OSSL_BIN" req -x509 -new -key "$WORK/slh_ca.key" -subj "/CN=SafrSSL-SLH-DSA-256f-Root" -days 365 \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -out "$WORK/slh_ca.pem" 2>/dev/null
"$OSSL_BIN" x509 -req -in "$WORK/srv.csr" -CA "$WORK/slh_ca.pem" -CAkey "$WORK/slh_ca.key" \
    -CAcreateserial -days 365 -extfile "$WORK/srv_ext.cnf" -out "$WORK/slh_srv.pem" 2>/dev/null

# Untrusted rogue ML-DSA-65 CA + client cert for Codex B8 negative mTLS refusal control
"$OSSL_BIN" genpkey -algorithm ML-DSA-65 -out "$WORK/rogue_ca.key" 2>/dev/null
"$OSSL_BIN" req -x509 -new -key "$WORK/rogue_ca.key" -subj "/CN=SafrSSL-Rogue-CA" -days 365 \
    -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -out "$WORK/rogue_ca.pem" 2>/dev/null
"$OSSL_BIN" genpkey -algorithm ML-DSA-65 -out "$WORK/rogue_cli.key" 2>/dev/null
"$OSSL_BIN" req -new -key "$WORK/rogue_cli.key" -subj "/CN=rogue.safrssl.test" -out "$WORK/rogue_cli.csr" 2>/dev/null
"$OSSL_BIN" x509 -req -in "$WORK/rogue_cli.csr" -CA "$WORK/rogue_ca.pem" -CAkey "$WORK/rogue_ca.key" \
    -CAcreateserial -days 365 -extfile "$WORK/cli_ext.cnf" -out "$WORK/rogue_cli.pem" 2>/dev/null

echo "=== 5. Compile & run C11 consumer: dynamic (-lssl -lcrypto), static (libssl.a + libcrypto.a), and ASan/LSan ==="
cc -std=c11 -Wall -Wextra -Werror -O2 -Iinclude tests/cabi_libssl_consumer.c \
    -Lbuild -Wl,-rpath,"$ROOT_DIR/build" -lssl -lcrypto -lpthread \
    -o "$WORK/cabi_libssl_dyn"
cc -std=c11 -Wall -Wextra -Werror -O2 -Iinclude tests/cabi_libssl_consumer.c \
    build/libssl.a build/libcrypto.a -lpthread \
    -o "$WORK/cabi_libssl_static"
cc -std=c11 -Wall -Wextra -Werror -g -O1 -fsanitize=address,leak -Iinclude tests/cabi_libssl_consumer.c \
    -Lbuild -Wl,-rpath,"$ROOT_DIR/build" -lssl -lcrypto -lpthread \
    -o "$WORK/cabi_libssl_lsan"

set +e
"$WORK/cabi_libssl_dyn" "$WORK/ca.pem" "$WORK/srv.pem" "$WORK/srv.key" "$WORK/cli.pem" "$WORK/cli.key" "$WORK/p256.pem" "$WORK/slh_ca.pem" "$WORK/slh_srv.pem" "$WORK/srv.key" "$WORK/rogue_cli.pem" "$WORK/rogue_cli.key" > "$WORK/dyn.log" 2>&1
DYN_RC=$?
"$WORK/cabi_libssl_static" "$WORK/ca.pem" "$WORK/srv.pem" "$WORK/srv.key" "$WORK/cli.pem" "$WORK/cli.key" "$WORK/p256.pem" "$WORK/slh_ca.pem" "$WORK/slh_srv.pem" "$WORK/srv.key" "$WORK/rogue_cli.pem" "$WORK/rogue_cli.key" > "$WORK/static.log" 2>&1
STAT_RC=$?
ASAN_OPTIONS=detect_leaks=0:halt_on_error=1 "$WORK/cabi_libssl_lsan" "$WORK/ca.pem" "$WORK/srv.pem" "$WORK/srv.key" "$WORK/cli.pem" "$WORK/cli.key" "$WORK/p256.pem" "$WORK/slh_ca.pem" "$WORK/slh_srv.pem" "$WORK/srv.key" "$WORK/rogue_cli.pem" "$WORK/rogue_cli.key" > "$WORK/asan.log" 2>&1
ASAN_RC=$?
LSAN_OPTIONS=detect_leaks=1:print_stats=1 ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 "$WORK/cabi_libssl_lsan" "$WORK/ca.pem" "$WORK/srv.pem" "$WORK/srv.key" "$WORK/cli.pem" "$WORK/cli.key" "$WORK/p256.pem" "$WORK/slh_ca.pem" "$WORK/slh_srv.pem" "$WORK/srv.key" "$WORK/rogue_cli.pem" "$WORK/rogue_cli.key" > "$WORK/lsan.log" 2>&1
LSAN_RC=$?
set -e

if [[ -n "$LOG_DIR" ]]; then
    mkdir -p "$LOG_DIR"
    cp "$WORK/dyn.log" "$LOG_DIR/cabi_libssl_dyn.log"
    cp "$WORK/static.log" "$LOG_DIR/cabi_libssl_static.log"
    cp "$WORK/asan.log" "$LOG_DIR/cabi_libssl_asan.log"
    cp "$WORK/lsan.log" "$LOG_DIR/cabi_libssl_lsan.log"
fi

DYN_SUM="$(grep '^SUMMARY:' "$WORK/dyn.log" || true)"
STAT_SUM="$(grep '^SUMMARY:' "$WORK/static.log" || true)"
ASAN_SUM="$(grep '^SUMMARY:' "$WORK/asan.log" || true)"
LSAN_PASS_LINE="$(grep '^SUMMARY: [0-9]* passed' "$WORK/lsan.log" || true)"
LSAN_LEAK_LINE="$(grep '^SUMMARY: AddressSanitizer:' "$WORK/lsan.log" || true)"
DYN_PASS_CNT="$(grep -c '\[PASS\]' "$WORK/dyn.log" || true)"
STAT_PASS_CNT="$(grep -c '\[PASS\]' "$WORK/static.log" || true)"
ASAN_PASS_CNT="$(grep -c '\[PASS\]' "$WORK/asan.log" || true)"
LSAN_PASS_CNT="$(grep -c '\[PASS\]' "$WORK/lsan.log" || true)"
# Positive immediate-caller LSan attribution (Codex B9/F1 + Claude B3): classify EVERY leak group by frame #0 AND frame #1 —
# 0 consumer leaks, 0 Zone-B calloc/realloc leaks, 0 unclassified; every remaining group must positively be frame-#0 malloc
# with immediate frame-#1 caller inside libssl.so.3/libcrypto.so.3 (Clef memref.alloc, Composer#221).
LSAN_TOTAL_GROUPS="$(grep -cE '^(Direct|Indirect) leak' "$WORK/lsan.log" || true)"
LSAN_CONSUMER_LEAKS="$(awk '/^(Direct|Indirect) leak/{p=1; b=$0"\n"; next} p{b=b $0"\n"; if($0==""){ if(b !~ /#1 0x[0-9a-f]+ .*build\/lib(ssl|crypto)\.so\.3/ || b ~ /#1 0x[0-9a-f]+ in (main|test_)/) c++; p=0 }} END{if(p && (b !~ /#1 0x[0-9a-f]+ .*build\/lib(ssl|crypto)\.so\.3/ || b ~ /#1 0x[0-9a-f]+ in (main|test_)/)) c++; print c+0}' "$WORK/lsan.log")"
LSAN_ZONEB_LEAKS="$(awk '/^(Direct|Indirect) leak/{p=1; b=$0"\n"; next} p{b=b $0"\n"; if($0==""){ if(b ~ /#0 0x[0-9a-f]+ in (calloc|realloc)|clef_c_(calloc|realloc)_for_c/) c++; p=0 }} END{if(p && b ~ /#0 0x[0-9a-f]+ in (calloc|realloc)|clef_c_(calloc|realloc)_for_c/) c++; print c+0}' "$WORK/lsan.log")"
LSAN_CLEF_MALLOC_GROUPS="$(awk '/^(Direct|Indirect) leak/{p=1; b=$0"\n"; next} p{b=b $0"\n"; if($0==""){ if(b ~ /#0 0x[0-9a-f]+ in malloc/ && b ~ /#1 0x[0-9a-f]+ .*build\/lib(ssl|crypto)\.so\.3/ && b !~ /#1 0x[0-9a-f]+ in (main|test_)/) c++; p=0 }} END{if(p && b ~ /#0 0x[0-9a-f]+ in malloc/ && b ~ /#1 0x[0-9a-f]+ .*build\/lib(ssl|crypto)\.so\.3/ && b !~ /#1 0x[0-9a-f]+ in (main|test_)/) c++; print c+0}' "$WORK/lsan.log")"
LSAN_UNCLASSIFIED_LEAKS=$((LSAN_TOTAL_GROUPS - LSAN_CLEF_MALLOC_GROUPS))
echo "  dynamic: $DYN_SUM (counted=$DYN_PASS_CNT)"
echo "  static:  $STAT_SUM (counted=$STAT_PASS_CNT)"
echo "  asan:    $ASAN_SUM (counted=$ASAN_PASS_CNT, rc=$ASAN_RC)"
echo "  lsan:    $LSAN_PASS_LINE (rc=$LSAN_RC) | total_groups=$LSAN_TOTAL_GROUPS clef_memref_malloc=$LSAN_CLEF_MALLOC_GROUPS consumer_leaks=$LSAN_CONSUMER_LEAKS zoneb_calloc_realloc_leaks=$LSAN_ZONEB_LEAKS unclassified=$LSAN_UNCLASSIFIED_LEAKS | summary=${LSAN_LEAK_LINE:-none}"

check "$([[ "$DYN_RC" -eq 0 && "$DYN_PASS_CNT" -eq "$EXPECTED_CONSUMER_PASSES" && "$DYN_SUM" == "SUMMARY: $EXPECTED_CONSUMER_PASSES passed, 0 failed" ]] && echo 1 || echo 0)" \
    "dynamic C11 consumer (-lssl -lcrypto) passed exact $EXPECTED_CONSUMER_PASSES/0 assertions (rc=$DYN_RC)"
check "$([[ "$STAT_RC" -eq 0 && "$STAT_PASS_CNT" -eq "$EXPECTED_CONSUMER_PASSES" && "$STAT_SUM" == "SUMMARY: $EXPECTED_CONSUMER_PASSES passed, 0 failed" ]] && echo 1 || echo 0)" \
    "static C11 consumer (libssl.a + libcrypto.a) passed exact $EXPECTED_CONSUMER_PASSES/0 assertions (rc=$STAT_RC)"
check "$([[ "$ASAN_RC" -eq 0 && "$ASAN_PASS_CNT" -eq "$EXPECTED_CONSUMER_PASSES" && "$ASAN_SUM" == "SUMMARY: $EXPECTED_CONSUMER_PASSES passed, 0 failed" ]] && echo 1 || echo 0)" \
    "AddressSanitizer consumer passed exact $EXPECTED_CONSUMER_PASSES/0 assertions with 0 memory errors (rc=$ASAN_RC)"
check "$([[ "$LSAN_RC" -eq 0 && "$LSAN_PASS_CNT" -eq "$EXPECTED_CONSUMER_PASSES" && "$LSAN_PASS_LINE" == "SUMMARY: $EXPECTED_CONSUMER_PASSES passed, 0 failed" && "$LSAN_TOTAL_GROUPS" -eq 0 && "$LSAN_CONSUMER_LEAKS" -eq 0 && "$LSAN_ZONEB_LEAKS" -eq 0 && "$LSAN_UNCLASSIFIED_LEAKS" -eq 0 ]] && echo 1 || echo 0)" \
    "LeakSanitizer confirmed EXACT 0 bytes leaked (rc=$LSAN_RC, total_groups=$LSAN_TOTAL_GROUPS, 0 consumer/Zone-B/Clef leaks across $LSAN_PASS_CNT/0 assertions, Composer#221 + SafrSSL#44)"

# Steady-state N vs 2N heap-delta & LSan=0 control (Composer#221 + SafrSSL#44 item 4)
set +e
"$WORK/cabi_libssl_dyn" --steady-loop 50 "$WORK/ca.pem" "$WORK/srv.pem" "$WORK/srv.key" > "$WORK/steady_n.log" 2>&1
STN_RC=$?
"$WORK/cabi_libssl_dyn" --steady-loop 100 "$WORK/ca.pem" "$WORK/srv.pem" "$WORK/srv.key" > "$WORK/steady_2n.log" 2>&1
ST2N_RC=$?
LSAN_OPTIONS=detect_leaks=1 ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 "$WORK/cabi_libssl_lsan" --steady-loop 50 "$WORK/ca.pem" "$WORK/srv.pem" "$WORK/srv.key" > "$WORK/steady_lsan_n.log" 2>&1
STLN_RC=$?
LSAN_OPTIONS=detect_leaks=1 ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 "$WORK/cabi_libssl_lsan" --steady-loop 100 "$WORK/ca.pem" "$WORK/srv.pem" "$WORK/srv.key" > "$WORK/steady_lsan_2n.log" 2>&1
STL2N_RC=$?
set -e
if [[ -n "$LOG_DIR" ]]; then
    cp "$WORK/steady_n.log" "$LOG_DIR/cabi_libssl_steady_n50.log"
    cp "$WORK/steady_2n.log" "$LOG_DIR/cabi_libssl_steady_n100.log"
    cp "$WORK/steady_lsan_n.log" "$LOG_DIR/cabi_libssl_steady_lsan_n50.log"
    cp "$WORK/steady_lsan_2n.log" "$LOG_DIR/cabi_libssl_steady_lsan_n100.log"
fi
STN_LINE="$(cat "$WORK/steady_n.log" | tr '\n' ' ')"
ST2N_LINE="$(cat "$WORK/steady_2n.log" | tr '\n' ' ')"
STN_DELTA="$(sed -n 's/.*delta=\([-0-9]*\).*/\1/p' "$WORK/steady_n.log" | head -n 1)"
ST2N_DELTA="$(sed -n 's/.*delta=\([-0-9]*\).*/\1/p' "$WORK/steady_2n.log" | head -n 1)"
echo "  steady N=50:  $STN_LINE (lsan_rc=$STLN_RC)"
echo "  steady 2N=100: $ST2N_LINE (lsan_rc=$STL2N_RC)"
check "$([[ "$STN_RC" -eq 0 && "$ST2N_RC" -eq 0 && "$STLN_RC" -eq 0 && "$STL2N_RC" -eq 0 && "$STN_DELTA" == "0" && "$ST2N_DELTA" == "0" ]] && echo 1 || echo 0)" \
    "Steady-state N=50 vs 2N=100 TLS 1.3 read/write/SNI/EKM loop: 0 bytes LSan leaked AND 0 bytes heap uordblks delta (N50_delta=${STN_DELTA:-err}, N100_delta=${ST2N_DELTA:-err}, lsan_rc=$STLN_RC/$STL2N_RC)"

echo "=== 6. Live TCP TLS 1.3 Interop against stock OpenSSL 4.1.1 (both directions + mTLS) ==="
pick_port() {
    local p
    for p in $(seq 24433 24533); do
        if ! ss -ltn "( sport = :$p )" 2>/dev/null | grep -q ":$p"; then
            echo "$p"
            return 0
        fi
    done
    echo 24499
}

for GRP in X25519MLKEM768 MLKEM768 MLKEM1024; do
    PORT="$(pick_port)"
    "$OSSL_BIN" s_server -accept "127.0.0.1:$PORT" -cert "$WORK/srv.pem" -key "$WORK/srv.key" \
        -tls1_3 -groups "$GRP" -www -naccept 1 > "$WORK/ossl_srv_${GRP}.log" 2>&1 &
    SPID=$!
    BG_PIDS+=("$SPID")
    set +e
    "$WORK/cabi_libssl_dyn" --client "$PORT" "$WORK/ca.pem" "server.safrssl.test" "$GRP" > "$WORK/cli_${GRP}.log" 2>&1
    CRC=$?
    wait "$SPID" 2>/dev/null || true
    set -e
    cat "$WORK/cli_${GRP}.log"
    check "$([[ "$CRC" -eq 0 ]] && grep -q 'INTEROP_CLIENT_OK' "$WORK/cli_${GRP}.log" && echo 1 || echo 0)" \
        "Live TCP interop: SafrSSL libssl C11 client <-> OpenSSL 4.1.1 s_server ($GRP)"
done

# Live mTLS interop (Codex B8): SafrSSL client with ML-DSA-65 client cert <-> OpenSSL 4.1.1 s_server -Verify 1 -verify_return_error
PORT="$(pick_port)"
"$OSSL_BIN" s_server -accept "127.0.0.1:$PORT" -cert "$WORK/srv.pem" -key "$WORK/srv.key" \
    -CAfile "$WORK/ca.pem" -Verify 1 -verify_return_error -tls1_3 -groups X25519MLKEM768 -www -naccept 1 > "$WORK/ossl_srv_mtls.log" 2>&1 &
SPID=$!
BG_PIDS+=("$SPID")
set +e
"$WORK/cabi_libssl_dyn" --client "$PORT" "$WORK/ca.pem" "server.safrssl.test" "X25519MLKEM768" "$WORK/cli.pem" "$WORK/cli.key" > "$WORK/cli_mtls.log" 2>&1
MCRC=$?
wait "$SPID" 2>/dev/null
MSRC=$?
set -e
cat "$WORK/cli_mtls.log"
MTLS_SRV_VERIFY_ERR="$(grep -c 'verify error:' "$WORK/ossl_srv_mtls.log" || true)"
MTLS_SRV_VERIFY_OK="$(grep -c 'verify return:1' "$WORK/ossl_srv_mtls.log" || true)"
check "$([[ "$MCRC" -eq 0 && "$MSRC" -eq 0 && "$MTLS_SRV_VERIFY_ERR" -eq 0 && "$MTLS_SRV_VERIFY_OK" -ge 1 ]] && grep -q 'INTEROP_CLIENT_OK' "$WORK/cli_mtls.log" && echo 1 || echo 0)" \
    "Live mTLS TCP interop: SafrSSL libssl C11 client (ML-DSA-65 client cert) <-> OpenSSL 4.1.1 s_server (-Verify 1 -verify_return_error, client_rc=$MCRC, server_rc=$MSRC, verify_ok=$MTLS_SRV_VERIFY_OK, verify_err=$MTLS_SRV_VERIFY_ERR)"

# Negative mTLS control (Codex B8): SafrSSL client presenting ROGUE-CA client cert MUST be rejected by OpenSSL 4.1.1 s_server -Verify 1 -verify_return_error
PORT="$(pick_port)"
"$OSSL_BIN" s_server -accept "127.0.0.1:$PORT" -cert "$WORK/srv.pem" -key "$WORK/srv.key" \
    -CAfile "$WORK/ca.pem" -Verify 1 -verify_return_error -tls1_3 -groups X25519MLKEM768 -www -naccept 1 > "$WORK/ossl_srv_mtls_neg.log" 2>&1 &
SPID=$!
BG_PIDS+=("$SPID")
set +e
"$WORK/cabi_libssl_dyn" --client "$PORT" "$WORK/ca.pem" "server.safrssl.test" "X25519MLKEM768" "$WORK/rogue_cli.pem" "$WORK/rogue_cli.key" > "$WORK/cli_mtls_neg.log" 2>&1
NEG_MCRC=$?
wait "$SPID" 2>/dev/null
NEG_MSRC=$?
set -e
NEG_SRV_ERR="$(grep -cE 'verify error:|certificate verify failed|unknown ca' "$WORK/ossl_srv_mtls_neg.log" || true)"
check "$([[ "$NEG_MCRC" -ne 0 && "$NEG_SRV_ERR" -ge 1 ]] && ! grep -q 'INTEROP_CLIENT_OK' "$WORK/cli_mtls_neg.log" && echo 1 || echo 0)" \
    "Live mTLS negative control: OpenSSL 4.1.1 s_server (-Verify 1 -verify_return_error) rejects untrusted rogue-CA client cert (client_rc=$NEG_MCRC, server_rc=$NEG_MSRC, server_verify_err=$NEG_SRV_ERR)"

for GRP in X25519MLKEM768 MLKEM768 MLKEM1024; do
    PORT="$(pick_port)"
    "$WORK/cabi_libssl_dyn" --server "$PORT" "$WORK/srv.pem" "$WORK/srv.key" > "$WORK/safrssl_srv_${GRP}.log" 2>&1 &
    SPID=$!
    BG_PIDS+=("$SPID")
    for _ in $(seq 1 40); do
        grep -q 'INTEROP_SERVER_READY' "$WORK/safrssl_srv_${GRP}.log" 2>/dev/null && break
        sleep 0.05
    done
    set +e
    printf 'HELLO_FROM_OPENSSL_411\n' | "$OSSL_BIN" s_client -connect "127.0.0.1:$PORT" \
        -servername "server.safrssl.test" -CAfile "$WORK/ca.pem" -tls1_3 -groups "$GRP" \
        -verify_return_error -ign_eof > "$WORK/ossl_cli_${GRP}.log" 2>&1
    ORC=$?
    wait "$SPID" 2>/dev/null
    SRC=$?
    set -e
    cat "$WORK/safrssl_srv_${GRP}.log"
    check "$([[ "$ORC" -eq 0 && "$SRC" -eq 0 ]] && grep -q 'SAFRSSL_LIBSSL_SERVER_OK' "$WORK/ossl_cli_${GRP}.log" && echo 1 || echo 0)" \
        "Live TCP interop: OpenSSL 4.1.1 s_client <-> SafrSSL libssl C11 server ($GRP)"
done

# Live mTLS interop: OpenSSL 4.1.1 s_client (ML-DSA-65 client cert) <-> SafrSSL libssl C11 server (VERIFY_PEER|FAIL_IF_NO_PEER_CERT)
PORT="$(pick_port)"
"$WORK/cabi_libssl_dyn" --server "$PORT" "$WORK/srv.pem" "$WORK/srv.key" "$WORK/ca.pem" > "$WORK/safrssl_srv_mtls.log" 2>&1 &
SPID=$!
BG_PIDS+=("$SPID")
for _ in $(seq 1 40); do
    grep -q 'INTEROP_SERVER_READY' "$WORK/safrssl_srv_mtls.log" 2>/dev/null && break
    sleep 0.05
done
set +e
printf 'HELLO_MTLS_OPENSSL_411\n' | "$OSSL_BIN" s_client -connect "127.0.0.1:$PORT" \
    -servername "server.safrssl.test" -CAfile "$WORK/ca.pem" -cert "$WORK/cli.pem" -key "$WORK/cli.key" \
    -tls1_3 -groups X25519MLKEM768 -verify_return_error -ign_eof > "$WORK/ossl_cli_mtls.log" 2>&1
MORC=$?
wait "$SPID" 2>/dev/null
MSRC=$?
set -e
cat "$WORK/safrssl_srv_mtls.log"
check "$([[ "$MORC" -eq 0 && "$MSRC" -eq 0 ]] && grep -q 'SAFRSSL_LIBSSL_SERVER_OK' "$WORK/ossl_cli_mtls.log" && echo 1 || echo 0)" \
    "Live mTLS TCP interop: OpenSSL 4.1.1 s_client (ML-DSA-65 client cert) <-> SafrSSL libssl C11 server (mTLS)"

echo "=== 7. Zero-recompile upstream OpenSSL 3.5.10 binary drop-in verification ==="
cc -std=c11 -Wall -Wextra -Werror -O2 -I/usr/include/openssl-3 \
    tests/cabi_upstream_libssl_abi_test.c \
    -L/usr/lib/openssl-3 -lssl -lcrypto \
    -o "$WORK/upstream_libssl_bin"
set +e
"$WORK/upstream_libssl_bin" "$WORK/ca.pem" "$WORK/srv.pem" "$WORK/srv.key" > "$WORK/dropin_stock.log" 2>&1
STOCK_RC=$?
LD_LIBRARY_PATH="$ROOT_DIR/build" "$WORK/upstream_libssl_bin" "$WORK/ca.pem" "$WORK/srv.pem" "$WORK/srv.key" > "$WORK/dropin_safrssl.log" 2>&1
SAFRSSL_RC=$?
set -e
LDD_SSL="$(LD_LIBRARY_PATH="$ROOT_DIR/build" ldd "$WORK/upstream_libssl_bin" | grep 'libssl.so.3' || true)"
LDD_CRYPTO="$(LD_LIBRARY_PATH="$ROOT_DIR/build" ldd "$WORK/upstream_libssl_bin" | grep 'libcrypto.so.3' || true)"
echo "  stock run:   $(tr '\n' ' ' < "$WORK/dropin_stock.log")"
echo "  safrssl run: $(tr '\n' ' ' < "$WORK/dropin_safrssl.log")"
echo "  ldd ssl:     $LDD_SSL"
echo "  ldd crypto:  $LDD_CRYPTO"
check "$([[ "$STOCK_RC" -eq 0 ]] && grep -q 'UPSTREAM_LIBSSL_DROPIN_PASS' "$WORK/dropin_stock.log" && echo 1 || echo 0)" \
    "zero-recompile ELF binary passes on stock OpenSSL 3.5.10 (including exact NID 0x010011ec)"
check "$([[ "$SAFRSSL_RC" -eq 0 ]] && grep -q 'UPSTREAM_LIBSSL_DROPIN_PASS' "$WORK/dropin_safrssl.log" && echo 1 || echo 0)" \
    "EXACT SAME unmodified ELF binary passes via LD_LIBRARY_PATH on SafrSSL libssl.so.3 + libcrypto.so.3"
check "$(echo "$LDD_SSL" | grep -q "$ROOT_DIR/build/libssl.so.3" && echo "$LDD_CRYPTO" | grep -q "$ROOT_DIR/build/libcrypto.so.3" && echo 1 || echo 0)" \
    "ldd confirms zero-recompile binary resolved BOTH libssl.so.3 and libcrypto.so.3 from SafrSSL build/"

# SafrSSL#55: Differential pre-SSL_CTX_new / SSL_CTX_new(NULL) / post-SSL_CTX_new SSL_R_UNKNOWN_COMMAND parity against stock OpenSSL 3.5.10
cat > "$WORK/ssl_errstr_diff.c" << 'EOF'
#include <stdio.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/ssl.h>
static void dump(const char *tag, unsigned long e) {
    const char *ls = ERR_lib_error_string(e);
    const char *rs = ERR_reason_error_string(e);
    char b41[41], b42[42], b45[45], b46[46];
    ERR_error_string_n(e, b41, sizeof(b41));
    ERR_error_string_n(e, b42, sizeof(b42));
    ERR_error_string_n(e, b45, sizeof(b45));
    ERR_error_string_n(e, b46, sizeof(b46));
    printf("%s:lib=%s|rsn=%s|b41=%s|b42=%s|b45=%s|b46=%s\n",
           tag, ls ? ls : "(null)", rs ? rs : "(null)", b41, b42, b45, b46);
}
int main(void) {
    /* Trigger libcrypto string loading first (just like EVP_DigestInit_ex2(ctx, NULL, NULL)), BEFORE libssl init */
    EVP_MD_CTX *mc = EVP_MD_CTX_new();
    (void)EVP_DigestInit_ex2(mc, NULL, NULL);
    (void)ERR_get_error();
    EVP_MD_CTX_free(mc);

    unsigned long e_ssl = ERR_PACK(ERR_LIB_SSL, 0, 139);
    unsigned long e_ssl_flag = ERR_PACK(ERR_LIB_SSL, 0, 139 | ERR_RFLAG_FATAL);
    dump("pre_init", e_ssl);

    SSL_CTX *bad = SSL_CTX_new(NULL);
    printf("null_ctx=%d\n", bad == NULL ? 1 : 0);
    ERR_clear_error();
    dump("after_null_ctx", e_ssl);

    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    printf("valid_ctx=%d\n", ctx != NULL ? 1 : 0);
    dump("post_init", e_ssl);
    dump("post_init_flag", e_ssl_flag);
    if (ctx) SSL_CTX_free(ctx);
    return 0;
}
EOF
cc -std=c11 -Wall -Wextra -Werror -O2 -I/usr/include/openssl-3 \
    "$WORK/ssl_errstr_diff.c" -L/usr/lib/openssl-3 -lssl -lcrypto \
    -o "$WORK/ssl_errstr_diff"
SSL_ERR_STOCK="$("$WORK/ssl_errstr_diff")"
SSL_ERR_SAFE="$(LD_LIBRARY_PATH="$ROOT_DIR/build" "$WORK/ssl_errstr_diff")"
echo "  ssl_errstr stock:   $(echo "$SSL_ERR_STOCK" | tr '\n' ' ')"
echo "  ssl_errstr safrssl: $(echo "$SSL_ERR_SAFE" | tr '\n' ' ')"
check "$(echo "$SSL_ERR_STOCK" | grep -q '^pre_init:lib=SSL routines|rsn=(null)|' && \
    echo "$SSL_ERR_STOCK" | grep -q '^after_null_ctx:lib=SSL routines|rsn=(null)|' && \
    echo "$SSL_ERR_STOCK" | grep -q '^post_init:lib=SSL routines|rsn=unknown command|' && \
    echo "$SSL_ERR_STOCK" | grep -q '^post_init_flag:lib=SSL routines|rsn=(null)|' && \
    [[ "$SSL_ERR_SAFE" == "$SSL_ERR_STOCK" ]] && echo 1 || echo 0)" \
    "SafrSSL#55: Differential pre/null/post-SSL_CTX_new SSL_R_UNKNOWN_COMMAND (0x0A00008B & 0x0A04008B) matches stock OpenSSL 3.5 byte-exact"

echo "=== 8. Live LD_PRELOAD CLOCK_MONOTONIC exact-reason single-queue fault injection ==="
set +e
bash "$ROOT_DIR/tests/run-clock-fault-oracle.sh" --libssl-only > "$WORK/clock_fault_libssl.log" 2>&1
CLK_RC=$?
set -e
cat "$WORK/clock_fault_libssl.log"
check "$([[ "$CLK_RC" -eq 0 ]] && grep -q 'LIBSSL_CLOCK_FAULTS: 5 passed, 0 failed' "$WORK/clock_fault_libssl.log" && echo 1 || echo 0)" \
    "Live LD_PRELOAD CLOCK_MONOTONIC fault injection: 5/5 libssl paths fail closed with exact single ERR_R_INTERNAL_ERROR (e2=0)"

echo ""
echo "=== Artifact SHA-256 Binding ==="
sha256sum build/libssl.so.3 build/libssl.a exports/libssl.fbare
echo "=== SafrSSL#12 Gate Summary: $PASS passed, $FAIL failed ==="
[[ "$FAIL" -eq 0 ]]
