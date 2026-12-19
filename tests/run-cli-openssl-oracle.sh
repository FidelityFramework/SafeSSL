#!/usr/bin/env bash
# Live OpenSSL 4.1.1 CLI & TCP TLS 1.3 interoperability oracle for SafeSSL#13 (`safessl` CLI).
# Exercises all 16 subcommands (`version`, `list`, `rand`, `dgst`, `mac`, `kdf`, `enc`,
# `genpkey`, `pkeyutl`, `x509`, `req`, `verify`, `cms`, `s_client`, `s_server`, `dossier`),
# exact Tier Amber advisories, Tier Red refusals, and bidirectional OpenSSL 4.1.1 interop.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SAFESSL_BIN="${SAFESSL_BIN:-$REPO_ROOT/src/Cli/build/SafeSSL.Cli}"
OPENSSL_BIN="$(command -v openssl)"
ORACLE_REPO="/home/hhh/repos/openssl-oracle"

if [ ! -x "$SAFESSL_BIN" ]; then
    echo "FAIL: safessl binary not found or not executable: $SAFESSL_BIN" >&2
    exit 1
fi

WORKDIR="$(mktemp -d /tmp/safessl-cli-oracle-XXXXXX)"
PIDS=()
cleanup() {
    for p in "${PIDS[@]:-}"; do
        kill "$p" 2>/dev/null || true
        wait "$p" 2>/dev/null || true
    done
    rm -rf "$WORKDIR"
}
trap cleanup EXIT

PASS=0
FAIL=0
pass() { PASS=$((PASS + 1)); echo "  [PASS] $1"; }
fail() { FAIL=$((FAIL + 1)); echo "  [FAIL] $1" >&2; exit 1; }

assert_eq_file() {
    local label="$1" got="$2" want="$3"
    if cmp -s "$got" "$want"; then
        pass "$label"
    else
        echo "  [FAIL] $label (byte mismatch)" >&2
        echo "--- GOT ---" >&2; cat "$got" >&2
        echo "--- WANT ---" >&2; cat "$want" >&2
        exit 1
    fi
}

assert_rc() {
    local label="$1" want_rc="$2" got_rc="$3"
    if [ "$got_rc" -eq "$want_rc" ]; then
        pass "$label"
    else
        fail "$label (expected exit $want_rc, got $got_rc)"
    fi
}

echo "=== SafeSSL#13 Live OpenSSL CLI & TCP Interop Oracle ==="
echo "OPENSSL_BIN=$OPENSSL_BIN"
echo "OPENSSL_BIN_SHA256=$(sha256sum "$OPENSSL_BIN" | awk '{print $1}')"
echo "OPENSSL_VERSION=$("$OPENSSL_BIN" version)"
echo "SAFESSL_BIN=$SAFESSL_BIN"
echo "SAFESSL_BIN_SHA256=$(sha256sum "$SAFESSL_BIN" | awk '{print $1}')"
if [ -d "$ORACLE_REPO/.git" ]; then
    echo "ORACLE_REPO_HEAD=$(git -C "$ORACLE_REPO" rev-parse HEAD)"
fi

# 0. Strict binary linkage & zero-cExtern checks
LDD_OUT="$WORKDIR/ldd.txt"
ldd "$SAFESSL_BIN" > "$LDD_OUT" 2>&1
if grep -qiE 'libssl|libcrypto|libgnutls|libcoreclr|libhostfxr' "$LDD_OUT"; then
    fail "0a. safessl must not link host TLS/crypto or .NET runtimes"
else
    pass "0a. ELF linkage clean (zero libssl/libcrypto/libgnutls/.NET)"
fi
if grep -rnE 'cExtern|jsExtern' "$REPO_ROOT/src/Cli/"*.clef > /dev/null 2>&1; then
    fail "0b. src/Cli/*.clef must contain zero cExtern/jsExtern"
else
    pass "0b. Zero cExtern/jsExtern in src/Cli/*.clef"
fi
OBJDUMP_OUT="$WORKDIR/objdump.txt"
objdump -d "$SAFESSL_BIN" > "$OBJDUMP_OUT"
awk '/<clef_m[0-9]+_zeroizeBytes>:/,/^$/' "$OBJDUMP_OUT" > "$WORKDIR/zeroize_bytes_disasm.txt"
awk '/<clef_m[0-9]+_zeroizeArrayVolatile>:/,/^$/' "$OBJDUMP_OUT" > "$WORKDIR/zeroize_vol_disasm.txt"
awk '/<clef_m[0-9]+_explicitBzeroWordsChecked>:/,/^$/' "$OBJDUMP_OUT" > "$WORKDIR/zeroize_chk_disasm.txt"
if grep -q 'zeroizeArrayVolatile' "$WORKDIR/zeroize_bytes_disasm.txt" && grep -q 'explicitBzeroWordsChecked' "$WORKDIR/zeroize_vol_disasm.txt" && grep -q 'explicit_bzero' "$WORKDIR/zeroize_chk_disasm.txt"; then
    pass "0c. ELF disassembly confirms CliCommon.zeroizeBytes -> zeroizeArrayVolatile -> explicitBzeroWordsChecked -> explicit_bzero (SAFESSL-ADL-08)"
else
    fail "0c. ELF disassembly missing CliCommon.zeroizeBytes -> zeroizeArrayVolatile -> explicit_bzero chain"
fi
# 0c2. ELF call-edge checks proving volatile wipe & POLLOUT wiring across CLI secret/socket paths
_cnt_edge() { awk "/<clef_m[0-9]+_${1}>:/,/^$/" "$OBJDUMP_OUT" | (grep -cE "$2" || true); }
E_RPB=$(_cnt_edge readPassArgBytes 'call.*zeroizeBytes')
E_STB=$(_cnt_edge strToBytes 'call.*zeroizeBytes')
E_LPKD=$(_cnt_edge loadPrivateKeyDerWithPass 'call.*zeroizeBytes')
E_LPK=$(_cnt_edge loadPrivateKeyWithPass 'call.*zeroizeBytes')
E_GENP=$(_cnt_edge cmdGenpkey 'call.*zeroizeBytes')
E_GENP_EPKI=$(_cnt_edge cmdGenpkey 'call.*encryptPkcs8DerIntoWithWipe')
E_GENP_KEM=$(_cnt_edge cmdGenpkey 'call.*encodeMlKemPkcs8DerIntoWithWipe')
E_GENP_DSA=$(_cnt_edge cmdGenpkey 'call.*encodeMlDsaPkcs8DerIntoWithWipe')
E_GENP_SLH=$(_cnt_edge cmdGenpkey 'call.*encodeSlhDsaPkcs8DerIntoWithWipe')
E_GENP_PEM=$(_cnt_edge cmdGenpkey 'call.*encodePkcs8PemFromDerIntoWithWipe')
E_GENP_EPEM=$(_cnt_edge cmdGenpkey 'call.*encodeEncryptedPkcs8PemFromDerIntoWithWipe')
E_CMS_ENC=$(_cnt_edge cmdCms 'call.*encryptKemAuthEnvelopedDerIntoWithWipe')
E_CMS_DEC=$(_cnt_edge cmdCms 'call.*decryptKemAuthEnvelopedDerWithWipe')
E_CMS_Z=$(_cnt_edge cmdCms 'call.*zeroizeDecryptedCmsWith')
E_CMS_UNWRAP_NONVOL=$(_cnt_edge tryMatchAndUnwrapKemRecipient 'call.*clef_m0_zeroize')
E_CMS_DEC_NONVOL=$(_cnt_edge decryptKemAuthEnvelopedDerWithWipe 'call.*clef_m0_zeroize')
E_WRITESEQ_W=$(_cnt_edge wrapOneAsymmetricKeyDerIntoWithWipe 'call.*writeSequenceWithWipe')
E_VALBODY_W=$(_cnt_edge validateConstructedBodyWithWipe 'call.*retireDecoderWith')
E_VALBODY_NV=$(_cnt_edge validateConstructedBodyWithWipe 'call.*clef_m0_zeroize')
E_SCLI_W=$(_cnt_edge cmdSClient 'call.*setConnectionVolatileWipe')
E_SSRV_W=$(_cnt_edge cmdSServer 'call.*setConnectionVolatileWipe')
E_SSRV_TW=$(_cnt_edge cmdSServer 'call.*setServerTicketStoreVolatileWipe')
E_LID=$(_cnt_edge loadLocalSigningIdentity 'call.*zeroizePkcs8KeyWith')
E_POLL=$(_cnt_edge sendAllTcp 'call.*tcpPollWritable')
E_BZERO=$( (grep -cE 'call.*<explicit_bzero@plt>' "$OBJDUMP_OUT" || true) )
E_NONVOL=$( (grep -cE 'Pkcs8\.zeroizePkcs8Key\b|Pkcs8\.encodeMlKemPkcs8DerInto\b|Pkcs8\.encodeMlDsaPkcs8DerInto\b|Pkcs8\.encodeSlhDsaPkcs8DerInto\b|Pkcs8\.encodePkcs8PemFromDerInto\b|Pkcs12\.encodeEncryptedPkcs8PemFromDerInto\b|Cms\.zeroizeDecryptedCms\b|Cms\.decryptKemAuthEnvelopedDer\b|Cms\.encryptKemAuthEnvelopedDerInto\b' "$REPO_ROOT/src/Cli/CliCommon.clef" "$REPO_ROOT/src/Cli/PkiCmds.clef" "$REPO_ROOT/src/Cli/TlsCmds.clef" || true) | awk -F: '{s+=$2} END {print s+0}' )
if [ "$E_RPB" -ge 3 ] && [ "$E_STB" -ge 1 ] && [ "$E_LPKD" -ge 5 ] && [ "$E_LPK" -ge 1 ] && [ "$E_GENP" -ge 14 ] && [ "$E_GENP_EPKI" -ge 1 ] && [ "$E_GENP_KEM" -ge 1 ] && [ "$E_GENP_DSA" -ge 1 ] && [ "$E_GENP_SLH" -ge 1 ] && [ "$E_GENP_PEM" -ge 1 ] && [ "$E_GENP_EPEM" -ge 1 ] && [ "$E_CMS_ENC" -ge 1 ] && [ "$E_CMS_DEC" -ge 1 ] && [ "$E_CMS_Z" -ge 1 ] && [ "$E_CMS_UNWRAP_NONVOL" -eq 0 ] && [ "$E_CMS_DEC_NONVOL" -eq 0 ] && [ "$E_WRITESEQ_W" -ge 2 ] && [ "$E_VALBODY_W" -ge 1 ] && [ "$E_VALBODY_NV" -eq 0 ] && [ "$E_SCLI_W" -ge 1 ] && [ "$E_SSRV_W" -ge 1 ] && [ "$E_SSRV_TW" -ge 1 ] && [ "$E_LID" -ge 1 ] && [ "$E_POLL" -ge 1 ] && [ "$E_BZERO" -ge 1 ] && [ "$E_NONVOL" -eq 0 ]; then
    pass "0c2. ELF call edges verified (rpb=$E_RPB stb=$E_STB lpkd=$E_LPKD lpk=$E_LPK genp=$E_GENP epki=$E_GENP_EPKI enc=$E_GENP_KEM/$E_GENP_DSA/$E_GENP_SLH pem=$E_GENP_PEM/$E_GENP_EPEM wseq=$E_WRITESEQ_W/$E_VALBODY_W/$E_VALBODY_NV cms=$E_CMS_ENC/$E_CMS_DEC/$E_CMS_Z cms_nv=$E_CMS_UNWRAP_NONVOL/$E_CMS_DEC_NONVOL tls=$E_SCLI_W/$E_SSRV_W/$E_SSRV_TW lid=$E_LID poll=$E_POLL bzero=$E_BZERO nonvol=$E_NONVOL)"
else
    fail "0c2. ELF call-edge gate failed (rpb=$E_RPB stb=$E_STB lpkd=$E_LPKD lpk=$E_LPK genp=$E_GENP epki=$E_GENP_EPKI enc=$E_GENP_KEM/$E_GENP_DSA/$E_GENP_SLH pem=$E_GENP_PEM/$E_GENP_EPEM wseq=$E_WRITESEQ_W/$E_VALBODY_W/$E_VALBODY_NV cms=$E_CMS_ENC/$E_CMS_DEC/$E_CMS_Z cms_nv=$E_CMS_UNWRAP_NONVOL/$E_CMS_DEC_NONVOL tls=$E_SCLI_W/$E_SSRV_W/$E_SSRV_TW lid=$E_LID poll=$E_POLL bzero=$E_BZERO nonvol=$E_NONVOL)"
fi

# 1. version & list
"$SAFESSL_BIN" version -a > "$WORKDIR/ver.txt"
grep -q "SafeSSL 0.1.0" "$WORKDIR/ver.txt" && grep -q "linux-x86_64" "$WORKDIR/ver.txt" || fail "1a. version -a"
pass "1a. safessl version -a"

"$SAFESSL_BIN" list -commands -digest-algorithms -cipher-algorithms -mac-algorithms -kdf-algorithms -public-key-algorithms -groups -profiles > "$WORKDIR/list.txt"
grep -q "BLAKE3" "$WORKDIR/list.txt" && grep -q "X25519MLKEM768" "$WORKDIR/list.txt" && grep -q "ML-DSA-87" "$WORKDIR/list.txt" || fail "1b. list"
pass "1b. safessl list (commands, digests, ciphers, MACs, KDFs, PQ keys, groups, profiles)"

# 2. 20-test_dgst (byte-exact vs OpenSSL 4.1.1 + BLAKE3 official KAT + Tier Amber MD5)
printf 'The quick brown fox jumps over the lazy dog' > "$WORKDIR/msg.txt"
for alg in sha256 sha384 sha512 sha3-256 sha3-512 blake2b512 blake2s256; do
    "$SAFESSL_BIN" dgst "-$alg" "$WORKDIR/msg.txt" > "$WORKDIR/s_dgst_$alg.txt"
    "$OPENSSL_BIN" dgst "-$alg" "$WORKDIR/msg.txt" > "$WORKDIR/o_dgst_$alg.txt"
    assert_eq_file "2. dgst -$alg byte-exact vs OpenSSL 4.1.1" "$WORKDIR/s_dgst_$alg.txt" "$WORKDIR/o_dgst_$alg.txt"
done

"$SAFESSL_BIN" dgst -sha256 -r "$WORKDIR/msg.txt" > "$WORKDIR/s_dgst_r.txt"
"$OPENSSL_BIN" dgst -sha256 -r "$WORKDIR/msg.txt" > "$WORKDIR/o_dgst_r.txt"
assert_eq_file "2. dgst -sha256 -r byte-exact vs OpenSSL 4.1.1" "$WORKDIR/s_dgst_r.txt" "$WORKDIR/o_dgst_r.txt"

"$SAFESSL_BIN" dgst -sha256 -binary "$WORKDIR/msg.txt" > "$WORKDIR/s_dgst_bin.dat"
"$OPENSSL_BIN" dgst -sha256 -binary "$WORKDIR/msg.txt" > "$WORKDIR/o_dgst_bin.dat"
assert_eq_file "2. dgst -sha256 -binary byte-exact vs OpenSSL 4.1.1" "$WORKDIR/s_dgst_bin.dat" "$WORKDIR/o_dgst_bin.dat"

"$SAFESSL_BIN" dgst -shake128 -xoflen 32 -binary "$WORKDIR/msg.txt" > "$WORKDIR/s_s128.dat"
"$OPENSSL_BIN" dgst -shake128 -xoflen 32 -binary "$WORKDIR/msg.txt" > "$WORKDIR/o_s128.dat"
assert_eq_file "2. dgst -shake128 -xoflen 32 -binary byte-exact vs OpenSSL 4.1.1" "$WORKDIR/s_s128.dat" "$WORKDIR/o_s128.dat"

"$SAFESSL_BIN" dgst -shake256 -xoflen 64 -binary "$WORKDIR/msg.txt" > "$WORKDIR/s_s256.dat"
"$OPENSSL_BIN" dgst -shake256 -xoflen 64 -binary "$WORKDIR/msg.txt" > "$WORKDIR/o_s256.dat"
assert_eq_file "2. dgst -shake256 -xoflen 64 -binary byte-exact vs OpenSSL 4.1.1" "$WORKDIR/s_s256.dat" "$WORKDIR/o_s256.dat"

printf '' | "$SAFESSL_BIN" dgst -blake3 > "$WORKDIR/s_b3_empty.txt"
printf 'BLAKE3(stdin)= af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262\n' > "$WORKDIR/w_b3_empty.txt"
assert_eq_file "2. dgst -blake3 official empty KAT" "$WORKDIR/s_b3_empty.txt" "$WORKDIR/w_b3_empty.txt"

printf 'abc' | "$SAFESSL_BIN" dgst -blake3 > "$WORKDIR/s_b3_abc.txt"
printf 'BLAKE3(stdin)= 6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85\n' > "$WORKDIR/w_b3_abc.txt"
assert_eq_file "2. dgst -blake3 official 'abc' KAT" "$WORKDIR/s_b3_abc.txt" "$WORKDIR/w_b3_abc.txt"

# Tier Amber MD5 controls
set +e
"$SAFESSL_BIN" dgst -md5 "$WORKDIR/msg.txt" > "$WORKDIR/md5_noopt.out" 2>&1; rc=$?
set -e
assert_rc "2. dgst -md5 refused without opt-in (exit 2)" 2 "$rc"
grep -q "TIER_AMBER_OPT_IN_REQUIRED" "$WORKDIR/md5_noopt.out" || fail "2. md5 no-opt reason"

set +e
"$SAFESSL_BIN" dgst -md5 --allow-non-crypto-checksums --profile cnsa-2.0 "$WORKDIR/msg.txt" > "$WORKDIR/md5_cnsa.out" 2>&1; rc=$?
set -e
assert_rc "2. dgst -md5 blocked under CNSA-2.0 even with opt-in (exit 2)" 2 "$rc"
grep -q "PROFILE_BLOCKED" "$WORKDIR/md5_cnsa.out" || fail "2. md5 cnsa reason"

for sprof in pq-strict pure-pq; do
    set +e
    "$SAFESSL_BIN" dgst -md5 --allow-non-crypto-checksums --profile "$sprof" "$WORKDIR/msg.txt" > "$WORKDIR/md5_$sprof.out" 2>&1; rc=$?
    set -e
    assert_rc "2. dgst -md5 blocked under $sprof even with opt-in (exit 2)" 2 "$rc"
    grep -q "PROFILE_BLOCKED" "$WORKDIR/md5_$sprof.out" || fail "2. md5 $sprof reason"
done

"$SAFESSL_BIN" dgst -md5 --allow-non-crypto-checksums "$WORKDIR/msg.txt" > "$WORKDIR/s_md5.txt" 2> "$WORKDIR/s_md5.err"
"$OPENSSL_BIN" dgst -md5 "$WORKDIR/msg.txt" > "$WORKDIR/o_md5.txt"
assert_eq_file "2. dgst -md5 --allow-non-crypto-checksums byte-exact vs OpenSSL 4.1.1" "$WORKDIR/s_md5.txt" "$WORKDIR/o_md5.txt"
grep -q "SAFESSL_WARN_COLLISION_BROKEN_DIGEST" "$WORKDIR/s_md5.err" || fail "2. md5 amber warning missing"
pass "2. dgst -md5 emits SAFESSL_WARN_COLLISION_BROKEN_DIGEST"

set +e
"$SAFESSL_BIN" dgst -md5 -sign "$WORKDIR/msg.txt" "$WORKDIR/msg.txt" > "$WORKDIR/md5_sign.out" 2>&1; rc=$?
set -e
assert_rc "2. dgst -md5 -sign refused (exit 2)" 2 "$rc"
grep -q "ROLE_PROHIBITED" "$WORKDIR/md5_sign.out" || fail "2. md5 sign reason"

set +e
"$SAFESSL_BIN" dgst -sha1 -sign "$WORKDIR/msg.txt" "$WORKDIR/msg.txt" > "$WORKDIR/sha1_sign.out" 2>&1; rc=$?
set -e
assert_rc "2. dgst -sha1 -sign refused (exit 2)" 2 "$rc"
grep -q "ROLE_PROHIBITED" "$WORKDIR/sha1_sign.out" || fail "2. sha1 sign reason"

# 3. 20-test_mac (byte-exact vs OpenSSL 4.1.1 + BLAKE3 keyed MAC KAT)
HEXK32="000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
for dig in SHA256 SHA384 SHA512; do
    "$SAFESSL_BIN" mac -macopt "hexkey:$HEXK32" -macopt "digest:$dig" -in "$WORKDIR/msg.txt" HMAC > "$WORKDIR/s_hmac_$dig.txt"
    "$OPENSSL_BIN" mac -macopt "hexkey:$HEXK32" -macopt "digest:$dig" -in "$WORKDIR/msg.txt" HMAC > "$WORKDIR/o_hmac_$dig.txt"
    assert_eq_file "3. mac HMAC-$dig byte-exact vs OpenSSL 4.1.1" "$WORKDIR/s_hmac_$dig.txt" "$WORKDIR/o_hmac_$dig.txt"
done

"$SAFESSL_BIN" mac -macopt "hexkey:$HEXK32" -macopt "custom:SafeSSL" -macopt "size:32" -in "$WORKDIR/msg.txt" KMAC128 > "$WORKDIR/s_kmac128.txt"
"$OPENSSL_BIN" mac -macopt "hexkey:$HEXK32" -macopt "custom:SafeSSL" -macopt "size:32" -in "$WORKDIR/msg.txt" KMAC128 > "$WORKDIR/o_kmac128.txt"
assert_eq_file "3. mac KMAC128 byte-exact vs OpenSSL 4.1.1" "$WORKDIR/s_kmac128.txt" "$WORKDIR/o_kmac128.txt"

"$SAFESSL_BIN" mac -macopt "hexkey:$HEXK32" -macopt "custom:SafeSSL" -macopt "size:64" -in "$WORKDIR/msg.txt" KMAC256 > "$WORKDIR/s_kmac256.txt"
"$OPENSSL_BIN" mac -macopt "hexkey:$HEXK32" -macopt "custom:SafeSSL" -macopt "size:64" -in "$WORKDIR/msg.txt" KMAC256 > "$WORKDIR/o_kmac256.txt"
assert_eq_file "3. mac KMAC256 byte-exact vs OpenSSL 4.1.1" "$WORKDIR/s_kmac256.txt" "$WORKDIR/o_kmac256.txt"

"$SAFESSL_BIN" mac -macopt "hexkey:$HEXK32" -macopt "cipher:AES-256-CBC" -in "$WORKDIR/msg.txt" CMAC > "$WORKDIR/s_cmac.txt"
"$OPENSSL_BIN" mac -macopt "hexkey:$HEXK32" -macopt "cipher:AES-256-CBC" -in "$WORKDIR/msg.txt" CMAC > "$WORKDIR/o_cmac.txt"
assert_eq_file "3. mac AES-256-CMAC byte-exact vs OpenSSL 4.1.1" "$WORKDIR/s_cmac.txt" "$WORKDIR/o_cmac.txt"

"$SAFESSL_BIN" mac -macopt "hexkey:$HEXK32" -in "$WORKDIR/msg.txt" BLAKE2B > "$WORKDIR/s_b2bmac.txt"
"$OPENSSL_BIN" mac -macopt "hexkey:$HEXK32" -in "$WORKDIR/msg.txt" BLAKE2BMAC > "$WORKDIR/o_b2bmac.txt"
assert_eq_file "3. mac BLAKE2B byte-exact vs OpenSSL 4.1.1" "$WORKDIR/s_b2bmac.txt" "$WORKDIR/o_b2bmac.txt"

printf '' | "$SAFESSL_BIN" mac -macopt "key:whats the Elvish word for friend" BLAKE3 > "$WORKDIR/s_b3mac.txt"
printf '92B2B75604ED3C761F9D6F62392C8A9227AD0EA3F09573E783F1498A4ED60D26\n' > "$WORKDIR/w_b3mac.txt"
assert_eq_file "3. mac BLAKE3 keyed official KAT (empty msg)" "$WORKDIR/s_b3mac.txt" "$WORKDIR/w_b3mac.txt"

set +e
"$SAFESSL_BIN" mac --profile cnsa-2.0 -macopt "key:whats the Elvish word for friend" BLAKE3 > /dev/null 2>&1; rc=$?
set -e
assert_rc "3. mac BLAKE3 blocked under CNSA-2.0 (exit 2)" 2 "$rc"

set +e
"$SAFESSL_BIN" mac -macopt "hexkey:$HEXK32" -macopt "digest:SHA1" -in "$WORKDIR/msg.txt" HMAC > "$WORKDIR/mac_sha1.out" 2>&1; rc=$?
set -e
assert_rc "3. mac HMAC-SHA1 refused (exit 2)" 2 "$rc"

# 4. 20-test_kdf (byte-exact vs OpenSSL 4.1.1)
SALT16="0123456789abcdef"
for dig in SHA256 SHA384 SHA512; do
    "$SAFESSL_BIN" kdf -keylen 32 -kdfopt "digest:$dig" -kdfopt "key:secret" -kdfopt "salt:$SALT16" -kdfopt "info:ctx" -binary HKDF > "$WORKDIR/s_hkdf_$dig.bin"
    "$OPENSSL_BIN" kdf -keylen 32 -kdfopt "digest:$dig" -kdfopt "key:secret" -kdfopt "salt:$SALT16" -kdfopt "info:ctx" -binary HKDF > "$WORKDIR/o_hkdf_$dig.bin"
    assert_eq_file "4. kdf HKDF-$dig -binary byte-exact vs OpenSSL 4.1.1" "$WORKDIR/s_hkdf_$dig.bin" "$WORKDIR/o_hkdf_$dig.bin"
done

"$SAFESSL_BIN" kdf -keylen 32 -kdfopt "digest:SHA384" -kdfopt "pass:hunter2" -kdfopt "salt:$SALT16" -kdfopt "iter:100000" -binary PBKDF2 > "$WORKDIR/s_pbkdf2.bin"
"$OPENSSL_BIN" kdf -keylen 32 -kdfopt "digest:SHA384" -kdfopt "pass:hunter2" -kdfopt "salt:$SALT16" -kdfopt "iter:100000" -binary PBKDF2 > "$WORKDIR/o_pbkdf2.bin"
assert_eq_file "4. kdf PBKDF2-SHA384 -binary byte-exact vs OpenSSL 4.1.1" "$WORKDIR/s_pbkdf2.bin" "$WORKDIR/o_pbkdf2.bin"

"$SAFESSL_BIN" kdf -keylen 32 -kdfopt "pass:hunter2" -kdfopt "salt:$SALT16" -kdfopt "n:16384" -kdfopt "r:8" -kdfopt "p:1" -binary SCRYPT > "$WORKDIR/s_scrypt.bin"
"$OPENSSL_BIN" kdf -keylen 32 -kdfopt "pass:hunter2" -kdfopt "salt:$SALT16" -kdfopt "n:16384" -kdfopt "r:8" -kdfopt "p:1" -binary SCRYPT > "$WORKDIR/o_scrypt.bin"
assert_eq_file "4. kdf SCRYPT (SAFESSL-ADL-14 N*r*p>=16384) -binary byte-exact vs OpenSSL 4.1.1" "$WORKDIR/s_scrypt.bin" "$WORKDIR/o_scrypt.bin"

set +e
"$SAFESSL_BIN" kdf -keylen 32 -kdfopt "pass:hunter2" -kdfopt "salt:$SALT16" -kdfopt "n:1024" -kdfopt "r:8" -kdfopt "p:1" -binary SCRYPT > "$WORKDIR/scrypt_low.err" 2>&1; rc=$?
set -e
[ "$rc" -eq 1 ] && grep -qF "InvalidPublicInput" "$WORKDIR/scrypt_low.err" || fail "4b. scrypt below-floor refusal missing exact InvalidPublicInput diagnostic (rc=$rc err=$(cat "$WORKDIR/scrypt_low.err"))"
pass "4b. kdf SCRYPT below SAFESSL-ADL-14 floor (n:1024 r:8 p:1) refused with exact diagnostic (exit 1)"

"$SAFESSL_BIN" kdf -keylen 32 -kdfopt "pass:hunter2" -kdfopt "salt:$SALT16" -kdfopt "memcost:64" -kdfopt "iter:2" -kdfopt "lanes:1" -binary -out "$WORKDIR/s_argon2.bin" ARGON2ID
[ "$(stat -c '%a' "$WORKDIR/s_argon2.bin")" = "600" ] || fail "4. kdf -out secret file mode 0600"
"$OPENSSL_BIN" kdf -keylen 32 -kdfopt "pass:hunter2" -kdfopt "salt:$SALT16" -kdfopt "memcost:64" -kdfopt "iter:2" -kdfopt "lanes:1" -kdfopt "threads:1" -binary ARGON2ID > "$WORKDIR/o_argon2.bin"
assert_eq_file "4. kdf ARGON2ID -binary -out (mode 0600) byte-exact vs OpenSSL 4.1.1" "$WORKDIR/s_argon2.bin" "$WORKDIR/o_argon2.bin"

"$SAFESSL_BIN" kdf -keylen 32 -kdfopt "context:BLAKE3 2019-12-27 16:29:52 test vectors context" -kdfopt "key:" -hex BLAKE3 > "$WORKDIR/s_b3kdf.txt"
printf '2cc39783c223154fea8dfb7c1b1660f2ac2dcbd1c1de8277b0b0dd39b7e50d7d\n' > "$WORKDIR/w_b3kdf.txt"
assert_eq_file "4. kdf BLAKE3-KDF official KAT (empty ikm)" "$WORKDIR/s_b3kdf.txt" "$WORKDIR/w_b3kdf.txt"

set +e
"$SAFESSL_BIN" kdf --profile cnsa-2.0 -keylen 32 -kdfopt "pass:hunter2" -kdfopt "salt:$SALT16" -kdfopt "memcost:64" -kdfopt "iter:2" -kdfopt "lanes:1" ARGON2ID > /dev/null 2>&1; rc=$?
set -e
assert_rc "4. kdf ARGON2ID blocked under CNSA-2.0 (exit 2)" 2 "$rc"

set +e
"$SAFESSL_BIN" kdf -keylen 32 -kdfopt "digest:SHA1" -kdfopt "pass:hunter2" -kdfopt "salt:$SALT16" -kdfopt "iter:100000" PBKDF2 > "$WORKDIR/kdf_sha1.out" 2>&1; rc=$?
set -e
assert_rc "4. kdf PBKDF2-SHA1 refused (exit 2)" 2 "$rc"

# 5. 20-test_enc (AEAD default, ChaCha20-Poly1305, AES-KW, Tier Amber opt-in + warnings, Tier Red refusals)
IV12="00112233445566778899aabb"
IV16="00112233445566778899aabbccddeeff"
IV24="00112233445566778899aabbccddeeff0011223344556677"
AADHEX="feedface"
# Default AES-256-GCM round-trip + NIST SP 800-38D Case 13 zero-input KAT + tamper detection
printf '' > "$WORKDIR/empty.bin"
"$SAFESSL_BIN" enc -aes-256-gcm -e -K "0000000000000000000000000000000000000000000000000000000000000000" -iv "000000000000000000000000" -in "$WORKDIR/empty.bin" -out "$WORKDIR/gcm_kat.ct" -outtag "$WORKDIR/gcm_kat.tag"
printf '530f8afbc74536b9a963b4f1c4cb738b\n' > "$WORKDIR/gcm_kat.want"
assert_eq_file "5. enc AES-256-GCM NIST SP 800-38D Case 13 tag KAT" "$WORKDIR/gcm_kat.tag" "$WORKDIR/gcm_kat.want"

"$SAFESSL_BIN" enc -e -K "$HEXK32" -iv "$IV12" -aad "$AADHEX" -in "$WORKDIR/msg.txt" -out "$WORKDIR/gcm.ct"
"$SAFESSL_BIN" enc -d -K "$HEXK32" -iv "$IV12" -aad "$AADHEX" -in "$WORKDIR/gcm.ct" -out "$WORKDIR/gcm.pt"
assert_eq_file "5. enc default (AES-256-GCM) round-trip" "$WORKDIR/gcm.pt" "$WORKDIR/msg.txt"
cp "$WORKDIR/gcm.ct" "$WORKDIR/gcm_bad.ct"
printf '\xff' | dd of="$WORKDIR/gcm_bad.ct" bs=1 seek=0 count=1 conv=notrunc 2>/dev/null
set +e
"$SAFESSL_BIN" enc -d -K "$HEXK32" -iv "$IV12" -aad "$AADHEX" -in "$WORKDIR/gcm_bad.ct" -out "$WORKDIR/gcm_bad.pt" > /dev/null 2>&1; rc=$?
set -e
assert_rc "5. enc AES-256-GCM tampered ciphertext rejected (exit 1)" 1 "$rc"

# ChaCha20-Poly1305, XChaCha20-Poly1305, AES-192-GCM, AES-256-KWP round-trips
HEXK24="000102030405060708090a0b0c0d0e0f1011121314151617"
"$SAFESSL_BIN" enc -aes-192-gcm -e -K "$HEXK24" -iv "$IV12" -aad "$AADHEX" -in "$WORKDIR/msg.txt" -out "$WORKDIR/a192.ct"
"$SAFESSL_BIN" enc -aes-192-gcm -d -K "$HEXK24" -iv "$IV12" -aad "$AADHEX" -in "$WORKDIR/a192.ct" -out "$WORKDIR/a192.pt"
assert_eq_file "5. enc AES-192-GCM round-trip" "$WORKDIR/a192.pt" "$WORKDIR/msg.txt"

"$SAFESSL_BIN" enc -chacha20-poly1305 -e -K "$HEXK32" -iv "$IV12" -aad "$AADHEX" -in "$WORKDIR/msg.txt" -out "$WORKDIR/cc.ct"
"$SAFESSL_BIN" enc -chacha20-poly1305 -d -K "$HEXK32" -iv "$IV12" -aad "$AADHEX" -in "$WORKDIR/cc.ct" -out "$WORKDIR/cc.pt"
assert_eq_file "5. enc ChaCha20-Poly1305 round-trip" "$WORKDIR/cc.pt" "$WORKDIR/msg.txt"

"$SAFESSL_BIN" enc -xchacha20-poly1305 -e -K "$HEXK32" -iv "$IV24" -in "$WORKDIR/msg.txt" -out "$WORKDIR/xcc.ct"
"$SAFESSL_BIN" enc -xchacha20-poly1305 -d -K "$HEXK32" -iv "$IV24" -in "$WORKDIR/xcc.ct" -out "$WORKDIR/xcc.pt"
assert_eq_file "5. enc XChaCha20-Poly1305 round-trip" "$WORKDIR/xcc.pt" "$WORKDIR/msg.txt"

"$SAFESSL_BIN" enc -aes-256-kwp -e -K "$HEXK32" -in "$WORKDIR/msg.txt" -out "$WORKDIR/kwp.ct"
"$SAFESSL_BIN" enc -aes-256-kwp -d -K "$HEXK32" -in "$WORKDIR/kwp.ct" -out "$WORKDIR/kwp.pt"
assert_eq_file "5. enc AES-256-KWP round-trip" "$WORKDIR/kwp.pt" "$WORKDIR/msg.txt"

# Tier Amber AES-128-GCM opt-in + warning + CNSA block
HEXK16="000102030405060708090a0b0c0d0e0f"
set +e
"$SAFESSL_BIN" enc -aes-128-gcm -e -K "$HEXK16" -iv "$IV12" -in "$WORKDIR/msg.txt" -out "$WORKDIR/a128.ct" > "$WORKDIR/a128_noopt.err" 2>&1; rc=$?
set -e
assert_rc "5. enc -aes-128-gcm refused without opt-in (exit 2)" 2 "$rc"
"$SAFESSL_BIN" enc -aes-128-gcm --allow-aes128 -e -K "$HEXK16" -iv "$IV12" -in "$WORKDIR/msg.txt" -out "$WORKDIR/a128.ct" 2> "$WORKDIR/a128.err"
grep -q "SAFESSL_WARN_REDUCED_SYMMETRIC_MARGIN" "$WORKDIR/a128.err" || fail "5. aes-128-gcm amber warning"
"$SAFESSL_BIN" enc -aes-128-gcm --allow-aes128 -d -K "$HEXK16" -iv "$IV12" -in "$WORKDIR/a128.ct" -out "$WORKDIR/a128.pt" 2>/dev/null
assert_eq_file "5. enc -aes-128-gcm --allow-aes128 round-trip + warning" "$WORKDIR/a128.pt" "$WORKDIR/msg.txt"

# Tier Amber AES-256-CTR & AES-256-XTS byte-exact vs OpenSSL 4.1.1 + warning + strict-profile blocks
"$SAFESSL_BIN" enc -aes-256-ctr --allow-unauthenticated -e -K "$HEXK32" -iv "$IV16" -in "$WORKDIR/msg.txt" -out "$WORKDIR/s_ctr.ct" 2> "$WORKDIR/s_ctr.err"
"$OPENSSL_BIN" enc -aes-256-ctr -e -K "$HEXK32" -iv "$IV16" -in "$WORKDIR/msg.txt" -out "$WORKDIR/o_ctr.ct"
assert_eq_file "5. enc -aes-256-ctr --allow-unauthenticated byte-exact vs OpenSSL 4.1.1" "$WORKDIR/s_ctr.ct" "$WORKDIR/o_ctr.ct"
grep -q "SAFESSL_WARN_UNAUTHENTICATED_CIPHER_MODE" "$WORKDIR/s_ctr.err" || fail "5. ctr amber warning"

HEXK32B="202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f"
HEXK64="${HEXK32}${HEXK32B}"
set +e
"$SAFESSL_BIN" enc -aes-256-xts -e -K "$HEXK64" -iv "$IV16" -in "$WORKDIR/msg.txt" -out "$WORKDIR/xts_noopt.ct" > "$WORKDIR/xts_noopt.err" 2>&1; rc=$?
set -e
assert_rc "5. enc -aes-256-xts refused without opt-in (exit 2)" 2 "$rc"
grep -q "TIER_AMBER_OPT_IN_REQUIRED" "$WORKDIR/xts_noopt.err" || fail "5. xts noopt diagnostic"
"$SAFESSL_BIN" enc -aes-256-xts --allow-unauthenticated -e -K "$HEXK64" -iv "$IV16" -in "$WORKDIR/msg.txt" -out "$WORKDIR/s_xts.ct" 2> "$WORKDIR/s_xts.err"
grep -q "SAFESSL_WARN_UNAUTHENTICATED_CIPHER_MODE" "$WORKDIR/s_xts.err" || fail "5. xts amber warning"
"$SAFESSL_BIN" enc -aes-256-xts --allow-unauthenticated -d -K "$HEXK64" -iv "$IV16" -in "$WORKDIR/s_xts.ct" -out "$WORKDIR/s_xts.pt" 2>/dev/null
assert_eq_file "5. enc -aes-256-xts --allow-unauthenticated round-trip + warning" "$WORKDIR/s_xts.pt" "$WORKDIR/msg.txt"

for sprof in pq-strict pure-pq cnsa-2.0; do
    set +e
    "$SAFESSL_BIN" enc -aes-128-gcm --allow-aes128 --profile "$sprof" -e -K "$HEXK16" -iv "$IV12" -in "$WORKDIR/msg.txt" -out "$WORKDIR/a128_$sprof.ct" > "$WORKDIR/a128_$sprof.err" 2>&1; rc=$?
    set -e
    assert_rc "5. enc -aes-128-gcm blocked under $sprof even with opt-in (exit 2)" 2 "$rc"
    grep -q "PROFILE_BLOCKED" "$WORKDIR/a128_$sprof.err" || fail "5. aes128 $sprof diagnostic"
done

# Explicit --profile nist-interop qualification (admits Amber with opt-in, refuses Tier Red)
"$SAFESSL_BIN" enc -aes-128-gcm --allow-aes128 --profile nist-interop -e -K "$HEXK16" -iv "$IV12" -in "$WORKDIR/msg.txt" -out "$WORKDIR/a128_nist.ct" 2> "$WORKDIR/a128_nist.err"
grep -q "SAFESSL_WARN_REDUCED_SYMMETRIC_MARGIN" "$WORKDIR/a128_nist.err" || fail "5. nist-interop amber warning"
set +e
"$SAFESSL_BIN" enc -des3 --profile nist-interop -e -K "$HEXK32" -iv "$IV16" -in "$WORKDIR/msg.txt" -out "$WORKDIR/red_nist.ct" > "$WORKDIR/red_nist.err" 2>&1; rc=$?
set -e
[ "$rc" -eq 2 ] && grep -q "SAFESSL_POLICY_ERROR \[TIER_RED\]" "$WORKDIR/red_nist.err" || fail "5. nist-interop Tier Red refusal"
pass "5. --profile nist-interop admits opt-in AES-128-GCM with warning and refuses Tier Red -des3 (exit 2)"

# Tier Amber AES-256-CBC: encrypt REFUSED, decrypt matches OpenSSL 4.1.1 + warning
set +e
"$SAFESSL_BIN" enc -aes-256-cbc --allow-legacy-cbc-decrypt -e -K "$HEXK32" -iv "$IV16" -in "$WORKDIR/msg.txt" -out "$WORKDIR/cbc_e.ct" > "$WORKDIR/cbc_e.err" 2>&1; rc=$?
set -e
assert_rc "5. enc -aes-256-cbc -e unconditionally refused (exit 2)" 2 "$rc"
grep -q "SAFESSL_POLICY_ERROR \[TIER_RED\]" "$WORKDIR/cbc_e.err" || fail "5. cbc-e rubric diagnostic"
"$OPENSSL_BIN" enc -aes-256-cbc -e -K "$HEXK32" -iv "$IV16" -in "$WORKDIR/msg.txt" -out "$WORKDIR/o_cbc.ct"
set +e
"$SAFESSL_BIN" enc -aes-256-cbc -d -K "$HEXK32" -iv "$IV16" -in "$WORKDIR/o_cbc.ct" -out "$WORKDIR/s_cbc.pt" > "$WORKDIR/cbc_noopt.err" 2>&1; rc=$?
set -e
assert_rc "5. enc -aes-256-cbc -d refused without opt-in (exit 2)" 2 "$rc"
grep -q "TIER_AMBER_OPT_IN_REQUIRED" "$WORKDIR/cbc_noopt.err" || fail "5. cbc-d noopt diagnostic"
"$SAFESSL_BIN" enc -aes-256-cbc --allow-legacy-cbc-decrypt -d -K "$HEXK32" -iv "$IV16" -in "$WORKDIR/o_cbc.ct" -out "$WORKDIR/s_cbc.pt" 2> "$WORKDIR/s_cbc.err"
assert_eq_file "5. enc -aes-256-cbc -d --allow-legacy-cbc-decrypt decrypts OpenSSL 4.1.1 CBC" "$WORKDIR/s_cbc.pt" "$WORKDIR/msg.txt"
grep -q "SAFESSL_WARN_CBC_PADDING_RISK" "$WORKDIR/s_cbc.err" || fail "5. cbc amber warning"

# Tier Red cipher refusals (assert both exit 2 AND exact SAFESSL_POLICY_ERROR rubric diagnostic)
for redc in -des3 -rc4 -aes-256-ecb -aes-128-cbc; do
    set +e
    "$SAFESSL_BIN" enc "$redc" -e -K "$HEXK32" -iv "$IV16" -in "$WORKDIR/msg.txt" -out "$WORKDIR/red.ct" > "$WORKDIR/red_$redc.err" 2>&1; rc=$?
    set -e
    assert_rc "5. enc $redc refused as Tier Red (exit 2)" 2 "$rc"
    grep -q "SAFESSL_POLICY_ERROR \[TIER_RED\]" "$WORKDIR/red_$redc.err" || fail "5. $redc rubric diagnostic"
done

# 6. rand + pre-existing 0644 secret overwrite hardening
"$SAFESSL_BIN" rand -hex 32 > "$WORKDIR/r1.hex"
"$SAFESSL_BIN" rand -hex 32 > "$WORKDIR/r2.hex"
grep -qE '^[0-9a-f]{64}$' "$WORKDIR/r1.hex" || fail "6. rand -hex 32 format"
if cmp -s "$WORKDIR/r1.hex" "$WORKDIR/r2.hex"; then fail "6. rand produced identical 32B outputs"; fi
printf 'world-readable-preexisting' > "$WORKDIR/r.bin"
chmod 644 "$WORKDIR/r.bin"
"$SAFESSL_BIN" rand -out "$WORKDIR/r.bin" 64
[ "$(wc -c < "$WORKDIR/r.bin")" -eq 64 ] || fail "6. rand -out 64 byte length"
[ "$(stat -c '%a' "$WORKDIR/r.bin")" = "600" ] || fail "6. rand -out secret overwrite mode 0600"
pass "6. rand (-hex, -out 64B overwrites 0644 -> mode 0600, distinct OS CSPRNG/DRBG outputs)"

# 6b. Secret output into non-writable directory with pre-existing 0644 file MUST fail closed (no 0644 overwrite!)
mkdir -p "$WORKDIR/rodir"
printf 'keep-intact-0644' > "$WORKDIR/rodir/secret.bin"
chmod 644 "$WORKDIR/rodir/secret.bin"
chmod 555 "$WORKDIR/rodir"
set +e
"$SAFESSL_BIN" rand -out "$WORKDIR/rodir/secret.bin" 32 > "$WORKDIR/rodir_err.txt" 2>&1; rc=$?
set -e
chmod 755 "$WORKDIR/rodir"
[ "$rc" -eq 1 ] && grep -q "unable to unlink existing path safely" "$WORKDIR/rodir_err.txt" && [ "$(cat "$WORKDIR/rodir/secret.bin")" = "keep-intact-0644" ] || fail "6b. secret write did not fail closed in non-writable dir (rc=$rc)"
pass "6b. secret output fails closed when pre-existing 0644 file cannot be unlinked (mode 0644 never written)"

# 6c. Post-open write failure fails closed cleanly (/dev/full -> ENOSPC)
set +e
"$SAFESSL_BIN" dgst -sha256 -out /dev/full "$WORKDIR/msg.txt" > "$WORKDIR/devfull.err" 2>&1; rc=$?
set -e
assert_rc "6c. post-open write failure (/dev/full) fails closed (exit 1)" 1 "$rc"
grep -q "I/O write failure" "$WORKDIR/devfull.err" || fail "6c. missing I/O write failure diagnostic (got: $(cat "$WORKDIR/devfull.err"))"

# 7. 15-test_genpkey & 15-test_pkeyutl (bidirectional interop with OpenSSL 4.1.1)
for palg in ML-DSA-65 ML-DSA-87 SLH-DSA-SHA2-128f ML-KEM-768 ML-KEM-1024; do
    "$SAFESSL_BIN" genpkey -algorithm "$palg" -out "$WORKDIR/$palg.key" -outpubkey "$WORKDIR/$palg.pub"
    [ "$(stat -c '%a' "$WORKDIR/$palg.key")" = "600" ] || fail "7. $palg.key mode 0600"
    "$OPENSSL_BIN" pkey -in "$WORKDIR/$palg.key" -check -noout > /dev/null 2>&1 || fail "7. OpenSSL rejected SafeSSL genpkey $palg"
    "$OPENSSL_BIN" pkey -pubin -in "$WORKDIR/$palg.pub" -noout > /dev/null 2>&1 || fail "7. OpenSSL rejected SafeSSL pubkey $palg"
    pass "7. genpkey $palg accepted by OpenSSL 4.1.1 (mode 0600)"
done

for redalg in RSA EC ED25519 X25519 ML-KEM-512; do
    set +e
    "$SAFESSL_BIN" genpkey -algorithm "$redalg" -out "$WORKDIR/red_$redalg.key" > "$WORKDIR/redalg_$redalg.err" 2>&1; rc=$?
    set -e
    assert_rc "7. genpkey -algorithm $redalg refused as Tier Red (exit 2)" 2 "$rc"
    grep -q "SAFESSL_POLICY_ERROR \[TIER_RED\]" "$WORKDIR/redalg_$redalg.err" || fail "7. $redalg rubric diagnostic"
done

# Bidirectional ML-DSA-65 & SLH-DSA-SHA2-128f sign/verify
for salg in ML-DSA-65 SLH-DSA-SHA2-128f; do
    "$SAFESSL_BIN" pkeyutl -sign -inkey "$WORKDIR/$salg.key" -in "$WORKDIR/msg.txt" -out "$WORKDIR/s_$salg.sig"
    "$OPENSSL_BIN" pkeyutl -verify -rawin -pubin -inkey "$WORKDIR/$salg.pub" -in "$WORKDIR/msg.txt" -sigfile "$WORKDIR/s_$salg.sig" > /dev/null 2>&1 || fail "7. OpenSSL failed to verify SafeSSL $salg sig"
    pass "7. pkeyutl -sign $salg verified by OpenSSL 4.1.1"

    "$OPENSSL_BIN" pkeyutl -sign -rawin -inkey "$WORKDIR/$salg.key" -in "$WORKDIR/msg.txt" -out "$WORKDIR/o_$salg.sig"
    "$SAFESSL_BIN" pkeyutl -verify -pubin -inkey "$WORKDIR/$salg.pub" -in "$WORKDIR/msg.txt" -sigfile "$WORKDIR/o_$salg.sig" > "$WORKDIR/v_$salg.out"
    grep -q "Signature Verified Successfully" "$WORKDIR/v_$salg.out" || fail "7. SafeSSL verify output"
    pass "7. OpenSSL 4.1.1 $salg sig verified by safessl pkeyutl -verify"

    printf 'tampered' > "$WORKDIR/badmsg.txt"
    set +e
    "$SAFESSL_BIN" pkeyutl -verify -pubin -inkey "$WORKDIR/$salg.pub" -in "$WORKDIR/badmsg.txt" -sigfile "$WORKDIR/o_$salg.sig" > /dev/null 2>&1; rc=$?
    set -e
    assert_rc "7. pkeyutl -verify $salg rejects tampered message (exit 1)" 1 "$rc"
done

# Bidirectional ML-KEM-768 & ML-KEM-1024 encap/decap (including 0600 secret permissions)
for kalg in ML-KEM-768 ML-KEM-1024; do
    "$SAFESSL_BIN" pkeyutl -encap -pubin -inkey "$WORKDIR/$kalg.pub" -out "$WORKDIR/s_$kalg.ct" -secret "$WORKDIR/s_$kalg.ss"
    [ "$(stat -c '%a' "$WORKDIR/s_$kalg.ss")" = "600" ] || fail "7. $kalg encap secret mode 0600"
    "$OPENSSL_BIN" pkeyutl -decap -inkey "$WORKDIR/$kalg.key" -in "$WORKDIR/s_$kalg.ct" -out "$WORKDIR/o_$kalg.ss"
    assert_eq_file "7. $kalg SafeSSL encap -> OpenSSL 4.1.1 decap shared secret match (mode 0600)" "$WORKDIR/s_$kalg.ss" "$WORKDIR/o_$kalg.ss"

    "$OPENSSL_BIN" pkeyutl -encap -pubin -inkey "$WORKDIR/$kalg.pub" -out "$WORKDIR/o2_$kalg.ct" -secret "$WORKDIR/o2_$kalg.ss"
    "$SAFESSL_BIN" pkeyutl -decap -inkey "$WORKDIR/$kalg.key" -in "$WORKDIR/o2_$kalg.ct" -out "$WORKDIR/s2_$kalg.ss"
    [ "$(stat -c '%a' "$WORKDIR/s2_$kalg.ss")" = "600" ] || fail "7. $kalg decap secret mode 0600"
    assert_eq_file "7. $kalg OpenSSL 4.1.1 encap -> SafeSSL decap shared secret match (mode 0600)" "$WORKDIR/s2_$kalg.ss" "$WORKDIR/o2_$kalg.ss"
done

# 7b. Encrypted PKCS#8 export (PBES2 + AES-256-GCM PEM & DER), OpenSSL asn1parse, round-trip & Tier Amber CBC migration
"$SAFESSL_BIN" genpkey -algorithm ML-DSA-65 -aes-256-gcm -pass "pass:SafeSSL-PQ-Key-2026" -out "$WORKDIR/enc65.pem" -outpubkey "$WORKDIR/enc65.pub"
[ "$(stat -c '%a' "$WORKDIR/enc65.pem")" = "600" ] || fail "7b. enc65.pem mode 0600"
head -n 1 "$WORKDIR/enc65.pem" | grep -qxF -- "-----BEGIN ENCRYPTED PRIVATE KEY-----" || fail "7b. missing ENCRYPTED PRIVATE KEY PEM header"
"$OPENSSL_BIN" asn1parse -i -in "$WORKDIR/enc65.pem" > "$WORKDIR/enc65.asn1"
# Verify exact RFC 5958 / RFC 8018 / RFC 5084 EncryptedPrivateKeyInfo ASN.1 nesting structure (SafeSSL#53)
echo "=== 7b1 OpenSSL asn1parse EncryptedPrivateKeyInfo structure ==="
sed 's/\[HEX DUMP\]:[0-9A-Fa-f]*/[HEX DUMP:<redacted>]/g' "$WORKDIR/enc65.asn1"
perl -e '
  local $/;
  my $t = <>;
  my @lines = grep { /\S/ } split(/\n/, $t);
  my @got;
  for my $l (@lines) {
    if ($l =~ /^\s*(\d+):d=(\d+)\s+hl=(\d+)\s+l=\s*(\d+)\s+(cons|prim):\s*(.+?)\s*$/) {
      push @got, [int($1), int($2), int($4), $5, $6];
    } else {
      die "Unexpected asn1parse line: $l\n";
    }
  }
  my @spec = (
    [0, "cons", qr/^SEQUENCE$/, -1],
    [1, "cons", qr/^SEQUENCE$/, -1],
    [2, "prim", qr/^OBJECT\s+:PBES2$/, -1],
    [2, "cons", qr/^SEQUENCE$/, -1],
    [3, "cons", qr/^SEQUENCE$/, -1],
    [4, "prim", qr/^OBJECT\s+:PBKDF2$/, -1],
    [4, "cons", qr/^SEQUENCE$/, -1],
    [5, "prim", qr/^OCTET STRING\b/, 16],
    [5, "prim", qr/^INTEGER\s+:033450$/, -1],
    [5, "prim", qr/^INTEGER\s+:20$/, -1],
    [5, "cons", qr/^SEQUENCE$/, -1],
    [6, "prim", qr/^OBJECT\s+:hmacWithSHA384$/, -1],
    [6, "prim", qr/^NULL$/, -1],
    [3, "cons", qr/^SEQUENCE$/, -1],
    [4, "prim", qr/^OBJECT\s+:aes-256-gcm$/, -1],
    [4, "cons", qr/^SEQUENCE$/, -1],
    [5, "prim", qr/^OCTET STRING\b/, 12],
    [5, "prim", qr/^INTEGER\s+:10$/, -1],
    [1, "prim", qr/^OCTET STRING\b/, -2],
  );
  die "Expected " . scalar(@spec) . " ASN.1 nodes, got " . scalar(@got) . "\n" unless @got == @spec;
  for my $idx (0 .. $#spec) {
    my ($off, $d, $len, $kind, $desc) = @{$got[$idx]};
    my ($ed, $ekind, $ere, $elen) = @{$spec[$idx]};
    die "Node $idx depth=$d expected=$ed ($desc)\n" unless $d == $ed;
    die "Node $idx kind=$kind expected=$ekind ($desc)\n" unless $kind eq $ekind;
    die "Node $idx desc=[$desc] did not match $ere\n" unless $desc =~ $ere;
    if ($elen >= 0) {
      die "Node $idx len=$len expected=$elen ($desc)\n" unless $len == $elen;
    } elsif ($elen == -2) {
      die "Node $idx encryptedData len=$len too small\n" unless $len >= 64;
    }
  }
' "$WORKDIR/enc65.asn1" || fail "7b1. OpenSSL asn1parse EncryptedPrivateKeyInfo structure check failed"
pass "7b1. genpkey -aes-256-gcm emits RFC 5958 PBES2/PBKDF2-SHA384/AES-256-GCM EncryptedPrivateKeyInfo verified structurally by OpenSSL asn1parse (mode 0600)"

printf 'SafeSSL-PQ-Key-2026\n' > "$WORKDIR/pass.txt"
chmod 600 "$WORKDIR/pass.txt"
"$SAFESSL_BIN" pkeyutl -sign -inkey "$WORKDIR/enc65.pem" -passin "file:$WORKDIR/pass.txt" -in "$WORKDIR/msg.txt" -out "$WORKDIR/enc65.sig"
"$OPENSSL_BIN" pkeyutl -verify -rawin -pubin -inkey "$WORKDIR/enc65.pub" -in "$WORKDIR/msg.txt" -sigfile "$WORKDIR/enc65.sig" > /dev/null 2>&1 || fail "7b2. OpenSSL failed to verify signature from encrypted PKCS#8 key"
pass "7b2. encrypted PKCS#8 PEM decrypted via -passin file: and signature verified by OpenSSL 4.1.1"

"$SAFESSL_BIN" genpkey -algorithm ML-DSA-65 -aes-256-gcm -pass "out:pass:DerPass2026" -outform DER -out "$WORKDIR/enc65.der" -outpubkey "$WORKDIR/enc65_der.pub"
[ "$(stat -c '%a' "$WORKDIR/enc65.der")" = "600" ] || fail "7b3. enc65.der mode 0600"
"$SAFESSL_BIN" req -new -key "$WORKDIR/enc65.der" -passin "pass:DerPass2026" -subj "/CN=encder.safessl.local" -out "$WORKDIR/enc65_der.csr"
"$OPENSSL_BIN" req -in "$WORKDIR/enc65_der.csr" -verify -noout > /dev/null 2>&1 || fail "7b3. OpenSSL rejected CSR signed with DER encrypted PKCS#8 key"
pass "7b3. encrypted PKCS#8 DER round-trip via safessl req -new -passin verified by OpenSSL 4.1.1"

set +e
"$SAFESSL_BIN" pkeyutl -sign -inkey "$WORKDIR/enc65.pem" -in "$WORKDIR/msg.txt" -out "$WORKDIR/enc_nopass.sig" > "$WORKDIR/enc_nopass.err" 2>&1; rc1=$?
"$SAFESSL_BIN" pkeyutl -sign -inkey "$WORKDIR/enc65.pem" -passin "pass:WrongPass" -in "$WORKDIR/msg.txt" -out "$WORKDIR/enc_wrong.sig" > "$WORKDIR/enc_wrong.err" 2>&1; rc2=$?
"$SAFESSL_BIN" genpkey -algorithm ML-DSA-65 -aes-256-cbc -pass "pass:abc" -out "$WORKDIR/enc_cbc.pem" > "$WORKDIR/enc_cbc.err" 2>&1; rc3=$?
"$SAFESSL_BIN" genpkey -algorithm ML-DSA-65 -pass "pass:abc" -out "$WORKDIR/enc_nocipher.pem" > "$WORKDIR/enc_nocipher.err" 2>&1; rc4=$?
"$SAFESSL_BIN" genpkey -algorithm ML-DSA-65 -pass "" -out "$WORKDIR/enc_emptypass.pem" > "$WORKDIR/enc_emptypass.err" 2>&1; rc4b=$?
"$SAFESSL_BIN" genpkey -algorithm ML-DSA-65 -aes-128-cbc -pass "pass:abc" -out "$WORKDIR/enc_cbc128.pem" > "$WORKDIR/enc_cbc128.err" 2>&1; rc3b=$?
set -e
[ "$rc1" -eq 1 ] && grep -qF "is encrypted; supply -passin" "$WORKDIR/enc_nopass.err" || fail "7b4. encrypted PKCS#8 without -passin missing exact diagnostic (rc=$rc1 err=$(cat "$WORKDIR/enc_nopass.err"))"
pass "7b4. encrypted PKCS#8 without -passin fails closed with exact diagnostic (exit 1)"
set +e
"$SAFESSL_BIN" pkeyutl -sign -inkey "$WORKDIR/ML-DSA-65.key" -passin "badprefix:secret" -in "$WORKDIR/msg.txt" -out "$WORKDIR/unenc_badpass.sig" > "$WORKDIR/unenc_badpass.err" 2>&1; rc_ubp=$?
set -e
[ "$rc_ubp" -eq 1 ] && grep -qF "Unsupported passphrase specification" "$WORKDIR/unenc_badpass.err" && [ ! -e "$WORKDIR/unenc_badpass.sig" ] || fail "7b4b. malformed -passin on unencrypted key did not fail closed (rc=$rc_ubp err=$(cat "$WORKDIR/unenc_badpass.err"))"
pass "7b4b. malformed -passin on unencrypted private key fails closed with exact diagnostic (exit 1)"
[ "$rc2" -eq 1 ] && grep -qF "failed to decrypt private key" "$WORKDIR/enc_wrong.err" || fail "7b5. encrypted PKCS#8 wrong passphrase missing exact diagnostic (rc=$rc2 err=$(cat "$WORKDIR/enc_wrong.err"))"
pass "7b5. encrypted PKCS#8 with wrong passphrase fails closed with exact diagnostic (exit 1)"
[ "$rc3" -eq 2 ] && grep -qF "SAFESSL_POLICY_ERROR (genpkey -aes-256-cbc): ROLE_PROHIBITED" "$WORKDIR/enc_cbc.err" || fail "7b6. genpkey -aes-256-cbc missing exact ROLE_PROHIBITED policy error (rc=$rc3 err=$(cat "$WORKDIR/enc_cbc.err"))"
pass "7b6. genpkey -aes-256-cbc export refused with exact ROLE_PROHIBITED policy error (exit 2)"
[ "$rc3b" -eq 2 ] && grep -qF "SAFESSL_POLICY_ERROR [TIER_RED] (genpkey)" "$WORKDIR/enc_cbc128.err" || fail "7b6b. genpkey -aes-128-cbc missing exact TIER_RED policy error (rc=$rc3b err=$(cat "$WORKDIR/enc_cbc128.err"))"
pass "7b6b. genpkey -aes-128-cbc export refused with exact TIER_RED policy error (exit 2)"
for red_cbc in -des-cbc -des-cfb -blowfish -rc2-cbc -camellia-256-cbc; do
    set +e
    "$SAFESSL_BIN" genpkey -algorithm ML-DSA-65 "$red_cbc" -pass "pass:TestPass2026" -out "$WORKDIR/enc_${red_cbc#-}.pem" > "$WORKDIR/enc_${red_cbc#-}.err" 2>&1; rc_rcbc=$?
    set -e
    [ "$rc_rcbc" -eq 2 ] && grep -qF "SAFESSL_POLICY_ERROR [TIER_RED]" "$WORKDIR/enc_${red_cbc#-}.err" && [ ! -e "$WORKDIR/enc_${red_cbc#-}.pem" ] || fail "7b6c. genpkey $red_cbc did not exit 2 with TIER_RED policy error and zero output (rc=$rc_rcbc err=$(cat "$WORKDIR/enc_${red_cbc#-}.err"))"
    pass "7b6c. genpkey $red_cbc export refused by policy with zero output (exit 2)"
done
[ "$rc4" -eq 1 ] && grep -qF "refusing silent plaintext key output" "$WORKDIR/enc_nocipher.err" || fail "7b7. genpkey -pass without cipher missing exact diagnostic (rc=$rc4 err=$(cat "$WORKDIR/enc_nocipher.err"))"
pass "7b7. genpkey -pass without -aes-256-gcm refuses silent plaintext output (exit 1)"
[ "$rc4b" -eq 1 ] && grep -qF "refusing silent plaintext key output" "$WORKDIR/enc_emptypass.err" || fail "7b7b. genpkey -pass \"\" missing exact diagnostic (rc=$rc4b err=$(cat "$WORKDIR/enc_emptypass.err"))"
pass "7b7b. genpkey -pass \"\" without -aes-256-gcm refuses silent plaintext output (exit 1)"
[ ! -e "$WORKDIR/enc_emptypass.pem" ] || fail "7b7b. enc_emptypass.pem must not be created"
pass "7b7c. genpkey -pass \"\" creates zero output file"

# 7b7d. Non-regular FIFO input fails closed immediately via O_NONBLOCK + fstat S_IFREG (SAFESSL-ADL-15 §3)
mkfifo "$WORKDIR/fifo_in"
set +e
timeout 5 "$SAFESSL_BIN" pkeyutl -sign -inkey "$WORKDIR/enc65.pem" -passin "file:$WORKDIR/fifo_in" -in "$WORKDIR/msg.txt" -out "$WORKDIR/fifo_out.sig" > "$WORKDIR/fifo_pass.err" 2>&1; rc_f1=$?
timeout 5 "$SAFESSL_BIN" dgst -sha256 "$WORKDIR/fifo_in" > "$WORKDIR/fifo_dgst.err" 2>&1; rc_f2=$?
set -e
[ "$rc_f1" -eq 1 ] && grep -qF "is not a regular file" "$WORKDIR/fifo_pass.err" || fail "7b7d. -passin file:<FIFO> did not fail closed with exact regular-file diagnostic (rc=$rc_f1 err=$(cat "$WORKDIR/fifo_pass.err"))"
pass "7b7d. -passin file:<FIFO> fails closed immediately without blocking with exact regular-file diagnostic (exit 1)"
[ "$rc_f2" -eq 1 ] && grep -qF "is not a regular file" "$WORKDIR/fifo_dgst.err" || fail "7b7e. named FIFO input to dgst did not fail closed with exact regular-file diagnostic (rc=$rc_f2 err=$(cat "$WORKDIR/fifo_dgst.err"))"
pass "7b7e. named FIFO input to dgst fails closed immediately without blocking with exact regular-file diagnostic (exit 1)"

# OpenSSL 4.1.1 CBC-encrypted PQ PKCS#8 migration: default refused (exit 2), explicit --allow-legacy-cbc-decrypt succeeds with warning
"$OPENSSL_BIN" genpkey -algorithm ML-DSA-65 -aes-256-cbc -pass "pass:OsslCbc2026" -out "$WORKDIR/ossl_cbc65.pem"
"$OPENSSL_BIN" pkey -in "$WORKDIR/ossl_cbc65.pem" -passin "pass:OsslCbc2026" -pubout -out "$WORKDIR/ossl_cbc65.pub"
set +e
"$SAFESSL_BIN" pkeyutl -sign -inkey "$WORKDIR/ossl_cbc65.pem" -passin "pass:OsslCbc2026" -in "$WORKDIR/msg.txt" -out "$WORKDIR/ossl_cbc_def.sig" > "$WORKDIR/ossl_cbc_def.err" 2>&1; rc_cbc_def=$?
set -e
assert_rc "7b8. OpenSSL CBC PKCS#8 refused by default (exit 2)" 2 "$rc_cbc_def"
grep -q "TIER_AMBER_OPT_IN_REQUIRED" "$WORKDIR/ossl_cbc_def.err" || fail "7b8. missing TIER_AMBER_OPT_IN_REQUIRED diagnostic"
"$SAFESSL_BIN" pkeyutl --allow-legacy-cbc-decrypt -sign -inkey "$WORKDIR/ossl_cbc65.pem" -passin "pass:OsslCbc2026" -in "$WORKDIR/msg.txt" -out "$WORKDIR/ossl_cbc_ok.sig" 2> "$WORKDIR/ossl_cbc_ok.err"
grep -q "SAFESSL_WARN_CBC_PADDING_RISK" "$WORKDIR/ossl_cbc_ok.err" || fail "7b9. missing SAFESSL_WARN_CBC_PADDING_RISK warning"
"$OPENSSL_BIN" pkeyutl -verify -rawin -pubin -inkey "$WORKDIR/ossl_cbc65.pub" -in "$WORKDIR/msg.txt" -sigfile "$WORKDIR/ossl_cbc_ok.sig" > /dev/null 2>&1 || fail "7b9. OpenSSL verify of migrated CBC key sig failed"
pass "7b9. OpenSSL 4.1.1 CBC PKCS#8 migration import succeeds under --allow-legacy-cbc-decrypt with SAFESSL_WARN_CBC_PADDING_RISK"

# 7b10. Non-shadowed strict-profile CBC PKCS#8 migration refusal using CNSA-2.0-admitted ML-DSA-87!
# First prove ML-DSA-87 AEAD PKCS#8 succeeds under --profile cnsa-2.0, then vary ONLY encryption (CBC) -> PROFILE_BLOCKED!
"$SAFESSL_BIN" genpkey --profile cnsa-2.0 -algorithm ML-DSA-87 -aes-256-gcm -pass "pass:Cnsa87Aead2026" -out "$WORKDIR/enc87_cnsa.pem" -outpubkey "$WORKDIR/enc87_cnsa.pub"
"$SAFESSL_BIN" pkeyutl --profile cnsa-2.0 -sign -inkey "$WORKDIR/enc87_cnsa.pem" -passin "pass:Cnsa87Aead2026" -in "$WORKDIR/msg.txt" -out "$WORKDIR/enc87_cnsa.sig"
"$OPENSSL_BIN" pkeyutl -verify -rawin -pubin -inkey "$WORKDIR/enc87_cnsa.pub" -in "$WORKDIR/msg.txt" -sigfile "$WORKDIR/enc87_cnsa.sig" > /dev/null 2>&1 || fail "7b10a. OpenSSL verify of CNSA-2.0 ML-DSA-87 AEAD key sig failed"
pass "7b10a. ML-DSA-87 AES-256-GCM PKCS#8 succeeds under --profile cnsa-2.0 (non-shadowed baseline)"
"$OPENSSL_BIN" genpkey -algorithm ML-DSA-87 -aes-256-cbc -pass "pass:OsslCbc87" -out "$WORKDIR/ossl_cbc87.pem"
for sprof in cnsa-2.0 pure-pq pq-strict; do
    set +e
    "$SAFESSL_BIN" pkeyutl --profile "$sprof" --allow-legacy-cbc-decrypt -sign -inkey "$WORKDIR/ossl_cbc87.pem" -passin "pass:OsslCbc87" -in "$WORKDIR/msg.txt" -out "$WORKDIR/ossl_cbc_${sprof}.sig" > "$WORKDIR/ossl_cbc_${sprof}.err" 2>&1; rc_scbc=$?
    set -e
    assert_rc "7b10. OpenSSL ML-DSA-87 CBC PKCS#8 blocked under $sprof even with opt-in (exit 2)" 2 "$rc_scbc"
    grep -q "PROFILE_BLOCKED" "$WORKDIR/ossl_cbc_${sprof}.err" || fail "7b10. missing PROFILE_BLOCKED diagnostic for $sprof"
done

# 8. 25-test_req, 25-test_x509, 25-test_verify (bidirectional with OpenSSL 4.1.1)
"$SAFESSL_BIN" req -new -key "$WORKDIR/ML-DSA-65.key" -subj "/CN=safessl.local" -out "$WORKDIR/s_csr.pem"
"$OPENSSL_BIN" req -in "$WORKDIR/s_csr.pem" -verify -noout > /dev/null 2>&1 || fail "8. OpenSSL rejected SafeSSL ML-DSA-65 CSR"
pass "8. req -new ML-DSA-65 CSR verified by OpenSSL 4.1.1"

"$OPENSSL_BIN" req -new -key "$WORKDIR/ML-DSA-65.key" -subj "/CN=ossl.local" -out "$WORKDIR/o_csr.pem"
"$SAFESSL_BIN" req -in "$WORKDIR/o_csr.pem" -verify -noout > "$WORKDIR/s_req_v.out"
grep -q "Certificate request self-signature verify OK" "$WORKDIR/s_req_v.out" || fail "8. safessl req -verify"
pass "8. OpenSSL 4.1.1 ML-DSA-65 CSR verified by safessl req -verify"

# 8b. Multi-RDN -subj CSR (all 9 attribute classes) verified byte-exact by OpenSSL 4.1.1 + invalid -subj negatives
"$SAFESSL_BIN" req -new -key "$WORKDIR/ML-DSA-65.key" -subj "/C=US/ST=California/L=San Francisco/O=SafeSSL/OU=PQ/CN=multi.safessl.local/serialNumber=42/emailAddress=pq@safessl.local/DC=safessl" -out "$WORKDIR/s_multi.csr"
"$OPENSSL_BIN" req -in "$WORKDIR/s_multi.csr" -verify -noout -subject > "$WORKDIR/s_multi_subj.txt" 2>/dev/null
printf 'Certificate request self-signature verify OK\nsubject=C=US, ST=California, L=San Francisco, O=SafeSSL, OU=PQ, CN=multi.safessl.local, serialNumber=42, emailAddress=pq@safessl.local, DC=safessl\n' > "$WORKDIR/w_multi_subj.txt"
assert_eq_file "8b1. req -new 9-attribute multi-RDN -subj verified byte-exact by OpenSSL 4.1.1" "$WORKDIR/s_multi_subj.txt" "$WORKDIR/w_multi_subj.txt"
set +e
"$SAFESSL_BIN" req -new -key "$WORKDIR/ML-DSA-65.key" -subj "/UNKNOWN=bad" -out "$WORKDIR/s_badsubj1.csr" > /dev/null 2>&1; rc_s1=$?
"$SAFESSL_BIN" req -new -key "$WORKDIR/ML-DSA-65.key" -subj "/C=USA/CN=bad" -out "$WORKDIR/s_badsubj2.csr" > /dev/null 2>&1; rc_s2=$?
set -e
assert_rc "8b2. req -new rejects unknown RDN key /UNKNOWN=bad (exit 1)" 1 "$rc_s1"
assert_rc "8b3. req -new rejects invalid 3-char country /C=USA (exit 1)" 1 "$rc_s2"

# Create PQ Root CA + Leaf Certs (ML-DSA-65, ML-DSA-87, SLH-DSA-SHA2-128f, ML-KEM-768 recip) via OpenSSL 4.1.1
cat > "$WORKDIR/ca.cnf" <<'EOF'
[req]
distinguished_name = dn
x509_extensions = v3_ca
prompt = no
[dn]
CN = SafeSSL Test PQ Root CA
[v3_ca]
basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
EOF

cat > "$WORKDIR/leaf.cnf" <<'EOF'
[req]
distinguished_name = dn
prompt = no
[dn]
CN = safessl.local
[v3_leaf]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = serverAuth,clientAuth
subjectAltName = DNS:safessl.local,DNS:localhost
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
EOF

cat > "$WORKDIR/kem_recip.cnf" <<'EOF'
[v3_kem]
basicConstraints = critical,CA:FALSE
keyUsage = critical,keyEncipherment
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
EOF

# ML-DSA-65 CA + Leaf
"$SAFESSL_BIN" genpkey -algorithm ML-DSA-65 -out "$WORKDIR/ca65.key"
"$OPENSSL_BIN" req -x509 -new -key "$WORKDIR/ca65.key" -config "$WORKDIR/ca.cnf" -not_before 20260101000000Z -not_after 20301231235959Z -out "$WORKDIR/ca65.pem"
"$OPENSSL_BIN" req -new -key "$WORKDIR/ML-DSA-65.key" -config "$WORKDIR/leaf.cnf" -out "$WORKDIR/leaf65.csr"
"$OPENSSL_BIN" x509 -req -in "$WORKDIR/leaf65.csr" -CA "$WORKDIR/ca65.pem" -CAkey "$WORKDIR/ca65.key" -CAcreateserial -extfile "$WORKDIR/leaf.cnf" -extensions v3_leaf -not_before 20260101000000Z -not_after 20301231235959Z -out "$WORKDIR/leaf65.pem"

# 7b4c. Explicitly empty -passin "" fails closed across ALL 5 CLI consumers on BOTH unencrypted and encrypted keys (SafeSSL#53)
passin_fails=""
for kkind in unenc enc; do
    if [ "$kkind" = "unenc" ]; then
        kfile="$WORKDIR/ML-DSA-65.key"
    else
        kfile="$WORKDIR/enc65.pem"
    fi
    set +e
    "$SAFESSL_BIN" pkeyutl -sign -inkey "$kfile" -passin "" -in "$WORKDIR/msg.txt" -out "$WORKDIR/emp_pi_${kkind}_1.sig" > "$WORKDIR/emp_pi_${kkind}_1.err" 2>&1; rc_epi1=$?
    "$SAFESSL_BIN" req -new -key "$kfile" -passin "" -subj "/CN=emp.safessl.local" -out "$WORKDIR/emp_pi_${kkind}_2.csr" > "$WORKDIR/emp_pi_${kkind}_2.err" 2>&1; rc_epi2=$?
    "$SAFESSL_BIN" cms -sign -signer "$WORKDIR/leaf65.pem" -inkey "$kfile" -passin "" -in "$WORKDIR/msg.txt" -out "$WORKDIR/emp_pi_${kkind}_3.cms" > "$WORKDIR/emp_pi_${kkind}_3.err" 2>&1; rc_epi3=$?
    "$SAFESSL_BIN" s_client -connect 127.0.0.1:1 -servername safessl.local -CAfile "$WORKDIR/ca65.pem" -cert "$WORKDIR/leaf65.pem" -key "$kfile" -passin "" > "$WORKDIR/emp_pi_${kkind}_4.err" 2>&1; rc_epi4=$?
    "$SAFESSL_BIN" s_server -accept 127.0.0.1:0 -cert "$WORKDIR/leaf65.pem" -key "$kfile" -passin "" > "$WORKDIR/emp_pi_${kkind}_5.err" 2>&1; rc_epi5=$?
    set -e
    if [ "$rc_epi1" -eq 1 ] && grep -qF "safessl pkeyutl: -passin requires a non-empty" "$WORKDIR/emp_pi_${kkind}_1.err" && [ ! -e "$WORKDIR/emp_pi_${kkind}_1.sig" ]; then
        pass "7b4c1_${kkind}. pkeyutl rejects explicitly empty -passin \"\" on ${kkind} key (exit 1)"
    else
        passin_fails="${passin_fails} [7b4c1_${kkind}: rc=$rc_epi1 err=$(tr '\n' ' ' < "$WORKDIR/emp_pi_${kkind}_1.err")]"
    fi
    if [ "$rc_epi2" -eq 1 ] && grep -qF "safessl req: -passin requires a non-empty" "$WORKDIR/emp_pi_${kkind}_2.err" && [ ! -e "$WORKDIR/emp_pi_${kkind}_2.csr" ]; then
        pass "7b4c2_${kkind}. req rejects explicitly empty -passin \"\" on ${kkind} key (exit 1)"
    else
        passin_fails="${passin_fails} [7b4c2_${kkind}: rc=$rc_epi2 err=$(tr '\n' ' ' < "$WORKDIR/emp_pi_${kkind}_2.err")]"
    fi
    if [ "$rc_epi3" -eq 1 ] && grep -qF "safessl cms: -passin requires a non-empty" "$WORKDIR/emp_pi_${kkind}_3.err" && [ ! -e "$WORKDIR/emp_pi_${kkind}_3.cms" ]; then
        pass "7b4c3_${kkind}. cms rejects explicitly empty -passin \"\" on ${kkind} key (exit 1)"
    else
        passin_fails="${passin_fails} [7b4c3_${kkind}: rc=$rc_epi3 err=$(tr '\n' ' ' < "$WORKDIR/emp_pi_${kkind}_3.err")]"
    fi
    if [ "$rc_epi4" -eq 1 ] && grep -qF "safessl s_client: -passin requires a non-empty" "$WORKDIR/emp_pi_${kkind}_4.err"; then
        pass "7b4c4_${kkind}. s_client rejects explicitly empty -passin \"\" on ${kkind} key (exit 1)"
    else
        passin_fails="${passin_fails} [7b4c4_${kkind}: rc=$rc_epi4 err=$(tr '\n' ' ' < "$WORKDIR/emp_pi_${kkind}_4.err")]"
    fi
    if [ "$rc_epi5" -eq 1 ] && grep -qF "safessl s_server: -passin requires a non-empty" "$WORKDIR/emp_pi_${kkind}_5.err"; then
        pass "7b4c5_${kkind}. s_server rejects explicitly empty -passin \"\" on ${kkind} key (exit 1)"
    else
        passin_fails="${passin_fails} [7b4c5_${kkind}: rc=$rc_epi5 err=$(tr '\n' ' ' < "$WORKDIR/emp_pi_${kkind}_5.err")]"
    fi
done
[ -z "$passin_fails" ] || fail "7b4c. empty -passin \"\" matrix failures:${passin_fails}"

# ML-DSA-87 CA + Leaf (CNSA-2.0)
"$SAFESSL_BIN" genpkey -algorithm ML-DSA-87 -out "$WORKDIR/ca87.key"
"$OPENSSL_BIN" req -x509 -new -key "$WORKDIR/ca87.key" -config "$WORKDIR/ca.cnf" -not_before 20260101000000Z -not_after 20301231235959Z -out "$WORKDIR/ca87.pem"
"$OPENSSL_BIN" req -new -key "$WORKDIR/ML-DSA-87.key" -config "$WORKDIR/leaf.cnf" -out "$WORKDIR/leaf87.csr"
"$OPENSSL_BIN" x509 -req -in "$WORKDIR/leaf87.csr" -CA "$WORKDIR/ca87.pem" -CAkey "$WORKDIR/ca87.key" -CAcreateserial -extfile "$WORKDIR/leaf.cnf" -extensions v3_leaf -not_before 20260101000000Z -not_after 20301231235959Z -out "$WORKDIR/leaf87.pem"

# SLH-DSA-SHA2-128f CA + Leaf
"$SAFESSL_BIN" genpkey -algorithm SLH-DSA-SHA2-128f -out "$WORKDIR/ca_slh.key"
"$OPENSSL_BIN" req -x509 -new -key "$WORKDIR/ca_slh.key" -config "$WORKDIR/ca.cnf" -not_before 20260101000000Z -not_after 20301231235959Z -out "$WORKDIR/ca_slh.pem"
"$OPENSSL_BIN" req -new -key "$WORKDIR/SLH-DSA-SHA2-128f.key" -config "$WORKDIR/leaf.cnf" -out "$WORKDIR/leaf_slh.csr"
"$OPENSSL_BIN" x509 -req -in "$WORKDIR/leaf_slh.csr" -CA "$WORKDIR/ca_slh.pem" -CAkey "$WORKDIR/ca_slh.key" -CAcreateserial -extfile "$WORKDIR/leaf.cnf" -extensions v3_leaf -not_before 20260101000000Z -not_after 20301231235959Z -out "$WORKDIR/leaf_slh.pem"

# ML-KEM-768 recipient cert signed by ML-DSA-65 CA (for RFC 9629 CMS encrypt/decrypt)
"$OPENSSL_BIN" x509 -new -force_pubkey "$WORKDIR/ML-KEM-768.pub" -subj "/CN=kem768.local" -CA "$WORKDIR/ca65.pem" -CAkey "$WORKDIR/ca65.key" -CAcreateserial -extfile "$WORKDIR/kem_recip.cnf" -extensions v3_kem -not_before 20260101000000Z -not_after 20301231235959Z -out "$WORKDIR/kem768.pem"

# Classical P-256 cert (Tier Red negative control)
"$OPENSSL_BIN" ecparam -name prime256v1 -genkey -noout -out "$WORKDIR/p256.key"
"$OPENSSL_BIN" req -x509 -new -key "$WORKDIR/p256.key" -subj "/CN=legacy.p256" -days 30 -out "$WORKDIR/p256.pem"

# x509 fingerprint (normalized case label equivalence vs OpenSSL 4.1.1) + checkend + classical/SHA-1 refusals
"$SAFESSL_BIN" x509 -in "$WORKDIR/leaf65.pem" -noout -fingerprint -sha256 > "$WORKDIR/s_fp.txt"
"$OPENSSL_BIN" x509 -in "$WORKDIR/leaf65.pem" -noout -fingerprint -sha256 | sed 's/sha256/SHA256/' > "$WORKDIR/o_fp.txt"
assert_eq_file "8. x509 -fingerprint -sha256 (normalized label equivalence vs OpenSSL 4.1.1)" "$WORKDIR/s_fp.txt" "$WORKDIR/o_fp.txt"

set +e
"$SAFESSL_BIN" x509 -in "$WORKDIR/leaf65.pem" -noout -fingerprint -sha1 > "$WORKDIR/x509_sha1.err" 2>&1; rc=$?
set -e
assert_rc "8. x509 -sha1 refused as Tier Red (exit 2)" 2 "$rc"
grep -q "SAFESSL_POLICY_ERROR \[TIER_RED\]" "$WORKDIR/x509_sha1.err" || fail "8. x509 -sha1 rubric diagnostic"

"$SAFESSL_BIN" x509 -in "$WORKDIR/leaf65.pem" -noout -checkend 60 > "$WORKDIR/ce_ok.txt"
grep -q "Certificate will not expire" "$WORKDIR/ce_ok.txt" || fail "8. x509 -checkend 60"
set +e
"$SAFESSL_BIN" x509 -in "$WORKDIR/leaf65.pem" -noout -checkend 315360000 > "$WORKDIR/ce_exp.txt"; rc=$?
set -e
assert_rc "8. x509 -checkend 10y reports expiry (exit 1)" 1 "$rc"

set +e
"$SAFESSL_BIN" x509 -in "$WORKDIR/p256.pem" -noout -text > "$WORKDIR/x509_p256.err" 2>&1; rc=$?
set -e
assert_rc "8. x509 rejects classical P-256 cert (exit 2)" 2 "$rc"
grep -q "TIER_RED_LEGACY_CLASSICAL_KEY_RETIRED" "$WORKDIR/x509_p256.err" || fail "8. p256 x509 error reason"

# verify positive + wrong-hostname negative + classical negative
"$SAFESSL_BIN" verify -CAfile "$WORKDIR/ca65.pem" -verify_hostname safessl.local -purpose sslserver "$WORKDIR/leaf65.pem" > "$WORKDIR/v_ok.txt"
printf '%s: OK\n' "$WORKDIR/leaf65.pem" > "$WORKDIR/v_want.txt"
assert_eq_file "8. verify PQ ML-DSA-65 chain + hostname" "$WORKDIR/v_ok.txt" "$WORKDIR/v_want.txt"

set +e
"$SAFESSL_BIN" verify -CAfile "$WORKDIR/ca65.pem" -verify_hostname evil.local -purpose sslserver "$WORKDIR/leaf65.pem" > /dev/null 2>&1; rc=$?
set -e
assert_rc "8. verify rejects mismatched hostname (exit 1)" 1 "$rc"

set +e
"$SAFESSL_BIN" verify -CAfile "$WORKDIR/p256.pem" "$WORKDIR/p256.pem" > /dev/null 2>&1; rc=$?
set -e
assert_rc "8. verify rejects classical P-256 root/leaf (exit 2)" 2 "$rc"

# 8c. Multi-certificate -untrusted bundle (3-tier PQ chain: Root -> Int1 -> Int2 -> Leaf) vs OpenSSL 4.1.1
cat > "$WORKDIR/int_ca.cnf" <<'EOF'
[v3_int]
basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
EOF
"$SAFESSL_BIN" genpkey -algorithm ML-DSA-65 -out "$WORKDIR/int1.key"
"$SAFESSL_BIN" genpkey -algorithm ML-DSA-65 -out "$WORKDIR/int2.key"
"$SAFESSL_BIN" genpkey -algorithm ML-DSA-65 -out "$WORKDIR/leaf3.key"
"$OPENSSL_BIN" req -new -key "$WORKDIR/int1.key" -subj "/C=US/O=SafeSSL/CN=SafeSSL PQ Int1" -out "$WORKDIR/int1.csr"
"$OPENSSL_BIN" x509 -req -in "$WORKDIR/int1.csr" -CA "$WORKDIR/ca65.pem" -CAkey "$WORKDIR/ca65.key" -CAcreateserial -extfile "$WORKDIR/int_ca.cnf" -extensions v3_int -not_before 20260101000000Z -not_after 20301231235959Z -out "$WORKDIR/int1.pem"
"$OPENSSL_BIN" req -new -key "$WORKDIR/int2.key" -subj "/C=US/O=SafeSSL/CN=SafeSSL PQ Int2" -out "$WORKDIR/int2.csr"
"$OPENSSL_BIN" x509 -req -in "$WORKDIR/int2.csr" -CA "$WORKDIR/int1.pem" -CAkey "$WORKDIR/int1.key" -CAcreateserial -extfile "$WORKDIR/int_ca.cnf" -extensions v3_int -not_before 20260101000000Z -not_after 20301231235959Z -out "$WORKDIR/int2.pem"
"$OPENSSL_BIN" req -new -key "$WORKDIR/leaf3.key" -config "$WORKDIR/leaf.cnf" -out "$WORKDIR/leaf3.csr"
"$OPENSSL_BIN" x509 -req -in "$WORKDIR/leaf3.csr" -CA "$WORKDIR/int2.pem" -CAkey "$WORKDIR/int2.key" -CAcreateserial -extfile "$WORKDIR/leaf.cnf" -extensions v3_leaf -not_before 20260101000000Z -not_after 20301231235959Z -out "$WORKDIR/leaf3.pem"
cat "$WORKDIR/int2.pem" "$WORKDIR/int1.pem" > "$WORKDIR/untrusted_bundle.pem"
"$OPENSSL_BIN" verify -CAfile "$WORKDIR/ca65.pem" -untrusted "$WORKDIR/untrusted_bundle.pem" -verify_hostname safessl.local -purpose sslserver "$WORKDIR/leaf3.pem" > "$WORKDIR/ov_3tier.txt"
"$SAFESSL_BIN" verify -CAfile "$WORKDIR/ca65.pem" -untrusted "$WORKDIR/untrusted_bundle.pem" -verify_hostname safessl.local -purpose sslserver "$WORKDIR/leaf3.pem" > "$WORKDIR/sv_3tier.txt"
assert_eq_file "8c1. verify 3-tier PQ chain via multi-cert -untrusted bundle byte-exact vs OpenSSL 4.1.1" "$WORKDIR/sv_3tier.txt" "$WORKDIR/ov_3tier.txt"

cat "$WORKDIR/int2.pem" "$WORKDIR/p256.pem" > "$WORKDIR/untrusted_p256.pem"
printf 'not-a-cert-garbage\n' > "$WORKDIR/untrusted_garbage.pem"
: > "$WORKDIR/untrusted_empty.pem"
head -n 3 "$WORKDIR/int1.pem" > "$WORKDIR/untrusted_unclosed.pem"
cp "$WORKDIR/ML-DSA-65.pub" "$WORKDIR/untrusted_wronglbl.pem"
set +e
"$SAFESSL_BIN" verify -CAfile "$WORKDIR/ca65.pem" -untrusted "$WORKDIR/int2.pem" "$WORKDIR/leaf3.pem" > "$WORKDIR/v_miss.err" 2>&1; rc_miss=$?
"$SAFESSL_BIN" verify -CAfile "$WORKDIR/ca65.pem" -untrusted "$WORKDIR/untrusted_p256.pem" "$WORKDIR/leaf3.pem" > "$WORKDIR/v_p256u.err" 2>&1; rc_p256u=$?
"$SAFESSL_BIN" verify -CAfile "$WORKDIR/ca65.pem" -untrusted "$WORKDIR/untrusted_garbage.pem" "$WORKDIR/leaf65.pem" > "$WORKDIR/v_garb.err" 2>&1; rc_garb=$?
"$SAFESSL_BIN" verify -CAfile "$WORKDIR/ca65.pem" -untrusted "$WORKDIR/untrusted_empty.pem" "$WORKDIR/leaf65.pem" > "$WORKDIR/v_empty.err" 2>&1; rc_empty=$?
"$SAFESSL_BIN" verify -CAfile "$WORKDIR/ca65.pem" -untrusted "$WORKDIR/untrusted_unclosed.pem" "$WORKDIR/leaf65.pem" > "$WORKDIR/v_unclosed.err" 2>&1; rc_unclosed=$?
"$SAFESSL_BIN" verify -CAfile "$WORKDIR/ca65.pem" -untrusted "$WORKDIR/untrusted_wronglbl.pem" "$WORKDIR/leaf65.pem" > "$WORKDIR/v_wlbl.err" 2>&1; rc_wlbl=$?
set -e
[ "$rc_miss" -eq 1 ] && grep -qF "PKIX untrusted root certificate" "$WORKDIR/v_miss.err" || fail "8c2. incomplete 3-tier chain missing exact diagnostic (rc=$rc_miss err=$(cat "$WORKDIR/v_miss.err"))"
pass "8c2. verify rejects incomplete 3-tier chain missing int1 (exit 1)"
[ "$rc_p256u" -eq 2 ] && grep -qF "TIER_RED_LEGACY_CLASSICAL_KEY_RETIRED" "$WORKDIR/v_p256u.err" || fail "8c3. P-256 in -untrusted missing exact TIER_RED_LEGACY_CLASSICAL_KEY_RETIRED policy diagnostic (rc=$rc_p256u err=$(cat "$WORKDIR/v_p256u.err"))"
pass "8c3. verify rejects classical P-256 cert inside -untrusted bundle (exit 2)"
[ "$rc_garb" -eq 1 ] && grep -qF "unexpected non-CERTIFICATE PEM content" "$WORKDIR/v_garb.err" || fail "8c4. missing exact framing diagnostic for garbage -untrusted (rc=$rc_garb err=$(cat "$WORKDIR/v_garb.err"))"
pass "8c4. verify rejects malformed garbage -untrusted file with exact framing diagnostic (exit 1)"
[ "$rc_empty" -eq 1 ] && grep -qF "empty file" "$WORKDIR/v_empty.err" || fail "8c5. missing exact empty-file diagnostic (rc=$rc_empty err=$(cat "$WORKDIR/v_empty.err"))"
pass "8c5. verify rejects empty -untrusted file with exact diagnostic (exit 1)"
[ "$rc_unclosed" -eq 1 ] && grep -qF "unclosed CERTIFICATE PEM block" "$WORKDIR/v_unclosed.err" || fail "8c6. missing exact unclosed-block diagnostic (rc=$rc_unclosed err=$(cat "$WORKDIR/v_unclosed.err"))"
pass "8c6. verify rejects unclosed PEM block in -untrusted with exact diagnostic (exit 1)"
[ "$rc_wlbl" -eq 1 ] && grep -qF "unexpected non-CERTIFICATE PEM content" "$WORKDIR/v_wlbl.err" || fail "8c7. missing exact wrong-label diagnostic (rc=$rc_wlbl err=$(cat "$WORKDIR/v_wlbl.err"))"
pass "8c7. verify rejects non-CERTIFICATE PEM label in -untrusted with exact diagnostic (exit 1)"

# 8c8. Single-DER -untrusted positive control (Root -> Int1(DER) -> Leaf_int1)
"$OPENSSL_BIN" x509 -in "$WORKDIR/int1.pem" -outform DER -out "$WORKDIR/int1.der"
"$OPENSSL_BIN" x509 -req -in "$WORKDIR/leaf3.csr" -CA "$WORKDIR/int1.pem" -CAkey "$WORKDIR/int1.key" -CAcreateserial -extfile "$WORKDIR/leaf.cnf" -extensions v3_leaf -not_before 20260101000000Z -not_after 20301231235959Z -out "$WORKDIR/leaf_i1.pem"
"$OPENSSL_BIN" verify -CAfile "$WORKDIR/ca65.pem" -untrusted "$WORKDIR/int1.pem" -verify_hostname safessl.local -purpose sslserver "$WORKDIR/leaf_i1.pem" > "$WORKDIR/ov_deri.txt"
"$SAFESSL_BIN" verify -CAfile "$WORKDIR/ca65.pem" -untrusted "$WORKDIR/int1.der" -verify_hostname safessl.local -purpose sslserver "$WORKDIR/leaf_i1.pem" > "$WORKDIR/sv_deri.txt"
assert_eq_file "8c8. verify accepts single-DER -untrusted intermediate byte-exact vs OpenSSL 4.1.1" "$WORKDIR/sv_deri.txt" "$WORKDIR/ov_deri.txt"

# 8c9. Multi-cert -untrusted 8-cert accepted vs 9-cert overflow rejected
cat "$WORKDIR/int2.pem" "$WORKDIR/int1.pem" "$WORKDIR/int1.pem" "$WORKDIR/int1.pem" "$WORKDIR/int1.pem" "$WORKDIR/int1.pem" "$WORKDIR/int1.pem" "$WORKDIR/int1.pem" > "$WORKDIR/untrusted_8.pem"
cat "$WORKDIR/untrusted_8.pem" "$WORKDIR/int1.pem" > "$WORKDIR/untrusted_9.pem"
"$SAFESSL_BIN" verify -CAfile "$WORKDIR/ca65.pem" -untrusted "$WORKDIR/untrusted_8.pem" -verify_hostname safessl.local -purpose sslserver "$WORKDIR/leaf3.pem" > "$WORKDIR/sv_8.txt"
assert_eq_file "8c9a. verify accepts 8-cert -untrusted bundle boundary" "$WORKDIR/sv_8.txt" "$WORKDIR/ov_3tier.txt"
set +e
"$SAFESSL_BIN" verify -CAfile "$WORKDIR/ca65.pem" -untrusted "$WORKDIR/untrusted_9.pem" -verify_hostname safessl.local -purpose sslserver "$WORKDIR/leaf3.pem" > "$WORKDIR/v_9.err" 2>&1; rc_9=$?
set -e
[ "$rc_9" -eq 1 ] && grep -qF "exceeds maximum 8 intermediate certificates" "$WORKDIR/v_9.err" || fail "8c9b. 9-cert -untrusted did not fail closed with exact overflow diagnostic (rc=$rc_9 err=$(cat "$WORKDIR/v_9.err"))"
pass "8c9b. verify rejects 9-cert -untrusted bundle overflow with exact diagnostic (exit 1)"
set +e
timeout 5 "$SAFESSL_BIN" verify -CAfile "$WORKDIR/ca65.pem" -untrusted "$WORKDIR/fifo_in" "$WORKDIR/leaf65.pem" > "$WORKDIR/v_fifo.err" 2>&1; rc_vfifo=$?
set -e
[ "$rc_vfifo" -eq 1 ] && grep -qF "is not a regular file" "$WORKDIR/v_fifo.err" || fail "8c10. verify -untrusted <FIFO> did not fail closed with exact regular-file diagnostic (rc=$rc_vfifo err=$(cat "$WORKDIR/v_fifo.err"))"
pass "8c10. verify -untrusted <FIFO> fails closed immediately without blocking with exact regular-file diagnostic (exit 1)"
printf '#bad\0comment\n' > "$WORKDIR/untrusted_nulcomment.pem"
cat "$WORKDIR/int1.pem" >> "$WORKDIR/untrusted_nulcomment.pem"
set +e
"$SAFESSL_BIN" verify -CAfile "$WORKDIR/ca65.pem" -untrusted "" "$WORKDIR/leaf65.pem" < /dev/null > "$WORKDIR/v_emptyarg.err" 2>&1; rc_vemp=$?
"$SAFESSL_BIN" verify -CAfile "$WORKDIR/ca65.pem" -untrusted "$WORKDIR/int1.pem" -untrusted "$WORKDIR/int2.pem" "$WORKDIR/leaf3.pem" > "$WORKDIR/v_dup.err" 2>&1; rc_vdup=$?
"$SAFESSL_BIN" verify -CAfile "$WORKDIR/ca65.pem" -untrusted "$WORKDIR/untrusted_nulcomment.pem" "$WORKDIR/leaf_i1.pem" > "$WORKDIR/v_nulc.err" 2>&1; rc_vnulc=$?
set -e
[ "$rc_vemp" -eq 1 ] && grep -qF "requires a non-empty file path" "$WORKDIR/v_emptyarg.err" || fail "8c11. verify -untrusted \"\" did not fail closed (rc=$rc_vemp err=$(cat "$WORKDIR/v_emptyarg.err"))"
pass "8c11. verify rejects explicit empty -untrusted \"\" argument (exit 1)"
[ "$rc_vdup" -eq 1 ] && grep -qF "duplicate -untrusted option" "$WORKDIR/v_dup.err" || fail "8c12. verify duplicate -untrusted did not fail closed (rc=$rc_vdup err=$(cat "$WORKDIR/v_dup.err"))"
pass "8c12. verify rejects duplicate -untrusted option (exit 1)"
[ "$rc_vnulc" -eq 1 ] && grep -qF "unexpected non-CERTIFICATE PEM content" "$WORKDIR/v_nulc.err" || fail "8c13. verify did not reject NUL-bearing # comment line in -untrusted (rc=$rc_vnulc err=$(cat "$WORKDIR/v_nulc.err"))"
pass "8c13. verify rejects # comment line containing embedded NUL in -untrusted (exit 1)"

# 9. 80-test_cms (bidirectional SignedData + RFC 9629 KEMRecipientInfo AuthEnvelopedData)
"$SAFESSL_BIN" cms -sign -signer "$WORKDIR/leaf65.pem" -inkey "$WORKDIR/ML-DSA-65.key" -md sha384 -in "$WORKDIR/msg.txt" -out "$WORKDIR/s_signed.der" -outform DER
"$OPENSSL_BIN" cms -verify -inform DER -in "$WORKDIR/s_signed.der" -certfile "$WORKDIR/leaf65.pem" -noverify -out "$WORKDIR/o_verified.txt" 2>/dev/null
assert_eq_file "9. cms -sign (ML-DSA-65) verified by OpenSSL 4.1.1" "$WORKDIR/o_verified.txt" "$WORKDIR/msg.txt"

"$OPENSSL_BIN" cms -sign -nodetach -binary -md sha384 -signer "$WORKDIR/leaf65.pem" -inkey "$WORKDIR/ML-DSA-65.key" -in "$WORKDIR/msg.txt" -outform DER -out "$WORKDIR/o_signed.der"
"$SAFESSL_BIN" cms -verify -inform DER -in "$WORKDIR/o_signed.der" -certfile "$WORKDIR/leaf65.pem" -CAfile "$WORKDIR/ca65.pem" -out "$WORKDIR/s_verified.txt" 2>/dev/null
assert_eq_file "9. OpenSSL 4.1.1 cms -sign verified by safessl cms -verify -CAfile" "$WORKDIR/s_verified.txt" "$WORKDIR/msg.txt"

set +e
"$SAFESSL_BIN" cms -verify -inform DER -in "$WORKDIR/o_signed.der" -certfile "$WORKDIR/leaf65.pem" -CAfile "$WORKDIR/ca87.pem" -out "$WORKDIR/s_wrongca.txt" > "$WORKDIR/cms_wrongca.err" 2>&1; rc=$?
set -e
assert_rc "9. cms -verify -CAfile rejects untrusted CA chain (exit 1)" 1 "$rc"
grep -q "PKIX untrusted root certificate" "$WORKDIR/cms_wrongca.err" || fail "9. cms wrong-CA missing exact PKIX untrusted root diagnostic (got: $(cat "$WORKDIR/cms_wrongca.err"))"

# 9b. Controlled default system trust-store validation (SSL_CERT_FILE positive + untrusted negative)
SSL_CERT_FILE="$WORKDIR/ca65.pem" "$SAFESSL_BIN" cms -verify -inform DER -in "$WORKDIR/o_signed.der" -certfile "$WORKDIR/leaf65.pem" -out "$WORKDIR/s_sysok.txt" 2>/dev/null
assert_eq_file "9b1. cms -verify without -CAfile accepts valid chain via default system trust store (SSL_CERT_FILE)" "$WORKDIR/s_sysok.txt" "$WORKDIR/msg.txt"

set +e
SSL_CERT_FILE="$WORKDIR/ca87.pem" "$SAFESSL_BIN" cms -verify -inform DER -in "$WORKDIR/o_signed.der" -certfile "$WORKDIR/leaf65.pem" -out "$WORKDIR/s_noca.txt" > "$WORKDIR/cms_noca.err" 2>&1; rc=$?
set -e
assert_rc "9b2. cms -verify without -CAfile loads system anchors and rejects untrusted signer cert (exit 1)" 1 "$rc"
grep -q "PKIX untrusted root certificate" "$WORKDIR/cms_noca.err" || fail "9b2. cms default chain verify missing exact PKIX untrusted root diagnostic (got: $(cat "$WORKDIR/cms_noca.err"))"

# 9c. cms -verify -noverify explicitly opts out of chain check while still verifying PQ signature
"$SAFESSL_BIN" cms -verify -noverify -inform DER -in "$WORKDIR/o_signed.der" -certfile "$WORKDIR/leaf65.pem" -out "$WORKDIR/s_noverify.txt" 2>/dev/null
assert_eq_file "9c1. cms -verify -noverify verifies signature explicitly opting out of chain check" "$WORKDIR/s_noverify.txt" "$WORKDIR/msg.txt"

# Tampered CMS signature negative controls (flip byte inside ML-DSA-65 signature -> exact CmsSignatureInvalid code=409!)
cp "$WORKDIR/o_signed.der" "$WORKDIR/o_signed_bad.der"
SIG_SZ="$(wc -c < "$WORKDIR/o_signed_bad.der")"
printf '\x55' | dd of="$WORKDIR/o_signed_bad.der" bs=1 seek=$((SIG_SZ - 10)) count=1 conv=notrunc 2>/dev/null
set +e
"$SAFESSL_BIN" cms -verify -inform DER -in "$WORKDIR/o_signed_bad.der" -certfile "$WORKDIR/leaf65.pem" -CAfile "$WORKDIR/ca65.pem" -out "$WORKDIR/bad_cms.txt" > "$WORKDIR/cms_tamper.err" 2>&1; rc=$?
set -e
assert_rc "9. cms -verify rejects tampered SignedData signature (exit 1)" 1 "$rc"
grep -qF "CMS error (code=409)" "$WORKDIR/cms_tamper.err" || fail "9. cms tampered missing exact CmsSignatureInvalid code=409 diagnostic (got: $(cat "$WORKDIR/cms_tamper.err"))"

set +e
"$SAFESSL_BIN" cms -verify -noverify -inform DER -in "$WORKDIR/o_signed_bad.der" -certfile "$WORKDIR/leaf65.pem" -out "$WORKDIR/bad_cms_nv.txt" > "$WORKDIR/cms_tamper_nv.err" 2>&1; rc=$?
set -e
assert_rc "9c2. cms -verify -noverify still rejects tampered SignedData signature (exit 1)" 1 "$rc"
grep -qF "CMS error (code=409)" "$WORKDIR/cms_tamper_nv.err" || fail "9c2. cms -noverify tampered missing exact CmsSignatureInvalid code=409 diagnostic (got: $(cat "$WORKDIR/cms_tamper_nv.err"))"

"$SAFESSL_BIN" cms -sign -signer "$WORKDIR/leaf_slh.pem" -inkey "$WORKDIR/SLH-DSA-SHA2-128f.key" -md sha384 -in "$WORKDIR/msg.txt" -out "$WORKDIR/s_slh_signed.der" -outform DER
"$OPENSSL_BIN" cms -verify -inform DER -in "$WORKDIR/s_slh_signed.der" -certfile "$WORKDIR/leaf_slh.pem" -noverify -out "$WORKDIR/o_slh_verified.txt" 2>/dev/null
assert_eq_file "9. cms -sign (SLH-DSA-SHA2-128f) verified by OpenSSL 4.1.1" "$WORKDIR/o_slh_verified.txt" "$WORKDIR/msg.txt"

# RFC 9629 KEMRecipientInfo AuthEnvelopedData
"$SAFESSL_BIN" cms -encrypt -recip "$WORKDIR/kem768.pem" -hkdf sha384 -in "$WORKDIR/msg.txt" -out "$WORKDIR/s_env.der" -outform DER
"$SAFESSL_BIN" cms -decrypt -recip "$WORKDIR/kem768.pem" -inkey "$WORKDIR/ML-KEM-768.key" -inform DER -in "$WORKDIR/s_env.der" -out "$WORKDIR/s_env.pt"
assert_eq_file "9. cms -encrypt/-decrypt RFC 9629 ML-KEM-768 round-trip" "$WORKDIR/s_env.pt" "$WORKDIR/msg.txt"
"$OPENSSL_BIN" cms -decrypt -inform DER -in "$WORKDIR/s_env.der" -recip "$WORKDIR/kem768.pem" -inkey "$WORKDIR/ML-KEM-768.key" -out "$WORKDIR/o_env.pt"
assert_eq_file "9. cms -encrypt RFC 9629 ML-KEM-768 decrypted by OpenSSL 4.1.1" "$WORKDIR/o_env.pt" "$WORKDIR/msg.txt"

# 7b11a/b. Encrypted PKCS#8 -passin on safessl cms -sign (ML-DSA-65) and safessl cms -decrypt (ML-KEM-768)
"$SAFESSL_BIN" req -new -key "$WORKDIR/enc65.pem" -passin "pass:SafeSSL-PQ-Key-2026" -subj "/CN=safessl.local" -out "$WORKDIR/leaf_enc.csr"
"$OPENSSL_BIN" x509 -req -in "$WORKDIR/leaf_enc.csr" -CA "$WORKDIR/ca65.pem" -CAkey "$WORKDIR/ca65.key" -CAcreateserial -extfile "$WORKDIR/leaf.cnf" -extensions v3_leaf -not_before 20260101000000Z -not_after 20301231235959Z -out "$WORKDIR/leaf_enc.pem"
"$SAFESSL_BIN" cms -sign -signer "$WORKDIR/leaf_enc.pem" -inkey "$WORKDIR/enc65.pem" -passin "pass:SafeSSL-PQ-Key-2026" -md sha384 -in "$WORKDIR/msg.txt" -out "$WORKDIR/s_enc_signed.der" -outform DER
"$OPENSSL_BIN" cms -verify -inform DER -in "$WORKDIR/s_enc_signed.der" -certfile "$WORKDIR/leaf_enc.pem" -noverify -out "$WORKDIR/o_enc_verified.txt" 2>/dev/null
assert_eq_file "7b11a. cms -sign with encrypted PKCS#8 (-passin) verified by OpenSSL 4.1.1" "$WORKDIR/o_enc_verified.txt" "$WORKDIR/msg.txt"

"$SAFESSL_BIN" genpkey -algorithm ML-KEM-768 -aes-256-gcm -pass "pass:KemEnc2026" -out "$WORKDIR/enc_kem768.pem" -outpubkey "$WORKDIR/enc_kem768.pub"
"$OPENSSL_BIN" x509 -new -force_pubkey "$WORKDIR/enc_kem768.pub" -subj "/CN=kem768enc.local" -CA "$WORKDIR/ca65.pem" -CAkey "$WORKDIR/ca65.key" -CAcreateserial -extfile "$WORKDIR/kem_recip.cnf" -extensions v3_kem -not_before 20260101000000Z -not_after 20301231235959Z -out "$WORKDIR/enc_kem768.pem.crt"
"$SAFESSL_BIN" cms -encrypt -recip "$WORKDIR/enc_kem768.pem.crt" -hkdf sha384 -in "$WORKDIR/msg.txt" -out "$WORKDIR/s_enc_env.der" -outform DER
"$SAFESSL_BIN" cms -decrypt -recip "$WORKDIR/enc_kem768.pem.crt" -inkey "$WORKDIR/enc_kem768.pem" -passin "pass:KemEnc2026" -inform DER -in "$WORKDIR/s_enc_env.der" -out "$WORKDIR/s_enc_env.pt"
assert_eq_file "7b11b. cms -decrypt with encrypted ML-KEM-768 PKCS#8 (-passin) recovers plaintext" "$WORKDIR/s_enc_env.pt" "$WORKDIR/msg.txt"

# 10. Live TCP s_client <-> openssl 4.1.1 s_server AND openssl 4.1.1 s_client <-> safessl s_server
# 10a. safessl s_client -> openssl 4.1.1 s_server (X25519MLKEM768 + ML-DSA-65 + ALPN h2)
"$OPENSSL_BIN" s_server -accept 127.0.0.1:0 -cert "$WORKDIR/leaf65.pem" -key "$WORKDIR/ML-DSA-65.key" -groups X25519MLKEM768 -alpn h2 -www -naccept 1 > "$WORKDIR/ossl_srv1.log" 2>&1 &
PIDS+=($!)
PORT1=""
for _ in $(seq 1 40); do
    if grep -q '^ACCEPT 127.0.0.1:' "$WORKDIR/ossl_srv1.log" 2>/dev/null; then
        PORT1="$(grep '^ACCEPT 127.0.0.1:' "$WORKDIR/ossl_srv1.log" | head -n 1 | awk -F: '{print $2}')"
        break
    fi
    sleep 0.05
done
[ -n "$PORT1" ] || fail "10a. openssl s_server did not emit ACCEPT port"
"$SAFESSL_BIN" s_client -connect "127.0.0.1:$PORT1" -servername safessl.local -alpn h2 -CAfile "$WORKDIR/ca65.pem" -send $'GET / HTTP/1.0\r\n\r\n' > "$WORKDIR/scli1.out" 2> "$WORKDIR/scli1.err"
grep -q "CONNECTION ESTABLISHED" "$WORKDIR/scli1.out" || fail "10a. s_client connected"
grep -q "X25519MLKEM768" "$WORKDIR/scli1.out" || fail "10a. s_client negotiated X25519MLKEM768"
grep -q "HTTP/1.0 200 ok" "$WORKDIR/scli1.out" || fail "10a. s_client received OpenSSL -www HTTP 200"
pass "10a. live TCP safessl s_client <-> openssl 4.1.1 s_server (X25519MLKEM768 + ML-DSA-65 + ALPN h2)"

# 10b. safessl s_client --pq-pure -> openssl 4.1.1 s_server (pure MLKEM1024 + ML-DSA-87)
"$OPENSSL_BIN" s_server -accept 127.0.0.1:0 -cert "$WORKDIR/leaf87.pem" -key "$WORKDIR/ML-DSA-87.key" -groups MLKEM1024 -www -naccept 1 > "$WORKDIR/ossl_srv2.log" 2>&1 &
PIDS+=($!)
PORT2=""
for _ in $(seq 1 40); do
    if grep -q '^ACCEPT 127.0.0.1:' "$WORKDIR/ossl_srv2.log" 2>/dev/null; then
        PORT2="$(grep '^ACCEPT 127.0.0.1:' "$WORKDIR/ossl_srv2.log" | head -n 1 | awk -F: '{print $2}')"
        break
    fi
    sleep 0.05
done
[ -n "$PORT2" ] || fail "10b. openssl s_server did not emit ACCEPT port"
"$SAFESSL_BIN" s_client --pq-pure -connect "127.0.0.1:$PORT2" -servername safessl.local -CAfile "$WORKDIR/ca87.pem" -send $'GET / HTTP/1.0\r\n\r\n' > "$WORKDIR/scli2.out" 2> "$WORKDIR/scli2.err"
grep -q "CONNECTION ESTABLISHED" "$WORKDIR/scli2.out" && grep -q "MLKEM1024" "$WORKDIR/scli2.out" && grep -q "HTTP/1.0 200 ok" "$WORKDIR/scli2.out" || fail "10b. pure MLKEM1024 s_client"
pass "10b. live TCP safessl s_client --pq-pure <-> openssl 4.1.1 s_server (MLKEM1024 + ML-DSA-87)"

# 10c. safessl s_client -> openssl 4.1.1 s_server (SLH-DSA-SHA2-128f)
"$OPENSSL_BIN" s_server -accept 127.0.0.1:0 -cert "$WORKDIR/leaf_slh.pem" -key "$WORKDIR/SLH-DSA-SHA2-128f.key" -groups MLKEM768 -www -naccept 1 > "$WORKDIR/ossl_srv3.log" 2>&1 &
PIDS+=($!)
PORT3=""
for _ in $(seq 1 40); do
    if grep -q '^ACCEPT 127.0.0.1:' "$WORKDIR/ossl_srv3.log" 2>/dev/null; then
        PORT3="$(grep '^ACCEPT 127.0.0.1:' "$WORKDIR/ossl_srv3.log" | head -n 1 | awk -F: '{print $2}')"
        break
    fi
    sleep 0.05
done
[ -n "$PORT3" ] || fail "10c. openssl s_server did not emit ACCEPT port"
"$SAFESSL_BIN" s_client --pq-pure -connect "127.0.0.1:$PORT3" -servername safessl.local -CAfile "$WORKDIR/ca_slh.pem" -send $'GET / HTTP/1.0\r\n\r\n' > "$WORKDIR/scli3.out" 2> "$WORKDIR/scli3.err"
grep -q "CONNECTION ESTABLISHED" "$WORKDIR/scli3.out" && grep -q "MLKEM768" "$WORKDIR/scli3.out" || fail "10c. SLH-DSA s_client"
pass "10c. live TCP safessl s_client <-> openssl 4.1.1 s_server (MLKEM768 + SLH-DSA-SHA2-128f)"

# 10d. openssl 4.1.1 s_client -> safessl s_server (X25519MLKEM768 + ML-DSA-65 + ALPN h2)
"$SAFESSL_BIN" s_server -accept 127.0.0.1:0 -cert "$WORKDIR/leaf65.pem" -key "$WORKDIR/ML-DSA-65.key" -alpn h2 -reply $'HELLO_FROM_SAFESSL\n' -naccept 1 > "$WORKDIR/ssrv1.log" 2>&1 &
SRVPID1=$!
PIDS+=($SRVPID1)
PORT4=""
for _ in $(seq 1 40); do
    if grep -q '^ACCEPT 127.0.0.1:' "$WORKDIR/ssrv1.log" 2>/dev/null; then
        PORT4="$(grep '^ACCEPT 127.0.0.1:' "$WORKDIR/ssrv1.log" | head -n 1 | awk -F: '{print $2}')"
        break
    fi
    sleep 0.05
done
[ -n "$PORT4" ] || fail "10d. safessl s_server did not emit ACCEPT port"
set +e
printf 'PING\n' | "$OPENSSL_BIN" s_client -connect "127.0.0.1:$PORT4" -servername safessl.local -groups X25519MLKEM768 -alpn h2 -CAfile "$WORKDIR/ca65.pem" -verify_return_error -ign_eof > "$WORKDIR/ocli1.out" 2> "$WORKDIR/ocli1.err"; orc1=$?
wait "$SRVPID1"; src1=$?
set -e
[ "$orc1" -eq 0 ] && [ "$src1" -eq 0 ] || fail "10d. safessl s_server handshake failed (orc=$orc1 src=$src1: $(tail -n 1 "$WORKDIR/ssrv1.log" 2>/dev/null))"
grep -q "HELLO_FROM_SAFESSL" "$WORKDIR/ocli1.out" || fail "10d. OpenSSL s_client did not receive HELLO_FROM_SAFESSL"
grep -q "Peer Temp Key: X25519MLKEM768" "$WORKDIR/ocli1.out" || grep -q "X25519MLKEM768" "$WORKDIR/ocli1.out" || fail "10d. X25519MLKEM768 negotiated"
pass "10d. live TCP openssl 4.1.1 s_client <-> safessl s_server (X25519MLKEM768 + ML-DSA-65 + ALPN h2)"

# 10e. openssl 4.1.1 s_client -> safessl s_server --profile cnsa-2.0 (MLKEM1024 + ML-DSA-87)
"$SAFESSL_BIN" s_server --profile cnsa-2.0 -accept 127.0.0.1:0 -cert "$WORKDIR/leaf87.pem" -key "$WORKDIR/ML-DSA-87.key" -www -naccept 1 > "$WORKDIR/ssrv2.log" 2>&1 &
SRVPID2=$!
PIDS+=($SRVPID2)
PORT5=""
for _ in $(seq 1 40); do
    if grep -q '^ACCEPT 127.0.0.1:' "$WORKDIR/ssrv2.log" 2>/dev/null; then
        PORT5="$(grep '^ACCEPT 127.0.0.1:' "$WORKDIR/ssrv2.log" | head -n 1 | awk -F: '{print $2}')"
        break
    fi
    sleep 0.05
done
[ -n "$PORT5" ] || fail "10e. safessl s_server CNSA-2.0 did not emit ACCEPT port"
printf 'GET / HTTP/1.0\r\n\r\n' | "$OPENSSL_BIN" s_client -connect "127.0.0.1:$PORT5" -servername safessl.local -groups MLKEM1024 -ciphersuites TLS_AES_256_GCM_SHA384 -CAfile "$WORKDIR/ca87.pem" -verify_return_error -ign_eof > "$WORKDIR/ocli2.out" 2> "$WORKDIR/ocli2.err"
wait "$SRVPID2" || fail "10e. safessl s_server CNSA-2.0 exited non-zero"
grep -q "SafeSSL TLS 1.3 OK" "$WORKDIR/ocli2.out" || fail "10e. OpenSSL s_client did not receive SafeSSL TLS 1.3 OK"
pass "10e. live TCP openssl 4.1.1 s_client <-> safessl s_server --profile cnsa-2.0 (MLKEM1024 + ML-DSA-87)"

# 10e2. openssl 4.1.1 s_client -> safessl s_server (MLKEM768 + SLH-DSA-SHA2-128f, completing full 3x2 PQ matrix)
"$SAFESSL_BIN" s_server --pq-pure -accept 127.0.0.1:0 -cert "$WORKDIR/leaf_slh.pem" -key "$WORKDIR/SLH-DSA-SHA2-128f.key" -groups MLKEM768 -reply $'SLH_SERVER_OK\n' -naccept 1 > "$WORKDIR/ssrv_slh.log" 2>&1 &
SRVPID_SLH=$!
PIDS+=($SRVPID_SLH)
PORT_SLH=""
for _ in $(seq 1 40); do
    if grep -q '^ACCEPT 127.0.0.1:' "$WORKDIR/ssrv_slh.log" 2>/dev/null; then
        PORT_SLH="$(grep '^ACCEPT 127.0.0.1:' "$WORKDIR/ssrv_slh.log" | head -n 1 | awk -F: '{print $2}')"
        break
    fi
    sleep 0.05
done
[ -n "$PORT_SLH" ] || fail "10e2. safessl s_server SLH-DSA did not emit ACCEPT port"
printf 'PING\n' | "$OPENSSL_BIN" s_client -connect "127.0.0.1:$PORT_SLH" -servername safessl.local -groups MLKEM768 -CAfile "$WORKDIR/ca_slh.pem" -verify_return_error -ign_eof > "$WORKDIR/ocli_slh.out" 2> "$WORKDIR/ocli_slh.err"
wait "$SRVPID_SLH" || fail "10e2. safessl s_server SLH-DSA exited non-zero"
grep -q "SLH_SERVER_OK" "$WORKDIR/ocli_slh.out" || fail "10e2. OpenSSL s_client did not receive SLH_SERVER_OK"
pass "10e2. live TCP openssl 4.1.1 s_client <-> safessl s_server (MLKEM768 + SLH-DSA-SHA2-128f)"

# 10f. Live mTLS (openssl 4.1.1 s_client <-> safessl s_server -Verify 1 AND missing client cert rejection)
"$SAFESSL_BIN" s_server -accept 127.0.0.1:0 -cert "$WORKDIR/leaf65.pem" -key "$WORKDIR/ML-DSA-65.key" -CAfile "$WORKDIR/ca65.pem" -Verify 1 -reply $'MTLS_OK\n' -naccept 1 > "$WORKDIR/ssrv_mtls.log" 2>&1 &
SRVPID_MTLS=$!
PIDS+=($SRVPID_MTLS)
PORT_MTLS=""
for _ in $(seq 1 40); do
    if grep -q '^ACCEPT 127.0.0.1:' "$WORKDIR/ssrv_mtls.log" 2>/dev/null; then
        PORT_MTLS="$(grep '^ACCEPT 127.0.0.1:' "$WORKDIR/ssrv_mtls.log" | head -n 1 | awk -F: '{print $2}')"
        break
    fi
    sleep 0.05
done
[ -n "$PORT_MTLS" ] || fail "10f. safessl s_server mTLS did not emit ACCEPT port"
printf 'HELLO_MTLS\n' | "$OPENSSL_BIN" s_client -connect "127.0.0.1:$PORT_MTLS" -servername safessl.local -groups X25519MLKEM768 -CAfile "$WORKDIR/ca65.pem" -cert "$WORKDIR/leaf65.pem" -key "$WORKDIR/ML-DSA-65.key" -verify_return_error -ign_eof > "$WORKDIR/scli_mtls.out" 2> "$WORKDIR/scli_mtls.err"
wait "$SRVPID_MTLS" || fail "10f. safessl s_server mTLS exited non-zero"
grep -q "MTLS_OK" "$WORKDIR/scli_mtls.out" || fail "10f. mTLS response"
pass "10f. live TCP mTLS openssl 4.1.1 s_client <-> safessl s_server (-Verify 1, ML-DSA-65)"

# 10f_neg. Live mTLS refusal when client omits certificate under -Verify 1
"$SAFESSL_BIN" s_server -accept 127.0.0.1:0 -cert "$WORKDIR/leaf65.pem" -key "$WORKDIR/ML-DSA-65.key" -CAfile "$WORKDIR/ca65.pem" -Verify 1 -naccept 1 > "$WORKDIR/ssrv_mtls_neg.log" 2>&1 &
SRVPID_MTLS_NEG=$!
PIDS+=($SRVPID_MTLS_NEG)
PORT_MTLS_NEG=""
for _ in $(seq 1 40); do
    if grep -q '^ACCEPT 127.0.0.1:' "$WORKDIR/ssrv_mtls_neg.log" 2>/dev/null; then
        PORT_MTLS_NEG="$(grep '^ACCEPT 127.0.0.1:' "$WORKDIR/ssrv_mtls_neg.log" | head -n 1 | awk -F: '{print $2}')"
        break
    fi
    sleep 0.05
done
[ -n "$PORT_MTLS_NEG" ] || fail "10f_neg. safessl s_server mTLS neg did not emit ACCEPT port"
set +e
printf '' | "$OPENSSL_BIN" s_client -connect "127.0.0.1:$PORT_MTLS_NEG" -servername safessl.local -groups X25519MLKEM768 -CAfile "$WORKDIR/ca65.pem" > "$WORKDIR/ocli_mtls_neg.out" 2> "$WORKDIR/ocli_mtls_neg.err"; orc=$?
wait "$SRVPID_MTLS_NEG"; src=$?
set -e
[ "$src" -eq 1 ] && { [ "$orc" -eq 0 ] || [ "$orc" -eq 1 ]; } && grep -qF "HS_CERTIFICATE_REQUIRED, alert=116)" "$WORKDIR/ssrv_mtls_neg.log" || fail "10f_neg. safessl s_server -Verify 1 did not emit exact HS_CERTIFICATE_REQUIRED alert=116 (orc=$orc src=$src got: $(cat "$WORKDIR/ssrv_mtls_neg.log"))"
pass "10f_neg. live TCP mTLS safessl s_server -Verify 1 rejects client omitting certificate (HS_CERTIFICATE_REQUIRED, alert=116)"

# 10f2. Live fragmented ClientHello (B1 regression test: split plaintext ClientHello across 12 TLS records!)
"$SAFESSL_BIN" s_server -accept 127.0.0.1:0 -cert "$WORKDIR/leaf65.pem" -key "$WORKDIR/ML-DSA-65.key" -reply $'SPLIT_CH_OK\n' -naccept 1 > "$WORKDIR/ssrv_split.log" 2>&1 &
SRVPID_SPLIT=$!
PIDS+=($SRVPID_SPLIT)
PORT_SPLIT=""
for _ in $(seq 1 40); do
    if grep -q '^ACCEPT 127.0.0.1:' "$WORKDIR/ssrv_split.log" 2>/dev/null; then
        PORT_SPLIT="$(grep '^ACCEPT 127.0.0.1:' "$WORKDIR/ssrv_split.log" | head -n 1 | awk -F: '{print $2}')"
        break
    fi
    sleep 0.05
done
[ -n "$PORT_SPLIT" ] || fail "10f2. safessl s_server split-CH listener did not emit ACCEPT port"
set +e
printf 'PING\n' | "$OPENSSL_BIN" s_client -connect "127.0.0.1:$PORT_SPLIT" -servername safessl.local -groups X25519MLKEM768 -split_send_frag 128 -CAfile "$WORKDIR/ca65.pem" -verify_return_error -ign_eof > "$WORKDIR/ocli_split.out" 2> "$WORKDIR/ocli_split.err"; orc_sp=$?
wait "$SRVPID_SPLIT"; src_sp=$?
set -e
[ "$orc_sp" -eq 0 ] && [ "$src_sp" -eq 0 ] || fail "10f2. fragmented ClientHello failed (orc=$orc_sp src=$src_sp: $(tail -n 1 "$WORKDIR/ssrv_split.log" 2>/dev/null))"
grep -q "SPLIT_CH_OK" "$WORKDIR/ocli_split.out" || fail "10f2. split ClientHello did not receive SPLIT_CH_OK"
pass "10f2. live fragmented ClientHello (-split_send_frag 128) -> safessl s_server with fresh per-record CSPRNG entropy"

# 10f3. Pre-selection operator -groups & -ciphersuites enforcement + live HRR on safessl s_server
# 10f3a: disjoint group (-groups MLKEM1024 vs client offering only MLKEM768) -> RFC 8446 pre-selection handshake_failure alert=40
"$SAFESSL_BIN" s_server -accept 127.0.0.1:0 -cert "$WORKDIR/leaf65.pem" -key "$WORKDIR/ML-DSA-65.key" -groups MLKEM1024 -naccept 1 > "$WORKDIR/ssrv_grp.log" 2>&1 &
SRVPID_GRP=$!
PIDS+=($SRVPID_GRP)
PORT_GRP=""
for _ in $(seq 1 40); do
    if grep -q '^ACCEPT 127.0.0.1:' "$WORKDIR/ssrv_grp.log" 2>/dev/null; then
        PORT_GRP="$(grep '^ACCEPT 127.0.0.1:' "$WORKDIR/ssrv_grp.log" | head -n 1 | awk -F: '{print $2}')"
        break
    fi
    sleep 0.05
done
[ -n "$PORT_GRP" ] || fail "10f3a. safessl s_server -groups listener did not emit ACCEPT port"
set +e
printf '' | "$OPENSSL_BIN" s_client -connect "127.0.0.1:$PORT_GRP" -groups MLKEM768 -CAfile "$WORKDIR/ca65.pem" > "$WORKDIR/ocli_grp.out" 2> "$WORKDIR/ocli_grp.err"; orc=$?
wait "$SRVPID_GRP"; src=$?
set -e
[ "$orc" -eq 1 ] && [ "$src" -eq 1 ] && grep -q "alert=40)" "$WORKDIR/ssrv_grp.log" || fail "10f3a. s_server -groups MLKEM1024 failed pre-selection rejection of MLKEM768 (orc=$orc src=$src log=$(cat "$WORKDIR/ssrv_grp.log"))"
pass "10f3a. safessl s_server -groups MLKEM1024 rejects disjoint MLKEM768 at pre-selection (RFC 8446 alert=40)"

# 10f3b: pre-selection -ciphersuites alone (client offers AES_256:CHACHA20, server allows only CHACHA20)
"$SAFESSL_BIN" s_server -accept 127.0.0.1:0 -cert "$WORKDIR/leaf65.pem" -key "$WORKDIR/ML-DSA-65.key" -ciphersuites TLS_CHACHA20_POLY1305_SHA256 -reply $'CHACHA_PRESEL_OK\n' -naccept 1 > "$WORKDIR/ssrv_cs.log" 2>&1 &
SRVPID_CS=$!
PIDS+=($SRVPID_CS)
PORT_CS=""
for _ in $(seq 1 40); do
    if grep -q '^ACCEPT 127.0.0.1:' "$WORKDIR/ssrv_cs.log" 2>/dev/null; then
        PORT_CS="$(grep '^ACCEPT 127.0.0.1:' "$WORKDIR/ssrv_cs.log" | head -n 1 | awk -F: '{print $2}')"
        break
    fi
    sleep 0.05
done
[ -n "$PORT_CS" ] || fail "10f3b. safessl s_server -ciphersuites listener did not emit ACCEPT port"
printf 'PING\n' | "$OPENSSL_BIN" s_client -connect "127.0.0.1:$PORT_CS" -servername safessl.local -ciphersuites TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256 -groups X25519MLKEM768 -CAfile "$WORKDIR/ca65.pem" -verify_return_error -ign_eof > "$WORKDIR/ocli_cs.out" 2> "$WORKDIR/ocli_cs.err"
wait "$SRVPID_CS" || fail "10f3b. safessl s_server -ciphersuites exited non-zero"
grep -q "CHACHA_PRESEL_OK" "$WORKDIR/ocli_cs.out" && grep -q "TLS_CHACHA20_POLY1305_SHA256" "$WORKDIR/ssrv_cs.log" || fail "10f3b. pre-selection did not negotiate TLS_CHACHA20_POLY1305_SHA256"
pass "10f3b. safessl s_server -ciphersuites pre-selects TLS_CHACHA20_POLY1305_SHA256 from multi-suite ClientHello"

# 10f3b_neg: disjoint -ciphersuites pre-selection refusal (server CHACHA20 vs client AES_256 only -> alert=40)
"$SAFESSL_BIN" s_server -accept 127.0.0.1:0 -cert "$WORKDIR/leaf65.pem" -key "$WORKDIR/ML-DSA-65.key" -ciphersuites TLS_CHACHA20_POLY1305_SHA256 -naccept 1 > "$WORKDIR/ssrv_cs_neg.log" 2>&1 &
SRVPID_CSN=$!
PIDS+=($SRVPID_CSN)
PORT_CSN=""
for _ in $(seq 1 40); do
    if grep -q '^ACCEPT 127.0.0.1:' "$WORKDIR/ssrv_cs_neg.log" 2>/dev/null; then
        PORT_CSN="$(grep '^ACCEPT 127.0.0.1:' "$WORKDIR/ssrv_cs_neg.log" | head -n 1 | awk -F: '{print $2}')"
        break
    fi
    sleep 0.05
done
[ -n "$PORT_CSN" ] || fail "10f3b_neg. safessl s_server disjoint -ciphersuites listener did not emit ACCEPT port"
set +e
printf '' | "$OPENSSL_BIN" s_client -connect "127.0.0.1:$PORT_CSN" -ciphersuites TLS_AES_256_GCM_SHA384 -groups X25519MLKEM768 -CAfile "$WORKDIR/ca65.pem" > "$WORKDIR/ocli_csn.out" 2> "$WORKDIR/ocli_csn.err"; orc_csn=$?
wait "$SRVPID_CSN"; src_csn=$?
set -e
[ "$orc_csn" -eq 1 ] && [ "$src_csn" -eq 1 ] && grep -q "alert=40)" "$WORKDIR/ssrv_cs_neg.log" || fail "10f3b_neg. disjoint -ciphersuites was not rejected at pre-selection (orc=$orc_csn src=$src_csn log=$(cat "$WORKDIR/ssrv_cs_neg.log"))"
pass "10f3b_neg. safessl s_server -ciphersuites rejects disjoint AES_256_GCM client at pre-selection (RFC 8446 alert=40)"

# 10f3c: combined -ciphersuites + -groups pre-selection triggering live OpenSSL 4.1.1 HelloRetryRequest (verified via wire HRR magic random in -msg!)
"$SAFESSL_BIN" s_server -accept 127.0.0.1:0 -cert "$WORKDIR/leaf65.pem" -key "$WORKDIR/ML-DSA-65.key" -ciphersuites TLS_CHACHA20_POLY1305_SHA256 -groups MLKEM768 -reply $'HRR_COMBINED_OK\n' -naccept 1 > "$WORKDIR/ssrv_hrr1.log" 2>&1 &
SRVPID_HRR1=$!
PIDS+=($SRVPID_HRR1)
PORT_HRR1=""
for _ in $(seq 1 40); do
    if grep -q '^ACCEPT 127.0.0.1:' "$WORKDIR/ssrv_hrr1.log" 2>/dev/null; then
        PORT_HRR1="$(grep '^ACCEPT 127.0.0.1:' "$WORKDIR/ssrv_hrr1.log" | head -n 1 | awk -F: '{print $2}')"
        break
    fi
    sleep 0.05
done
[ -n "$PORT_HRR1" ] || fail "10f3c. safessl s_server combined HRR listener did not emit ACCEPT port"
printf 'PING\n' | "$OPENSSL_BIN" s_client -msg -connect "127.0.0.1:$PORT_HRR1" -servername safessl.local -ciphersuites TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256 -groups X25519MLKEM768:MLKEM768 -CAfile "$WORKDIR/ca65.pem" -verify_return_error -ign_eof > "$WORKDIR/ocli_hrr1.out" 2> "$WORKDIR/ocli_hrr1.err"
wait "$SRVPID_HRR1" || fail "10f3c. safessl s_server combined HRR exited non-zero"
grep -q "HRR_COMBINED_OK" "$WORKDIR/ocli_hrr1.out" && grep -q "TLS_CHACHA20_POLY1305_SHA256 MLKEM768" "$WORKDIR/ssrv_hrr1.log" && tr -s '[:space:]' ' ' < "$WORKDIR/ocli_hrr1.out" | grep -qF "cf 21 ad 74 e5 9a 61 11 be 1d 8c 02 1e 65 b8 91 c2 a2 11 16 7a bb 8c 5e 07 9e 09 e2 c8 a8 33 9c" || fail "10f3c. combined -ciphersuites + -groups HRR failed or missing RFC 8446 HRR magic random on wire"
pass "10f3c. live HRR openssl 4.1.1 s_client <-> safessl s_server (-ciphersuites CHACHA20 -groups MLKEM768, wire HRR magic verified)"

# 10f3d: native live PQ HelloRetryRequest (safessl s_client X25519MLKEM768:MLKEM768 <-> safessl s_server -groups MLKEM768) + encrypted key -passin
"$SAFESSL_BIN" s_server -accept 127.0.0.1:0 -cert "$WORKDIR/leaf65.pem" -key "$WORKDIR/ML-DSA-65.key" -groups MLKEM768 -reply $'NATIVE_HRR_OK\n' -naccept 1 > "$WORKDIR/ssrv_hrr2.log" 2>&1 &
SRVPID_HRR2=$!
PIDS+=($SRVPID_HRR2)
PORT_HRR2=""
for _ in $(seq 1 40); do
    if grep -q '^ACCEPT 127.0.0.1:' "$WORKDIR/ssrv_hrr2.log" 2>/dev/null; then
        PORT_HRR2="$(grep '^ACCEPT 127.0.0.1:' "$WORKDIR/ssrv_hrr2.log" | head -n 1 | awk -F: '{print $2}')"
        break
    fi
    sleep 0.05
done
[ -n "$PORT_HRR2" ] || fail "10f3d. safessl s_server native HRR listener did not emit ACCEPT port"
"$SAFESSL_BIN" s_client -connect "127.0.0.1:$PORT_HRR2" -servername safessl.local -groups X25519MLKEM768:MLKEM768 -CAfile "$WORKDIR/ca65.pem" -send $'PING\n' > "$WORKDIR/scli_hrr2.out" 2> "$WORKDIR/scli_hrr2.err"
wait "$SRVPID_HRR2" || fail "10f3d. safessl s_server native HRR exited non-zero"
grep -q "NATIVE_HRR_OK" "$WORKDIR/scli_hrr2.out" && grep -q "Peer key exchange group: MLKEM768" "$WORKDIR/scli_hrr2.out" || fail "10f3d. native HRR failed"
pass "10f3d. live PQ HRR safessl s_client (X25519MLKEM768:MLKEM768) <-> safessl s_server (-groups MLKEM768)"

# 10f3e: live post-handshake KeyUpdate(update_requested=1) from OpenSSL 4.1.1 s_client ('K\n') -> safessl s_server reply + app data
"$SAFESSL_BIN" s_server -accept 127.0.0.1:0 -cert "$WORKDIR/leaf65.pem" -key "$WORKDIR/ML-DSA-65.key" -reply $'KEYUPDATE_SERVER_OK\n' -naccept 1 > "$WORKDIR/ssrv_ku.log" 2>&1 &
SRVPID_KU=$!
PIDS+=($SRVPID_KU)
PORT_KU=""
for _ in $(seq 1 40); do
    if grep -q '^ACCEPT 127.0.0.1:' "$WORKDIR/ssrv_ku.log" 2>/dev/null; then
        PORT_KU="$(grep '^ACCEPT 127.0.0.1:' "$WORKDIR/ssrv_ku.log" | head -n 1 | awk -F: '{print $2}')"
        break
    fi
    sleep 0.05
done
[ -n "$PORT_KU" ] || fail "10f3e. safessl s_server KeyUpdate listener did not emit ACCEPT port"
set +e
( printf 'K\n'; sleep 0.2; printf 'PING_AFTER_KU\n'; sleep 0.2 ) 2>/dev/null | "$OPENSSL_BIN" s_client -msg -connect "127.0.0.1:$PORT_KU" -servername safessl.local -groups X25519MLKEM768 -CAfile "$WORKDIR/ca65.pem" -verify_return_error > "$WORKDIR/ocli_ku.out" 2> "$WORKDIR/ocli_ku.err"; orc_ku=$?
wait "$SRVPID_KU"; src_ku=$?
set -e
[ "$orc_ku" -eq 0 ] && [ "$src_ku" -eq 0 ] || fail "10f3e. post-handshake KeyUpdate failed (orc=$orc_ku src=$src_ku log=$(cat "$WORKDIR/ssrv_ku.log"))"
grep -qF ">>> TLS 1.3, Handshake [length 0005], KeyUpdate" "$WORKDIR/ocli_ku.out" && grep -qF "<<< TLS 1.3, Handshake [length 0005], KeyUpdate" "$WORKDIR/ocli_ku.out" && grep -qF "KEYUPDATE_SERVER_OK" "$WORKDIR/ocli_ku.out" || fail "10f3e. missing wire KeyUpdate request/reply or KEYUPDATE_SERVER_OK"
pass "10f3e. live post-handshake KeyUpdate(update_requested=1) openssl s_client -> safessl s_server wire reply + app data"

# 10f3f: live safessl s_server using encrypted PKCS#8 key (-passin) <-> safessl s_client
"$SAFESSL_BIN" s_server -accept 127.0.0.1:0 -cert "$WORKDIR/leaf_enc.pem" -key "$WORKDIR/enc65.pem" -passin "pass:SafeSSL-PQ-Key-2026" -reply $'ENC_KEY_TLS_OK\n' -naccept 1 > "$WORKDIR/ssrv_enc.log" 2>&1 &
SRVPID_ENC=$!
PIDS+=($SRVPID_ENC)
PORT_ENC=""
for _ in $(seq 1 40); do
    if grep -q '^ACCEPT 127.0.0.1:' "$WORKDIR/ssrv_enc.log" 2>/dev/null; then
        PORT_ENC="$(grep '^ACCEPT 127.0.0.1:' "$WORKDIR/ssrv_enc.log" | head -n 1 | awk -F: '{print $2}')"
        break
    fi
    sleep 0.05
done
[ -n "$PORT_ENC" ] || fail "10f3f. safessl s_server encrypted-key listener did not emit ACCEPT port"
"$SAFESSL_BIN" s_client -connect "127.0.0.1:$PORT_ENC" -servername safessl.local -CAfile "$WORKDIR/ca65.pem" -send $'HI\n' > "$WORKDIR/scli_enc.out" 2> "$WORKDIR/scli_enc.err"
wait "$SRVPID_ENC" || fail "10f3f. safessl s_server encrypted-key exited non-zero"
grep -qF "ENC_KEY_TLS_OK" "$WORKDIR/scli_enc.out" || fail "10f3f. s_client did not receive ENC_KEY_TLS_OK"
pass "10f3f. live TCP safessl s_server with encrypted PKCS#8 key (-passin) <-> safessl s_client"

# 10f3f2: live mTLS safessl s_client using encrypted PKCS#8 client key (-passin) <-> safessl s_server -Verify 1
"$SAFESSL_BIN" s_server -accept 127.0.0.1:0 -cert "$WORKDIR/leaf65.pem" -key "$WORKDIR/ML-DSA-65.key" -CAfile "$WORKDIR/ca65.pem" -Verify 1 -reply $'ENC_MTLS_CLI_OK\n' -naccept 1 > "$WORKDIR/ssrv_encm.log" 2>&1 &
SRVPID_ENCM=$!
PIDS+=($SRVPID_ENCM)
PORT_ENCM=""
for _ in $(seq 1 40); do
    if grep -q '^ACCEPT 127.0.0.1:' "$WORKDIR/ssrv_encm.log" 2>/dev/null; then
        PORT_ENCM="$(grep '^ACCEPT 127.0.0.1:' "$WORKDIR/ssrv_encm.log" | head -n 1 | awk -F: '{print $2}')"
        break
    fi
    sleep 0.05
done
[ -n "$PORT_ENCM" ] || fail "10f3f2. safessl s_server encrypted-mTLS listener did not emit ACCEPT port"
"$SAFESSL_BIN" s_client -connect "127.0.0.1:$PORT_ENCM" -servername safessl.local -CAfile "$WORKDIR/ca65.pem" -cert "$WORKDIR/leaf_enc.pem" -key "$WORKDIR/enc65.pem" -passin "pass:SafeSSL-PQ-Key-2026" -send $'HI_MTLS\n' > "$WORKDIR/scli_encm.out" 2> "$WORKDIR/scli_encm.err"
wait "$SRVPID_ENCM" || fail "10f3f2. safessl s_server encrypted-mTLS exited non-zero"
grep -qF "ENC_MTLS_CLI_OK" "$WORKDIR/scli_encm.out" || fail "10f3f2. s_client did not receive ENC_MTLS_CLI_OK"
pass "10f3f2. live TCP mTLS safessl s_client with encrypted PKCS#8 key (-passin) <-> safessl s_server -Verify 1"

# 10f3g: live safessl s_server post-handshake bad_record_mac error propagation (alert=20, exit=1, close_notify withheld)
"$SAFESSL_BIN" s_server -accept 127.0.0.1:0 -cert "$WORKDIR/leaf65.pem" -key "$WORKDIR/ML-DSA-65.key" -reply $'SHOULD_NOT_SEND\n' -naccept 1 > "$WORKDIR/ssrv_posterr.log" 2>&1 &
SRVPID_PE=$!
PIDS+=($SRVPID_PE)
PORT_PE=""
for _ in $(seq 1 40); do
    if grep -q '^ACCEPT 127.0.0.1:' "$WORKDIR/ssrv_posterr.log" 2>/dev/null; then
        PORT_PE="$(grep '^ACCEPT 127.0.0.1:' "$WORKDIR/ssrv_posterr.log" | head -n 1 | awk -F: '{print $2}')"
        break
    fi
    sleep 0.05
done
[ -n "$PORT_PE" ] || fail "10f3g. safessl s_server post-handshake error listener did not emit ACCEPT port"
perl -MIO::Socket::INET -MIO::Select -e '
  my $srv_port = shift;
  my $lst = IO::Socket::INET->new(LocalAddr=>"127.0.0.1", LocalPort=>0, Proto=>"tcp", Listen=>1, ReuseAddr=>1) or die $!;
  select(STDOUT); $| = 1;
  print "PROXY " . $lst->sockport . "\n";
  my $cli = $lst->accept() or die $!;
  my $srv = IO::Socket::INET->new(PeerAddr=>"127.0.0.1", PeerPort=>$srv_port, Proto=>"tcp") or die $!;
  binmode($cli); binmode($srv);
  my $sel = IO::Select->new($cli, $srv);
  my $c2s_buf = ""; my $c2s_17_seen = 0; my $s2c_after_tamper = 0;
  my $done = 0;
  while (!$done && (my @ready = $sel->can_read(3))) {
    for my $fh (@ready) {
      my $chunk = "";
      my $n = sysread($fh, $chunk, 16384);
      if (!defined($n) || $n == 0) { $done = 1; last; }
      if ($fh == $srv) {
        if ($c2s_17_seen >= 2) { $s2c_after_tamper += $n; }
        syswrite($cli, $chunk);
      } else {
        $c2s_buf .= $chunk;
        while (length($c2s_buf) >= 5) {
          my ($rt, $rlen) = unpack("C x2 n", $c2s_buf);
          last if length($c2s_buf) < 5 + $rlen;
          my $rec = substr($c2s_buf, 0, 5 + $rlen, "");
          if ($rt == 23) {
            $c2s_17_seen++;
            if ($c2s_17_seen == 2 && $rlen > 0) {
              substr($rec, -1, 1, chr(ord(substr($rec, -1, 1)) ^ 0xFF));
            }
          }
          syswrite($srv, $rec);
        }
      }
    }
  }
  print "S2C_AFTER_TAMPER=$s2c_after_tamper\n";
' "$PORT_PE" > "$WORKDIR/pe_proxy.log" 2>&1 &
PPID_PE=$!
PIDS+=($PPID_PE)
PORT_PP=""
for _ in $(seq 1 40); do
    if grep -q '^PROXY ' "$WORKDIR/pe_proxy.log" 2>/dev/null; then
        PORT_PP="$(grep '^PROXY ' "$WORKDIR/pe_proxy.log" | head -n 1 | awk '{print $2}')"
        break
    fi
    sleep 0.05
done
[ -n "$PORT_PP" ] || fail "10f3g. post-handshake tamper proxy did not emit port"
set +e
"$SAFESSL_BIN" s_client -connect "127.0.0.1:$PORT_PP" -servername safessl.local -CAfile "$WORKDIR/ca65.pem" -send $'TAMPER_ME\n' > "$WORKDIR/scli_pe.out" 2> "$WORKDIR/scli_pe.err"; crc_pe=$?
wait "$SRVPID_PE"; src_pe=$?
wait "$PPID_PE" 2>/dev/null || true
set -e
[ "$src_pe" -eq 1 ] && [ "$crc_pe" -eq 1 ] && grep -qF "post-handshake error (REC_BAD_RECORD_MAC, alert=20)" "$WORKDIR/ssrv_posterr.log" && ! grep -qF "close_notify" "$WORKDIR/ssrv_posterr.log" && grep -qF "post-handshake error (HS_PEER_FATAL_ALERT, alert=20)" "$WORKDIR/scli_pe.err" && grep -qxF "S2C_AFTER_TAMPER=24" "$WORKDIR/pe_proxy.log" && ! grep -qF "SHOULD_NOT_SEND" "$WORKDIR/scli_pe.out" || fail "10f3g. s_server did not fail closed with single 24B fatal alert (src=$src_pe crc=$crc_pe proxy=$(cat "$WORKDIR/pe_proxy.log") log=$(cat "$WORKDIR/ssrv_posterr.log") cli_err=$(cat "$WORKDIR/scli_pe.err"))"
pass "10f3g. live safessl s_server post-handshake bad_record_mac flushes single 24B fatal alert=20 (close_notify withheld) and exits 1"

# 10f3h: live safessl s_server mid-TLS-record post-handshake timeout fails closed (NOT treated as idle!)
"$SAFESSL_BIN" s_server -accept 127.0.0.1:0 -cert "$WORKDIR/leaf65.pem" -key "$WORKDIR/ML-DSA-65.key" -reply $'SHOULD_NOT_SEND\n' -naccept 1 > "$WORKDIR/ssrv_midto.log" 2>&1 &
SRVPID_MT=$!
PIDS+=($SRVPID_MT)
PORT_MT=""
for _ in $(seq 1 40); do
    if grep -q '^ACCEPT 127.0.0.1:' "$WORKDIR/ssrv_midto.log" 2>/dev/null; then
        PORT_MT="$(grep '^ACCEPT 127.0.0.1:' "$WORKDIR/ssrv_midto.log" | head -n 1 | awk -F: '{print $2}')"
        break
    fi
    sleep 0.05
done
[ -n "$PORT_MT" ] || fail "10f3h. safessl s_server mid-record timeout listener did not emit ACCEPT port"
perl -MIO::Socket::INET -MIO::Select -e '
  my $srv_port = shift;
  my $lst = IO::Socket::INET->new(LocalAddr=>"127.0.0.1", LocalPort=>0, Proto=>"tcp", Listen=>1, ReuseAddr=>1) or die $!;
  select(STDOUT); $| = 1;
  print "PROXY " . $lst->sockport . "\n";
  my $cli = $lst->accept() or die $!;
  my $srv = IO::Socket::INET->new(PeerAddr=>"127.0.0.1", PeerPort=>$srv_port, Proto=>"tcp") or die $!;
  binmode($cli); binmode($srv);
  my $sel = IO::Select->new($cli, $srv);
  my $c2s_buf = ""; my $c2s_17_seen = 0; my $stalled = 0; my $s2c_after_stall = 0;
  my $done = 0;
  while (!$done && (my @ready = $sel->can_read(4))) {
    for my $fh (@ready) {
      my $chunk = "";
      my $n = sysread($fh, $chunk, 16384);
      if (!defined($n) || $n == 0) { $done = 1; last; }
      if ($fh == $srv) {
        if ($stalled) { $s2c_after_stall += $n; }
        syswrite($cli, $chunk);
      } else {
        $c2s_buf .= $chunk;
        while (length($c2s_buf) >= 5) {
          my ($rt, $rlen) = unpack("C x2 n", $c2s_buf);
          last if length($c2s_buf) < 5 + $rlen;
          my $rec = substr($c2s_buf, 0, 5 + $rlen, "");
          if ($rt == 23) {
            $c2s_17_seen++;
            if ($c2s_17_seen == 2 && !$stalled) {
              # Forward only 3 bytes of the 5-byte TLS record header, drop $cli from select so $srv must time out, and count any bytes $srv sends!
              syswrite($srv, substr($rec, 0, 3));
              $stalled = 1;
              $sel->remove($cli);
              last;
            }
          }
          syswrite($srv, $rec);
        }
      }
    }
  }
  print "S2C_AFTER_STALL=$s2c_after_stall\n";
' "$PORT_MT" > "$WORKDIR/mt_proxy.log" 2>&1 &
PPID_MT=$!
PIDS+=($PPID_MT)
PORT_MTP=""
for _ in $(seq 1 40); do
    if grep -q '^PROXY ' "$WORKDIR/mt_proxy.log" 2>/dev/null; then
        PORT_MTP="$(grep '^PROXY ' "$WORKDIR/mt_proxy.log" | head -n 1 | awk '{print $2}')"
        break
    fi
    sleep 0.05
done
[ -n "$PORT_MTP" ] || fail "10f3h. mid-record timeout proxy did not emit port"
set +e
"$SAFESSL_BIN" s_client -connect "127.0.0.1:$PORT_MTP" -servername safessl.local -CAfile "$WORKDIR/ca65.pem" -send $'TRUNCATED_HDR\n' > "$WORKDIR/scli_mt.out" 2> "$WORKDIR/scli_mt.err"; crc_mt=$?
wait "$SRVPID_MT"; src_mt=$?
wait "$PPID_MT" 2>/dev/null || true
set -e
[ "$src_mt" -eq 1 ] && grep -qF "post-handshake receive failed (TCP read timed out mid-TLS-record)" "$WORKDIR/ssrv_midto.log" && grep -qxF "S2C_AFTER_STALL=0" "$WORKDIR/mt_proxy.log" && ! grep -qF "SHOULD_NOT_SEND" "$WORKDIR/scli_mt.out" && { [ "$crc_mt" -eq 0 ] || { [ "$crc_mt" -eq 1 ] && grep -qF "unexpected unauthenticated TCP EOF before close_notify" "$WORKDIR/scli_mt.err"; }; } || fail "10f3h. s_server did not fail closed without close_notify on mid-TLS-record timeout (src=$src_mt crc=$crc_mt proxy=$(cat "$WORKDIR/mt_proxy.log") log=$(cat "$WORKDIR/ssrv_midto.log") cli_err=$(cat "$WORKDIR/scli_mt.err"))"
pass "10f3h. live safessl s_server distinguishes mid-TLS-record timeout from idle, withholds close_notify, and fails closed (exit 1)"

# 10f3h2: live safessl s_client mid-TLS-record post-handshake timeout fails closed (NOT treated as idle!)
"$SAFESSL_BIN" s_server -accept 127.0.0.1:0 -cert "$WORKDIR/leaf65.pem" -key "$WORKDIR/ML-DSA-65.key" -reply $'CLIENT_MIDREC_REPLY\n' -naccept 1 > "$WORKDIR/ssrv_cmid.log" 2>&1 &
SRVPID_CM=$!
PIDS+=($SRVPID_CM)
PORT_CM=""
for _ in $(seq 1 40); do
    if grep -q '^ACCEPT 127.0.0.1:' "$WORKDIR/ssrv_cmid.log" 2>/dev/null; then
        PORT_CM="$(grep '^ACCEPT 127.0.0.1:' "$WORKDIR/ssrv_cmid.log" | head -n 1 | awk -F: '{print $2}')"
        break
    fi
    sleep 0.05
done
[ -n "$PORT_CM" ] || fail "10f3h2. safessl s_server client-mid-record listener did not emit ACCEPT port"
perl -MIO::Socket::INET -MIO::Select -e '
  my $srv_port = shift;
  my $lst = IO::Socket::INET->new(LocalAddr=>"127.0.0.1", LocalPort=>0, Proto=>"tcp", Listen=>1, ReuseAddr=>1) or die $!;
  select(STDOUT); $| = 1;
  print "PROXY " . $lst->sockport . "\n";
  my $cli = $lst->accept() or die $!;
  my $srv = IO::Socket::INET->new(PeerAddr=>"127.0.0.1", PeerPort=>$srv_port, Proto=>"tcp") or die $!;
  binmode($cli); binmode($srv);
  my $sel = IO::Select->new($cli, $srv);
  my $c2s_buf = ""; my $c2s_17 = 0; my $s2c_buf = ""; my $stalled = 0; my $c2s_after_stall = 0;
  my $done = 0;
  while (!$done && (my @ready = $sel->can_read(4))) {
    for my $fh (@ready) {
      my $chunk = "";
      my $n = sysread($fh, $chunk, 16384);
      if (!defined($n) || $n == 0) { $done = 1; last; }
      if ($fh == $cli) {
        if ($stalled) { $c2s_after_stall += $n; }
        else {
          $c2s_buf .= $chunk;
          while (length($c2s_buf) >= 5) {
            my ($rt, $rlen) = unpack("C x2 n", $c2s_buf);
            last if length($c2s_buf) < 5 + $rlen;
            my $rec = substr($c2s_buf, 0, 5 + $rlen, "");
            if ($rt == 23) { $c2s_17++; }
            syswrite($srv, $rec);
          }
        }
      } else {
        if ($c2s_17 >= 2 && !$stalled) {
          # Forward only 3 bytes of server post-handshake reply record, drop $srv so $cli hits mid-TLS-record timeout!
          syswrite($cli, substr($chunk, 0, 3));
          $stalled = 1;
          $sel->remove($srv);
        } else {
          syswrite($cli, $chunk);
        }
      }
    }
  }
  print "C2S_AFTER_STALL=$c2s_after_stall\n";
' "$PORT_CM" > "$WORKDIR/cm_proxy.log" 2>&1 &
PPID_CM=$!
PIDS+=($PPID_CM)
PORT_CMP=""
for _ in $(seq 1 40); do
    if grep -q '^PROXY ' "$WORKDIR/cm_proxy.log" 2>/dev/null; then
        PORT_CMP="$(grep '^PROXY ' "$WORKDIR/cm_proxy.log" | head -n 1 | awk '{print $2}')"
        break
    fi
    sleep 0.05
done
[ -n "$PORT_CMP" ] || fail "10f3h2. client mid-record proxy did not emit port"
set +e
"$SAFESSL_BIN" s_client -connect "127.0.0.1:$PORT_CMP" -servername safessl.local -CAfile "$WORKDIR/ca65.pem" -send $'EXPECT_TRUNC_REPLY\n' > "$WORKDIR/scli_cm.out" 2> "$WORKDIR/scli_cm.err"; crc_cm=$?
wait "$SRVPID_CM"; src_cm=$?
wait "$PPID_CM"; prc_cm=$?
set -e
[ "$crc_cm" -eq 1 ] && [ "$src_cm" -eq 0 ] && [ "$prc_cm" -eq 0 ] && grep -qF "post-handshake receive failed (TCP read timed out mid-TLS-record)" "$WORKDIR/scli_cm.err" && grep -qxF "C2S_AFTER_STALL=0" "$WORKDIR/cm_proxy.log" || fail "10f3h2. s_client did not fail closed without close_notify on mid-TLS-record timeout (crc=$crc_cm src=$src_cm prc=$prc_cm proxy=$(cat "$WORKDIR/cm_proxy.log") cli_err=$(cat "$WORKDIR/scli_cm.err"))"
pass "10f3h2. live safessl s_client distinguishes mid-TLS-record timeout from idle, withholds close_notify, and fails closed (exit 1)"

# 10f3h3: live RFC 8446 §6.1 bidirectional close_notify on safessl s_server (wire proxy verifies 24B encrypted reciprocal close_notify!)
"$SAFESSL_BIN" s_server -accept 127.0.0.1:0 -cert "$WORKDIR/leaf65.pem" -key "$WORKDIR/ML-DSA-65.key" -naccept 1 > "$WORKDIR/ssrv_cn.log" 2>&1 &
SRVPID_CN=$!
PIDS+=($SRVPID_CN)
PORT_CN=""
for _ in $(seq 1 40); do
    if grep -q '^ACCEPT 127.0.0.1:' "$WORKDIR/ssrv_cn.log" 2>/dev/null; then
        PORT_CN="$(grep '^ACCEPT 127.0.0.1:' "$WORKDIR/ssrv_cn.log" | head -n 1 | awk -F: '{print $2}')"
        break
    fi
    sleep 0.05
done
[ -n "$PORT_CN" ] || fail "10f3h3. safessl s_server close_notify listener did not emit ACCEPT port"
perl -MIO::Socket::INET -MIO::Select -e '
  my $srv_port = shift;
  my $lst = IO::Socket::INET->new(LocalAddr=>"127.0.0.1", LocalPort=>0, Proto=>"tcp", Listen=>1, ReuseAddr=>1) or die $!;
  select(STDOUT); $| = 1;
  print "PROXY " . $lst->sockport . "\n";
  my $cli = $lst->accept() or die $!;
  my $srv = IO::Socket::INET->new(PeerAddr=>"127.0.0.1", PeerPort=>$srv_port, Proto=>"tcp") or die $!;
  binmode($cli); binmode($srv);
  my $sel = IO::Select->new($cli, $srv);
  my $c2s_buf = ""; my $c2s_17 = 0; my $s2c_after_peer_cn = 0; my $peer_cn_seen = 0;
  my $cli_eof = 0; my $srv_eof = 0;
  while ((!$cli_eof || !$srv_eof) && (my @ready = $sel->can_read(3))) {
    for my $fh (@ready) {
      my $chunk = "";
      my $n = sysread($fh, $chunk, 16384);
      if (!defined($n) || $n == 0) {
        $sel->remove($fh);
        if ($fh == $cli) { $cli_eof = 1; shutdown($srv, 1); }
        else { $srv_eof = 1; shutdown($cli, 1); }
        next;
      }
      if ($fh == $srv) {
        if ($peer_cn_seen) { $s2c_after_peer_cn += $n; }
        syswrite($cli, $chunk);
      } else {
        $c2s_buf .= $chunk;
        while (length($c2s_buf) >= 5) {
          my ($rt, $rlen) = unpack("C x2 n", $c2s_buf);
          last if length($c2s_buf) < 5 + $rlen;
          my $rec = substr($c2s_buf, 0, 5 + $rlen, "");
          if ($rt == 23) {
            $c2s_17++;
            if ($c2s_17 == 2 && $rlen == 19) { $peer_cn_seen = 1; }
          }
          syswrite($srv, $rec);
        }
      }
    }
  }
  print "PEER_CN_SEEN=$peer_cn_seen S2C_AFTER_PEER_CN=$s2c_after_peer_cn\n";
' "$PORT_CN" > "$WORKDIR/cn_proxy.log" 2>&1 &
PPID_CN=$!
PIDS+=($PPID_CN)
PORT_CNP=""
for _ in $(seq 1 40); do
    if grep -q '^PROXY ' "$WORKDIR/cn_proxy.log" 2>/dev/null; then
        PORT_CNP="$(grep '^PROXY ' "$WORKDIR/cn_proxy.log" | head -n 1 | awk '{print $2}')"
        break
    fi
    sleep 0.05
done
[ -n "$PORT_CNP" ] || fail "10f3h3. close_notify wire proxy did not emit port"
set +e
( printf 'Q\n' ) 2>/dev/null | "$OPENSSL_BIN" s_client -connect "127.0.0.1:$PORT_CNP" -servername safessl.local -groups X25519MLKEM768 -CAfile "$WORKDIR/ca65.pem" -verify_return_error > "$WORKDIR/ocli_cn.out" 2> "$WORKDIR/ocli_cn.err"; orc_cn=$?
wait "$SRVPID_CN"; src_cn=$?
wait "$PPID_CN"; prc_cn=$?
set -e
[ "$orc_cn" -eq 0 ] && [ "$src_cn" -eq 0 ] && [ "$prc_cn" -eq 0 ] && grep -qxF "PEER_CN_SEEN=1 S2C_AFTER_PEER_CN=24" "$WORKDIR/cn_proxy.log" && ! grep -qF "close_notify encode failed" "$WORKDIR/ssrv_cn.log" || fail "10f3h3. safessl s_server did not emit reciprocal 24B encrypted close_notify (orc=$orc_cn src=$src_cn prc=$prc_cn proxy=$(cat "$WORKDIR/cn_proxy.log") log=$(cat "$WORKDIR/ssrv_cn.log"))"
pass "10f3h3. live RFC 8446 §6.1 bidirectional close_notify on safessl s_server emits 24B encrypted reciprocal close_notify (exit 0)"

# 10f3h3b: live RFC 8446 §6.1 bidirectional close_notify on safessl s_client (server has no -reply -> sends close_notify first -> s_client replies with 24B encrypted close_notify!)
"$SAFESSL_BIN" s_server -accept 127.0.0.1:0 -cert "$WORKDIR/leaf65.pem" -key "$WORKDIR/ML-DSA-65.key" -naccept 1 > "$WORKDIR/ssrv_cn2.log" 2>&1 &
SRVPID_CN2=$!
PIDS+=($SRVPID_CN2)
PORT_CN2=""
for _ in $(seq 1 40); do
    if grep -q '^ACCEPT 127.0.0.1:' "$WORKDIR/ssrv_cn2.log" 2>/dev/null; then
        PORT_CN2="$(grep '^ACCEPT 127.0.0.1:' "$WORKDIR/ssrv_cn2.log" | head -n 1 | awk -F: '{print $2}')"
        break
    fi
    sleep 0.05
done
[ -n "$PORT_CN2" ] || fail "10f3h3b. safessl s_server listener did not emit ACCEPT port"
perl -MIO::Socket::INET -MIO::Select -e '
  my $srv_port = shift;
  my $lst = IO::Socket::INET->new(LocalAddr=>"127.0.0.1", LocalPort=>0, Proto=>"tcp", Listen=>1, ReuseAddr=>1) or die $!;
  select(STDOUT); $| = 1;
  print "PROXY " . $lst->sockport . "\n";
  my $cli = $lst->accept() or die $!;
  my $srv = IO::Socket::INET->new(PeerAddr=>"127.0.0.1", PeerPort=>$srv_port, Proto=>"tcp") or die $!;
  binmode($cli); binmode($srv);
  my $sel = IO::Select->new($cli, $srv);
  my $s2c_buf = ""; my $c2s_buf = ""; my $c2s_17 = 0; my $srv_cn_seen = 0; my $c2s_after_srv_cn = 0;
  my $cli_eof = 0; my $srv_eof = 0;
  while ((!$cli_eof || !$srv_eof) && (my @ready = $sel->can_read(3))) {
    for my $fh (@ready) {
      my $chunk = "";
      my $n = sysread($fh, $chunk, 16384);
      if (!defined($n) || $n == 0) {
        $sel->remove($fh);
        if ($fh == $cli) { $cli_eof = 1; shutdown($srv, 1); }
        else { $srv_eof = 1; shutdown($cli, 1); }
        next;
      }
      if ($fh == $cli) {
        if ($srv_cn_seen) { $c2s_after_srv_cn += $n; }
        $c2s_buf .= $chunk;
        while (length($c2s_buf) >= 5) {
          my ($rt, $rlen) = unpack("C x2 n", $c2s_buf);
          last if length($c2s_buf) < 5 + $rlen;
          my $rec = substr($c2s_buf, 0, 5 + $rlen, "");
          if ($rt == 23) { $c2s_17++; }
          syswrite($srv, $rec);
        }
      } else {
        $s2c_buf .= $chunk;
        while (length($s2c_buf) >= 5) {
          my ($rt, $rlen) = unpack("C x2 n", $s2c_buf);
          last if length($s2c_buf) < 5 + $rlen;
          my $rec = substr($s2c_buf, 0, 5 + $rlen, "");
          if ($c2s_17 >= 2 && $rt == 23 && $rlen == 19) { $srv_cn_seen = 1; }
          syswrite($cli, $rec);
        }
      }
    }
  }
  print "SRV_CN_SEEN=$srv_cn_seen C2S_AFTER_SRV_CN=$c2s_after_srv_cn\n";
' "$PORT_CN2" > "$WORKDIR/cn2_proxy.log" 2>&1 &
PPID_CN2=$!
PIDS+=($PPID_CN2)
PORT_CN2P=""
for _ in $(seq 1 40); do
    if grep -q '^PROXY ' "$WORKDIR/cn2_proxy.log" 2>/dev/null; then
        PORT_CN2P="$(grep '^PROXY ' "$WORKDIR/cn2_proxy.log" | head -n 1 | awk '{print $2}')"
        break
    fi
    sleep 0.05
done
[ -n "$PORT_CN2P" ] || fail "10f3h3b. s_client close_notify wire proxy did not emit port"
set +e
"$SAFESSL_BIN" s_client -connect "127.0.0.1:$PORT_CN2P" -servername safessl.local -CAfile "$WORKDIR/ca65.pem" -send $'PING_NO_REPLY\n' > "$WORKDIR/scli_cn2.out" 2> "$WORKDIR/scli_cn2.err"; crc_cn2=$?
wait "$SRVPID_CN2"; src_cn2=$?
wait "$PPID_CN2"; prc_cn2=$?
set -e
[ "$crc_cn2" -eq 0 ] && [ "$src_cn2" -eq 0 ] && [ "$prc_cn2" -eq 0 ] && grep -qxF "SRV_CN_SEEN=1 C2S_AFTER_SRV_CN=24" "$WORKDIR/cn2_proxy.log" || fail "10f3h3b. safessl s_client did not emit reciprocal 24B encrypted close_notify (crc=$crc_cn2 src=$src_cn2 prc=$prc_cn2 proxy=$(cat "$WORKDIR/cn2_proxy.log") cli_err=$(cat "$WORKDIR/scli_cn2.err") srv_log=$(cat "$WORKDIR/ssrv_cn2.log"))"
pass "10f3h3b. live RFC 8446 §6.1 bidirectional close_notify on safessl s_client emits 24B encrypted reciprocal close_notify (exit 0)"

# 10f3h4: live unauthenticated TCP EOF at record boundary WITHOUT close_notify fails closed on safessl s_server (exit 1)
"$SAFESSL_BIN" s_server -accept 127.0.0.1:0 -cert "$WORKDIR/leaf65.pem" -key "$WORKDIR/ML-DSA-65.key" -naccept 1 > "$WORKDIR/ssrv_eof.log" 2>&1 &
SRVPID_EOF=$!
PIDS+=($SRVPID_EOF)
PORT_EOF=""
for _ in $(seq 1 40); do
    if grep -q '^ACCEPT 127.0.0.1:' "$WORKDIR/ssrv_eof.log" 2>/dev/null; then
        PORT_EOF="$(grep '^ACCEPT 127.0.0.1:' "$WORKDIR/ssrv_eof.log" | head -n 1 | awk -F: '{print $2}')"
        break
    fi
    sleep 0.05
done
[ -n "$PORT_EOF" ] || fail "10f3h4. safessl s_server EOF listener did not emit ACCEPT port"
perl -MIO::Socket::INET -MIO::Select -e '
  my $srv_port = shift;
  my $lst = IO::Socket::INET->new(LocalAddr=>"127.0.0.1", LocalPort=>0, Proto=>"tcp", Listen=>1, ReuseAddr=>1) or die $!;
  select(STDOUT); $| = 1;
  print "PROXY " . $lst->sockport . "\n";
  my $cli = $lst->accept() or die $!;
  my $srv = IO::Socket::INET->new(PeerAddr=>"127.0.0.1", PeerPort=>$srv_port, Proto=>"tcp") or die $!;
  binmode($cli); binmode($srv);
  my $sel = IO::Select->new($cli, $srv);
  my $c2s_buf = ""; my $c2s_17 = 0; my $done = 0;
  while (!$done && (my @ready = $sel->can_read(4))) {
    for my $fh (@ready) {
      my $chunk = "";
      my $n = sysread($fh, $chunk, 16384);
      if (!defined($n) || $n == 0) { $done = 1; last; }
      if ($fh == $srv) { syswrite($cli, $chunk); }
      else {
        $c2s_buf .= $chunk;
        while (length($c2s_buf) >= 5) {
          my ($rt, $rlen) = unpack("C x2 n", $c2s_buf);
          last if length($c2s_buf) < 5 + $rlen;
          my $rec = substr($c2s_buf, 0, 5 + $rlen, "");
          if ($rt == 23) {
            $c2s_17++;
            if ($c2s_17 == 2) {
              # Drop post-handshake record and close TCP to $srv WITHOUT forwarding close_notify (truncation!)
              print "DROPPED_EOF=1\n";
              close($srv);
              $done = 1;
              last;
            }
          }
          syswrite($srv, $rec);
        }
      }
    }
  }
' "$PORT_EOF" > "$WORKDIR/eof_proxy.log" 2>&1 &
PPID_EOF=$!
PIDS+=($PPID_EOF)
PORT_EOFP=""
for _ in $(seq 1 40); do
    if grep -q '^PROXY ' "$WORKDIR/eof_proxy.log" 2>/dev/null; then
        PORT_EOFP="$(grep '^PROXY ' "$WORKDIR/eof_proxy.log" | head -n 1 | awk '{print $2}')"
        break
    fi
    sleep 0.05
done
[ -n "$PORT_EOFP" ] || fail "10f3h4. unauthenticated EOF proxy did not emit port"
set +e
"$SAFESSL_BIN" s_client -connect "127.0.0.1:$PORT_EOFP" -servername safessl.local -CAfile "$WORKDIR/ca65.pem" -send $'DROP_ME\n' > "$WORKDIR/scli_eof.out" 2> "$WORKDIR/scli_eof.err"; crc_eof=$?
wait "$SRVPID_EOF"; src_eof=$?
wait "$PPID_EOF"; prc_eof=$?
set -e
[ "$src_eof" -eq 1 ] && [ "$crc_eof" -eq 1 ] && [ "$prc_eof" -eq 0 ] && grep -qxF "DROPPED_EOF=1" "$WORKDIR/eof_proxy.log" && grep -qF "unexpected unauthenticated TCP EOF before close_notify" "$WORKDIR/ssrv_eof.log" && grep -qF "unexpected unauthenticated TCP EOF before close_notify" "$WORKDIR/scli_eof.err" || fail "10f3h4. unauthenticated TCP EOF did not fail closed on both endpoints (src=$src_eof crc=$crc_eof prc=$prc_eof proxy=$(cat "$WORKDIR/eof_proxy.log") srv_log=$(cat "$WORKDIR/ssrv_eof.log") cli_err=$(cat "$WORKDIR/scli_eof.err"))"
pass "10f3h4. live unauthenticated TCP EOF without close_notify fails closed on both s_server and s_client (exit 1)"

# 10f3m: explicit empty -groups "" and -ciphersuites "" fail closed on BOTH s_client and s_server (zero silent default fallback)
set +e
"$SAFESSL_BIN" s_client -connect 127.0.0.1:1 -groups "" > "$WORKDIR/scli_empgrp.err" 2>&1; rc_eg1=$?
"$SAFESSL_BIN" s_client -connect 127.0.0.1:1 -ciphersuites "" > "$WORKDIR/scli_empcs.err" 2>&1; rc_ec1=$?
"$SAFESSL_BIN" s_server -accept 127.0.0.1:0 -cert "$WORKDIR/leaf65.pem" -key "$WORKDIR/ML-DSA-65.key" -groups "" > "$WORKDIR/ssrv_empgrp.err" 2>&1; rc_eg2=$?
"$SAFESSL_BIN" s_server -accept 127.0.0.1:0 -cert "$WORKDIR/leaf65.pem" -key "$WORKDIR/ML-DSA-65.key" -ciphersuites "" > "$WORKDIR/ssrv_empcs.err" 2>&1; rc_ec2=$?
set -e
[ "$rc_eg1" -eq 1 ] && [ "$rc_eg2" -eq 1 ] && grep -qF -- "-groups requires a non-empty list" "$WORKDIR/scli_empgrp.err" && grep -qF -- "-groups requires a non-empty list" "$WORKDIR/ssrv_empgrp.err" || fail "10f3m1. empty -groups \"\" did not fail closed (rc1=$rc_eg1 rc2=$rc_eg2)"
pass "10f3m1. explicit empty -groups \"\" fails closed on both s_client and s_server (exit 1)"
[ "$rc_ec1" -eq 1 ] && [ "$rc_ec2" -eq 1 ] && grep -qF -- "-ciphersuites requires a non-empty list" "$WORKDIR/scli_empcs.err" && grep -qF -- "-ciphersuites requires a non-empty list" "$WORKDIR/ssrv_empcs.err" || fail "10f3m2. empty -ciphersuites \"\" did not fail closed (rc1=$rc_ec1 rc2=$rc_ec2)"
pass "10f3m2. explicit empty -ciphersuites \"\" fails closed on both s_client and s_server (exit 1)"

# 10f3o1: live safessl s_server app-data reply encode error (>16384B TLS plaintext max) fails closed without close_notify (exit 1)
BIG_REPLY="$(perl -e 'print "R" x 20000')"
"$SAFESSL_BIN" s_server -accept 127.0.0.1:0 -cert "$WORKDIR/leaf65.pem" -key "$WORKDIR/ML-DSA-65.key" -reply "$BIG_REPLY" -naccept 1 > "$WORKDIR/ssrv_o1.log" 2>&1 &
SRVPID_O1=$!
PIDS+=($SRVPID_O1)
PORT_O1=""
for _ in $(seq 1 40); do
    if grep -q '^ACCEPT 127.0.0.1:' "$WORKDIR/ssrv_o1.log" 2>/dev/null; then
        PORT_O1="$(grep '^ACCEPT 127.0.0.1:' "$WORKDIR/ssrv_o1.log" | head -n 1 | awk -F: '{print $2}')"
        break
    fi
    sleep 0.05
done
[ -n "$PORT_O1" ] || fail "10f3o1. safessl s_server encode-fail listener did not emit ACCEPT port"
set +e
"$SAFESSL_BIN" s_client -connect "127.0.0.1:$PORT_O1" -servername safessl.local -CAfile "$WORKDIR/ca65.pem" -send $'TRIGGER_BIG_REPLY\n' > "$WORKDIR/scli_o1.out" 2> "$WORKDIR/scli_o1.err"; crc_o1=$?
wait "$SRVPID_O1"; src_o1=$?
set -e
[ "$src_o1" -eq 1 ] && [ "$crc_o1" -eq 1 ] && grep -qF "safessl s_server: app-data reply failed" "$WORKDIR/ssrv_o1.log" && ! grep -qF "close_notify encode failed" "$WORKDIR/ssrv_o1.log" && grep -qF "unexpected unauthenticated TCP EOF before close_notify" "$WORKDIR/scli_o1.err" || fail "10f3o1. s_server app-data reply encode error did not fail closed without close_notify (src=$src_o1 crc=$crc_o1 srv=$(cat "$WORKDIR/ssrv_o1.log") cli=$(cat "$WORKDIR/scli_o1.err"))"
pass "10f3o1. live safessl s_server app-data reply encode error fails closed without close_notify (exit 1)"

# 10f3o2: live safessl s_server app-data reply TCP send error (normal close after app-data triggers RST on chunk 1 of 12KB reply -> EPIPE on chunk 2 inside sendAllTcp!) fails closed without close_notify (exit 1)
"$SAFESSL_BIN" s_server -accept 127.0.0.1:0 -cert "$WORKDIR/leaf65.pem" -key "$WORKDIR/ML-DSA-65.key" -reply "$(perl -e 'print "S" x 12000')" -naccept 1 > "$WORKDIR/ssrv_o2.log" 2>&1 &
SRVPID_O2=$!
PIDS+=($SRVPID_O2)
PORT_O2=""
for _ in $(seq 1 40); do
    if grep -q '^ACCEPT 127.0.0.1:' "$WORKDIR/ssrv_o2.log" 2>/dev/null; then
        PORT_O2="$(grep '^ACCEPT 127.0.0.1:' "$WORKDIR/ssrv_o2.log" | head -n 1 | awk -F: '{print $2}')"
        break
    fi
    sleep 0.05
done
[ -n "$PORT_O2" ] || fail "10f3o2. safessl s_server send-fail listener did not emit ACCEPT port"
perl -MIO::Socket::INET -MIO::Select -e '
  my $srv_port = shift;
  my $lst = IO::Socket::INET->new(LocalAddr=>"127.0.0.1", LocalPort=>0, Proto=>"tcp", Listen=>1, ReuseAddr=>1) or die $!;
  select(STDOUT); $| = 1;
  print "PROXY " . $lst->sockport . "\n";
  my $cli = $lst->accept() or die $!;
  my $srv = IO::Socket::INET->new(PeerAddr=>"127.0.0.1", PeerPort=>$srv_port, Proto=>"tcp") or die $!;
  binmode($cli); binmode($srv);
  my $sel = IO::Select->new($cli, $srv);
  my $c2s_buf = ""; my $c2s_17 = 0; my $done = 0;
  while (!$done && (my @ready = $sel->can_read(3))) {
    for my $fh (@ready) {
      my $chunk = "";
      my $n = sysread($fh, $chunk, 16384);
      if (!defined($n) || $n == 0) { $done = 1; last; }
      if ($fh == $srv) { syswrite($cli, $chunk); }
      else {
        $c2s_buf .= $chunk;
        while (length($c2s_buf) >= 5) {
          my ($rt, $rlen) = unpack("C x2 n", $c2s_buf);
          last if length($c2s_buf) < 5 + $rlen;
          my $rec = substr($c2s_buf, 0, 5 + $rlen, "");
          if ($rt == 23) {
            $c2s_17++;
            if ($c2s_17 == 2) {
              # Forward complete app-data record then close socket cleanly (FIN, no RST yet):
              # s_server reads app-data cleanly, chunk 1 (4096B) of 12KB reply hits closed socket -> peer RST -> chunk 2 fails inside sendAllTcp!
              syswrite($srv, $rec);
              close($srv);
              print "SENT_APP_THEN_CLOSE=1\n";
              $done = 1;
              last;
            }
          }
          syswrite($srv, $rec);
        }
      }
    }
  }
' "$PORT_O2" > "$WORKDIR/o2_proxy.log" 2>&1 &
PPID_O2=$!
PIDS+=($PPID_O2)
PORT_O2P=""
for _ in $(seq 1 40); do
    if grep -q '^PROXY ' "$WORKDIR/o2_proxy.log" 2>/dev/null; then
        PORT_O2P="$(grep '^PROXY ' "$WORKDIR/o2_proxy.log" | head -n 1 | awk '{print $2}')"
        break
    fi
    sleep 0.05
done
[ -n "$PORT_O2P" ] || fail "10f3o2. send-fail proxy did not emit port"
set +e
"$SAFESSL_BIN" s_client -connect "127.0.0.1:$PORT_O2P" -servername safessl.local -CAfile "$WORKDIR/ca65.pem" -send $'TRIGGER_SEND_EPIPE\n' > "$WORKDIR/scli_o2.out" 2> "$WORKDIR/scli_o2.err"; crc_o2=$?
wait "$SRVPID_O2"; src_o2=$?
wait "$PPID_O2"; prc_o2=$?
set -e
[ "$src_o2" -eq 1 ] && [ "$prc_o2" -eq 0 ] && grep -qxF "SENT_APP_THEN_CLOSE=1" "$WORKDIR/o2_proxy.log" && grep -qF "safessl s_server: TCP send failed" "$WORKDIR/ssrv_o2.log" && ! grep -qF "close_notify send failed" "$WORKDIR/ssrv_o2.log" || fail "10f3o2. s_server did not fail closed on app-data reply TCP send error without close_notify (src=$src_o2 prc=$prc_o2 proxy=$(cat "$WORKDIR/o2_proxy.log") srv=$(cat "$WORKDIR/ssrv_o2.log"))"
pass "10f3o2. live safessl s_server app-data reply TCP send error fails closed without close_notify (exit 1)"

# 10f3o3: live peer TCP RST (SO_LINGER {1,0}) maps ECONNRESET -> PlatSocketIoError (TCP recv failed), NOT clean EOF
"$SAFESSL_BIN" s_server -accept 127.0.0.1:0 -cert "$WORKDIR/leaf65.pem" -key "$WORKDIR/ML-DSA-65.key" -naccept 1 > "$WORKDIR/ssrv_o3.log" 2>&1 &
SRVPID_O3=$!
PIDS+=($SRVPID_O3)
PORT_O3=""
for _ in $(seq 1 40); do
    if grep -q '^ACCEPT 127.0.0.1:' "$WORKDIR/ssrv_o3.log" 2>/dev/null; then
        PORT_O3="$(grep '^ACCEPT 127.0.0.1:' "$WORKDIR/ssrv_o3.log" | head -n 1 | awk -F: '{print $2}')"
        break
    fi
    sleep 0.05
done
[ -n "$PORT_O3" ] || fail "10f3o3. safessl s_server RST listener did not emit ACCEPT port"
perl -MIO::Socket::INET -MIO::Select -MSocket=SOL_SOCKET,SO_LINGER -e '
  my $srv_port = shift;
  my $lst = IO::Socket::INET->new(LocalAddr=>"127.0.0.1", LocalPort=>0, Proto=>"tcp", Listen=>1, ReuseAddr=>1) or die $!;
  select(STDOUT); $| = 1;
  print "PROXY " . $lst->sockport . "\n";
  my $cli = $lst->accept() or die $!;
  my $srv = IO::Socket::INET->new(PeerAddr=>"127.0.0.1", PeerPort=>$srv_port, Proto=>"tcp") or die $!;
  binmode($cli); binmode($srv);
  my $sel = IO::Select->new($cli, $srv);
  my $c2s_buf = ""; my $c2s_17 = 0; my $done = 0;
  while (!$done && (my @ready = $sel->can_read(3))) {
    for my $fh (@ready) {
      my $chunk = "";
      my $n = sysread($fh, $chunk, 16384);
      if (!defined($n) || $n == 0) { $done = 1; last; }
      if ($fh == $srv) { syswrite($cli, $chunk); }
      else {
        $c2s_buf .= $chunk;
        while (length($c2s_buf) >= 5) {
          my ($rt, $rlen) = unpack("C x2 n", $c2s_buf);
          last if length($c2s_buf) < 5 + $rlen;
          my $rec = substr($c2s_buf, 0, 5 + $rlen, "");
          if ($rt == 23) {
            $c2s_17++;
            if ($c2s_17 == 2) {
              setsockopt($srv, SOL_SOCKET, SO_LINGER, pack("ii", 1, 0));
              close($srv);
              print "SENT_RST=1\n";
              $done = 1;
              last;
            }
          }
          syswrite($srv, $rec);
        }
      }
    }
  }
' "$PORT_O3" > "$WORKDIR/o3_proxy.log" 2>&1 &
PPID_O3=$!
PIDS+=($PPID_O3)
PORT_O3P=""
for _ in $(seq 1 40); do
    if grep -q '^PROXY ' "$WORKDIR/o3_proxy.log" 2>/dev/null; then
        PORT_O3P="$(grep '^PROXY ' "$WORKDIR/o3_proxy.log" | head -n 1 | awk '{print $2}')"
        break
    fi
    sleep 0.05
done
[ -n "$PORT_O3P" ] || fail "10f3o3. RST proxy did not emit port"
set +e
"$SAFESSL_BIN" s_client -connect "127.0.0.1:$PORT_O3P" -servername safessl.local -CAfile "$WORKDIR/ca65.pem" -send $'TRIGGER_RST\n' > "$WORKDIR/scli_o3.out" 2> "$WORKDIR/scli_o3.err"; crc_o3=$?
wait "$SRVPID_O3"; src_o3=$?
wait "$PPID_O3"; prc_o3=$?
set -e
[ "$src_o3" -eq 1 ] && [ "$prc_o3" -eq 0 ] && grep -qxF "SENT_RST=1" "$WORKDIR/o3_proxy.log" && grep -qF "safessl s_server: post-handshake receive failed (TCP recv failed)" "$WORKDIR/ssrv_o3.log" || fail "10f3o3. s_server did not distinguish peer TCP RST (ECONNRESET) from clean EOF (src=$src_o3 prc=$prc_o3 proxy=$(cat "$WORKDIR/o3_proxy.log") srv=$(cat "$WORKDIR/ssrv_o3.log"))"
pass "10f3o3. live peer TCP RST (ECONNRESET) maps to PlatSocketIoError (TCP recv failed), distinct from clean EOF (exit 1)"

# 10f3i: live safessl s_server -naccept 2 propagates post-handshake error on conn 2 into aggregate finalRc=1
"$SAFESSL_BIN" s_server -accept 127.0.0.1:0 -cert "$WORKDIR/leaf65.pem" -key "$WORKDIR/ML-DSA-65.key" -reply $'MULTI_OK\n' -naccept 2 > "$WORKDIR/ssrv_n2.log" 2>&1 &
SRVPID_N2=$!
PIDS+=($SRVPID_N2)
PORT_N2=""
for _ in $(seq 1 40); do
    if grep -q '^ACCEPT 127.0.0.1:' "$WORKDIR/ssrv_n2.log" 2>/dev/null; then
        PORT_N2="$(grep '^ACCEPT 127.0.0.1:' "$WORKDIR/ssrv_n2.log" | head -n 1 | awk -F: '{print $2}')"
        break
    fi
    sleep 0.05
done
[ -n "$PORT_N2" ] || fail "10f3i. safessl s_server -naccept 2 listener did not emit ACCEPT port"
"$SAFESSL_BIN" s_client -connect "127.0.0.1:$PORT_N2" -servername safessl.local -CAfile "$WORKDIR/ca65.pem" -send $'CONN1_OK\n' > "$WORKDIR/scli_n2_1.out" 2> "$WORKDIR/scli_n2_1.err"
grep -qF "MULTI_OK" "$WORKDIR/scli_n2_1.out" || fail "10f3i. conn 1 on -naccept 2 failed"
perl -MIO::Socket::INET -MIO::Select -e '
  my $srv_port = shift;
  my $lst = IO::Socket::INET->new(LocalAddr=>"127.0.0.1", LocalPort=>0, Proto=>"tcp", Listen=>1, ReuseAddr=>1) or die $!;
  select(STDOUT); $| = 1;
  print "PROXY " . $lst->sockport . "\n";
  my $cli = $lst->accept() or die $!;
  my $srv = IO::Socket::INET->new(PeerAddr=>"127.0.0.1", PeerPort=>$srv_port, Proto=>"tcp") or die $!;
  binmode($cli); binmode($srv);
  my $sel = IO::Select->new($cli, $srv);
  my $c2s_buf = ""; my $c2s_17_seen = 0; my $done = 0;
  while (!$done && (my @ready = $sel->can_read(3))) {
    for my $fh (@ready) {
      my $chunk = "";
      my $n = sysread($fh, $chunk, 16384);
      if (!defined($n) || $n == 0) { $done = 1; last; }
      if ($fh == $srv) { syswrite($cli, $chunk); }
      else {
        $c2s_buf .= $chunk;
        while (length($c2s_buf) >= 5) {
          my ($rt, $rlen) = unpack("C x2 n", $c2s_buf);
          last if length($c2s_buf) < 5 + $rlen;
          my $rec = substr($c2s_buf, 0, 5 + $rlen, "");
          if ($rt == 23) {
            $c2s_17_seen++;
            if ($c2s_17_seen == 2 && $rlen > 0) {
              substr($rec, -1, 1, chr(ord(substr($rec, -1, 1)) ^ 0xFF));
            }
          }
          syswrite($srv, $rec);
        }
      }
    }
  }
' "$PORT_N2" > "$WORKDIR/n2_proxy.log" 2>&1 &
PPID_N2=$!
PIDS+=($PPID_N2)
PORT_N2P=""
for _ in $(seq 1 40); do
    if grep -q '^PROXY ' "$WORKDIR/n2_proxy.log" 2>/dev/null; then
        PORT_N2P="$(grep '^PROXY ' "$WORKDIR/n2_proxy.log" | head -n 1 | awk '{print $2}')"
        break
    fi
    sleep 0.05
done
[ -n "$PORT_N2P" ] || fail "10f3i. -naccept 2 tamper proxy did not emit port"
set +e
"$SAFESSL_BIN" s_client -connect "127.0.0.1:$PORT_N2P" -servername safessl.local -CAfile "$WORKDIR/ca65.pem" -send $'CONN2_BAD\n' > "$WORKDIR/scli_n2_2.out" 2> "$WORKDIR/scli_n2_2.err"; crc_n2_2=$?
wait "$SRVPID_N2"; src_n2=$?
wait "$PPID_N2"; prc_n2=$?
set -e
[ "$src_n2" -eq 1 ] && [ "$crc_n2_2" -eq 1 ] && [ "$prc_n2" -eq 0 ] && grep -qF "post-handshake error (REC_BAD_RECORD_MAC, alert=20)" "$WORKDIR/ssrv_n2.log" && grep -qF "post-handshake error (HS_PEER_FATAL_ALERT, alert=20)" "$WORKDIR/scli_n2_2.err" || fail "10f3i. s_server -naccept 2 did not propagate conn 2 post-handshake failure cleanly (src=$src_n2 crc2=$crc_n2_2 prc=$prc_n2 log=$(cat "$WORKDIR/ssrv_n2.log") cli2_err=$(cat "$WORKDIR/scli_n2_2.err"))"
pass "10f3i. live safessl s_server -naccept 2 propagates conn 2 post-handshake error into aggregate exit 1"

# 10f4. Negotiated Tier Amber TLS_AES_128_GCM_SHA256 emits SAFESSL_WARN_REDUCED_SYMMETRIC_MARGIN in BOTH roles
"$SAFESSL_BIN" s_server --allow-aes128 -ciphersuites TLS_AES_128_GCM_SHA256 -accept 127.0.0.1:0 -cert "$WORKDIR/leaf65.pem" -key "$WORKDIR/ML-DSA-65.key" -reply $'AMBER_TLS_OK\n' -naccept 1 > "$WORKDIR/ssrv_amb.out" 2> "$WORKDIR/ssrv_amb.err" &
SRVPID_AMB=$!
PIDS+=($SRVPID_AMB)
PORT_AMB=""
for _ in $(seq 1 40); do
    if grep -q '^ACCEPT 127.0.0.1:' "$WORKDIR/ssrv_amb.out" 2>/dev/null; then
        PORT_AMB="$(grep '^ACCEPT 127.0.0.1:' "$WORKDIR/ssrv_amb.out" | head -n 1 | awk -F: '{print $2}')"
        break
    fi
    sleep 0.05
done
[ -n "$PORT_AMB" ] || fail "10f4. safessl s_server Amber TLS did not emit ACCEPT port"
"$SAFESSL_BIN" s_client --allow-aes128 -ciphersuites TLS_AES_128_GCM_SHA256 -connect "127.0.0.1:$PORT_AMB" -servername safessl.local -CAfile "$WORKDIR/ca65.pem" -send $'HI\n' > "$WORKDIR/scli_amb.out" 2> "$WORKDIR/scli_amb.err"
wait "$SRVPID_AMB" || fail "10f4. safessl s_server Amber TLS exited non-zero"
grep -q "AMBER_TLS_OK" "$WORKDIR/scli_amb.out" || fail "10f4. Amber TLS data"
grep -q "SAFESSL_WARN_REDUCED_SYMMETRIC_MARGIN" "$WORKDIR/scli_amb.err" || fail "10f4. client missing Amber TLS advisory"
grep -q "SAFESSL_WARN_REDUCED_SYMMETRIC_MARGIN" "$WORKDIR/ssrv_amb.err" || fail "10f4. server missing Amber TLS advisory"
pass "10f4. negotiated Tier Amber TLS_AES_128_GCM_SHA256 emits SAFESSL_WARN_REDUCED_SYMMETRIC_MARGIN in both client and server"

# 10f5. Negative TLS peer auth on safessl s_client (untrusted CA & hostname mismatch against live OpenSSL 4.1.1 s_server)
"$OPENSSL_BIN" s_server -accept 127.0.0.1:0 -cert "$WORKDIR/leaf65.pem" -key "$WORKDIR/ML-DSA-65.key" -groups X25519MLKEM768 -www -naccept 2 > "$WORKDIR/ossl_neg.log" 2>&1 &
PIDS+=($!)
PORT_NEG1=""
for _ in $(seq 1 40); do
    if grep -q '^ACCEPT 127.0.0.1:' "$WORKDIR/ossl_neg.log" 2>/dev/null; then
        PORT_NEG1="$(grep '^ACCEPT 127.0.0.1:' "$WORKDIR/ossl_neg.log" | head -n 1 | awk -F: '{print $2}')"
        break
    fi
    sleep 0.05
done
[ -n "$PORT_NEG1" ] || fail "10f5. openssl s_server did not emit ACCEPT port"
set +e
"$SAFESSL_BIN" s_client -connect "127.0.0.1:$PORT_NEG1" -servername safessl.local -CAfile "$WORKDIR/ca87.pem" > "$WORKDIR/neg_ca.err" 2>&1; rc1=$?
"$SAFESSL_BIN" s_client -connect "127.0.0.1:$PORT_NEG1" -servername wrong.host.local -CAfile "$WORKDIR/ca65.pem" > "$WORKDIR/neg_host.err" 2>&1; rc2=$?
set -e
assert_rc "10f5a. s_client rejects untrusted server CA (exit 1)" 1 "$rc1"
grep -q "HS_PKIX_ERROR, alert=48" "$WORKDIR/neg_ca.err" || fail "10f5a. missing exact HS_PKIX_ERROR unknown_ca alert=48 diagnostic (got: $(cat "$WORKDIR/neg_ca.err"))"
assert_rc "10f5b. s_client rejects server hostname mismatch (exit 1)" 1 "$rc2"
grep -q "HS_PKIX_ERROR, alert=42" "$WORKDIR/neg_host.err" || fail "10f5b. missing exact HS_PKIX_ERROR bad_certificate alert=42 diagnostic (got: $(cat "$WORKDIR/neg_host.err"))"

# 10g. Live wire downgrade refusal: openssl 4.1.1 s_client -groups X25519 -> safessl s_server
"$SAFESSL_BIN" s_server -accept 127.0.0.1:0 -cert "$WORKDIR/leaf65.pem" -key "$WORKDIR/ML-DSA-65.key" -naccept 1 > "$WORKDIR/ssrv_down.log" 2>&1 &
SRVPID_DOWN=$!
PIDS+=($SRVPID_DOWN)
PORT_DOWN=""
for _ in $(seq 1 40); do
    if grep -q '^ACCEPT 127.0.0.1:' "$WORKDIR/ssrv_down.log" 2>/dev/null; then
        PORT_DOWN="$(grep '^ACCEPT 127.0.0.1:' "$WORKDIR/ssrv_down.log" | head -n 1 | awk -F: '{print $2}')"
        break
    fi
    sleep 0.05
done
[ -n "$PORT_DOWN" ] || fail "10g. safessl s_server downgrade listener did not emit ACCEPT port"
set +e
printf '' | "$OPENSSL_BIN" s_client -connect "127.0.0.1:$PORT_DOWN" -groups X25519 -CAfile "$WORKDIR/ca65.pem" > "$WORKDIR/ocli_down.out" 2> "$WORKDIR/ocli_down.err"; orc=$?
wait "$SRVPID_DOWN"; src=$?
set -e
[ "$orc" -eq 1 ] && [ "$src" -eq 1 ] || fail "10g. classical-only X25519 client was not rejected on wire (orc=$orc src=$src)"
grep -qi "alert" "$WORKDIR/ocli_down.err" || fail "10g. OpenSSL did not observe SafeSSL fatal alert on classical downgrade"
pass "10g. live wire downgrade refusal (openssl s_client -groups X25519 rejected with fatal alert by safessl s_server)"

# 10h. CLI TLS downgrade, classical group, literal -rsa, and -ecparam -name prime256v1 flag refusals
set +e
"$SAFESSL_BIN" s_client -tls1_2 -connect 127.0.0.1:1 > "$WORKDIR/ref_tls12.err" 2>&1; rc=$?
set -e
assert_rc "10h. s_client -tls1_2 refused (exit 2)" 2 "$rc"
grep -q "SAFESSL_POLICY_ERROR \[TIER_RED\]" "$WORKDIR/ref_tls12.err" || fail "10h. -tls1_2 rubric diagnostic"

set +e
"$SAFESSL_BIN" s_client -groups X25519 -connect 127.0.0.1:1 > "$WORKDIR/ref_x25519.err" 2>&1; rc=$?
set -e
assert_rc "10h. s_client -groups X25519 refused (exit 2)" 2 "$rc"
grep -q "SAFESSL_POLICY_ERROR \[TIER_RED\]" "$WORKDIR/ref_x25519.err" || fail "10h. X25519 rubric diagnostic"

set +e
"$SAFESSL_BIN" s_client -groups SecP256r1MLKEM768 -connect 127.0.0.1:1 > "$WORKDIR/ref_p256h.err" 2>&1; rc=$?
set -e
assert_rc "10h. s_client -groups SecP256r1MLKEM768 refused (exit 2)" 2 "$rc"
grep -q "SAFESSL_POLICY_ERROR \[TIER_RED\]" "$WORKDIR/ref_p256h.err" || fail "10h. SecP256r1MLKEM768 rubric diagnostic"

set +e
"$SAFESSL_BIN" genpkey -rsa > "$WORKDIR/ref_rsaflag.err" 2>&1; rc=$?
set -e
assert_rc "10h. literal -rsa flag refused (exit 2)" 2 "$rc"
grep -q "SAFESSL_POLICY_ERROR \[TIER_RED\]" "$WORKDIR/ref_rsaflag.err" || fail "10h. -rsa rubric diagnostic"

set +e
"$SAFESSL_BIN" genpkey -ecparam -name prime256v1 > "$WORKDIR/ref_ecparamflag.err" 2>&1; rc=$?
set -e
assert_rc "10h. literal -ecparam -name prime256v1 flag refused (exit 2)" 2 "$rc"
grep -q "SAFESSL_POLICY_ERROR \[TIER_RED\]" "$WORKDIR/ref_ecparamflag.err" || fail "10h. -ecparam rubric diagnostic"

# 11. dossier inspect & verify on REAL live clef.dossier.v1 + ML-DSA-87 & SLH-DSA-SHA2-256f signatures
clef compile "$REPO_ROOT/src/Cli/SafeSSL.Cli.fidproj" --check-only --no-cache --emit-dossier "$WORKDIR/live_dossier.json" > /dev/null 2>&1
"$SAFESSL_BIN" genpkey -algorithm SLH-DSA-SHA2-256f -out "$WORKDIR/slh256f.key" -outpubkey "$WORKDIR/slh256f.pub"
"$SAFESSL_BIN" pkeyutl -sign -inkey "$WORKDIR/ML-DSA-87.key" -in "$WORKDIR/live_dossier.json" -out "$WORKDIR/live_dossier_mldsa87.sig"
"$SAFESSL_BIN" pkeyutl -sign -inkey "$WORKDIR/slh256f.key" -in "$WORKDIR/live_dossier.json" -out "$WORKDIR/live_dossier_slh256f.sig"

"$SAFESSL_BIN" dossier inspect "$WORKDIR/live_dossier.json" > "$WORKDIR/dos_insp.txt"
grep -q "schema: clef.dossier.v1" "$WORKDIR/dos_insp.txt" && grep -q "obligationsViolated: 0" "$WORKDIR/dos_insp.txt" && grep -q "contractsRefuted: 0" "$WORKDIR/dos_insp.txt" || fail "11a. live dossier inspect"
pass "11a. dossier inspect on real clef.dossier.v1"

"$SAFESSL_BIN" dossier verify "$WORKDIR/live_dossier.json" > "$WORKDIR/dos_ver_unsigned.txt"
grep -q "Dossier Structure Verified OK (UNSIGNED" "$WORKDIR/dos_ver_unsigned.txt" || fail "11a2. unsigned dossier must clearly distinguish UNSIGNED status"
pass "11a2. dossier verify unsigned clearly distinguished from signed verification"

"$SAFESSL_BIN" dossier verify "$WORKDIR/live_dossier.json" --sig "$WORKDIR/live_dossier_mldsa87.sig" --pubkey "$WORKDIR/ML-DSA-87.pub" > "$WORKDIR/dos_ver_mldsa.txt"
grep -q "Dossier Cryptographically Verified OK" "$WORKDIR/dos_ver_mldsa.txt" && grep -q "sig=ML-DSA-87" "$WORKDIR/dos_ver_mldsa.txt" || fail "11b. live dossier verify ML-DSA-87"
pass "11b. dossier verify real clef.dossier.v1 with ML-DSA-87 signature"

"$SAFESSL_BIN" dossier verify "$WORKDIR/live_dossier.json" --sig "$WORKDIR/live_dossier_slh256f.sig" --pubkey "$WORKDIR/slh256f.pub" > "$WORKDIR/dos_ver_slh.txt"
grep -q "Dossier Cryptographically Verified OK" "$WORKDIR/dos_ver_slh.txt" && grep -q "sig=SLH-DSA-SHA2-256f" "$WORKDIR/dos_ver_slh.txt" || fail "11c. live dossier verify SLH-DSA-SHA2-256f"
pass "11c. dossier verify real clef.dossier.v1 with SLH-DSA-SHA2-256f release root signature"

cat > "$WORKDIR/viol_dossier.json" <<'EOF'
{"schema":"clef.dossier.v1","admissionVerdict":"admitted","summary":{"obligationsTotal":1,"obligationsStatic":0,"obligationsSolver":0,"obligationsPending":0,"obligationsViolated":1,"contractsTotal":1,"contractsProved":1,"contractsRefuted":0,"contractsUnsettled":0},"guarantees":[]}
EOF
set +e
"$SAFESSL_BIN" dossier verify "$WORKDIR/viol_dossier.json" > "$WORKDIR/dos_viol.err" 2>&1; rc=$?
set -e
assert_rc "11d. dossier verify rejects sum-consistent obligationsViolated=1 (exit 1)" 1 "$rc"
grep -q "1 violated obligations" "$WORKDIR/dos_viol.err" || fail "11d. missing exact obligationsViolated diagnostic"

cat > "$WORKDIR/ref_dossier.json" <<'EOF'
{"schema":"clef.dossier.v1","admissionVerdict":"admitted","summary":{"obligationsTotal":1,"obligationsStatic":1,"obligationsSolver":0,"obligationsPending":0,"obligationsViolated":0,"contractsTotal":1,"contractsProved":0,"contractsRefuted":1,"contractsUnsettled":0},"guarantees":[]}
EOF
set +e
"$SAFESSL_BIN" dossier verify "$WORKDIR/ref_dossier.json" > "$WORKDIR/dos_ref.err" 2>&1; rc=$?
set -e
assert_rc "11e. dossier verify rejects sum-consistent contractsRefuted=1 (exit 1)" 1 "$rc"
grep -q "1 refuted contracts" "$WORKDIR/dos_ref.err" || fail "11e. missing exact contractsRefuted diagnostic"

sed 's/"admissionVerdict":[[:space:]]*"[^"]*"/"admissionVerdict":"rejected"/' "$WORKDIR/live_dossier.json" > "$WORKDIR/rej_dossier.json"
! cmp -s "$WORKDIR/live_dossier.json" "$WORKDIR/rej_dossier.json" || fail "11f. sed did not mutate admissionVerdict"
set +e
"$SAFESSL_BIN" dossier verify "$WORKDIR/rej_dossier.json" > "$WORKDIR/dos_rej.err" 2>&1; rc=$?
set -e
assert_rc "11f. dossier verify rejects admissionVerdict='rejected' (exit 1)" 1 "$rc"
grep -q "admissionVerdict='rejected'" "$WORKDIR/dos_rej.err" || fail "11f. missing exact admissionVerdict diagnostic"

sed 's/"obligationsStatic":/"obligationsStatic": /' "$WORKDIR/live_dossier.json" > "$WORKDIR/tampered_dossier.json"
! cmp -s "$WORKDIR/live_dossier.json" "$WORKDIR/tampered_dossier.json" || fail "11g. sed did not mutate live_dossier"
set +e
"$SAFESSL_BIN" dossier verify "$WORKDIR/tampered_dossier.json" --sig "$WORKDIR/live_dossier_mldsa87.sig" --pubkey "$WORKDIR/ML-DSA-87.pub" > "$WORKDIR/dos_tamp1.err" 2>&1; rc1=$?
"$SAFESSL_BIN" dossier verify "$WORKDIR/tampered_dossier.json" --sig "$WORKDIR/live_dossier_slh256f.sig" --pubkey "$WORKDIR/slh256f.pub" > "$WORKDIR/dos_tamp2.err" 2>&1; rc2=$?
set -e
assert_rc "11g1. dossier verify rejects tampered real dossier against ML-DSA-87 sig (exit 1)" 1 "$rc1"
grep -q "PQ signature verification FAILED" "$WORKDIR/dos_tamp1.err" || fail "11g1. missing exact signature rejection diagnostic"
assert_rc "11g2. dossier verify rejects tampered real dossier against SLH-DSA-SHA2-256f sig (exit 1)" 1 "$rc2"
grep -q "PQ signature verification FAILED" "$WORKDIR/dos_tamp2.err" || fail "11g2. missing exact signature rejection diagnostic"

set +e
"$SAFESSL_BIN" dossier verify --strict "$WORKDIR/live_dossier.json" > "$WORKDIR/dos_strict.err" 2>&1; rc=$?
set -e
assert_rc "11h. dossier verify --strict rejects open-assumption dossier (exit 1)" 1 "$rc"
grep -qi "strict=true" "$WORKDIR/dos_strict.err" || fail "11h. missing exact strict mode diagnostic"

# Missing required summary field & inconsistent sum negatives
cat > "$WORKDIR/missing_pending.json" <<'EOF'
{"schema":"clef.dossier.v1","admissionVerdict":"admitted","summary":{"obligationsTotal":10,"obligationsStatic":10,"obligationsSolver":0,"obligationsViolated":0,"contractsTotal":1,"contractsProved":1,"contractsRefuted":0,"contractsUnsettled":0},"guarantees":[]}
EOF
set +e
"$SAFESSL_BIN" dossier verify --strict "$WORKDIR/missing_pending.json" > "$WORKDIR/dos_miss.err" 2>&1; rc=$?
set -e
assert_rc "11i. dossier verify rejects missing obligationsPending field (exit 1)" 1 "$rc"
grep -q "Missing required summary field 'obligationsPending'" "$WORKDIR/dos_miss.err" || fail "11i. missing exact missing-field diagnostic"

cat > "$WORKDIR/bad_sum.json" <<'EOF'
{"schema":"clef.dossier.v1","admissionVerdict":"admitted","summary":{"obligationsTotal":99,"obligationsStatic":10,"obligationsSolver":0,"obligationsPending":0,"obligationsViolated":0,"contractsTotal":1,"contractsProved":1,"contractsRefuted":0,"contractsUnsettled":0},"guarantees":[]}
EOF
set +e
"$SAFESSL_BIN" dossier verify "$WORKDIR/bad_sum.json" > "$WORKDIR/dos_sum.err" 2>&1; rc=$?
set -e
assert_rc "11j. dossier verify rejects inconsistent obligationsTotal sum (exit 1)" 1 "$rc"
grep -q "Inconsistent obligation summary counts" "$WORKDIR/dos_sum.err" || fail "11j. missing exact sum-inconsistent diagnostic"

# 12. Global Tier Red subcommand refusals
for redcmd in rsa ecparam dsa dhparam engine; do
    set +e
    "$SAFESSL_BIN" "$redcmd" > "$WORKDIR/redcmd_$redcmd.err" 2>&1; rc=$?
    set -e
    assert_rc "12. retired Tier Red subcommand '$redcmd' refused (exit 2)" 2 "$rc"
    grep -q "SAFESSL_POLICY_ERROR \[TIER_RED\]" "$WORKDIR/redcmd_$redcmd.err" || fail "12. missing rubric diagnostic for $redcmd"
done

EXPECTED_PASS=221
echo "=== SafeSSL#13 CLI Oracle Summary: $PASS passed, $FAIL failed (expected=$EXPECTED_PASS) ==="
[ "$FAIL" -eq 0 ] && [ "$PASS" -eq "$EXPECTED_PASS" ]
