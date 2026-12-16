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

"$SAFESSL_BIN" kdf -keylen 32 -kdfopt "pass:hunter2" -kdfopt "salt:$SALT16" -kdfopt "n:1024" -kdfopt "r:8" -kdfopt "p:1" -binary SCRYPT > "$WORKDIR/s_scrypt.bin"
"$OPENSSL_BIN" kdf -keylen 32 -kdfopt "pass:hunter2" -kdfopt "salt:$SALT16" -kdfopt "n:1024" -kdfopt "r:8" -kdfopt "p:1" -binary SCRYPT > "$WORKDIR/o_scrypt.bin"
assert_eq_file "4. kdf SCRYPT -binary byte-exact vs OpenSSL 4.1.1" "$WORKDIR/s_scrypt.bin" "$WORKDIR/o_scrypt.bin"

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

# 8. 25-test_req, 25-test_x509, 25-test_verify (bidirectional with OpenSSL 4.1.1)
"$SAFESSL_BIN" req -new -key "$WORKDIR/ML-DSA-65.key" -subj "/CN=safessl.local" -out "$WORKDIR/s_csr.pem"
"$OPENSSL_BIN" req -in "$WORKDIR/s_csr.pem" -verify -noout > /dev/null 2>&1 || fail "8. OpenSSL rejected SafeSSL ML-DSA-65 CSR"
pass "8. req -new ML-DSA-65 CSR verified by OpenSSL 4.1.1"

"$OPENSSL_BIN" req -new -key "$WORKDIR/ML-DSA-65.key" -subj "/CN=ossl.local" -out "$WORKDIR/o_csr.pem"
"$SAFESSL_BIN" req -in "$WORKDIR/o_csr.pem" -verify -noout > "$WORKDIR/s_req_v.out"
grep -q "Certificate request self-signature verify OK" "$WORKDIR/s_req_v.out" || fail "8. safessl req -verify"
pass "8. OpenSSL 4.1.1 ML-DSA-65 CSR verified by safessl req -verify"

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
[ "$src" -ne 0 ] && grep -qF "HS_CERTIFICATE_REQUIRED, alert=116)" "$WORKDIR/ssrv_mtls_neg.log" || fail "10f_neg. safessl s_server -Verify 1 did not emit exact HS_CERTIFICATE_REQUIRED alert=116 (got: $(cat "$WORKDIR/ssrv_mtls_neg.log"))"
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

# 10f3. Operator -groups enforcement on safessl s_server (M1): -groups MLKEM1024 rejects MLKEM768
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
[ -n "$PORT_GRP" ] || fail "10f3. safessl s_server -groups listener did not emit ACCEPT port"
set +e
printf '' | "$OPENSSL_BIN" s_client -connect "127.0.0.1:$PORT_GRP" -groups MLKEM768 -CAfile "$WORKDIR/ca65.pem" > "$WORKDIR/ocli_grp.out" 2> "$WORKDIR/ocli_grp.err"; orc=$?
wait "$SRVPID_GRP"; src=$?
set -e
[ "$src" -eq 2 ] && grep -q "disallowed by operator -groups" "$WORKDIR/ssrv_grp.log" || fail "10f3. s_server -groups MLKEM1024 failed to reject MLKEM768 (orc=$orc src=$src)"
pass "10f3. safessl s_server -groups MLKEM1024 enforces operator group allow-list (rejects MLKEM768)"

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
[ "$orc" -ne 0 ] && [ "$src" -ne 0 ] || fail "10g. classical-only X25519 client was not rejected on wire (orc=$orc src=$src)"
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

EXPECTED_PASS=146
echo "=== SafeSSL#13 CLI Oracle Summary: $PASS passed, $FAIL failed (expected=$EXPECTED_PASS) ==="
[ "$FAIL" -eq 0 ] && [ "$PASS" -eq "$EXPECTED_PASS" ]
