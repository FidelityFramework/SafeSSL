#!/usr/bin/env bash
# Repeatable Bidirectional Live OpenSSL 4.1.1 PKCS#8 & PKCS#10 Oracle (SafeSSL#6)
# Exercises:
#   1. Pinned OpenSSL 4.1.1 15-test_ml_kem_codecs_data & 15-test_ml_dsa_codecs_data fixtures -> SafeSSL
#      (seed-only, expanded-only, seed+expanded, CNSA-2.0 profile enforcement, ML-KEM-512 Tier Red refusal,
#       and byte-exact cmp -s derived public key comparison against pinned pub-*.pem).
#   2. Live OpenSSL 4.1.1 genpkey/pkcs8/req -> SafeSSL across ML-KEM-768/1024, ML-DSA-44/65/87,
#      all 12 RFC 9909 SLH-DSA parameter sets, CSR extensionRequest SAN, plus classical RSA/EC P-256 refusal
#      and 1-bit tamper rejection on both OpenSSL and SafeSSL sides.
#   3. Reverse direction SafeSSL -> OpenSSL 4.1.1 across ML-KEM-768/1024 (seed/expanded/both),
#      ML-DSA-44/65/87 (seed/expanded/both), and ALL 12 RFC 9909 SLH-DSA sets:
#      - Byte-exact cmp -s public-key match between SafeSSL and OpenSSL pkey -pubout (zero length heuristics).
#      - OpenSSL live CSR signing & byte-exact verification using SafeSSL-encoded private keys.
#      - OpenSSL live byte-exact positive + 1-bit tampered verification of SafeSSL-generated PKCS#10 CSRs.
#   4. FN-DSA-512 (sign_KAT512[1]), FN-DSA-1024 (sign_KAT1024[4]) admitted E2E PKCS#8 + PKCS#10 CSR,
#      plus ePrint 2026/1531 rejected FN-DSA-512 (sign_KAT512[0]) negative control.
# Uses file redirection + byte-exact cmp -s (zero bash command-substitution trailing-newline stripping).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BIN="$(realpath "${1:-$SCRIPT_DIR/build/SafeSSL.PkcsTests}")"
ORACLE_REPO="$(realpath "${2:-$SCRIPT_DIR/../../openssl-oracle}")"
WORKDIR="$(mktemp -d -t safessl-6-pkcs-oracle.XXXXXX)"
cleanup_oracle_workdir() {
  local rc=$?
  local shred_rc=0
  if [[ -d "$WORKDIR" ]]; then
    if ! find "$WORKDIR" -type f -exec shred -n 1 -z -u {} +; then
      echo "ORACLE_SHRED_CLEANUP_FAILED workdir=$WORKDIR" >&2
      shred_rc=1
    fi
    rm -rf "$WORKDIR"
  fi
  if [[ "$rc" -eq 0 && "$shred_rc" -ne 0 ]]; then
    exit "$shred_rc"
  fi
  exit "$rc"
}
trap cleanup_oracle_workdir EXIT

cd "$WORKDIR"

echo "=== Environment & Oracle Version Binding ==="
OPENSSL_BIN="$(command -v openssl)"
OPENSSL_BIN_SHA256="$(sha256sum "$OPENSSL_BIN" | awk '{print $1}')"
test -n "$OPENSSL_BIN_SHA256"
echo "OPENSSL_BIN=$OPENSSL_BIN"
echo "OPENSSL_BIN_SHA256=$OPENSSL_BIN_SHA256"
OSSL_VER="$(openssl version)"
echo "$OSSL_VER"
echo "$OSSL_VER" | grep -q "^OpenSSL 4\.1\.1 "
ORACLE_BINARY_SHA256="$(sha256sum "$BIN" | awk '{print $1}')"
test -n "$ORACLE_BINARY_SHA256"
echo "ORACLE_BINARY=$BIN"
echo "ORACLE_BINARY_SHA256=$ORACLE_BINARY_SHA256"
ORACLE_HEAD="$(git -C "$ORACLE_REPO" rev-parse HEAD)"
echo "ORACLE_REPO_HEAD=$ORACLE_HEAD"
test "$ORACLE_HEAD" = "e6d19b7ea82019f3b12f1dc6c291e4d7bda36e39"

expect_exact() {
  local label="$1" want_rc="$2" want_out="$3"; shift 3
  local got_file="${WORKDIR}/${label}.got"
  local want_file="${WORKDIR}/${label}.want"
  set +e
  "$@" > "$got_file" 2>&1
  local rc=$?
  set -e
  printf '%s\n' "$want_out" > "$want_file"
  echo "[$label] rc=$rc bytes=$(wc -c < "$got_file") out=$(cat "$got_file")"
  test "$rc" -eq "$want_rc"
  cmp -s "$got_file" "$want_file"
}

pem_to_der_hex() { openssl pkey -in "$1" -outform DER 2>/dev/null | od -An -tx1 -v | tr -d ' \n'; }
raw_pem_body_der_hex() {
  awk '!/^-----/' "$1" | base64 -d | od -An -tx1 -v | tr -d ' \n'
}
file_to_hex() { od -An -tx1 -v "$1" | tr -d ' \n'; }
hex_to_file() { perl -e 'print pack("H*", $ARGV[0])' "$1" > "$2"; }

# Extract exact raw public key bytes from a DER SubjectPublicKeyInfo (last pkLen bytes of canonical SPKI BIT STRING).
spki_der_to_raw_pub() {
  local spki_der="$1" pk_len="$2" out_raw="$3"
  tail -c "$pk_len" "$spki_der" > "$out_raw"
}

# Verify byte-exact cmp -s between SafeSSL --pkcs8-pub-hex and OpenSSL pkey -pubout.
check_pub_exact_against_ossl_key() {
  local label="$1" key_in_args="$2" der_hex="$3" pk_len="$4"
  local got_hex="${WORKDIR}/${label}_pub.got.hex"
  local got_bin="${WORKDIR}/${label}_pub.got.bin"
  local spki_der="${WORKDIR}/${label}_pub.spki.der"
  local want_bin="${WORKDIR}/${label}_pub.want.bin"
  "$BIN" --pkcs8-pub-hex "$der_hex" > "$got_hex"
  hex_to_file "$(tr -d '\r\n' < "$got_hex")" "$got_bin"
  # shellcheck disable=SC2086
  openssl pkey $key_in_args -pubout -outform DER -out "$spki_der" 2>/dev/null
  spki_der_to_raw_pub "$spki_der" "$pk_len" "$want_bin"
  echo "[${label}_pub_exact] bytes=$(wc -c < "$got_bin") sha256=$(sha256sum "$got_bin" | awk '{print $1}')"
  cmp -s "$got_bin" "$want_bin"
}

# Verify byte-exact cmp -s between SafeSSL --pkcs8-exp-hex and raw expanded key tail of DER OneAsymmetricKey.
check_exp_exact_against_der() {
  local label="$1" der_file="$2" der_hex="$3" exp_len="$4"
  local got_hex="${WORKDIR}/${label}_exp.got.hex"
  local got_bin="${WORKDIR}/${label}_exp.got.bin"
  local want_bin="${WORKDIR}/${label}_exp.want.bin"
  "$BIN" --pkcs8-exp-hex "$der_hex" > "$got_hex"
  hex_to_file "$(tr -d '\r\n' < "$got_hex")" "$got_bin"
  tail -c "$exp_len" "$der_file" > "$want_bin"
  echo "[${label}_exp_exact] bytes=$(wc -c < "$got_bin") sha256=$(sha256sum "$got_bin" | awk '{print $1}')"
  cmp -s "$got_bin" "$want_bin"
}

flip_last_byte_hex() {
  local h="$1"
  local len=${#h}
  local prefix="${h:0:$((len - 2))}"
  local last="${h:$((len - 2)):2}"
  local flipped
  flipped=$(printf '%02x' "$(( 0x$last ^ 1 ))")
  printf '%s%s' "$prefix" "$flipped"
}

check_ossl_csr_verify() {
  local label="$1" alg="$2" ok_der="$3" bad_der="$4"
  local ok_got="${WORKDIR}/${label}_ossl_ok.got"
  local ok_want="${WORKDIR}/${label}_ossl_ok.want"
  set +e
  openssl req -inform DER -in "$ok_der" -verify -noout > "$ok_got" 2>&1
  local ok_rc=$?
  set -e
  printf 'Certificate request self-signature verify OK\n' > "$ok_want"
  echo "[${label}_ossl_verify_ok] rc=$ok_rc bytes=$(wc -c < "$ok_got") $(cat "$ok_got")"
  test "$ok_rc" -eq 0
  cmp -s "$ok_got" "$ok_want"

  local bad_raw="${WORKDIR}/${label}_ossl_bad.raw"
  local bad_norm="${WORKDIR}/${label}_ossl_bad.norm"
  local bad_want="${WORKDIR}/${label}_ossl_bad.want"
  set +e
  openssl req -inform DER -in "$bad_der" -verify -noout > "$bad_raw" 2>&1
  local bad_rc=$?
  set -e
  sed -E 's/^[0-9A-Fa-f]{16}:error:/<ERRCTX>:error:/' "$bad_raw" > "$bad_norm"
  local provider_tail=""
  if [[ "$alg" == SLH-DSA-* ]]; then
    provider_tail="OpenSSL ${alg} implementation"
  fi
  printf '%s\n%s\n%s\n%s\n%s\n%s\n' \
    "Warning: CSR self-signature does not match the contents" \
    "Certificate request self-signature verify failure" \
    "<ERRCTX>:error:030000EA:digital envelope routines:EVP_DigestVerify:provider signature failure:crypto/evp/m_sigver.c:570:${alg} digest_verify:${provider_tail}" \
    "<ERRCTX>:error:06880006:asn1 encoding routines:item_verify:EVP lib:crypto/asn1/a_verify.c:204:" \
    "<ERRCTX>:error:030000EA:digital envelope routines:EVP_DigestVerify:provider signature failure:crypto/evp/m_sigver.c:570:${alg} digest_verify:${provider_tail}" \
    "<ERRCTX>:error:06880006:asn1 encoding routines:item_verify:EVP lib:crypto/asn1/a_verify.c:204:" > "$bad_want"
  echo "[${label}_ossl_verify_tamper] rc=$bad_rc bytes=$(wc -c < "$bad_norm")"
  sed "s/^/[${label}_ossl_verify_tamper_diag] /" "$bad_norm"
  test "$bad_rc" -eq 1
  cmp -s "$bad_norm" "$bad_want"
}

echo "=== 1. Pinned OpenSSL 4.1.1 15-test_ml_kem_codecs_data & 15-test_ml_dsa_codecs_data Fixtures ==="
KEM_DIR="$ORACLE_REPO/test/recipes/15-test_ml_kem_codecs_data"
DSA_DIR="$ORACLE_REPO/test/recipes/15-test_ml_dsa_codecs_data"

check_pinned_fixture() {
  local label="$1" path="$2" prof="$3" want_rc="$4" want_out="$5" pub_pem="${6:-}" pk_len="${7:-0}" exp_len="${8:-0}"
  local fsha hex
  fsha="$(sha256sum "$path" | awk '{print $1}')"
  echo "PINNED_FIXTURE_SHA256 $label $fsha"
  hex="$(raw_pem_body_der_hex "$path")"
  expect_exact "$label" "$want_rc" "$want_out" "$BIN" --decode-pkcs8-hex "$prof" "$hex"
  if [[ -n "$pub_pem" ]]; then
    local got_pub_hex="${WORKDIR}/${label}_pub.hex"
    local got_pub_raw="${WORKDIR}/${label}_pub.got.bin"
    local want_pub_spki="${WORKDIR}/${label}_pub.spki.der"
    local want_pub_raw="${WORKDIR}/${label}_pub.want.bin"
    "$BIN" --pkcs8-pub-hex "$hex" > "$got_pub_hex"
    hex_to_file "$(tr -d '\r\n' < "$got_pub_hex")" "$got_pub_raw"
    openssl pkey -pubin -in "$pub_pem" -outform DER -out "$want_pub_spki" 2>/dev/null
    spki_der_to_raw_pub "$want_pub_spki" "$pk_len" "$want_pub_raw"
    echo "[${label}_pub_exact] bytes=$(wc -c < "$got_pub_raw") sha256=$(sha256sum "$got_pub_raw" | awk '{print $1}')"
    cmp -s "$got_pub_raw" "$want_pub_raw"
  fi
  if [[ "$exp_len" -gt 0 ]]; then
    local der_file="${WORKDIR}/${label}_raw.der"
    hex_to_file "$hex" "$der_file"
    check_exp_exact_against_der "$label" "$der_file" "$hex" "$exp_len"
  fi
}

# ML-KEM-768 pinned (seed, expanded, both + byte-exact pub-768.pem match + CNSA-2.0 refusal)
check_pinned_fixture "pinned_mlkem768_seed" "$KEM_DIR/prv-768-seed-only.pem" default 0 "PKCS8_OK alg=768 fmt=seed ver=0 hasSeed=true hasPk=true expLen=2400 pkLen=1184" "$KEM_DIR/pub-768.pem" 1184
check_pinned_fixture "pinned_mlkem768_exp"  "$KEM_DIR/prv-768-priv-only.pem" default 0 "PKCS8_OK alg=768 fmt=expanded ver=0 hasSeed=false hasPk=true expLen=2400 pkLen=1184" "$KEM_DIR/pub-768.pem" 1184
check_pinned_fixture "pinned_mlkem768_both" "$KEM_DIR/prv-768-seed-priv.pem" default 0 "PKCS8_OK alg=768 fmt=both ver=0 hasSeed=true hasPk=true expLen=2400 pkLen=1184" "$KEM_DIR/pub-768.pem" 1184
check_pinned_fixture "pinned_mlkem768_cnsa" "$KEM_DIR/prv-768-seed-only.pem" cnsa20  1 "PKCS8_ERR code=101"

# ML-KEM-1024 pinned (seed, expanded, both + byte-exact pub-1024.pem match under CNSA-2.0!)
check_pinned_fixture "pinned_mlkem1024_seed" "$KEM_DIR/prv-1024-seed-only.pem" cnsa20 0 "PKCS8_OK alg=1024 fmt=seed ver=0 hasSeed=true hasPk=true expLen=3168 pkLen=1568" "$KEM_DIR/pub-1024.pem" 1568
check_pinned_fixture "pinned_mlkem1024_exp"  "$KEM_DIR/prv-1024-priv-only.pem" cnsa20 0 "PKCS8_OK alg=1024 fmt=expanded ver=0 hasSeed=false hasPk=true expLen=3168 pkLen=1568" "$KEM_DIR/pub-1024.pem" 1568
check_pinned_fixture "pinned_mlkem1024_both" "$KEM_DIR/prv-1024-seed-priv.pem" cnsa20 0 "PKCS8_OK alg=1024 fmt=both ver=0 hasSeed=true hasPk=true expLen=3168 pkLen=1568" "$KEM_DIR/pub-1024.pem" 1568

# ML-KEM-512 pinned -> Tier Red permanently excluded (code=103)
check_pinned_fixture "pinned_mlkem512_excluded" "$KEM_DIR/prv-512-seed-only.pem" default 1 "PKCS8_ERR code=103"

# ML-DSA-44 / 65 / 87 pinned (seed, expanded, both + byte-exact pub-*.pem & expanded-key cmp -s + CNSA-2.0 enforcement)
check_pinned_fixture "pinned_mldsa44_seed" "$DSA_DIR/prv-44-seed-only.pem" default 0 "PKCS8_OK alg=17 fmt=seed ver=0 hasSeed=true hasPk=true expLen=2560 pkLen=1312" "$DSA_DIR/pub-44.pem" 1312
check_pinned_fixture "pinned_mldsa44_exp"  "$DSA_DIR/prv-44-priv-only.pem" default 0 "PKCS8_OK alg=17 fmt=expanded ver=0 hasSeed=false hasPk=false expLen=2560 pkLen=0" "" 0 2560
check_pinned_fixture "pinned_mldsa44_both" "$DSA_DIR/prv-44-seed-priv.pem" default 0 "PKCS8_OK alg=17 fmt=both ver=0 hasSeed=true hasPk=true expLen=2560 pkLen=1312" "$DSA_DIR/pub-44.pem" 1312
check_pinned_fixture "pinned_mldsa44_cnsa" "$DSA_DIR/prv-44-seed-only.pem" cnsa20  1 "PKCS8_ERR code=101"

check_pinned_fixture "pinned_mldsa65_seed" "$DSA_DIR/prv-65-seed-only.pem" default 0 "PKCS8_OK alg=18 fmt=seed ver=0 hasSeed=true hasPk=true expLen=4032 pkLen=1952" "$DSA_DIR/pub-65.pem" 1952
check_pinned_fixture "pinned_mldsa65_exp"  "$DSA_DIR/prv-65-priv-only.pem" default 0 "PKCS8_OK alg=18 fmt=expanded ver=0 hasSeed=false hasPk=false expLen=4032 pkLen=0" "" 0 4032
check_pinned_fixture "pinned_mldsa65_both" "$DSA_DIR/prv-65-seed-priv.pem" default 0 "PKCS8_OK alg=18 fmt=both ver=0 hasSeed=true hasPk=true expLen=4032 pkLen=1952" "$DSA_DIR/pub-65.pem" 1952
check_pinned_fixture "pinned_mldsa65_cnsa" "$DSA_DIR/prv-65-seed-only.pem" cnsa20  1 "PKCS8_ERR code=101"

check_pinned_fixture "pinned_mldsa87_seed" "$DSA_DIR/prv-87-seed-only.pem" cnsa20 0 "PKCS8_OK alg=19 fmt=seed ver=0 hasSeed=true hasPk=true expLen=4896 pkLen=2592" "$DSA_DIR/pub-87.pem" 2592
check_pinned_fixture "pinned_mldsa87_exp"  "$DSA_DIR/prv-87-priv-only.pem" cnsa20 0 "PKCS8_OK alg=19 fmt=expanded ver=0 hasSeed=false hasPk=false expLen=4896 pkLen=0" "" 0 4896
check_pinned_fixture "pinned_mldsa87_both" "$DSA_DIR/prv-87-seed-priv.pem" cnsa20 0 "PKCS8_OK alg=19 fmt=both ver=0 hasSeed=true hasPk=true expLen=4896 pkLen=2592" "$DSA_DIR/pub-87.pem" 2592

echo "=== 2. Live OpenSSL 4.1.1 -> SafeSSL PKCS#8 & PKCS#10 (ML-KEM, ML-DSA, All 12 SLH-DSA, Classical Negatives) ==="
for pair in "ML-KEM-768:768:2400:1184:cnsa_block" "ML-KEM-1024:1024:3168:1568:cnsa_allow"; do
  IFS=: read -r alg code expLen pkLen cnsaMode <<< "$pair"
  safe="${alg//-/_}"
  openssl genpkey -algorithm "$alg" -out "${safe}.pem"
  hex="$(pem_to_der_hex "${safe}.pem")"
  bad_hex="$(flip_last_byte_hex "$hex")"
  expect_exact "live_pkcs8_${safe}_default" 0 "PKCS8_OK alg=${code} fmt=both ver=0 hasSeed=true hasPk=true expLen=${expLen} pkLen=${pkLen}" \
    "$BIN" --decode-pkcs8-hex default "$hex"
  check_pub_exact_against_ossl_key "live_pkcs8_${safe}" "-in ${safe}.pem" "$hex" "$pkLen"
  expect_exact "live_pkcs8_${safe}_tamper" 1 "PKCS8_ERR code=206" \
    "$BIN" --decode-pkcs8-hex default "$bad_hex"
  if [[ "$cnsaMode" == "cnsa_block" ]]; then
    expect_exact "live_pkcs8_${safe}_cnsa20" 1 "PKCS8_ERR code=101" "$BIN" --decode-pkcs8-hex cnsa20 "$hex"
  else
    expect_exact "live_pkcs8_${safe}_cnsa20" 0 "PKCS8_OK alg=${code} fmt=both ver=0 hasSeed=true hasPk=true expLen=${expLen} pkLen=${pkLen}" \
      "$BIN" --decode-pkcs8-hex cnsa20 "$hex"
  fi
done

run_live_sig_case() {
  local alg="$1" leaf="$2" fmt="$3" hasSeed="$4" expLen="$5" pkLen="$6" cnsaAllowed="$7"
  local safe="${alg//-/_}"
  openssl genpkey -algorithm "$alg" -out "${safe}.key"
  local khex bad_khex
  khex="$(pem_to_der_hex "${safe}.key")"
  bad_khex="$(flip_last_byte_hex "$khex")"
  expect_exact "live_pkcs8_${safe}_ok" 0 "PKCS8_OK alg=${leaf} fmt=${fmt} ver=0 hasSeed=${hasSeed} hasPk=true expLen=${expLen} pkLen=${pkLen}" \
    "$BIN" --decode-pkcs8-hex default "$khex"
  check_pub_exact_against_ossl_key "live_pkcs8_${safe}" "-in ${safe}.key" "$khex" "$pkLen"
  expect_exact "live_pkcs8_${safe}_tamper" 1 "PKCS8_ERR code=206" \
    "$BIN" --decode-pkcs8-hex default "$bad_khex"
  if [[ "$cnsaAllowed" == "1" ]]; then
    expect_exact "live_pkcs8_${safe}_cnsa20" 0 "PKCS8_OK alg=${leaf} fmt=${fmt} ver=0 hasSeed=${hasSeed} hasPk=true expLen=${expLen} pkLen=${pkLen}" \
      "$BIN" --decode-pkcs8-hex cnsa20 "$khex"
  else
    expect_exact "live_pkcs8_${safe}_cnsa20" 1 "PKCS8_ERR code=101" "$BIN" --decode-pkcs8-hex cnsa20 "$khex"
  fi

  openssl req -new -key "${safe}.key" -subj "/CN=SafeSSL-${alg}" -outform DER -out "${safe}.csr.der"
  local chex bad_chex
  chex="$(file_to_hex "${safe}.csr.der")"
  bad_chex="$(flip_last_byte_hex "$chex")"
  hex_to_file "$bad_chex" "${safe}_bad.csr.der"
  check_ossl_csr_verify "live_csr_${safe}" "$alg" "${safe}.csr.der" "${safe}_bad.csr.der"
  expect_exact "live_csr_${safe}_safessl_ok" 0 "CSR_OK alg=${leaf} attrs=0 exts=0 pkLen=${pkLen}" \
    "$BIN" --verify-csr-hex default "$chex"
  expect_exact "live_csr_${safe}_safessl_tamper" 1 "CSR_ERR code=213" \
    "$BIN" --verify-csr-hex default "$bad_chex"
  if [[ "$cnsaAllowed" == "1" ]]; then
    expect_exact "live_csr_${safe}_safessl_cnsa20" 0 "CSR_OK alg=${leaf} attrs=0 exts=0 pkLen=${pkLen}" \
      "$BIN" --verify-csr-hex cnsa20 "$chex"
  else
    expect_exact "live_csr_${safe}_safessl_cnsa20" 1 "CSR_ERR code=101" \
      "$BIN" --verify-csr-hex cnsa20 "$chex"
  fi
}

run_live_sig_case "ML-DSA-44"          17 both       true  2560 1312 0
run_live_sig_case "ML-DSA-65"          18 both       true  4032 1952 0
run_live_sig_case "ML-DSA-87"          19 both       true  4896 2592 1
run_live_sig_case "SLH-DSA-SHA2-128s"  20 raw_slhdsa false 64   32   0
run_live_sig_case "SLH-DSA-SHA2-128f"  21 raw_slhdsa false 64   32   0
run_live_sig_case "SLH-DSA-SHA2-192s"  22 raw_slhdsa false 96   48   0
run_live_sig_case "SLH-DSA-SHA2-192f"  23 raw_slhdsa false 96   48   0
run_live_sig_case "SLH-DSA-SHA2-256s"  24 raw_slhdsa false 128  64   0
run_live_sig_case "SLH-DSA-SHA2-256f"  25 raw_slhdsa false 128  64   0
run_live_sig_case "SLH-DSA-SHAKE-128s" 26 raw_slhdsa false 64   32   0
run_live_sig_case "SLH-DSA-SHAKE-128f" 27 raw_slhdsa false 64   32   0
run_live_sig_case "SLH-DSA-SHAKE-192s" 28 raw_slhdsa false 96   48   0
run_live_sig_case "SLH-DSA-SHAKE-192f" 29 raw_slhdsa false 96   48   0
run_live_sig_case "SLH-DSA-SHAKE-256s" 30 raw_slhdsa false 128  64   0
run_live_sig_case "SLH-DSA-SHAKE-256f" 31 raw_slhdsa false 128  64   0

openssl req -new -key ML_DSA_87.key -subj "/CN=SafeSSL-SAN-CSR" -addext "subjectAltName=DNS:pq-oracle.safessl.test" -outform DER -out mldsa87_san.csr.der
mldsa87_san_hex="$(file_to_hex mldsa87_san.csr.der)"
expect_exact "live_csr_mldsa87_san_cnsa20" 0 "CSR_OK alg=19 attrs=1 exts=1 pkLen=2592" \
  "$BIN" --verify-csr-hex cnsa20 "$mldsa87_san_hex"

# Explicit openssl pkcs8 CLI command alignment (forward: OpenSSL pkcs8 -topk8 -nocrypt -> SafeSSL)
openssl pkcs8 -topk8 -nocrypt -in ML_DSA_87.key -outform DER -out mldsa87_pkcs8_cmd.der
mldsa87_pkcs8_cmd_hex="$(file_to_hex mldsa87_pkcs8_cmd.der)"
expect_exact "live_pkcs8_cmd_mldsa87_cnsa20" 0 "PKCS8_OK alg=19 fmt=both ver=0 hasSeed=true hasPk=true expLen=4896 pkLen=2592" \
  "$BIN" --decode-pkcs8-hex cnsa20 "$mldsa87_pkcs8_cmd_hex"
check_pub_exact_against_ossl_key "live_pkcs8_cmd_mldsa87" "-in ML_DSA_87.key" "$mldsa87_pkcs8_cmd_hex" 2592

openssl pkcs8 -topk8 -nocrypt -in ML_KEM_1024.pem -outform DER -out mlkem1024_pkcs8_cmd.der
mlkem1024_pkcs8_cmd_hex="$(file_to_hex mlkem1024_pkcs8_cmd.der)"
expect_exact "live_pkcs8_cmd_mlkem1024_cnsa20" 0 "PKCS8_OK alg=1024 fmt=both ver=0 hasSeed=true hasPk=true expLen=3168 pkLen=1568" \
  "$BIN" --decode-pkcs8-hex cnsa20 "$mlkem1024_pkcs8_cmd_hex"
check_pub_exact_against_ossl_key "live_pkcs8_cmd_mlkem1024" "-in ML_KEM_1024.pem" "$mlkem1024_pkcs8_cmd_hex" 1568

openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out rsa.key 2>/dev/null
openssl req -new -key rsa.key -subj "/CN=Classical-RSA" -outform DER -out rsa.csr.der 2>/dev/null
expect_exact "live_neg_rsa_pkcs8" 1 "PKCS8_ERR code=102" "$BIN" --decode-pkcs8-hex default "$(pem_to_der_hex rsa.key)"
expect_exact "live_neg_rsa_csr"   1 "CSR_ERR code=102"   "$BIN" --verify-csr-hex default "$(file_to_hex rsa.csr.der)"

openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out ec.key 2>/dev/null
openssl req -new -key ec.key -subj "/CN=Classical-P256" -outform DER -out ec.csr.der 2>/dev/null
expect_exact "live_neg_ec_pkcs8" 1 "PKCS8_ERR code=102" "$BIN" --decode-pkcs8-hex default "$(pem_to_der_hex ec.key)"
expect_exact "live_neg_ec_csr"   1 "CSR_ERR code=102"   "$BIN" --verify-csr-hex default "$(file_to_hex ec.csr.der)"

echo "=== 3. Reverse Direction: SafeSSL -> OpenSSL 4.1.1 (Byte-Exact Key Match + Complete 12-Set SLH-DSA Matrix) ==="
SEED32="000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
SEED48="${SEED32}202122232425262728292a2b2c2d2e2f"
SEED64="${SEED48}303132333435363738393a3b3c3d3e3f"
SEED72="${SEED64}4041424344454647"
SEED96="${SEED64}${SEED32}"

check_rev_pkcs8_kem() {
  local alg="$1" fmt="$2" pk_len="$3"
  local safe="${alg//-/_}_${fmt}"
  "$BIN" --encode-pkcs8-hex "$alg" "$fmt" "$SEED64" > "rev_${safe}.hex"
  local der_hex
  der_hex="$(tr -d '\r\n' < "rev_${safe}.hex")"
  hex_to_file "$der_hex" "rev_${safe}.der"
  # Byte-exact public key match: OpenSSL pkey -pubout vs SafeSSL --pkcs8-pub-hex!
  openssl pkey -inform DER -in "rev_${safe}.der" -pubout -outform DER -out "rev_${safe}.pub.spki.der" 2>/dev/null
  spki_der_to_raw_pub "rev_${safe}.pub.spki.der" "$pk_len" "rev_${safe}.ossl.pub.bin"
  "$BIN" --pkcs8-pub-hex "$der_hex" > "rev_${safe}.safessl.pub.hex"
  hex_to_file "$(tr -d '\r\n' < "rev_${safe}.safessl.pub.hex")" "rev_${safe}.safessl.pub.bin"
  echo "[rev_pkcs8_${safe}_pub_exact] bytes=$(wc -c < "rev_${safe}.ossl.pub.bin") sha256=$(sha256sum "rev_${safe}.ossl.pub.bin" | awk '{print $1}')"
  cmp -s "rev_${safe}.ossl.pub.bin" "rev_${safe}.safessl.pub.bin"
}

check_rev_pkcs8_kem "ML-KEM-768"  seed     1184
check_rev_pkcs8_kem "ML-KEM-768"  expanded 1184
check_rev_pkcs8_kem "ML-KEM-768"  both     1184
check_rev_pkcs8_kem "ML-KEM-1024" seed     1568
check_rev_pkcs8_kem "ML-KEM-1024" expanded 1568
check_rev_pkcs8_kem "ML-KEM-1024" both     1568

check_rev_pkcs8_sig() {
  local alg="$1" fmt="$2" seed="$3" pk_len="$4" check_pub="$5" exp_len="${6:-0}"
  local safe="${alg//-/_}_${fmt}"
  "$BIN" --encode-pkcs8-hex "$alg" "$fmt" "$seed" > "rev_${safe}.hex"
  local der_hex
  der_hex="$(tr -d '\r\n' < "rev_${safe}.hex")"
  hex_to_file "$der_hex" "rev_${safe}.der"
  if [[ "$check_pub" == "1" ]]; then
    openssl pkey -inform DER -in "rev_${safe}.der" -pubout -outform DER -out "rev_${safe}.pub.spki.der" 2>/dev/null
    spki_der_to_raw_pub "rev_${safe}.pub.spki.der" "$pk_len" "rev_${safe}.ossl.pub.bin"
    "$BIN" --pkcs8-pub-hex "$der_hex" > "rev_${safe}.safessl.pub.hex"
    hex_to_file "$(tr -d '\r\n' < "rev_${safe}.safessl.pub.hex")" "rev_${safe}.safessl.pub.bin"
    echo "[rev_pkcs8_${safe}_pub_exact] bytes=$(wc -c < "rev_${safe}.ossl.pub.bin") sha256=$(sha256sum "rev_${safe}.ossl.pub.bin" | awk '{print $1}')"
    cmp -s "rev_${safe}.ossl.pub.bin" "rev_${safe}.safessl.pub.bin"
  elif [[ "$exp_len" -gt 0 ]]; then
    # Expanded-only ML-DSA: compare SafeSSL --pkcs8-exp-hex byte-for-byte against OpenSSL re-exported expanded key!
    openssl pkey -inform DER -in "rev_${safe}.der" -outform DER -out "rev_${safe}.ossl.reexp.der" 2>/dev/null
    check_exp_exact_against_der "rev_pkcs8_${safe}" "rev_${safe}.ossl.reexp.der" "$der_hex" "$exp_len"
  fi
  # Prove OpenSSL 4.1.1 loads SafeSSL's PKCS#8 private key AND signs a live CSR with it!
  openssl req -new -keyform DER -key "rev_${safe}.der" -subj "/CN=RevKey-${alg}" -outform DER -out "rev_key_${safe}.csr.der" 2>/dev/null
  local ok_got="${WORKDIR}/rev_key_${safe}.got"
  local ok_want="${WORKDIR}/rev_key_${safe}.want"
  set +e
  openssl req -inform DER -in "rev_key_${safe}.csr.der" -verify -noout > "$ok_got" 2>&1
  local rev_sig_rc=$?
  set -e
  printf 'Certificate request self-signature verify OK\n' > "$ok_want"
  echo "[rev_pkcs8_${safe}_ossl_sign_verify] rc=$rev_sig_rc bytes=$(wc -c < "$ok_got") $(cat "$ok_got")"
  test "$rev_sig_rc" -eq 0
  cmp -s "$ok_got" "$ok_want"
}

check_rev_pkcs8_sig "ML-DSA-44"          seed     "$SEED32" 1312 1
check_rev_pkcs8_sig "ML-DSA-44"          expanded "$SEED32" 1312 0 2560
check_rev_pkcs8_sig "ML-DSA-44"          both     "$SEED32" 1312 1
check_rev_pkcs8_sig "ML-DSA-65"          seed     "$SEED32" 1952 1
check_rev_pkcs8_sig "ML-DSA-65"          expanded "$SEED32" 1952 0 4032
check_rev_pkcs8_sig "ML-DSA-65"          both     "$SEED32" 1952 1
check_rev_pkcs8_sig "ML-DSA-87"          seed     "$SEED32" 2592 1
check_rev_pkcs8_sig "ML-DSA-87"          expanded "$SEED32" 2592 0 4896
check_rev_pkcs8_sig "ML-DSA-87"          both     "$SEED32" 2592 1

# ALL 12 RFC 9909 SLH-DSA sets reverse PKCS#8 (byte-exact pub match + OpenSSL live CSR sign/verify)
check_rev_pkcs8_sig "SLH-DSA-SHA2-128s"  raw "$SEED48" 32 1
check_rev_pkcs8_sig "SLH-DSA-SHA2-128f"  raw "$SEED48" 32 1
check_rev_pkcs8_sig "SLH-DSA-SHA2-192s"  raw "$SEED72" 48 1
check_rev_pkcs8_sig "SLH-DSA-SHA2-192f"  raw "$SEED72" 48 1
check_rev_pkcs8_sig "SLH-DSA-SHA2-256s"  raw "$SEED96" 64 1
check_rev_pkcs8_sig "SLH-DSA-SHA2-256f"  raw "$SEED96" 64 1
check_rev_pkcs8_sig "SLH-DSA-SHAKE-128s" raw "$SEED48" 32 1
check_rev_pkcs8_sig "SLH-DSA-SHAKE-128f" raw "$SEED48" 32 1
check_rev_pkcs8_sig "SLH-DSA-SHAKE-192s" raw "$SEED72" 48 1
check_rev_pkcs8_sig "SLH-DSA-SHAKE-192f" raw "$SEED72" 48 1
check_rev_pkcs8_sig "SLH-DSA-SHAKE-256s" raw "$SEED96" 64 1
check_rev_pkcs8_sig "SLH-DSA-SHAKE-256f" raw "$SEED96" 64 1

# Explicit openssl pkcs8 CLI command alignment (reverse: SafeSSL DER -> OpenSSL pkcs8 -inform DER -nocrypt -> PEM -> DER -> SafeSSL)
for rpair in "ML_DSA_87:19:both:4896:2592" "ML_KEM_1024:1024:both:3168:1568"; do
  IFS=: read -r rsafe rcode rfmt rexp rpk <<< "$rpair"
  openssl pkcs8 -inform DER -nocrypt -in "rev_${rsafe}_seed.der" -out "rev_${rsafe}_pkcs8_cmd.pem"
  openssl pkcs8 -topk8 -nocrypt -in "rev_${rsafe}_pkcs8_cmd.pem" -outform DER -out "rev_${rsafe}_pkcs8_cmd_rt.der"
  rt_hex="$(file_to_hex "rev_${rsafe}_pkcs8_cmd_rt.der")"
  expect_exact "rev_pkcs8_cmd_${rsafe}_rt" 0 "PKCS8_OK alg=${rcode} fmt=${rfmt} ver=0 hasSeed=true hasPk=true expLen=${rexp} pkLen=${rpk}" \
    "$BIN" --decode-pkcs8-hex cnsa20 "$rt_hex"
  "$BIN" --pkcs8-pub-hex "$rt_hex" > "rev_${rsafe}_pkcs8_cmd_rt.pub.hex"
  hex_to_file "$(tr -d '\r\n' < "rev_${rsafe}_pkcs8_cmd_rt.pub.hex")" "rev_${rsafe}_pkcs8_cmd_rt.pub.bin"
  echo "[rev_pkcs8_cmd_${rsafe}_pub_exact] bytes=$(wc -c < "rev_${rsafe}_pkcs8_cmd_rt.pub.bin") sha256=$(sha256sum "rev_${rsafe}_pkcs8_cmd_rt.pub.bin" | awk '{print $1}')"
  cmp -s "rev_${rsafe}_pkcs8_cmd_rt.pub.bin" "rev_${rsafe}_seed.safessl.pub.bin"
done

check_rev_csr() {
  local alg="$1" seed="$2" leaf="$3" pk_len="$4" ref_fmt="$5"
  local safe="${alg//-/_}"
  "$BIN" --gen-csr-hex "$alg" "$seed" "SafeSSL-Generated-${alg}" > "rev_csr_${safe}.hex"
  local chex bad_chex
  chex="$(tr -d '\r\n' < "rev_csr_${safe}.hex")"
  bad_chex="$(flip_last_byte_hex "$chex")"
  hex_to_file "$chex" "rev_csr_${safe}.der"
  hex_to_file "$bad_chex" "rev_csr_${safe}_bad.der"
  check_ossl_csr_verify "rev_csr_${safe}" "$alg" "rev_csr_${safe}.der" "rev_csr_${safe}_bad.der"
  # Byte-exact cmp -s between CSR public key extracted by OpenSSL and expected deterministic public key from rev PKCS#8!
  openssl req -inform DER -in "rev_csr_${safe}.der" -pubkey -noout 2>/dev/null \
    | openssl pkey -pubin -outform DER -out "rev_csr_${safe}.ossl.spki.der" 2>/dev/null
  spki_der_to_raw_pub "rev_csr_${safe}.ossl.spki.der" "$pk_len" "rev_csr_${safe}.ossl.pub.bin"
  echo "[rev_csr_${safe}_pub_exact] bytes=$(wc -c < "rev_csr_${safe}.ossl.pub.bin") sha256=$(sha256sum "rev_csr_${safe}.ossl.pub.bin" | awk '{print $1}')"
  cmp -s "rev_csr_${safe}.ossl.pub.bin" "rev_${safe}_${ref_fmt}.safessl.pub.bin"
  expect_exact "rev_csr_${safe}_safessl_rt" 0 "CSR_OK alg=${leaf} attrs=0 exts=0 pkLen=${pk_len}" \
    "$BIN" --verify-csr-hex default "$chex"
  expect_exact "rev_csr_${safe}_safessl_tamper" 1 "CSR_ERR code=213" \
    "$BIN" --verify-csr-hex default "$bad_chex"
}

check_rev_csr "ML-DSA-44"          "$SEED32" 17 1312 seed
check_rev_csr "ML-DSA-65"          "$SEED32" 18 1952 seed
check_rev_csr "ML-DSA-87"          "$SEED32" 19 2592 seed
check_rev_csr "SLH-DSA-SHA2-128s"  "$SEED48" 20 32   raw
check_rev_csr "SLH-DSA-SHA2-128f"  "$SEED48" 21 32   raw
check_rev_csr "SLH-DSA-SHA2-192s"  "$SEED72" 22 48   raw
check_rev_csr "SLH-DSA-SHA2-192f"  "$SEED72" 23 48   raw
check_rev_csr "SLH-DSA-SHA2-256s"  "$SEED96" 24 64   raw
check_rev_csr "SLH-DSA-SHA2-256f"  "$SEED96" 25 64   raw
check_rev_csr "SLH-DSA-SHAKE-128s" "$SEED48" 26 32   raw
check_rev_csr "SLH-DSA-SHAKE-128f" "$SEED48" 27 32   raw
check_rev_csr "SLH-DSA-SHAKE-192s" "$SEED72" 28 48   raw
check_rev_csr "SLH-DSA-SHAKE-192f" "$SEED72" 29 48   raw
check_rev_csr "SLH-DSA-SHAKE-256s" "$SEED96" 30 64   raw
check_rev_csr "SLH-DSA-SHAKE-256f" "$SEED96" 31 64   raw

echo "=== 4. FN-DSA-512 & FN-DSA-1024 Admitted PKCS#8 + PKCS#10 CSR E2E + ePrint 2026/1531 Rejection ==="
FNDSA_KAT="$(realpath "$SCRIPT_DIR/../../Fidelity.Cryptography/artifacts/upstream-cache/fixed-point-fndsa-fxp-falcon-py/84002969906f4ec97964bc1eccc3f252e29b77d8/scripts/sign_KAT.py")"
echo "FNDSA_KAT_SHA256 $(sha256sum "$FNDSA_KAT" | awk '{print $1}')"

extract_kat_entry() {
  local sec_name="$1" target_idx="$2"
  SEC="$sec_name" IDX="$target_idx" perl -0777 -ne '
    my $sn = $ENV{SEC}; my $ti = $ENV{IDX};
    if (/$sn\s*=\s*\[(.*?)\n\]/s) {
      my $sec = $1;
      my $idx = 0;
      while ($sec =~ /\{([^}]+)\}/gs) {
        if ($idx == $ti) {
          my $b = $1;
          my %m;
          for my $k (qw(f g F G)) {
            if ($b =~ /"$k"\s*:\s*\[([^\]]+)\]/s) {
              my @vals = grep { length } split /[\s,]+/, $1;
              $m{$k} = join("", map { sprintf("%02x", ($_ + 256) & 255) } @vals);
            }
          }
          print "$m{f} $m{g} $m{F} $m{G}\n";
          last;
        }
        $idx++;
      }
    }
  ' "$FNDSA_KAT"
}

read -r fn512_f fn512_g fn512_F fn512_G < <(extract_kat_entry "sign_KAT512" 1)
expect_exact "fndsa512_admitted_pkcs8_and_csr_e2e" 0 "FNDSA_PKCS8_AND_CSR_E2E_OK alg=512 pkLen=897 cnsa=101 tamper=213" \
  "$BIN" --fndsa-csr-e2e 512 admitted "$fn512_f" "$fn512_g" "$fn512_F" "$fn512_G"

read -r fn1024_f fn1024_g fn1024_F fn1024_G < <(extract_kat_entry "sign_KAT1024" 4)
expect_exact "fndsa1024_admitted_pkcs8_and_csr_e2e" 0 "FNDSA_PKCS8_AND_CSR_E2E_OK alg=1024 pkLen=1793 cnsa=101 tamper=213" \
  "$BIN" --fndsa-csr-e2e 1024 admitted "$fn1024_f" "$fn1024_g" "$fn1024_F" "$fn1024_G"

# ePrint 2026/1531 rejected key (sign_KAT512[0] satisfies fG-gF=q but fails admissibility filter) -> MUST be rejected (code=215)!
read -r rej_f rej_g rej_F rej_G < <(extract_kat_entry "sign_KAT512" 0)
expect_exact "fndsa512_unfiltered_eprint_rejected" 0 "FNDSA_REJECT_OK alg=512 code=215" \
  "$BIN" --fndsa-csr-e2e 512 reject "$rej_f" "$rej_g" "$rej_F" "$rej_G"

echo "ALL_BIDIRECTIONAL_OPENSSL_411_PKCS8_PKCS10_ORACLES_PASSED"
