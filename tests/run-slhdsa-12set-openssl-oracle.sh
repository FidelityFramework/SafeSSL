#!/usr/bin/env bash
# Repeatable Live OpenSSL 4.1.1 Full 12-Set RFC 9909 SLH-DSA + ML-DSA-65 Certificate Oracle (SafeSSL#23)
# Generates live self-signed X.509v3 certificates for ALL 12 RFC 9909 SLH-DSA parameter sets (leaves 20..31)
# plus ML-DSA-65 (leaf 18), cryptographically verifies each self-signature with OpenSSL 4.1.1 (-check_ss_sig)
# AND SafeSSL.PkixTests --verify-hex, and asserts OpenSSL-side + SafeSSL-side 1-bit tamper rejection plus CNSA-2.0 refusal.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BIN="$(realpath "${1:-$SCRIPT_DIR/build/SafeSSL.PkixTests}")"
ORACLE_REPO="$(realpath "${2:-$SCRIPT_DIR/../../openssl-oracle}")"
WORKDIR="$(mktemp -d -t safessl-23-slhdsa-oracle.XXXXXX)"
trap 'rm -rf "$WORKDIR"' EXIT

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

cat > cert.cnf <<'EOF'
[req]
distinguished_name = dn
prompt = no
x509_extensions = v3_ca

[dn]
CN = SafeSSL PQ Oracle CA

[v3_ca]
basicConstraints = critical, CA:TRUE
EOF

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

to_hex() { openssl x509 -in "$1" -outform DER | od -An -tx1 -v | tr -d ' \n'; }

flip_last_byte_hex() {
  local h="$1"
  local len=${#h}
  local prefix="${h:0:$((len - 2))}"
  local last="${h:$((len - 2)):2}"
  local flipped
  flipped=$(printf '%02x' "$(( 0x$last ^ 1 ))")
  printf '%s%s' "$prefix" "$flipped"
}

hex_to_file() {
  perl -e 'print pack("H*", $ARGV[0])' "$1" > "$2"
}

run_alg_case() {
  local alg="$1" leaf="$2"
  local safe_name="${alg//-/_}"
  openssl genpkey -algorithm "$alg" -out "${safe_name}.key"
  openssl req -new -x509 -key "${safe_name}.key" -days 365 -config cert.cnf -out "${safe_name}.pem"
  local csha
  csha="$(sha256sum "${safe_name}.pem" | awk '{print $1}')"
  echo "FIXTURE_SHA256 $alg leaf=$leaf $csha"

  # OpenSSL-side cryptographic self-signature verification (-check_ss_sig required for self-signed roots!)
  local ossl_pos_got="${WORKDIR}/${safe_name}_pos.got"
  local ossl_pos_want="${WORKDIR}/${safe_name}_pos.want"
  set +e
  openssl verify -check_ss_sig -CAfile "${safe_name}.pem" "${safe_name}.pem" > "$ossl_pos_got" 2>&1
  local ossl_pos_rc=$?
  set -e
  printf '%s: OK\n' "${safe_name}.pem" > "$ossl_pos_want"
  echo "[${alg}_openssl_verify_ss_sig] rc=$ossl_pos_rc bytes=$(wc -c < "$ossl_pos_got") $(cat "$ossl_pos_got")"
  test "$ossl_pos_rc" -eq 0
  cmp -s "$ossl_pos_got" "$ossl_pos_want"

  local hex
  hex="$(to_hex "${safe_name}.pem")"
  local bad_hex
  bad_hex="$(flip_last_byte_hex "$hex")"
  hex_to_file "$bad_hex" "${safe_name}_bad.der"
  openssl x509 -inform DER -in "${safe_name}_bad.der" -out "${safe_name}_bad.pem"

  # Discriminating OpenSSL-side 1-bit tamper rejection with -check_ss_sig (exact rc=2 + byte-exact normalized diagnostic)
  local ossl_bad_raw="${WORKDIR}/${safe_name}_bad.raw"
  local ossl_bad_norm="${WORKDIR}/${safe_name}_bad.norm"
  local ossl_bad_want="${WORKDIR}/${safe_name}_bad.want"
  set +e
  openssl verify -check_ss_sig -CAfile "${safe_name}_bad.pem" "${safe_name}_bad.pem" > "$ossl_bad_raw" 2>&1
  local ossl_bad_rc=$?
  set -e
  sed -E 's/^[0-9A-Fa-f]{16}:error:/<ERRCTX>:error:/' "$ossl_bad_raw" > "$ossl_bad_norm"
  local provider_tail=""
  if [[ "$alg" == SLH-DSA-* ]]; then
    provider_tail="OpenSSL ${alg} implementation"
  fi
  printf '%s\n%s\n%s\n%s\n%s\n' \
    "CN=SafeSSL PQ Oracle CA" \
    "error 7 at 0 depth lookup: certificate signature failure" \
    "error ${safe_name}_bad.pem: verification failed" \
    "<ERRCTX>:error:030000EA:digital envelope routines:EVP_DigestVerify:provider signature failure:crypto/evp/m_sigver.c:570:${alg} digest_verify:${provider_tail}" \
    "<ERRCTX>:error:06880006:asn1 encoding routines:item_verify:EVP lib:crypto/asn1/a_verify.c:204:" > "$ossl_bad_want"
  echo "[${alg}_openssl_tamper_ss_sig] rc=$ossl_bad_rc bytes=$(wc -c < "$ossl_bad_norm")"
  sed "s/^/[${alg}_openssl_tamper_ss_sig_diag] /" "$ossl_bad_norm"
  test "$ossl_bad_rc" -eq 2
  cmp -s "$ossl_bad_norm" "$ossl_bad_want"

  expect_exact "${alg}_safessl_default_ok" 0 "VERIFY_OK alg=${leaf} isCa=true ku=0 eku=0 san=0 ski=0 aki=0 ncPerm=0" \
    "$BIN" --verify-hex default "$hex"
  expect_exact "${alg}_safessl_cnsa20_blocked" 1 "VERIFY_ERR code=101" \
    "$BIN" --verify-hex cnsa20 "$hex"
  expect_exact "${alg}_safessl_tamper_sig" 1 "VERIFY_ERR code=13" \
    "$BIN" --verify-hex default "$bad_hex"
}

echo "=== Live OpenSSL 4.1.1 ML-DSA-65 + All 12 RFC 9909 SLH-DSA Parameter Sets ==="
run_alg_case "ML-DSA-65"           18
run_alg_case "SLH-DSA-SHA2-128s"   20
run_alg_case "SLH-DSA-SHA2-128f"   21
run_alg_case "SLH-DSA-SHA2-192s"   22
run_alg_case "SLH-DSA-SHA2-192f"   23
run_alg_case "SLH-DSA-SHA2-256s"   24
run_alg_case "SLH-DSA-SHA2-256f"   25
run_alg_case "SLH-DSA-SHAKE-128s"  26
run_alg_case "SLH-DSA-SHAKE-128f"  27
run_alg_case "SLH-DSA-SHAKE-192s"  28
run_alg_case "SLH-DSA-SHAKE-192f"  29
run_alg_case "SLH-DSA-SHAKE-256s"  30
run_alg_case "SLH-DSA-SHAKE-256f"  31

echo "ALL_13_LIVE_OPENSSL_411_PQ_CERT_ORACLES_PASSED"
