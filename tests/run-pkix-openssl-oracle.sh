#!/usr/bin/env bash
# Reproducible Live OpenSSL 4.1.1 PQ-Adapted Oracle Harness for SafrSSL#5
# Exercises PQ-adapted subsets of OpenSSL test/recipes/{25-test_verify,25-test_crl,80-test_ocsp,82-test_ocsp_cert_chain,60-test_x509_time,60-test_x509_dup_cert,60-test_x509_check_cert_pkey}
# plus independent OpenSSL SHA-256 verification of the 4-leaf RFC 9162 / PLANTS MTC reference tree.
# Uses an owned mktemp -d workspace with safe EXIT trap (zero destructive deletion of caller paths).
set -euo pipefail

BIN="$(realpath "${1:-$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/build/SafrSSL.PkixChainTests}")"
ORACLE_REPO="$(realpath "${2:-/home/hhh/repos/openssl-oracle}")"
WORKDIR="$(mktemp -d -t safrssl-5-oracle.XXXXXX)"
trap 'rm -rf "$WORKDIR"' EXIT

PAST_UTC="20200101000000"
FUTURE_UTC="20350101000000"

mkdir -p "$WORKDIR/demoCA/newcerts"
cd "$WORKDIR"
touch demoCA/index.txt
echo 01 > demoCA/serial
echo 01 > demoCA/crlnumber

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

cat > ca.cnf <<EOF
[ca]
default_ca = CA_default

[CA_default]
dir = $WORKDIR/demoCA
database = \$dir/index.txt
new_certs_dir = \$dir/newcerts
serial = \$dir/serial
crlnumber = \$dir/crlnumber
certificate = $WORKDIR/inter.pem
private_key = $WORKDIR/inter.key
default_md = default
default_days = 365
default_crl_days = 30
policy = policy_anything
copy_extensions = copy
crl_extensions = crl_ext

[policy_anything]
commonName = supplied

[crl_ext]
authorityKeyIdentifier = keyid:always

[req]
distinguished_name = dn
prompt = no

[dn]
CN = placeholder

[v3_root]
basicConstraints = critical, CA:TRUE, pathlen:1
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash

[v3_inter]
basicConstraints = critical, CA:TRUE, pathlen:0
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always
nameConstraints = critical, permitted;DNS:.safrssl.dev, excluded;DNS:bad.safrssl.dev, permitted;IP:10.0.0.0/255.0.0.0, excluded;IP:10.99.0.0/255.255.0.0

[v3_leaf]
basicConstraints = CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = DNS:api.safrssl.dev, DNS:*.svc.safrssl.dev, IP:10.1.2.3

[v3_bad_nc_leaf]
basicConstraints = CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = DNS:bad.safrssl.dev

[v3_ocsp]
basicConstraints = CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = OCSPSigning
EOF

# Generate 3-tier ML-DSA-65 PKI + bad-NC leaf + delegated OCSP responder + rogue-signed leaf (same issuer DN, wrong signing key!)
openssl genpkey -algorithm ML-DSA-65 -out root.key
openssl req -new -x509 -key root.key -subj "/CN=OpenSSL PQ Root" -days 365 -config ca.cnf -extensions v3_root -out root.pem

openssl genpkey -algorithm ML-DSA-65 -out inter.key
openssl req -new -key inter.key -subj "/CN=OpenSSL PQ Inter" -config ca.cnf -out inter.csr
openssl x509 -req -in inter.csr -CA root.pem -CAkey root.key -CAcreateserial -days 365 -extfile ca.cnf -extensions v3_inter -out inter.pem 2>/dev/null

openssl genpkey -algorithm ML-DSA-65 -out leaf.key
openssl req -new -key leaf.key -subj "/CN=api.safrssl.dev" -config ca.cnf -out leaf.csr
openssl ca -batch -config ca.cnf -in leaf.csr -extensions v3_leaf -out leaf.pem 2>/dev/null

openssl genpkey -algorithm ML-DSA-65 -out badnc.key
openssl req -new -key badnc.key -subj "/CN=bad.safrssl.dev" -config ca.cnf -out badnc.csr
openssl ca -batch -config ca.cnf -in badnc.csr -extensions v3_bad_nc_leaf -out badnc.pem 2>/dev/null

openssl genpkey -algorithm ML-DSA-65 -out ocsp.key
openssl req -new -key ocsp.key -subj "/CN=OpenSSL PQ OCSP" -config ca.cnf -out ocsp.csr
openssl ca -batch -config ca.cnf -in ocsp.csr -extensions v3_ocsp -out ocsp.pem 2>/dev/null

# Rogue intermediate with IDENTICAL CN="OpenSSL PQ Inter" but DIFFERENT keypair -> signs rogue_leaf.pem (exact signature failure code=13!)
openssl genpkey -algorithm ML-DSA-65 -out rogue_inter.key
openssl req -new -x509 -key rogue_inter.key -subj "/CN=OpenSSL PQ Inter" -days 365 -config ca.cnf -extensions v3_root -out rogue_inter.pem
openssl x509 -req -in leaf.csr -CA rogue_inter.pem -CAkey rogue_inter.key -CAcreateserial -days 365 -extfile ca.cnf -extensions v3_leaf -out rogue_leaf.pem 2>/dev/null

# ML-DSA-87 CNSA-2.0 chain
openssl genpkey -algorithm ML-DSA-87 -out root87.key
openssl req -new -x509 -key root87.key -subj "/CN=OpenSSL CNSA20 Root" -days 365 -config ca.cnf -extensions v3_root -out root87.pem
openssl genpkey -algorithm ML-DSA-87 -out leaf87.key
openssl req -new -key leaf87.key -subj "/CN=cnsa20.safrssl.dev" -config ca.cnf -out leaf87.csr
openssl x509 -req -in leaf87.csr -CA root87.pem -CAkey root87.key -CAcreateserial -days 365 -extfile ca.cnf -extensions v3_leaf -out leaf87.pem 2>/dev/null

# CRLs (good + revoked) & OCSP responses (SHA-256 direct/delegated, SHA-384 direct, SHA-1 retired, revoked)
openssl ca -config ca.cnf -gencrl -out crl_good.pem 2>/dev/null
openssl crl -in crl_good.pem -outform DER -out crl_good.der

openssl ocsp -sha256 -issuer inter.pem -cert leaf.pem -reqout ocsp_sha256.req
openssl ocsp -sha384 -issuer inter.pem -cert leaf.pem -reqout ocsp_sha384.req
openssl ocsp -sha1   -issuer inter.pem -cert leaf.pem -reqout ocsp_sha1.req
openssl ocsp -index demoCA/index.txt -CA inter.pem -rkey inter.key -rsigner inter.pem -resp_no_certs -ndays 7 -reqin ocsp_sha256.req -respout ocsp_direct_good.der
openssl ocsp -index demoCA/index.txt -CA inter.pem -rkey inter.key -rsigner inter.pem -resp_no_certs -ndays 7 -reqin ocsp_sha384.req -respout ocsp_direct_sha384.der
openssl ocsp -index demoCA/index.txt -CA inter.pem -rkey inter.key -rsigner inter.pem -resp_no_certs -ndays 7 -reqin ocsp_sha1.req   -respout ocsp_sha1_good.der
openssl ocsp -index demoCA/index.txt -CA inter.pem -rkey ocsp.key  -rsigner ocsp.pem  -ndays 7 -reqin ocsp_sha256.req -respout ocsp_deleg_good.der
cat root.pem inter.pem > chain_ca.pem

openssl ca -config ca.cnf -revoke leaf.pem 2>/dev/null
openssl ca -config ca.cnf -gencrl -out crl_rev.pem 2>/dev/null
openssl crl -in crl_rev.pem -outform DER -out crl_rev.der
openssl ocsp -index demoCA/index.txt -CA inter.pem -rkey inter.key -rsigner inter.pem -resp_no_certs -ndays 7 -reqin ocsp_sha256.req -respout ocsp_direct_rev.der

# Capture verification timestamp AFTER issuing all time-sensitive fixtures (add +2s slack for same-second NotBefore/producedAt)!
sleep 1
NOW_UTC="$(date -u +%Y%m%d%H%M%S)"
echo "NOW_UTC=$NOW_UTC"

echo "=== Fixture SHA-256 Manifest ==="
sha256sum root.pem inter.pem leaf.pem badnc.pem rogue_leaf.pem ocsp.pem root87.pem leaf87.pem crl_good.der crl_rev.der ocsp_direct_good.der ocsp_direct_sha384.der ocsp_deleg_good.der ocsp_direct_rev.der ocsp_sha1_good.der

to_hex() { openssl x509 -in "$1" -outform DER | od -An -tx1 -v | tr -d ' \n'; }
bin_hex() { od -An -tx1 -v "$1" | tr -d ' \n'; }

ROOT_H=$(to_hex root.pem); INTER_H=$(to_hex inter.pem); LEAF_H=$(to_hex leaf.pem); BADNC_H=$(to_hex badnc.pem); ROGUE_LEAF_H=$(to_hex rogue_leaf.pem)
ROOT87_H=$(to_hex root87.pem); LEAF87_H=$(to_hex leaf87.pem)
CRL_GOOD_H=$(bin_hex crl_good.der); CRL_REV_H=$(bin_hex crl_rev.der)
OCSP_DIR_GOOD_H=$(bin_hex ocsp_direct_good.der); OCSP_DIR_384_H=$(bin_hex ocsp_direct_sha384.der)
OCSP_DEL_GOOD_H=$(bin_hex ocsp_deleg_good.der); OCSP_DIR_REV_H=$(bin_hex ocsp_direct_rev.der); OCSP_SHA1_H=$(bin_hex ocsp_sha1_good.der)
O_ROOT_H=$(to_hex "$ORACLE_REPO/test/certs/root-ml-dsa-44-cert.pem")
O_LEAF_H=$(to_hex "$ORACLE_REPO/test/certs/server-ml-dsa-44-cert.pem")
O_RSA_ROOT_H=$(to_hex "$ORACLE_REPO/test/certs/root-cert.pem")
O_RSA_LEAF_H=$(to_hex "$ORACLE_REPO/test/certs/servercert.pem")

expect_ok() {
    local label="$1" want="$2"; shift 2
    local out
    out=$("$@" 2>&1)
    echo "[$label] SafrSSL: $out"
    test "$out" = "$want"
}
expect_err() {
    local label="$1" want="$2"; shift 2
    set +e
    local out
    out=$("$@" 2>&1)
    local rc=$?
    set -e
    echo "[$label] SafrSSL (rc=$rc): $out"
    test "$rc" -eq 1
    test "$out" = "$want"
}
expect_openssl_fail() {
    local label="$1" want="$2"; shift 2
    set +e
    local out
    out=$("$@" 2>&1)
    local rc=$?
    set -e
    echo "[$label] OpenSSL (rc=$rc): $(echo "$out" | tr '\n' ' ')"
    test "$rc" -ne 0
    echo "$out" | grep -qi "$want"
}
expect_openssl_ocsp() {
    local label="$1" want="$2"; shift 2
    local out
    out=$("$@" 2>&1)
    echo "[$label] OpenSSL: $(echo "$out" | tr '\n' ' ')"
    echo "$out" | grep -q "Response verify OK"
    echo "$out" | grep -q "$want"
}

echo "=== Suite A: PQ-adapted 25-test_verify (OpenSSL vs SafrSSL) ==="
echo -n "[A1_openssl_verify_3tier] OpenSSL: "
openssl verify -CAfile root.pem -untrusted inter.pem -verify_hostname api.safrssl.dev leaf.pem
expect_ok "A1_safrssl_verify_3tier_dns" "CHAIN_OK len=3 anchor=0" "$BIN" --verify-chain default server api.safrssl.dev "$LEAF_H" "$INTER_H" "$ROOT_H" "$NOW_UTC"

echo -n "[A2_openssl_verify_wild] OpenSSL: "
openssl verify -CAfile root.pem -untrusted inter.pem -verify_hostname foo.svc.safrssl.dev leaf.pem
expect_ok "A2_safrssl_verify_3tier_wild" "CHAIN_OK len=3 anchor=0" "$BIN" --verify-chain default server foo.svc.safrssl.dev "$LEAF_H" "$INTER_H" "$ROOT_H" "$NOW_UTC"

expect_openssl_fail "A3_openssl_verify_bad_nc" "excluded subtree violation" openssl verify -CAfile root.pem -untrusted inter.pem badnc.pem
expect_err "A3_safrssl_verify_bad_nc" "CHAIN_ERR code=19" "$BIN" --verify-chain default server bad.safrssl.dev "$BADNC_H" "$INTER_H" "$ROOT_H" "$NOW_UTC"

expect_openssl_fail "A4_openssl_verify_wrong_host" "Hostname mismatch" openssl verify -CAfile root.pem -untrusted inter.pem -verify_hostname wrong.safrssl.dev leaf.pem
expect_err "A4_safrssl_verify_wrong_host" "CHAIN_ERR code=18" "$BIN" --verify-chain default server wrong.safrssl.dev "$LEAF_H" "$INTER_H" "$ROOT_H" "$NOW_UTC"

echo -n "[A5_openssl_verify_cnsa20_87] OpenSSL: "
openssl verify -CAfile root87.pem -verify_hostname api.safrssl.dev leaf87.pem
expect_ok "A5_safrssl_verify_cnsa20_87" "CHAIN_OK len=2 anchor=0" "$BIN" --verify-chain cnsa20 server api.safrssl.dev "$LEAF87_H" none "$ROOT87_H" "$NOW_UTC"
expect_err "A6_safrssl_cnsa20_blocks_65" "CHAIN_ERR code=101" "$BIN" --verify-chain cnsa20 server api.safrssl.dev "$LEAF_H" "$INTER_H" "$ROOT_H" "$NOW_UTC"

echo -n "[A7_openssl_upstream_mldsa44] OpenSSL: "
openssl verify -CAfile "$ORACLE_REPO/test/certs/root-ml-dsa-44-cert.pem" "$ORACLE_REPO/test/certs/server-ml-dsa-44-cert.pem"
expect_ok "A7_safrssl_upstream_mldsa44" "CHAIN_OK len=2 anchor=0" "$BIN" --verify-chain default server none "$O_LEAF_H" none "$O_ROOT_H" "$NOW_UTC"

expect_err "A8_safrssl_tier_red_rsa_chain" "PARSE_ERR code=2" "$BIN" --verify-chain default server none "$O_RSA_LEAF_H" none "$O_RSA_ROOT_H" "$NOW_UTC"

echo "=== Suite B: PQ-adapted 25-test_crl (OpenSSL vs SafrSSL) ==="
echo -n "[B1_openssl_crl_verify_good] OpenSSL: "
openssl crl -in crl_good.pem -CAfile inter.pem -noout -verify 2>&1
echo -n "[B1_openssl_verify_crl_check_good] OpenSSL: "
openssl verify -CAfile root.pem -untrusted inter.pem -CRLfile crl_good.pem -crl_check leaf.pem
expect_ok "B1_safrssl_crl_good" "CRL_OK" "$BIN" --verify-crl default "$CRL_GOOD_H" "$INTER_H" "$LEAF_H" "$NOW_UTC"

expect_openssl_fail "B2_openssl_verify_crl_revoked" "certificate revoked" openssl verify -CAfile root.pem -untrusted inter.pem -CRLfile crl_rev.pem -crl_check leaf.pem
expect_err "B2_safrssl_crl_revoked" "CRL_ERR code=24" "$BIN" --verify-crl default "$CRL_REV_H" "$INTER_H" "$LEAF_H" "$NOW_UTC"

echo "=== Suite C: PQ-adapted 80-test_ocsp & 82-test_ocsp_cert_chain (OpenSSL vs SafrSSL) ==="
expect_openssl_ocsp "C1_openssl_ocsp_direct_good" "leaf.pem: good" openssl ocsp -no_nonce -sha256 -respin ocsp_direct_good.der -CAfile chain_ca.pem -issuer inter.pem -cert leaf.pem
expect_ok "C1_safrssl_ocsp_direct_good" "OCSP_OK" "$BIN" --verify-ocsp default "$OCSP_DIR_GOOD_H" "$INTER_H" "$LEAF_H" "$NOW_UTC"

expect_openssl_ocsp "C2_openssl_ocsp_direct_sha384" "leaf.pem: good" openssl ocsp -no_nonce -sha384 -respin ocsp_direct_sha384.der -CAfile chain_ca.pem -issuer inter.pem -cert leaf.pem
expect_ok "C2_safrssl_ocsp_direct_sha384" "OCSP_OK" "$BIN" --verify-ocsp default "$OCSP_DIR_384_H" "$INTER_H" "$LEAF_H" "$NOW_UTC"

expect_openssl_ocsp "C3_openssl_ocsp_deleg_good" "leaf.pem: good" openssl ocsp -no_nonce -sha256 -respin ocsp_deleg_good.der -CAfile chain_ca.pem -issuer inter.pem -cert leaf.pem
expect_ok "C3_safrssl_ocsp_deleg_good" "OCSP_OK" "$BIN" --verify-ocsp default "$OCSP_DEL_GOOD_H" "$INTER_H" "$LEAF_H" "$NOW_UTC"

expect_openssl_ocsp "C4_openssl_ocsp_direct_revoked" "leaf.pem: revoked" openssl ocsp -no_nonce -sha256 -respin ocsp_direct_rev.der -CAfile chain_ca.pem -issuer inter.pem -cert leaf.pem
expect_err "C4_safrssl_ocsp_direct_revoked" "OCSP_ERR code=24" "$BIN" --verify-ocsp default "$OCSP_DIR_REV_H" "$INTER_H" "$LEAF_H" "$NOW_UTC"

expect_openssl_ocsp "C5_openssl_ocsp_sha1_default" "leaf.pem: good" openssl ocsp -no_nonce -sha1 -respin ocsp_sha1_good.der -CAfile chain_ca.pem -issuer inter.pem -cert leaf.pem
expect_err "C5_safrssl_ocsp_sha1_retired" "OCSP_ERR code=2" "$BIN" --verify-ocsp default "$OCSP_SHA1_H" "$INTER_H" "$LEAF_H" "$NOW_UTC"

echo "=== Suite D: PQ-adapted 60-test_x509_{time,check_cert_pkey,dup_cert} (OpenSSL vs SafrSSL) ==="
expect_openssl_fail "D1_openssl_time_past" "certificate is not yet valid" openssl verify -attime 1577836800 -CAfile root.pem -untrusted inter.pem leaf.pem
expect_err "D1_safrssl_time_not_yet_valid" "CHAIN_ERR code=17" "$BIN" --verify-chain default server api.safrssl.dev "$LEAF_H" "$INTER_H" "$ROOT_H" "$PAST_UTC"

expect_openssl_fail "D2_openssl_time_future" "certificate has expired" openssl verify -attime 2051222400 -CAfile root.pem -untrusted inter.pem leaf.pem
expect_err "D2_safrssl_time_expired" "CHAIN_ERR code=16" "$BIN" --verify-chain default server api.safrssl.dev "$LEAF_H" "$INTER_H" "$ROOT_H" "$FUTURE_UTC"

expect_openssl_fail "D3_openssl_wrong_issuer_sig" "certificate signature failure" openssl verify -CAfile root.pem -untrusted inter.pem rogue_leaf.pem
expect_err "D3_safrssl_wrong_issuer_sig" "CHAIN_ERR code=13" "$BIN" --verify-chain default server api.safrssl.dev "$ROGUE_LEAF_H" "$INTER_H" "$ROOT_H" "$NOW_UTC"

cat root.pem root.pem > dup_root.pem
echo -n "[D4_openssl_dup_cert_store] OpenSSL: "
openssl verify -CAfile dup_root.pem -untrusted inter.pem leaf.pem
expect_ok "D4_safrssl_dup_root_in_store" "CHAIN_OK len=3 anchor=0" "$BIN" --verify-chain-dup-root default server api.safrssl.dev "$LEAF_H" "$INTER_H" "$ROOT_H" "$NOW_UTC"

echo "=== Suite E: Independent OpenSSL SHA-256 Verification of 4-Leaf RFC 9162 / PLANTS Reference Tree ==="
hex_to_bin() { perl -e 'print pack("H*", $ARGV[0])' "$1"; }
L0=$(printf '\x00plants-ref-leaf-0' | openssl dgst -sha256 -binary | od -An -tx1 -v | tr -d ' \n')
L1=$(printf '\x00plants-ref-leaf-1' | openssl dgst -sha256 -binary | od -An -tx1 -v | tr -d ' \n')
L2=$(printf '\x00plants-ref-leaf-2' | openssl dgst -sha256 -binary | od -An -tx1 -v | tr -d ' \n')
L3=$(printf '\x00plants-ref-leaf-3' | openssl dgst -sha256 -binary | od -An -tx1 -v | tr -d ' \n')
N01=$(hex_to_bin "01${L0}${L1}" | openssl dgst -sha256 -binary | od -An -tx1 -v | tr -d ' \n')
N23=$(hex_to_bin "01${L2}${L3}" | openssl dgst -sha256 -binary | od -An -tx1 -v | tr -d ' \n')
ROOT4=$(hex_to_bin "01${N01}${N23}" | openssl dgst -sha256 -binary | od -An -tx1 -v | tr -d ' \n')
echo "REF_ROOT4=$ROOT4"
test "$L1" = "ba31bcd06ca3942eaa11436b667e1b371105067cb1fc6663aebecf7106dcf4aa"
test "$L2" = "a9e0044474c69172f2274bf76bcbed81728c2d752e0c985ed0bcc52a9e0a7b88"
test "$N01" = "b983bd4fe0001fec19c51d2f518c021163cd77ce0b973c28f19c876719500266"
test "$N23" = "f6db8d5da21bc1d5871c11ecef31b3dd2fc67e5c67c03e1de5a4cc6063f3199d"
test "$ROOT4" = "5acb645da9263928641d8f55c74b04b1e16eb0654b7b1a58faa77cb9b57d8295"

echo "ALL_OPENSSL_411_PQ_ORACLE_SUITES_PASSED"
