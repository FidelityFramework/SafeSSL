#!/usr/bin/env bash
set -euo pipefail

# Live bidirectional OpenSSL 4.1.1 oracle for SafeSSL#28:
# - RFC 5652 PQ CMS SignedData (ML-DSA-44/65/87, SLH-DSA-SHA2-128f, SLH-DSA-SHAKE-128f; signedAttrs & -noattr; v3 SKI)
# - RFC 5083/5084/9629 PQ CMS AuthEnvelopedData + KEMRecipientInfo (ML-KEM-768/1024; HKDF-SHA256/384/512; UKM; multi-recipient)
# - Modern PKCS#12 + RFC 9579 PBMAC1 bidirectional MAC interop + Tier Red (3DES/RC2/SHA-1) & CBC refusal

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BIN="${1:-$SCRIPT_DIR/build/SafeSSL.Pkcs12CmsTests}"
ORACLE_REPO="${2:-/home/hhh/repos/openssl-oracle}"
OPENSSL_BIN="$(command -v openssl)"
mkdir -p "$SCRIPT_DIR/build"
WORKDIR="$(mktemp -d "$SCRIPT_DIR/build/p12-cms-oracle-XXXXXX")"

cleanup() {
    local rc=$?
    local shred_rc=0
    if [ -d "$WORKDIR" ]; then
        while IFS= read -r -d '' f; do
            shred -n 1 -z -u "$f" || shred_rc=$?
        done < <(find "$WORKDIR" -type f -print0)
        rmdir "$WORKDIR" || shred_rc=$?
    fi
    if [ "$rc" -ne 0 ]; then
        exit "$rc"
    fi
    exit "$shred_rc"
}
trap cleanup EXIT

OPENSSL_VER="$("$OPENSSL_BIN" version)"
OPENSSL_SHA="$(sha256sum "$OPENSSL_BIN" | awk '{print $1}')"
BIN_SHA="$(sha256sum "$BIN" | awk '{print $1}')"
ORACLE_HEAD="$(git -C "$ORACLE_REPO" rev-parse HEAD)"

echo "OPENSSL_BIN=$OPENSSL_BIN"
echo "OPENSSL_BIN_SHA256=$OPENSSL_SHA"
echo "OPENSSL_VERSION=$OPENSSL_VER"
echo "ORACLE_BINARY=$BIN"
echo "ORACLE_BINARY_SHA256=$BIN_SHA"
echo "ORACLE_REPO_HEAD=$ORACLE_HEAD"
echo "ORACLE_RECIPE=$ORACLE_REPO/test/recipes/80-test_cms.t"

if [[ "$OPENSSL_VER" != OpenSSL\ 4.1.1* ]]; then
    echo "FAIL: expected OpenSSL 4.1.1*, got $OPENSSL_VER" >&2
    exit 1
fi

PASS=0
pass() {
    local lbl="${1:-check}"
    PASS=$((PASS + 1))
    echo "PASS [$lbl]"
}

hex_of_file() {
    od -An -tx1 -v "$1" | tr -d ' \n'
}

write_bin_from_hex_file() {
    local hex_file="$1"
    local out_file="$2"
    perl -ne 's/\s+//g; print pack("H*", $_)' "$hex_file" > "$out_file"
}

assert_exact_line() {
    local label="$1"
    local got_file="$2"
    local want_str="$3"
    local want_file="$WORKDIR/want_${label}.txt"
    printf '%s\n' "$want_str" > "$want_file"
    if ! cmp -s "$got_file" "$want_file"; then
        local w_len g_len w_sha g_sha w_pfx g_pfx
        w_len="$(wc -c < "$want_file")"
        g_len="$(wc -c < "$got_file")"
        w_sha="$(sha256sum "$want_file" | awk '{print $1}')"
        g_sha="$(sha256sum "$got_file" | awk '{print $1}')"
        w_pfx="$(head -c 28 "$want_file" | tr '\n' ' ')"
        g_pfx="$(head -c 28 "$got_file" | tr '\n' ' ')"
        echo "FAIL [$label]: byte mismatch (operands redacted for key-material hygiene)" >&2
        echo "WANT prefix='${w_pfx}' len=${w_len} sha256=${w_sha}" >&2
        echo "GOT  prefix='${g_pfx}' len=${g_len} sha256=${g_sha}" >&2
        exit 1
    fi
    pass "$label"
}

run_expect_rc() {
    local label="$1"
    local want_rc="$2"
    local out_file="$3"
    shift 3
    set +e
    "$@" > "$out_file" 2>&1
    local rc=$?
    set -e
    if [ "$rc" -ne "$want_rc" ]; then
        echo "FAIL [$label]: expected rc=$want_rc got rc=$rc" >&2
        cat "$out_file" >&2
        exit 1
    fi
}

# ==============================================================================
# 0. Strict CLI negative control (unknown flag -> CLI_USAGE_ERR, rc=2)
# ==============================================================================
run_expect_rc "cli_unknown" 2 "$WORKDIR/cli_unknown.out" "$BIN" --bogus-flag
assert_exact_line "cli_unknown" "$WORKDIR/cli_unknown.out" "CLI_USAGE_ERR"

# ==============================================================================
# 1. Generate live OpenSSL 4.1.1 PQ + classical keys & certificates
# ==============================================================================
printf 'SafeSSL live OpenSSL 4.1.1 PQ CMS + PKCS#12 qualification payload.\n' > "$WORKDIR/msg.bin"
MSG_HEX="$(hex_of_file "$WORKDIR/msg.bin")"

for spec in \
    "mldsa44:ML-DSA-44" \
    "mldsa65:ML-DSA-65" \
    "mldsa87:ML-DSA-87" \
    "slh128f:SLH-DSA-SHA2-128f" \
    "slhshake128f:SLH-DSA-SHAKE-128f"; do
    tag="${spec%%:*}"
    alg="${spec##*:}"
    "$OPENSSL_BIN" genpkey -algorithm "$alg" -out "$WORKDIR/${tag}.key.pem"
    "$OPENSSL_BIN" pkey -in "$WORKDIR/${tag}.key.pem" -outform DER -out "$WORKDIR/${tag}.pkcs8.der"
    "$OPENSSL_BIN" req -x509 -key "$WORKDIR/${tag}.key.pem" -subj "/CN=SafeSSL-${tag}" -days 365 -out "$WORKDIR/${tag}.crt.pem"
    "$OPENSSL_BIN" x509 -in "$WORKDIR/${tag}.crt.pem" -outform DER -out "$WORKDIR/${tag}.crt.der"
done

# ML-KEM-768, ML-KEM-1024, and Tier Red ML-KEM-512 certificates issued by ML-DSA-87 CA
for kspec in \
    "kem768:ML-KEM-768:101" \
    "kem1024:ML-KEM-1024:102" \
    "kem512:ML-KEM-512:103"; do
    IFS=':' read -r ktag kalg kser <<< "$kspec"
    "$OPENSSL_BIN" genpkey -algorithm "$kalg" -out "$WORKDIR/${ktag}.key.pem"
    "$OPENSSL_BIN" pkey -in "$WORKDIR/${ktag}.key.pem" -outform DER -out "$WORKDIR/${ktag}.pkcs8.der"
    "$OPENSSL_BIN" pkey -in "$WORKDIR/${ktag}.key.pem" -pubout -out "$WORKDIR/${ktag}.pub.pem"
    "$OPENSSL_BIN" x509 -new -force_pubkey "$WORKDIR/${ktag}.pub.pem" \
        -subj "/CN=SafeSSL-${ktag}" -set_serial "$kser" \
        -CA "$WORKDIR/mldsa87.crt.pem" -CAkey "$WORKDIR/mldsa87.key.pem" \
        -days 365 -out "$WORKDIR/${ktag}.crt.pem"
    "$OPENSSL_BIN" x509 -in "$WORKDIR/${ktag}.crt.pem" -outform DER -out "$WORKDIR/${ktag}.crt.der"
done

# Classical RSA-2048 key + cert (for classical retirement refusal controls)
"$OPENSSL_BIN" genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$WORKDIR/rsa.key.pem"
"$OPENSSL_BIN" req -x509 -key "$WORKDIR/rsa.key.pem" -subj "/CN=Legacy-RSA" -days 365 -out "$WORKDIR/rsa.crt.pem"
"$OPENSSL_BIN" x509 -in "$WORKDIR/rsa.crt.pem" -outform DER -out "$WORKDIR/rsa.crt.der"

# ==============================================================================
# 2. Bidirectional CMS SignedData (80-test_cms PQ-adapted vectors)
# ==============================================================================
# Format: tag:profile:ossl_md:safessl_md:attrMode:wantAlgCode:wantDigCode:wantAttr01
for svec in \
    "mldsa44:default:sha256:sha256:attrs:17:256:1" \
    "mldsa44:default:shake256:shake256:noattr:17:2560:0" \
    "mldsa65:default:shake256:shake256:attrs:18:2560:1" \
    "mldsa65:default:sha384:sha384:noattr:18:384:0" \
    "mldsa87:cnsa20:sha384:sha384:attrs:19:384:1" \
    "mldsa87:cnsa20:sha512:sha512:noattr:19:512:0" \
    "slh128f:default:sha256:sha256:attrs:21:256:1" \
    "slhshake128f:default:shake256:shake256:noattr:27:2560:0"; do
    IFS=':' read -r tag prof omd smd attrMode algCode digCode attr01 <<< "$svec"
    cert_hex="$(hex_of_file "$WORKDIR/${tag}.crt.der")"
    key_hex="$(hex_of_file "$WORKDIR/${tag}.pkcs8.der")"
    lbl="cms_sd_${tag}_${smd}_${attrMode}"

    # 2A. OpenSSL 4.1.1 signs -> SafeSSL verifies byte-exact content + metadata
    extra_flag=()
    if [ "$attrMode" = "noattr" ]; then
        extra_flag=(-noattr)
    fi
    "$OPENSSL_BIN" cms -sign -binary -nodetach -md "$omd" "${extra_flag[@]}" \
        -in "$WORKDIR/msg.bin" -signer "$WORKDIR/${tag}.crt.pem" -inkey "$WORKDIR/${tag}.key.pem" \
        -outform DER -out "$WORKDIR/${lbl}.ossl.der"
    ossl_cms_hex="$(hex_of_file "$WORKDIR/${lbl}.ossl.der")"
    run_expect_rc "${lbl}_o2s" 0 "$WORKDIR/${lbl}_o2s.out" \
        "$BIN" --cms-verify-hex "$prof" "$cert_hex" "$ossl_cms_hex"
    assert_exact_line "${lbl}_o2s" "$WORKDIR/${lbl}_o2s.out" "CMS_OK ${algCode} ${digCode} ${attr01} ${MSG_HEX}"

    # 2B. SafeSSL signs -> OpenSSL 4.1.1 verifies byte-exact recovered payload
    # Note (OpenSSL 4.1.1 dusty corner, see 80-test_cms.t lines 1681-1684 / 1732-1735):
    # OpenSSL 4.1.1 CMS_SignerInfo_verify_ex fails with "no content" on PQ -noattr unless -content is supplied
    # (even for OpenSSL's own -nodetach -noattr output), whereas SafeSSL verifies embedded eContent directly.
    run_expect_rc "${lbl}_s_sign" 0 "$WORKDIR/${lbl}_s.hex" \
        "$BIN" --cms-sign-hex "$prof" "$tag" "$smd" "$attrMode" "$cert_hex" "$key_hex" "$MSG_HEX"
    write_bin_from_hex_file "$WORKDIR/${lbl}_s.hex" "$WORKDIR/${lbl}_s.der"
    if [ "$attrMode" = "noattr" ]; then
        # Independent OpenSSL cms -cmsout + asn1parse check confirming embedded eContent bytes in SafeSSL -noattr DER (SafeSSL#32)
        run_expect_rc "${lbl}_cmsout" 0 "$WORKDIR/${lbl}_cmsout.txt" \
            "$OPENSSL_BIN" cms -cmsout -inform DER -print -in "$WORKDIR/${lbl}_s.der"
        if ! grep -Fq "eContentType: pkcs7-data" "$WORKDIR/${lbl}_cmsout.txt" || ! grep -Fq "eContent:" "$WORKDIR/${lbl}_cmsout.txt"; then
            echo "FAIL [${lbl}_econtent]: missing embedded pkcs7-data eContent in cmsout" >&2
            cat "$WORKDIR/${lbl}_cmsout.txt" >&2
            exit 1
        fi
        run_expect_rc "${lbl}_asn1" 0 "$WORKDIR/${lbl}_asn1.txt" \
            "$OPENSSL_BIN" asn1parse -inform DER -in "$WORKDIR/${lbl}_s.der"
        ec_off="$(awk '/pkcs7-data/{found=1; next} found && /OCTET STRING/{gsub(/^[[:space:]]*/,"",$1); sub(/:.*/,"",$1); print $1; exit}' "$WORKDIR/${lbl}_asn1.txt")"
        if [ -z "$ec_off" ]; then
            echo "FAIL [${lbl}_econtent]: could not locate embedded eContent OCTET STRING offset in asn1parse" >&2
            cat "$WORKDIR/${lbl}_asn1.txt" >&2
            exit 1
        fi
        run_expect_rc "${lbl}_econtent_extract" 0 "$WORKDIR/${lbl}_econtent.log" \
            "$OPENSSL_BIN" asn1parse -inform DER -in "$WORKDIR/${lbl}_s.der" -strparse "$ec_off" -noout -out "$WORKDIR/${lbl}_econtent.bin"
        if ! cmp -s "$WORKDIR/${lbl}_econtent.bin" "$WORKDIR/msg.bin"; then
            echo "FAIL [${lbl}_econtent]: embedded eContent bytes mismatch msg.bin!" >&2
            exit 1
        fi
        pass "${lbl}_econtent"

        run_expect_rc "${lbl}_s2o" 0 "$WORKDIR/${lbl}_s2o.log" \
            "$OPENSSL_BIN" cms -verify -binary -inform DER -in "$WORKDIR/${lbl}_s.der" \
            -content "$WORKDIR/msg.bin" -CAfile "$WORKDIR/${tag}.crt.pem" -purpose any -out "$WORKDIR/${lbl}_s2o.msg"
    else
        run_expect_rc "${lbl}_s2o" 0 "$WORKDIR/${lbl}_s2o.log" \
            "$OPENSSL_BIN" cms -verify -binary -inform DER -in "$WORKDIR/${lbl}_s.der" \
            -CAfile "$WORKDIR/${tag}.crt.pem" -purpose any -out "$WORKDIR/${lbl}_s2o.msg"
    fi
    if ! cmp -s "$WORKDIR/${lbl}_s2o.msg" "$WORKDIR/msg.bin"; then
        echo "FAIL [${lbl}_s2o]: OpenSSL verified plaintext mismatch" >&2
        exit 1
    fi
    pass "${lbl}_s2o"
done

# 2C. Live OpenSSL 4.1.1 -keyid (CMS SignedData v3 [0] IMPLICIT SubjectKeyIdentifier) -> SafeSSL verifies!
"$OPENSSL_BIN" cms -sign -binary -nodetach -keyid -md sha384 \
    -in "$WORKDIR/msg.bin" -signer "$WORKDIR/mldsa87.crt.pem" -inkey "$WORKDIR/mldsa87.key.pem" \
    -outform DER -out "$WORKDIR/cms_sd_mldsa87_ski.ossl.der"
cert87_hex="$(hex_of_file "$WORKDIR/mldsa87.crt.der")"
ski_cms_hex="$(hex_of_file "$WORKDIR/cms_sd_mldsa87_ski.ossl.der")"
run_expect_rc "cms_sd_mldsa87_ski_o2s" 0 "$WORKDIR/cms_sd_mldsa87_ski_o2s.out" \
    "$BIN" --cms-verify-hex cnsa20 "$cert87_hex" "$ski_cms_hex"
assert_exact_line "cms_sd_mldsa87_ski_o2s" "$WORKDIR/cms_sd_mldsa87_ski_o2s.out" "CMS_OK 19 384 1 ${MSG_HEX}"

# 2D. Tampered CMS SignedData negative controls (both OpenSSL-side and SafeSSL-side!)
cp "$WORKDIR/cms_sd_mldsa87_sha384_attrs_s.der" "$WORKDIR/tamper_sd.der"
# Flip last byte (inside signature)
SZ_SD=$(wc -c < "$WORKDIR/tamper_sd.der")
LAST_HEX=$(tail -c 1 "$WORKDIR/tamper_sd.der" | od -An -tx1 | tr -d ' \n')
FLIP_HEX=$(printf '%02x' $((0x$LAST_HEX ^ 1)))
head -c $((SZ_SD - 1)) "$WORKDIR/tamper_sd.der" > "$WORKDIR/tamper_sd_bad.der"
printf "\\x${FLIP_HEX}" >> "$WORKDIR/tamper_sd_bad.der"

# OpenSSL must reject SafeSSL's tampered CMS SignedData (rc=4 + verification failure diagnostic)
run_expect_rc "cms_sd_tamper_ossl" 4 "$WORKDIR/cms_sd_tamper_ossl.err" \
    "$OPENSSL_BIN" cms -verify -binary -inform DER -in "$WORKDIR/tamper_sd_bad.der" \
    -CAfile "$WORKDIR/mldsa87.crt.pem" -purpose any -out "$WORKDIR/tamper_sd_bad.out"
if ! grep -Fq "CMS Verification failure" "$WORKDIR/cms_sd_tamper_ossl.err"; then
    echo "FAIL [cms_sd_tamper_ossl]: missing CMS Verification failure diagnostic" >&2
    cat "$WORKDIR/cms_sd_tamper_ossl.err" >&2
    exit 1
fi
pass "cms_sd_tamper_ossl"

# SafeSSL must reject tampered CMS SignedData with exact CMS_ERR 409 (CmsSignatureInvalid)
bad_sd_hex="$(hex_of_file "$WORKDIR/tamper_sd_bad.der")"
run_expect_rc "cms_sd_tamper_safessl" 1 "$WORKDIR/cms_sd_tamper_safessl.out" \
    "$BIN" --cms-verify-hex cnsa20 "$cert87_hex" "$bad_sd_hex"
assert_exact_line "cms_sd_tamper_safessl" "$WORKDIR/cms_sd_tamper_safessl.out" "CMS_ERR 409"

# 2D. Classical RSA-2048 CMS SignedData rejected by SafeSSL with exact CMS_ERR 102
"$OPENSSL_BIN" cms -sign -binary -nodetach -in "$WORKDIR/msg.bin" \
    -signer "$WORKDIR/rsa.crt.pem" -inkey "$WORKDIR/rsa.key.pem" \
    -outform DER -out "$WORKDIR/rsa_sd.der"
rsa_cert_hex="$(hex_of_file "$WORKDIR/rsa.crt.der")"
rsa_sd_hex="$(hex_of_file "$WORKDIR/rsa_sd.der")"
run_expect_rc "cms_sd_rsa_refusal" 1 "$WORKDIR/cms_sd_rsa_refusal.out" \
    "$BIN" --cms-verify-hex default "$rsa_cert_hex" "$rsa_sd_hex"
assert_exact_line "cms_sd_rsa_refusal" "$WORKDIR/cms_sd_rsa_refusal.out" "CMS_ERR 102"

# 2E. Live OpenSSL RFC 9882 / SAFESSL-ADL-14 §4 digest-strength pairing negative:
#     ML-DSA-87 + SHA-256 rejected under default (404 CmsAlgorithmMismatch) and CNSA-2.0 (101 policy-first)
"$OPENSSL_BIN" cms -sign -binary -nodetach -md sha256 \
    -in "$WORKDIR/msg.bin" -signer "$WORKDIR/mldsa87.crt.pem" -inkey "$WORKDIR/mldsa87.key.pem" \
    -outform DER -out "$WORKDIR/mldsa87_sha256.ossl.der"
mldsa87_sha256_hex="$(hex_of_file "$WORKDIR/mldsa87_sha256.ossl.der")"
run_expect_rc "cms_sd_mldsa87_sha256_def_refuse" 1 "$WORKDIR/cms_sd_mldsa87_sha256_def.out" \
    "$BIN" --cms-verify-hex default "$cert87_hex" "$mldsa87_sha256_hex"
assert_exact_line "cms_sd_mldsa87_sha256_def_refuse" "$WORKDIR/cms_sd_mldsa87_sha256_def.out" "CMS_ERR 404"
run_expect_rc "cms_sd_mldsa87_sha256_cnsa_refuse" 1 "$WORKDIR/cms_sd_mldsa87_sha256_cnsa.out" \
    "$BIN" --cms-verify-hex cnsa20 "$cert87_hex" "$mldsa87_sha256_hex"
assert_exact_line "cms_sd_mldsa87_sha256_cnsa_refuse" "$WORKDIR/cms_sd_mldsa87_sha256_cnsa.out" "CMS_ERR 101"

# ==============================================================================
# 3. Bidirectional CMS AuthEnvelopedData + KEMRecipientInfo (RFC 9629)
# ==============================================================================
UKM_HEX="7361666573736c2d6f7261636c652d756b6d"
# Format: ktag:profile:ossl_kdf:safessl_kdf:ukmHexOrDash:wantKemCode:wantHkdfCode:wantUkm01
for evec in \
    "kem768:default:HKDF-SHA256:hkdf256:-:768:256:0" \
    "kem1024:cnsa20:HKDF-SHA384:hkdf384:${UKM_HEX}:1024:384:1" \
    "kem1024:cnsa20:HKDF-SHA512:hkdf512:-:1024:512:0"; do
    IFS=':' read -r ktag prof okdf skdf ukmArg kemCode hkdfCode ukm01 <<< "$evec"
    kcert_hex="$(hex_of_file "$WORKDIR/${ktag}.crt.der")"
    kkey_hex="$(hex_of_file "$WORKDIR/${ktag}.pkcs8.der")"
    lbl="cms_kem_${ktag}_${skdf}_${ukm01}"

    # 3A. OpenSSL 4.1.1 encrypts -> SafeSSL decrypts byte-exact plaintext
    ukm_args=()
    if [ "$ukmArg" != "-" ]; then
        ukm_args=(-recip_ukm "$ukmArg")
    fi
    "$OPENSSL_BIN" cms -encrypt -binary -aes-256-gcm \
        -in "$WORKDIR/msg.bin" -recip "$WORKDIR/${ktag}.crt.pem" \
        -recip_kdf "$okdf" "${ukm_args[@]}" \
        -outform DER -out "$WORKDIR/${lbl}.ossl.der"
    ossl_env_hex="$(hex_of_file "$WORKDIR/${lbl}.ossl.der")"
    run_expect_rc "${lbl}_o2s" 0 "$WORKDIR/${lbl}_o2s.out" \
        "$BIN" --cms-decrypt-hex "$prof" "$kcert_hex" "$kkey_hex" "$ossl_env_hex"
    assert_exact_line "${lbl}_o2s" "$WORKDIR/${lbl}_o2s.out" "CMS_DEC_OK ${kemCode} ${hkdfCode} ${ukm01} ${MSG_HEX}"

    # 3B. SafeSSL encrypts -> OpenSSL 4.1.1 decrypts byte-exact plaintext
    run_expect_rc "${lbl}_s_enc" 0 "$WORKDIR/${lbl}_s.hex" \
        "$BIN" --cms-encrypt-hex "$prof" "$skdf" "$kcert_hex" "$ukmArg" "$MSG_HEX"
    write_bin_from_hex_file "$WORKDIR/${lbl}_s.hex" "$WORKDIR/${lbl}_s.der"
    run_expect_rc "${lbl}_s2o" 0 "$WORKDIR/${lbl}_s2o.log" \
        "$OPENSSL_BIN" cms -decrypt -binary -inform DER -in "$WORKDIR/${lbl}_s.der" \
        -recip "$WORKDIR/${ktag}.crt.pem" -inkey "$WORKDIR/${ktag}.key.pem" \
        -out "$WORKDIR/${lbl}_s2o.msg"
    if ! cmp -s "$WORKDIR/${lbl}_s2o.msg" "$WORKDIR/msg.bin"; then
        echo "FAIL [${lbl}_s2o]: OpenSSL decrypted plaintext mismatch" >&2
        exit 1
    fi
    pass "${lbl}_s2o"
done

# 3C. Multi-recipient OpenSSL 4.1.1 AuthEnvelopedData policy enforcement:
# - Mixed ML-KEM-768 + ML-KEM-1024: admitted under default, REFUSED (101) under CNSA-2.0 (sibling 768 blocked!)
# - Pure ML-KEM-1024 + ML-KEM-1024: admitted under CNSA-2.0
"$OPENSSL_BIN" cms -encrypt -binary -aes-256-gcm \
    -in "$WORKDIR/msg.bin" \
    -recip "$WORKDIR/kem768.crt.pem" -recip_kdf HKDF-SHA384 \
    -recip "$WORKDIR/kem1024.crt.pem" -recip_kdf HKDF-SHA384 \
    -outform DER -out "$WORKDIR/multi_recip.ossl.der"
k1024_cert_hex="$(hex_of_file "$WORKDIR/kem1024.crt.der")"
k1024_key_hex="$(hex_of_file "$WORKDIR/kem1024.pkcs8.der")"
multi_hex="$(hex_of_file "$WORKDIR/multi_recip.ossl.der")"
run_expect_rc "cms_kem_multi_default" 0 "$WORKDIR/cms_kem_multi_default.out" \
    "$BIN" --cms-decrypt-hex default "$k1024_cert_hex" "$k1024_key_hex" "$multi_hex"
assert_exact_line "cms_kem_multi_default" "$WORKDIR/cms_kem_multi_default.out" "CMS_DEC_OK 1024 384 0 ${MSG_HEX}"

run_expect_rc "cms_kem_multi_cnsa_refuse" 1 "$WORKDIR/cms_kem_multi_cnsa_refuse.out" \
    "$BIN" --cms-decrypt-hex cnsa20 "$k1024_cert_hex" "$k1024_key_hex" "$multi_hex"
assert_exact_line "cms_kem_multi_cnsa_refuse" "$WORKDIR/cms_kem_multi_cnsa_refuse.out" "CMS_ERR 101"

"$OPENSSL_BIN" genpkey -algorithm ML-KEM-1024 -out "$WORKDIR/kem1024b.key.pem"
"$OPENSSL_BIN" pkey -in "$WORKDIR/kem1024b.key.pem" -pubout -out "$WORKDIR/kem1024b.pub.pem"
"$OPENSSL_BIN" x509 -new -force_pubkey "$WORKDIR/kem1024b.pub.pem" \
    -subj "/CN=SafeSSL-KEM1024-Peer2" -set_serial 2004 \
    -CA "$WORKDIR/mldsa87.crt.pem" -CAkey "$WORKDIR/mldsa87.key.pem" \
    -days 365 -out "$WORKDIR/kem1024b.crt.pem"
"$OPENSSL_BIN" cms -encrypt -binary -aes-256-gcm \
    -in "$WORKDIR/msg.bin" \
    -recip "$WORKDIR/kem1024b.crt.pem" -recip_kdf HKDF-SHA384 \
    -recip "$WORKDIR/kem1024.crt.pem" -recip_kdf HKDF-SHA384 \
    -outform DER -out "$WORKDIR/multi_recip_cnsa.ossl.der"
multi_cnsa_hex="$(hex_of_file "$WORKDIR/multi_recip_cnsa.ossl.der")"
run_expect_rc "cms_kem_multi_cnsa_pure1024" 0 "$WORKDIR/cms_kem_multi_cnsa_pure1024.out" \
    "$BIN" --cms-decrypt-hex cnsa20 "$k1024_cert_hex" "$k1024_key_hex" "$multi_cnsa_hex"
assert_exact_line "cms_kem_multi_cnsa_pure1024" "$WORKDIR/cms_kem_multi_cnsa_pure1024.out" "CMS_DEC_OK 1024 384 0 ${MSG_HEX}"

# 3C-ski. Live OpenSSL 4.1.1 -keyid SKI-addressed KEMRecipientInfo ([0] IMPLICIT SubjectKeyIdentifier, SafeSSL#32)
cat > "$WORKDIR/kem_ski.ext" <<'EOF'
subjectKeyIdentifier=hash
EOF
"$OPENSSL_BIN" x509 -new -force_pubkey "$WORKDIR/kem1024.pub.pem" \
    -subj "/CN=SafeSSL-KEM1024-SKI" -set_serial 2006 \
    -CA "$WORKDIR/mldsa87.crt.pem" -CAkey "$WORKDIR/mldsa87.key.pem" \
    -extfile "$WORKDIR/kem_ski.ext" -days 365 -out "$WORKDIR/kem1024_ski.crt.pem"
"$OPENSSL_BIN" x509 -in "$WORKDIR/kem1024_ski.crt.pem" -outform DER -out "$WORKDIR/kem1024_ski.crt.der"
"$OPENSSL_BIN" cms -encrypt -binary -aes-256-gcm -keyid \
    -in "$WORKDIR/msg.bin" -recip "$WORKDIR/kem1024_ski.crt.pem" -recip_kdf HKDF-SHA384 \
    -outform DER -out "$WORKDIR/kem1024_ski.ossl.der"
run_expect_rc "cms_kem_ski_cmsout" 0 "$WORKDIR/kem1024_ski.cmsout" \
    "$OPENSSL_BIN" cms -cmsout -inform DER -print -in "$WORKDIR/kem1024_ski.ossl.der"
if ! grep -Fq "subjectKeyIdentifier:" "$WORKDIR/kem1024_ski.cmsout"; then
    echo "FAIL [cms_kem_ski_cmsout]: OpenSSL -keyid did not emit subjectKeyIdentifier rid!" >&2
    cat "$WORKDIR/kem1024_ski.cmsout" >&2
    exit 1
fi
pass "cms_kem_ski_cmsout"
k1024_ski_cert_hex="$(hex_of_file "$WORKDIR/kem1024_ski.crt.der")"
k1024_ski_cms_hex="$(hex_of_file "$WORKDIR/kem1024_ski.ossl.der")"
run_expect_rc "cms_kem_ski_o2s" 0 "$WORKDIR/cms_kem_ski_o2s.out" \
    "$BIN" --cms-decrypt-hex cnsa20 "$k1024_ski_cert_hex" "$k1024_key_hex" "$k1024_ski_cms_hex"
assert_exact_line "cms_kem_ski_o2s" "$WORKDIR/cms_kem_ski_o2s.out" "CMS_DEC_OK 1024 384 0 ${MSG_HEX}"
# Same ML-KEM-1024 key with a different SKI in cert must NOT match SKI-addressed KEMRecipientInfo (407)
cat > "$WORKDIR/kem_wrong_ski.ext" <<'EOF'
subjectKeyIdentifier=00112233445566778899AABBCCDDEEFF00112233
EOF
"$OPENSSL_BIN" x509 -new -force_pubkey "$WORKDIR/kem1024.pub.pem" \
    -subj "/CN=SafeSSL-KEM1024-WrongSKI" -set_serial 2007 \
    -CA "$WORKDIR/mldsa87.crt.pem" -CAkey "$WORKDIR/mldsa87.key.pem" \
    -extfile "$WORKDIR/kem_wrong_ski.ext" -days 365 -out "$WORKDIR/kem1024_wrong_ski.crt.pem"
"$OPENSSL_BIN" x509 -in "$WORKDIR/kem1024_wrong_ski.crt.pem" -outform DER -out "$WORKDIR/kem1024_wrong_ski.crt.der"
k1024_wrong_ski_cert_hex="$(hex_of_file "$WORKDIR/kem1024_wrong_ski.crt.der")"
run_expect_rc "cms_kem_ski_mismatch_notfound" 1 "$WORKDIR/cms_kem_ski_mismatch.out" \
    "$BIN" --cms-decrypt-hex cnsa20 "$k1024_wrong_ski_cert_hex" "$k1024_key_hex" "$k1024_ski_cms_hex"
assert_exact_line "cms_kem_ski_mismatch_notfound" "$WORKDIR/cms_kem_ski_mismatch.out" "CMS_ERR 407"

# 3D. Tampered AuthEnvelopedData tag rejected by BOTH OpenSSL (rc=4) and SafeSSL (CMS_ERR 411)
cp "$WORKDIR/cms_kem_kem1024_hkdf384_1_s.der" "$WORKDIR/tamper_env.der"
SZ_ENV=$(wc -c < "$WORKDIR/tamper_env.der")
LAST_EHEX=$(tail -c 1 "$WORKDIR/tamper_env.der" | od -An -tx1 | tr -d ' \n')
FLIP_EHEX=$(printf '%02x' $((0x$LAST_EHEX ^ 1)))
head -c $((SZ_ENV - 1)) "$WORKDIR/tamper_env.der" > "$WORKDIR/tamper_env_bad.der"
printf "\\x${FLIP_EHEX}" >> "$WORKDIR/tamper_env_bad.der"

run_expect_rc "cms_kem_tamper_ossl" 4 "$WORKDIR/cms_kem_tamper_ossl.err" \
    "$OPENSSL_BIN" cms -decrypt -binary -inform DER -in "$WORKDIR/tamper_env_bad.der" \
    -recip "$WORKDIR/kem1024.crt.pem" -inkey "$WORKDIR/kem1024.key.pem" \
    -out "$WORKDIR/tamper_env_bad.out"
if ! grep -Fq "Error decrypting CMS structure" "$WORKDIR/cms_kem_tamper_ossl.err"; then
    echo "FAIL [cms_kem_tamper_ossl]: missing Error decrypting CMS structure diagnostic" >&2
    cat "$WORKDIR/cms_kem_tamper_ossl.err" >&2
    exit 1
fi
pass "cms_kem_tamper_ossl"

bad_env_hex="$(hex_of_file "$WORKDIR/tamper_env_bad.der")"
run_expect_rc "cms_kem_tamper_safessl" 1 "$WORKDIR/cms_kem_tamper_safessl.out" \
    "$BIN" --cms-decrypt-hex cnsa20 "$k1024_cert_hex" "$k1024_key_hex" "$bad_env_hex"
assert_exact_line "cms_kem_tamper_safessl" "$WORKDIR/cms_kem_tamper_safessl.out" "CMS_ERR 411"

# 3D-ct. Distinct ciphertext-body tampering (30 bytes before EOF, strictly inside encryptedContent before the 16-byte GCM tag)
CT_POS=$((SZ_ENV - 30))
CT_HEX=$(dd if="$WORKDIR/tamper_env.der" bs=1 skip="$CT_POS" count=1 2>/dev/null | od -An -tx1 | tr -d ' \n')
FLIP_CTHEX=$(printf '%02x' $((0x$CT_HEX ^ 1)))
head -c "$CT_POS" "$WORKDIR/tamper_env.der" > "$WORKDIR/tamper_env_ct_bad.der"
printf "\\x${FLIP_CTHEX}" >> "$WORKDIR/tamper_env_ct_bad.der"
tail -c +$((CT_POS + 2)) "$WORKDIR/tamper_env.der" >> "$WORKDIR/tamper_env_ct_bad.der"

run_expect_rc "cms_kem_tamper_ct_ossl" 4 "$WORKDIR/cms_kem_tamper_ct_ossl.err" \
    "$OPENSSL_BIN" cms -decrypt -binary -inform DER -in "$WORKDIR/tamper_env_ct_bad.der" \
    -recip "$WORKDIR/kem1024.crt.pem" -inkey "$WORKDIR/kem1024.key.pem" \
    -out "$WORKDIR/tamper_env_ct_bad.out"
if ! grep -Fq "Error decrypting CMS structure" "$WORKDIR/cms_kem_tamper_ct_ossl.err"; then
    echo "FAIL [cms_kem_tamper_ct_ossl]: missing Error decrypting CMS structure diagnostic" >&2
    cat "$WORKDIR/cms_kem_tamper_ct_ossl.err" >&2
    exit 1
fi
pass "cms_kem_tamper_ct_ossl"

bad_env_ct_hex="$(hex_of_file "$WORKDIR/tamper_env_ct_bad.der")"
run_expect_rc "cms_kem_tamper_ct_safessl" 1 "$WORKDIR/cms_kem_tamper_ct_safessl.out" \
    "$BIN" --cms-decrypt-hex cnsa20 "$k1024_cert_hex" "$k1024_key_hex" "$bad_env_ct_hex"
assert_exact_line "cms_kem_tamper_ct_safessl" "$WORKDIR/cms_kem_tamper_ct_safessl.out" "CMS_ERR 411"

# 3E. Policy refusals on live OpenSSL CMS: ML-KEM-512 (103), legacy EnvelopedData (101), RSA KeyTrans AuthEnvelopedData (102)
k512_cert_hex="$(hex_of_file "$WORKDIR/kem512.crt.der")"
run_expect_rc "cms_kem512_tier_red" 1 "$WORKDIR/cms_kem512_tier_red.out" \
    "$BIN" --cms-encrypt-hex default hkdf256 "$k512_cert_hex" - "$MSG_HEX"
assert_exact_line "cms_kem512_tier_red" "$WORKDIR/cms_kem512_tier_red.out" "CMS_ERR 103"

"$OPENSSL_BIN" cms -encrypt -binary -aes-256-cbc -in "$WORKDIR/msg.bin" \
    -recip "$WORKDIR/rsa.crt.pem" -outform DER -out "$WORKDIR/rsa_cbc_env.der"
rsa_cbc_hex="$(hex_of_file "$WORKDIR/rsa_cbc_env.der")"
run_expect_rc "cms_legacy_env_refusal" 1 "$WORKDIR/cms_legacy_env_refusal.out" \
    "$BIN" --cms-decrypt-hex cnsa20 "$k1024_cert_hex" "$k1024_key_hex" "$rsa_cbc_hex"
assert_exact_line "cms_legacy_env_refusal" "$WORKDIR/cms_legacy_env_refusal.out" "CMS_ERR 101"

"$OPENSSL_BIN" cms -encrypt -binary -aes-256-gcm -in "$WORKDIR/msg.bin" \
    -recip "$WORKDIR/rsa.crt.pem" -outform DER -out "$WORKDIR/rsa_gcm_env.der"
rsa_gcm_hex="$(hex_of_file "$WORKDIR/rsa_gcm_env.der")"
run_expect_rc "cms_rsa_ktri_refusal" 1 "$WORKDIR/cms_rsa_ktri_refusal.out" \
    "$BIN" --cms-decrypt-hex cnsa20 "$k1024_cert_hex" "$k1024_key_hex" "$rsa_gcm_hex"
assert_exact_line "cms_rsa_ktri_refusal" "$WORKDIR/cms_rsa_ktri_refusal.out" "CMS_ERR 102"

# 3F. Live OpenSSL ML-KEM-1024 certificate signed by classical RSA CA -> SAFESSL-ADL-01 refusal (102) on BOTH encrypt and decrypt!
"$OPENSSL_BIN" x509 -new -force_pubkey "$WORKDIR/kem1024.pub.pem" \
    -subj "/CN=SafeSSL-KEM1024-RSACA" -set_serial 2005 \
    -CA "$WORKDIR/rsa.crt.pem" -CAkey "$WORKDIR/rsa.key.pem" \
    -days 365 -out "$WORKDIR/kem1024_rsaca.crt.pem"
"$OPENSSL_BIN" x509 -in "$WORKDIR/kem1024_rsaca.crt.pem" -outform DER -out "$WORKDIR/kem1024_rsaca.crt.der"
k1024_rsaca_cert_hex="$(hex_of_file "$WORKDIR/kem1024_rsaca.crt.der")"
run_expect_rc "cms_kem_rsa_ca_cert_enc_refusal" 1 "$WORKDIR/cms_kem_rsa_ca_cert_enc_refusal.out" \
    "$BIN" --cms-encrypt-hex cnsa20 hkdf384 "$k1024_rsaca_cert_hex" - "$MSG_HEX"
assert_exact_line "cms_kem_rsa_ca_cert_enc_refusal" "$WORKDIR/cms_kem_rsa_ca_cert_enc_refusal.out" "CMS_ERR 102"
run_expect_rc "cms_kem_rsa_ca_cert_dec_refusal" 1 "$WORKDIR/cms_kem_rsa_ca_cert_dec_refusal.out" \
    "$BIN" --cms-decrypt-hex cnsa20 "$k1024_rsaca_cert_hex" "$k1024_key_hex" "$multi_cnsa_hex"
assert_exact_line "cms_kem_rsa_ca_cert_dec_refusal" "$WORKDIR/cms_kem_rsa_ca_cert_dec_refusal.out" "CMS_ERR 102"

# ==============================================================================
# 4. Live OpenSSL 4.1.1 PKCS#12 + RFC 9579 PBMAC1 Interop & Refusal Oracle
# ==============================================================================
PASS_STR="SafeSSL-Oracle-2026!"
WRONG_STR="SafeSSL-Wrong-2026!!"
printf '%s' "$PASS_STR" > "$WORKDIR/pass.bin"
printf '%s' "$WRONG_STR" > "$WORKDIR/wrong.bin"
PASS_HEX="$(hex_of_file "$WORKDIR/pass.bin")"
WRONG_HEX="$(hex_of_file "$WORKDIR/wrong.bin")"

# 4A. OpenSSL 4.1.1 PBMAC1-SHA384 & PBMAC1-SHA512 PFX (SAFESSL-ADL-12):
#     - SafeSSL verifies PBMAC1 MAC byte-for-byte, rejects wrong password (305)
#     - Default profile rejects AES-256-CBC (105 ErrAmberOptInRequired)
#     - CNSA-2.0 hard-blocks AES-256-CBC even with opt-in (101 ErrBlockedByProfile)
#     - Explicit Tier Amber opt-in (default-cbc-optin) DECRYPTS OpenSSL 4.1.1's PQ .p12 end-to-end,
#       recovering byte-exact ML-DSA-87 PKCS#8 private key and X.509 certificate with SAFESSL_WARN_CBC_PADDING_RISK!
dsa87_key_hex="$(hex_of_file "$WORKDIR/mldsa87.pkcs8.der")"
dsa87_cert_hex="$(hex_of_file "$WORKDIR/mldsa87.crt.der")"
for mspec in "SHA384:384" "SHA512:512"; do
    omalg="${mspec%%:*}"
    mbits="${mspec##*:}"
    "$OPENSSL_BIN" pkcs12 -export -inkey "$WORKDIR/mldsa87.key.pem" -in "$WORKDIR/mldsa87.crt.pem" \
        -passout "pass:${PASS_STR}" -pbmac1_pbkdf2 -macalg "$omalg" \
        -keypbe AES-256-CBC -certpbe AES-256-CBC \
        -out "$WORKDIR/ossl_pbmac1_${mbits}.p12"
    p12_hex="$(hex_of_file "$WORKDIR/ossl_pbmac1_${mbits}.p12")"

    run_expect_rc "p12_ossl_mac_${mbits}" 0 "$WORKDIR/p12_ossl_mac_${mbits}.out" \
        "$BIN" --p12-verify-mac-hex cnsa20 "$PASS_HEX" "$p12_hex"
    assert_exact_line "p12_ossl_mac_${mbits}" "$WORKDIR/p12_ossl_mac_${mbits}.out" "P12_MAC_OK ${mbits}"

    run_expect_rc "p12_ossl_mac_wrong_${mbits}" 1 "$WORKDIR/p12_ossl_mac_wrong_${mbits}.out" \
        "$BIN" --p12-verify-mac-hex cnsa20 "$WRONG_HEX" "$p12_hex"
    assert_exact_line "p12_ossl_mac_wrong_${mbits}" "$WORKDIR/p12_ossl_mac_wrong_${mbits}.out" "P12_ERR 305"

    run_expect_rc "p12_ossl_cbc_default_refuse_${mbits}" 1 "$WORKDIR/p12_ossl_cbc_default_refuse_${mbits}.out" \
        "$BIN" --p12-import-hex default "$PASS_HEX" "$p12_hex"
    assert_exact_line "p12_ossl_cbc_default_refuse_${mbits}" "$WORKDIR/p12_ossl_cbc_default_refuse_${mbits}.out" "P12_ERR 105"

    run_expect_rc "p12_ossl_cbc_cnsa_refuse_${mbits}" 1 "$WORKDIR/p12_ossl_cbc_cnsa_refuse_${mbits}.out" \
        "$BIN" --p12-import-hex cnsa20-cbc-optin "$PASS_HEX" "$p12_hex"
    assert_exact_line "p12_ossl_cbc_cnsa_refuse_${mbits}" "$WORKDIR/p12_ossl_cbc_cnsa_refuse_${mbits}.out" "P12_ERR 101"

    run_expect_rc "p12_ossl_cbc_optin_decrypt_${mbits}" 0 "$WORKDIR/p12_ossl_cbc_optin_decrypt_${mbits}.out" \
        "$BIN" --p12-import-hex default-cbc-optin "$PASS_HEX" "$p12_hex"
    assert_exact_line "p12_ossl_cbc_optin_decrypt_${mbits}" "$WORKDIR/p12_ossl_cbc_optin_decrypt_${mbits}.out" \
        "P12_OK 256 ${mbits} SAFESSL_WARN_CBC_PADDING_RISK ${dsa87_key_hex} ${dsa87_cert_hex}"

    if [ "$mbits" = "384" ]; then
        run_expect_rc "p12_ossl_cbc_nist_optin_decrypt_384" 0 "$WORKDIR/p12_ossl_cbc_nist_optin_decrypt_384.out" \
            "$BIN" --p12-import-hex nist-cbc-optin "$PASS_HEX" "$p12_hex"
        assert_exact_line "p12_ossl_cbc_nist_optin_decrypt_384" "$WORKDIR/p12_ossl_cbc_nist_optin_decrypt_384.out" \
            "P12_OK 256 384 SAFESSL_WARN_CBC_PADDING_RISK ${dsa87_key_hex} ${dsa87_cert_hex}"
    fi
done

# 4B. Live OpenSSL Tier Red PFX refusals: SHA-1 MAC (103), PBE-SHA1-3DES (103), PBE-SHA1-RC2-40 (103)
"$OPENSSL_BIN" pkcs12 -export -inkey "$WORKDIR/mldsa87.key.pem" -in "$WORKDIR/mldsa87.crt.pem" \
    -passout "pass:${PASS_STR}" -macalg SHA1 -keypbe AES-256-CBC -certpbe AES-256-CBC \
    -out "$WORKDIR/ossl_sha1mac.p12"
sha1_p12_hex="$(hex_of_file "$WORKDIR/ossl_sha1mac.p12")"
run_expect_rc "p12_ossl_sha1mac_refuse" 1 "$WORKDIR/p12_ossl_sha1mac_refuse.out" \
    "$BIN" --p12-import-hex default "$PASS_HEX" "$sha1_p12_hex"
assert_exact_line "p12_ossl_sha1mac_refuse" "$WORKDIR/p12_ossl_sha1mac_refuse.out" "P12_ERR 103"

"$OPENSSL_BIN" pkcs12 -export -inkey "$WORKDIR/mldsa87.key.pem" -in "$WORKDIR/mldsa87.crt.pem" \
    -passout "pass:${PASS_STR}" -pbmac1_pbkdf2 -macalg SHA384 \
    -keypbe PBE-SHA1-3DES -certpbe PBE-SHA1-3DES \
    -out "$WORKDIR/ossl_3des.p12"
des_p12_hex="$(hex_of_file "$WORKDIR/ossl_3des.p12")"
run_expect_rc "p12_ossl_3des_refuse" 1 "$WORKDIR/p12_ossl_3des_refuse.out" \
    "$BIN" --p12-import-hex default "$PASS_HEX" "$des_p12_hex"
assert_exact_line "p12_ossl_3des_refuse" "$WORKDIR/p12_ossl_3des_refuse.out" "P12_ERR 103"

"$OPENSSL_BIN" pkcs12 -export -inkey "$WORKDIR/mldsa87.key.pem" -in "$WORKDIR/mldsa87.crt.pem" \
    -passout "pass:${PASS_STR}" -pbmac1_pbkdf2 -macalg SHA384 \
    -keypbe PBE-SHA1-RC2-40 -certpbe PBE-SHA1-RC2-40 -provider legacy -provider default \
    -out "$WORKDIR/ossl_rc2.p12"
rc2_p12_hex="$(hex_of_file "$WORKDIR/ossl_rc2.p12")"
run_expect_rc "p12_ossl_rc2_refuse" 1 "$WORKDIR/p12_ossl_rc2_refuse.out" \
    "$BIN" --p12-import-hex default "$PASS_HEX" "$rc2_p12_hex"
assert_exact_line "p12_ossl_rc2_refuse" "$WORKDIR/p12_ossl_rc2_refuse.out" "P12_ERR 103"

# 4C. SafeSSL exports modern AES-256-GCM + PBKDF2-SHA384/scrypt + PBMAC1 PFX (SAFESSL-ADL-12) ->
#     OpenSSL asn1parse parses cleanly, OpenSSL pkcs12 -info verifies SafeSSL's PBMAC1 MAC + PBES2/id-aes256-GCM headers
#     (capturing exact rc=1 + upstream PKCS5_v2_PBE_keyivgen_ex AEAD limitation), and SafeSSL re-imports byte-exact key & cert!
for pspec in "cnsa20:pbkdf2-384:pbmac1-384:384:384" "default:scrypt:pbmac1-512:7914:512"; do
    IFS=':' read -r pprof pkdf pmac wantKCode wantMCode <<< "$pspec"
    lbl="p12_s_${pkdf}_${pmac}"
    run_expect_rc "${lbl}_exp" 0 "$WORKDIR/${lbl}.hex" \
        "$BIN" --p12-export-hex "$pprof" "$pkdf" "$pmac" "$PASS_HEX" "$dsa87_key_hex" "$dsa87_cert_hex"
    write_bin_from_hex_file "$WORKDIR/${lbl}.hex" "$WORKDIR/${lbl}.p12"

    # Strict DER parse under OpenSSL asn1parse
    run_expect_rc "${lbl}_asn1" 0 "$WORKDIR/${lbl}.asn1" \
        "$OPENSSL_BIN" asn1parse -inform DER -in "$WORKDIR/${lbl}.p12"
    pass "${lbl}_asn1"

    # OpenSSL 4.1.1 verifies SafeSSL's RFC 9579 PBMAC1 MAC directly, dumps the inner PBES2/id-aes256-GCM headers,
    # and exits rc=1 strictly inside OpenSSL's upstream PKCS5_v2_PBE_keyivgen_ex AEAD limitation.
    run_expect_rc "${lbl}_ossl_info" 1 "$WORKDIR/${lbl}.ossl_info" \
        "$OPENSSL_BIN" pkcs12 -in "$WORKDIR/${lbl}.p12" -passin "pass:${PASS_STR}" -noout -info
    head -n 6 "$WORKDIR/${lbl}.ossl_info" > "$WORKDIR/${lbl}.ossl_head"
    if [ "$pkdf" = "pbkdf2-384" ]; then
        cat > "$WORKDIR/${lbl}.ossl_want" <<'EOF'
MAC: PBMAC1 using PBKDF2, Iteration 2048
Key length: 48, Salt length: 16
PBKDF2 PRF: hmacWithSHA384
PKCS7 Data
Shrouded Keybag: PBES2, PBKDF2, id-aes256-GCM, Iteration 2048, PRF hmacWithSHA384
PKCS7 Encrypted data: PBES2, PBKDF2, id-aes256-GCM, Iteration 2048, PRF hmacWithSHA384
EOF
    else
        cat > "$WORKDIR/${lbl}.ossl_want" <<'EOF'
MAC: PBMAC1 using PBKDF2, Iteration 2048
Key length: 64, Salt length: 16
PBKDF2 PRF: hmacWithSHA512
PKCS7 Data
Shrouded Keybag: PBES2, scrypt, id-aes256-GCM, Salt length: 16, Cost(N): 16384, Block size(r): 8, Parallelism(p): 1
PKCS7 Encrypted data: PBES2, scrypt, id-aes256-GCM, Salt length: 16, Cost(N): 16384, Block size(r): 8, Parallelism(p): 1
EOF
    fi
    if ! cmp -s "$WORKDIR/${lbl}.ossl_head" "$WORKDIR/${lbl}.ossl_want"; then
        echo "FAIL [${lbl}_ossl_macver]: OpenSSL PBMAC1+PBES2 info mismatch!" >&2
        echo "--- WANT ---" >&2
        cat "$WORKDIR/${lbl}.ossl_want" >&2
        echo "--- GOT ---" >&2
        cat "$WORKDIR/${lbl}.ossl_head" >&2
        exit 1
    fi
    if ! grep -Fq "PKCS5_v2_PBE_keyivgen_ex:cipher parameter error" "$WORKDIR/${lbl}.ossl_info"; then
        echo "FAIL [${lbl}_ossl_aead_diag]: missing expected upstream OpenSSL PKCS5_v2_PBE_keyivgen_ex diagnostic!" >&2
        cat "$WORKDIR/${lbl}.ossl_info" >&2
        exit 1
    fi
    pass "${lbl}_ossl_macver"

    # Negative check: wrong password MUST trigger OpenSSL Mac verify error before PKCS7 Data
    run_expect_rc "${lbl}_ossl_wrongpass" 1 "$WORKDIR/${lbl}.ossl_wrong" \
        "$OPENSSL_BIN" pkcs12 -in "$WORKDIR/${lbl}.p12" -passin "pass:${WRONG_STR}" -noout -info
    if ! grep -Fq "Mac verify error: invalid password?" "$WORKDIR/${lbl}.ossl_wrong" || grep -Fq "PKCS7 Data" "$WORKDIR/${lbl}.ossl_wrong"; then
        echo "FAIL [${lbl}_ossl_wrongpass]: OpenSSL did not reject wrong password on SafeSSL PBMAC1!" >&2
        cat "$WORKDIR/${lbl}.ossl_wrong" >&2
        exit 1
    fi
    pass "${lbl}_ossl_wrongpass"

    # SafeSSL re-imports byte-exact PKCS#8 key & X.509 certificate with zero warning ("-")
    s_p12_hex="$(hex_of_file "$WORKDIR/${lbl}.p12")"
    run_expect_rc "${lbl}_imp" 0 "$WORKDIR/${lbl}_imp.out" \
        "$BIN" --p12-import-hex "$pprof" "$PASS_HEX" "$s_p12_hex"
    assert_exact_line "${lbl}_imp" "$WORKDIR/${lbl}_imp.out" "P12_OK ${wantKCode} ${wantMCode} - ${dsa87_key_hex} ${dsa87_cert_hex}"
done

# 4D. Live OpenSSL 4.1.1 multi-bag CA-chain PKCS#12 (-certfile ca.crt) -> SafeSSL recovers leaf key, leaf cert, AND CA cert!
"$OPENSSL_BIN" genpkey -algorithm ML-DSA-87 -out "$WORKDIR/leaf87.key.pem"
"$OPENSSL_BIN" pkey -in "$WORKDIR/leaf87.key.pem" -outform DER -out "$WORKDIR/leaf87.pkcs8.der"
"$OPENSSL_BIN" req -new -key "$WORKDIR/leaf87.key.pem" -subj "/CN=SafeSSL-P12-Leaf" -out "$WORKDIR/leaf87.csr.pem"
"$OPENSSL_BIN" x509 -req -in "$WORKDIR/leaf87.csr.pem" -CA "$WORKDIR/mldsa87.crt.pem" -CAkey "$WORKDIR/mldsa87.key.pem" \
    -set_serial 3001 -days 365 -out "$WORKDIR/leaf87.crt.pem"
"$OPENSSL_BIN" x509 -in "$WORKDIR/leaf87.crt.pem" -outform DER -out "$WORKDIR/leaf87.crt.der"
"$OPENSSL_BIN" pkcs12 -export -inkey "$WORKDIR/leaf87.key.pem" -in "$WORKDIR/leaf87.crt.pem" \
    -certfile "$WORKDIR/mldsa87.crt.pem" \
    -passout "pass:${PASS_STR}" -pbmac1_pbkdf2 -macalg SHA384 \
    -keypbe AES-256-CBC -certpbe AES-256-CBC \
    -out "$WORKDIR/ossl_chain.p12"
chain_p12_hex="$(hex_of_file "$WORKDIR/ossl_chain.p12")"
leaf87_key_hex="$(hex_of_file "$WORKDIR/leaf87.pkcs8.der")"
leaf87_cert_hex="$(hex_of_file "$WORKDIR/leaf87.crt.der")"
run_expect_rc "p12_ossl_multibag_chain" 0 "$WORKDIR/p12_ossl_multibag_chain.out" \
    "$BIN" --p12-import-chain-hex default-cbc-optin "$PASS_HEX" "$chain_p12_hex"
assert_exact_line "p12_ossl_multibag_chain" "$WORKDIR/p12_ossl_multibag_chain.out" \
    "P12_CHAIN_OK 256 384 SAFESSL_WARN_CBC_PADDING_RISK 1 ${leaf87_key_hex} ${leaf87_cert_hex} ${dsa87_cert_hex}"

# 4E. Official RFC 9579 Appendix A.3 OpenSSL corpus file (pbmac1_512_512.good.p12):
# Explicit MacData.iterations=1 is accepted per RFC 9579 §4(d); file is rejected specifically on SafeSSL#25's
# 16-byte PBKDF2 salt floor (8-byte salt -> P12_ERR 307), NOT Asn1NonCanonicalInteger (301).
RFC9579_A3_FILE="$ORACLE_REPO/test/recipes/80-test_pkcs12_data/pbmac1_512_512.good.p12"
rfc9579_a3_hex="$(hex_of_file "$RFC9579_A3_FILE")"
rfc9579_pass_hex="$(printf '1234' | od -An -tx1 -v | tr -d ' \n')"
run_expect_rc "p12_rfc9579_a3_salt_floor" 1 "$WORKDIR/p12_rfc9579_a3.out" \
    "$BIN" --p12-verify-mac-hex default "$rfc9579_pass_hex" "$rfc9579_a3_hex"
assert_exact_line "p12_rfc9579_a3_salt_floor" "$WORKDIR/p12_rfc9579_a3.out" "P12_ERR 307"

EXPECTED_PASS=72
if [ "$PASS" -ne "$EXPECTED_PASS" ]; then
    echo "FAIL: expected $EXPECTED_PASS oracle checks, ran $PASS" >&2
    exit 1
fi
echo "PKCS12_CMS_OPENSSL_ORACLE_OK passed=$PASS expected=$EXPECTED_PASS"
