#!/usr/bin/env bash
# SafrSSL#15 Tranche 1: Automated NIST ACVP & Google Wycheproof Conformance Gate
# Zero Python: uses bash, jq, awk, sed, cc, clef, llvm-ar/objcopy, and OpenSSL 4.x oracle.
#
# Usage:
#   tests/run-m5-acvp-wycheproof-gate.sh [--rebuild] [--skip-mutants] [--vectors-only <dir>]
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CRYPTO_CACHE="${CRYPTO_CACHE:-/home/hhh/repos/Fidelity.Cryptography/artifacts/upstream-cache}"
OSSL_ORACLE_EVPDATA="${OSSL_ORACLE_EVPDATA:-/home/hhh/repos/openssl-oracle/test/recipes/30-test_evp_data}"
OSSL_BIN="${OSSL_BIN:-$(command -v openssl)}"
REBUILD=0
SKIP_MUTANTS=0
VECTORS_ONLY=""

while [[ $# -gt 0 ]]; do
    case "$1" in
        --rebuild) REBUILD=1; shift ;;
        --skip-mutants) SKIP_MUTANTS=1; shift ;;
        --vectors-only) VECTORS_ONLY="$2"; shift 2 ;;
        *) echo "Unknown flag: $1" >&2; exit 2 ;;
    esac
done

mkdir -p "$ROOT_DIR/build" "$ROOT_DIR/tests/build"
WORK="$(mktemp -d "$ROOT_DIR/build/.tmp-m5-acvp-wyche.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT

VEC_DIR="${VECTORS_ONLY:-$WORK/vectors}"
mkdir -p "$VEC_DIR"

cd "$ROOT_DIR"

echo "=== 1. Locate & hash pinned upstream vector archives ==="
WYCHE_COMMIT="c0cfeee0654850a5f407628a00381e6e685227cd"
ACVP_COMMIT="c719d09ba78c58c8a2083f0967c23fafb2e088bc"
FALCON_COMMIT="d625407dbda9e5835f610aaeba1147e029988a6610e0107dfd292033138e1d47"

require_dir() {
    local d="$1"
    if [[ ! -d "$d" ]]; then
        echo "FATAL: missing pinned cache directory: $d" >&2
        exit 2
    fi
    echo "$d"
}

WYCHE_DIR="$(require_dir "$CRYPTO_CACHE/wycheproof-classical-and-aead/$WYCHE_COMMIT/testvectors_v1")"
ACVP_SHA2_DIR="$(require_dir "$CRYPTO_CACHE/nist-acvp-fips180-4-sha2-256/$ACVP_COMMIT/gen-val/json-files/SHA2-256-1.0")"
ACVP_FIPS202_DIR="$(require_dir "$CRYPTO_CACHE/nist-acvp-fips202-sha3-shake/$ACVP_COMMIT/gen-val/json-files")"
ACVP_MLKEM_DIR="$(require_dir "$CRYPTO_CACHE/nist-acvp-fips203-ml-kem/$ACVP_COMMIT/gen-val/json-files")"
ACVP_MLDSA_DIR="$(require_dir "$CRYPTO_CACHE/nist-acvp-fips204-ml-dsa/$ACVP_COMMIT/gen-val/json-files")"
ACVP_SLHDSA_DIR="$(require_dir "$CRYPTO_CACHE/nist-acvp-fips205-slh-dsa/$ACVP_COMMIT/gen-val/json-files")"
ACVP_DRBG_DIR="$(require_dir "$CRYPTO_CACHE/nist-acvp-sp800-90a-drbg/$ACVP_COMMIT/gen-val/json-files")"
FALCON_DIR="$(require_dir "$CRYPTO_CACHE/falcon-sign-nist-kat-r3/$FALCON_COMMIT/KAT")"

echo "  wycheproof commit : $WYCHE_COMMIT"
echo "  acvp commit       : $ACVP_COMMIT"
echo "  falcon-kat commit : $FALCON_COMMIT"

hash_pair() {
    local label="$1" path="$2"
    if [[ ! -f "$path" ]]; then
        echo "FATAL: missing vector file: $path" >&2
        exit 2
    fi
    printf '{"name":"%s","sha256":"%s"}\n' "$label" "$(sha256sum "$path" | awk '{print $1}')"
}

INPUT_HASHES_JSON="$(
    {
        hash_pair "wycheproof/aes_gcm_test.json" "$WYCHE_DIR/aes_gcm_test.json"
        hash_pair "wycheproof/chacha20_poly1305_test.json" "$WYCHE_DIR/chacha20_poly1305_test.json"
        hash_pair "wycheproof/hmac_sha256_test.json" "$WYCHE_DIR/hmac_sha256_test.json"
        hash_pair "wycheproof/hkdf_sha256_test.json" "$WYCHE_DIR/hkdf_sha256_test.json"
        hash_pair "wycheproof/x25519_test.json" "$WYCHE_DIR/x25519_test.json"
        hash_pair "openssl-oracle/evppkey_ml_dsa_44_wycheproof_verify.txt" "$OSSL_ORACLE_EVPDATA/evppkey_ml_dsa_44_wycheproof_verify.txt"
        hash_pair "openssl-oracle/evppkey_ml_dsa_65_wycheproof_verify.txt" "$OSSL_ORACLE_EVPDATA/evppkey_ml_dsa_65_wycheproof_verify.txt"
        hash_pair "openssl-oracle/evppkey_ml_dsa_87_wycheproof_verify.txt" "$OSSL_ORACLE_EVPDATA/evppkey_ml_dsa_87_wycheproof_verify.txt"
        hash_pair "acvp/SHA2-256-1.0/prompt.json" "$ACVP_SHA2_DIR/prompt.json"
        hash_pair "acvp/SHA2-256-1.0/expectedResults.json" "$ACVP_SHA2_DIR/expectedResults.json"
        hash_pair "acvp/SHA3-256-2.0/prompt.json" "$ACVP_FIPS202_DIR/SHA3-256-2.0/prompt.json"
        hash_pair "acvp/SHA3-256-2.0/expectedResults.json" "$ACVP_FIPS202_DIR/SHA3-256-2.0/expectedResults.json"
        hash_pair "acvp/SHA3-512-2.0/prompt.json" "$ACVP_FIPS202_DIR/SHA3-512-2.0/prompt.json"
        hash_pair "acvp/SHA3-512-2.0/expectedResults.json" "$ACVP_FIPS202_DIR/SHA3-512-2.0/expectedResults.json"
        hash_pair "acvp/SHAKE-128-FIPS202/prompt.json" "$ACVP_FIPS202_DIR/SHAKE-128-FIPS202/prompt.json"
        hash_pair "acvp/SHAKE-128-FIPS202/expectedResults.json" "$ACVP_FIPS202_DIR/SHAKE-128-FIPS202/expectedResults.json"
        hash_pair "acvp/SHAKE-256-FIPS202/prompt.json" "$ACVP_FIPS202_DIR/SHAKE-256-FIPS202/prompt.json"
        hash_pair "acvp/SHAKE-256-FIPS202/expectedResults.json" "$ACVP_FIPS202_DIR/SHAKE-256-FIPS202/expectedResults.json"
        hash_pair "acvp/ML-KEM-keyGen-FIPS203/prompt.json" "$ACVP_MLKEM_DIR/ML-KEM-keyGen-FIPS203/prompt.json"
        hash_pair "acvp/ML-KEM-keyGen-FIPS203/expectedResults.json" "$ACVP_MLKEM_DIR/ML-KEM-keyGen-FIPS203/expectedResults.json"
        hash_pair "acvp/ML-KEM-encapDecap-FIPS203/prompt.json" "$ACVP_MLKEM_DIR/ML-KEM-encapDecap-FIPS203/prompt.json"
        hash_pair "acvp/ML-KEM-encapDecap-FIPS203/expectedResults.json" "$ACVP_MLKEM_DIR/ML-KEM-encapDecap-FIPS203/expectedResults.json"
        hash_pair "acvp/ML-DSA-keyGen-FIPS204/prompt.json" "$ACVP_MLDSA_DIR/ML-DSA-keyGen-FIPS204/prompt.json"
        hash_pair "acvp/ML-DSA-keyGen-FIPS204/expectedResults.json" "$ACVP_MLDSA_DIR/ML-DSA-keyGen-FIPS204/expectedResults.json"
        hash_pair "acvp/ML-DSA-sigGen-FIPS204/prompt.json" "$ACVP_MLDSA_DIR/ML-DSA-sigGen-FIPS204/prompt.json"
        hash_pair "acvp/ML-DSA-sigGen-FIPS204/expectedResults.json" "$ACVP_MLDSA_DIR/ML-DSA-sigGen-FIPS204/expectedResults.json"
        hash_pair "acvp/ML-DSA-sigVer-FIPS204/prompt.json" "$ACVP_MLDSA_DIR/ML-DSA-sigVer-FIPS204/prompt.json"
        hash_pair "acvp/ML-DSA-sigVer-FIPS204/expectedResults.json" "$ACVP_MLDSA_DIR/ML-DSA-sigVer-FIPS204/expectedResults.json"
        hash_pair "acvp/SLH-DSA-keyGen-FIPS205/prompt.json" "$ACVP_SLHDSA_DIR/SLH-DSA-keyGen-FIPS205/prompt.json"
        hash_pair "acvp/SLH-DSA-keyGen-FIPS205/expectedResults.json" "$ACVP_SLHDSA_DIR/SLH-DSA-keyGen-FIPS205/expectedResults.json"
        hash_pair "acvp/SLH-DSA-sigGen-FIPS205/prompt.json" "$ACVP_SLHDSA_DIR/SLH-DSA-sigGen-FIPS205/prompt.json"
        hash_pair "acvp/SLH-DSA-sigGen-FIPS205/expectedResults.json" "$ACVP_SLHDSA_DIR/SLH-DSA-sigGen-FIPS205/expectedResults.json"
        hash_pair "acvp/SLH-DSA-sigVer-FIPS205/prompt.json" "$ACVP_SLHDSA_DIR/SLH-DSA-sigVer-FIPS205/prompt.json"
        hash_pair "acvp/SLH-DSA-sigVer-FIPS205/expectedResults.json" "$ACVP_SLHDSA_DIR/SLH-DSA-sigVer-FIPS205/expectedResults.json"
        hash_pair "acvp/ctrDRBG-SP800-90Ar1/prompt.json" "$ACVP_DRBG_DIR/ctrDRBG-SP800-90Ar1/prompt.json"
        hash_pair "acvp/ctrDRBG-SP800-90Ar1/expectedResults.json" "$ACVP_DRBG_DIR/ctrDRBG-SP800-90Ar1/expectedResults.json"
        hash_pair "acvp/hmacDRBG-SP800-90Ar1/prompt.json" "$ACVP_DRBG_DIR/hmacDRBG-SP800-90Ar1/prompt.json"
        hash_pair "acvp/hmacDRBG-SP800-90Ar1/expectedResults.json" "$ACVP_DRBG_DIR/hmacDRBG-SP800-90Ar1/expectedResults.json"
        hash_pair "falcon-r3/falcon512-KAT.rsp" "$FALCON_DIR/falcon512-KAT.rsp"
        hash_pair "falcon-r3/falcon1024-KAT.rsp" "$FALCON_DIR/falcon1024-KAT.rsp"
    } | jq -s 'map({key: .name, value: .sha256}) | from_entries'
)"

MANIFEST_PATH="$ROOT_DIR/tests/acvp_wycheproof_manifest.sha256"
if [[ ! -f "$MANIFEST_PATH" ]]; then
    echo "FATAL: missing approved input digest manifest: $MANIFEST_PATH" >&2
    exit 2
fi
MANIFEST_HASHES_JSON="$(
    awk '
        NF == 0 || $1 ~ /^#/ { next }
        NF != 2 || length($1) != 64 || $1 !~ /^[0-9a-f]{64}$/ {
            print "FATAL: malformed manifest line: " $0 > "/dev/stderr"
            exit 2
        }
        { printf "{\"name\":\"%s\",\"sha256\":\"%s\"}\n", $2, $1 }
    ' "$MANIFEST_PATH" | jq -s '
        if (length != (map(.name) | unique | length)) then
            error("duplicate entry in manifest")
        else
            map({key: .name, value: .sha256}) | from_entries
        end
    '
)"
if ! jq -e -n --argjson got "$INPUT_HASHES_JSON" --argjson want "$MANIFEST_HASHES_JSON" '
    ($got | keys | sort) == ($want | keys | sort) and ($got == $want)
' >/dev/null; then
    echo "FATAL: input SHA-256 digests do not match approved manifest: $MANIFEST_PATH" >&2
    jq -n --argjson got "$INPUT_HASHES_JSON" --argjson want "$MANIFEST_HASHES_JSON" '
        {
            missing: (($want | keys) - ($got | keys)),
            extra: (($got | keys) - ($want | keys)),
            mismatch: [($want | keys[]) as $k | select($got[$k] != null and $got[$k] != $want[$k]) | {name: $k, want: $want[$k], got: $got[$k]}]
        }
    ' >&2
    exit 1
fi
echo "  [PASS] all $(jq 'length' <<<"$MANIFEST_HASHES_JSON") input digests matched $MANIFEST_PATH"

echo "=== 2. Extract flat TAB-delimited hex streams (jq + awk, zero Python) ==="
# Wycheproof AES-GCM (316)
jq -r '.testGroups[].tests[] | [(.tcId|tostring), .result, (if .key=="" then "-" else .key end), (if .iv=="" then "-" else .iv end), (if .aad=="" then "-" else .aad end), (if .msg=="" then "-" else .msg end), (if .ct=="" then "-" else .ct end), (if .tag=="" then "-" else .tag end)] | @tsv' \
    "$WYCHE_DIR/aes_gcm_test.json" > "$VEC_DIR/wycheproof_aesgcm.tsv"

# Wycheproof ChaCha20-Poly1305 (325)
jq -r '.testGroups[].tests[] | [(.tcId|tostring), .result, (if .key=="" then "-" else .key end), (if .iv=="" then "-" else .iv end), (if .aad=="" then "-" else .aad end), (if .msg=="" then "-" else .msg end), (if .ct=="" then "-" else .ct end), (if .tag=="" then "-" else .tag end)] | @tsv' \
    "$WYCHE_DIR/chacha20_poly1305_test.json" > "$VEC_DIR/wycheproof_chacha.tsv"

# Wycheproof HMAC-SHA256 (174)
jq -r '.testGroups[].tests[] | [(.tcId|tostring), .result, (if .key=="" then "-" else .key end), (if .msg=="" then "-" else .msg end), (if .tag=="" then "-" else .tag end)] | @tsv' \
    "$WYCHE_DIR/hmac_sha256_test.json" > "$VEC_DIR/wycheproof_hmac.tsv"

# Wycheproof HKDF-SHA256 (86)
jq -r '.testGroups[].tests[] | [(.tcId|tostring), .result, (.size|tostring), (if .ikm=="" then "-" else .ikm end), (if .salt=="" then "-" else .salt end), (if .info=="" then "-" else .info end), (if .okm=="" then "-" else .okm end)] | @tsv' \
    "$WYCHE_DIR/hkdf_sha256_test.json" > "$VEC_DIR/wycheproof_hkdf.tsv"

# Wycheproof X25519 (518 total, plus 31 ZeroSharedSecret subset for hybrid C-ABI)
jq -r '.testGroups[].tests[] | [(.tcId|tostring), (if ((.flags // []) | index("ZeroSharedSecret")) != null then "true" else "false" end), .private, .public, .shared] | @tsv' \
    "$WYCHE_DIR/x25519_test.json" > "$VEC_DIR/wycheproof_x25519.tsv"
awk -F'\t' '$2=="true" {print $1"\t"$4}' "$VEC_DIR/wycheproof_x25519.tsv" > "$VEC_DIR/wycheproof_x25519_loworder.tsv"

# Wycheproof ML-DSA-44/65/87 verify (pure empty-context from openssl-oracle)
: > "$VEC_DIR/wycheproof_mldsa_verify.tsv"
for lvl in 44 65 87; do
    awk -v alg="ML-DSA-$lvl" '
        function flush() {
            if (in_case && !has_hexpub && enc != "0" && (ctx == "" ) && pub[keyname] != "") {
                exp_val = (res == "") ? "valid" : "invalid"
                msg_out = (inp == "") ? "-" : inp
                sig_out = (out == "") ? "-" : out
                print alg "\t" tc "\t" exp_val "\t" pub[keyname] "\t" msg_out "\t" sig_out
            }
            in_case=0; keyname=""; inp=""; out=""; ctx=""; enc=""; has_hexpub=0; res=""
        }
        /^PublicKeyRaw = / {
            val = substr($0, 16)
            split(val, p, ":")
            pub[p[1]] = p[3]
            next
        }
        /^# [0-9]+/ { flush(); tc=$2; next }
        /^Verify-Message-Public = / {
            in_case=1
            val = substr($0, 25)
            split(val, p, ":")
            keyname = p[2]
            next
        }
        /^Input = / { inp = substr($0, 9); next }
        /^Output = / { out = substr($0, 10); next }
        /^Ctrl = hexcontext-string:/ { ctx = substr($0, 26); next }
        /^Ctrl = message-encoding:/ { enc = substr($0, 25); next }
        /^Ctrl = hexpub:/ { has_hexpub = 1; next }
        /^Result = / { res = substr($0, 10); next }
        END { flush() }
    ' "$OSSL_ORACLE_EVPDATA/evppkey_ml_dsa_${lvl}_wycheproof_verify.txt" >> "$VEC_DIR/wycheproof_mldsa_verify.tsv"
done

# ACVP Byte-Aligned Hash & XOF AFT
: > "$VEC_DIR/acvp_hash_aft.tsv"
extract_hash_aft() {
    local alg="$1" pfile="$2" efile="$3" def_bytes="$4"
    jq -r --arg alg "$alg" --argjson defb "$def_bytes" --slurpfile exp "$efile" '
        ($exp[0].testGroups | map({key: (.tgId|tostring), value: (.tests | map(select(.md != null) | {key: (.tcId|tostring), value: .md}) | from_entries)}) | from_entries) as $emap |
        .testGroups[] | select(.testType=="AFT") | (.tgId|tostring) as $tg |
        .tests[] | select(.len != null and (.len % 8) == 0 and ((.outLen // ($defb * 8)) % 8) == 0) |
        [$alg, (.tcId|tostring), (((.outLen // ($defb * 8)) / 8)|tostring), (if .msg=="" then "-" else .msg end), $emap[$tg][(.tcId|tostring)]] | @tsv
    ' "$pfile" >> "$VEC_DIR/acvp_hash_aft.tsv"
}
extract_hash_aft "SHA2-256" "$ACVP_SHA2_DIR/prompt.json" "$ACVP_SHA2_DIR/expectedResults.json" 32
extract_hash_aft "SHA3-256" "$ACVP_FIPS202_DIR/SHA3-256-2.0/prompt.json" "$ACVP_FIPS202_DIR/SHA3-256-2.0/expectedResults.json" 32
extract_hash_aft "SHA3-512" "$ACVP_FIPS202_DIR/SHA3-512-2.0/prompt.json" "$ACVP_FIPS202_DIR/SHA3-512-2.0/expectedResults.json" 64
extract_hash_aft "SHAKE-128" "$ACVP_FIPS202_DIR/SHAKE-128-FIPS202/prompt.json" "$ACVP_FIPS202_DIR/SHAKE-128-FIPS202/expectedResults.json" 16
extract_hash_aft "SHAKE-256" "$ACVP_FIPS202_DIR/SHAKE-256-FIPS202/prompt.json" "$ACVP_FIPS202_DIR/SHAKE-256-FIPS202/expectedResults.json" 32

# ACVP Hash MCT (SHA2-256, SHA3-256, SHA3-512)
: > "$VEC_DIR/acvp_hash_mct.tsv"
extract_hash_mct() {
    local alg="$1" pfile="$2" efile="$3"
    jq -r --arg alg "$alg" --slurpfile exp "$efile" '
        ($exp[0].testGroups | map(select(.tests[0].resultsArray != null) | {key: (.tgId|tostring), value: (.tests[0].resultsArray | map(.md) | join(","))}) | from_entries) as $emap |
        .testGroups[] | select(.testType=="MCT") | (.tgId|tostring) as $tg |
        [$alg, .tests[0].msg, $emap[$tg]] | @tsv
    ' "$pfile" >> "$VEC_DIR/acvp_hash_mct.tsv"
}
extract_hash_mct "SHA2-256" "$ACVP_SHA2_DIR/prompt.json" "$ACVP_SHA2_DIR/expectedResults.json"
extract_hash_mct "SHA3-256" "$ACVP_FIPS202_DIR/SHA3-256-2.0/prompt.json" "$ACVP_FIPS202_DIR/SHA3-256-2.0/expectedResults.json"
extract_hash_mct "SHA3-512" "$ACVP_FIPS202_DIR/SHA3-512-2.0/prompt.json" "$ACVP_FIPS202_DIR/SHA3-512-2.0/expectedResults.json"

# ACVP FIPS 203 ML-KEM keyGen / encap / val
jq -r --slurpfile exp "$ACVP_MLKEM_DIR/ML-KEM-keyGen-FIPS203/expectedResults.json" '
    ($exp[0].testGroups | map({key: (.tgId|tostring), value: (.tests | map({key: (.tcId|tostring), value: .}) | from_entries)}) | from_entries) as $em |
    .testGroups[] | (.tgId|tostring) as $tg | .parameterSet as $ps |
    .tests[] | ($em[$tg][(.tcId|tostring)]) as $e |
    [$ps, (.tcId|tostring), .d, .z, $e.ek, $e.dk] | @tsv
' "$ACVP_MLKEM_DIR/ML-KEM-keyGen-FIPS203/prompt.json" > "$VEC_DIR/acvp_mlkem_keygen.tsv"

jq -r --slurpfile exp "$ACVP_MLKEM_DIR/ML-KEM-encapDecap-FIPS203/expectedResults.json" '
    ($exp[0].testGroups | map({key: (.tgId|tostring), value: (.tests | map({key: (.tcId|tostring), value: .}) | from_entries)}) | from_entries) as $em |
    .testGroups[] | select(.function=="encapsulation") | (.tgId|tostring) as $tg | .parameterSet as $ps |
    .tests[] | ($em[$tg][(.tcId|tostring)]) as $e |
    [$ps, (.tcId|tostring), .ek, .m, $e.c, $e.k] | @tsv
' "$ACVP_MLKEM_DIR/ML-KEM-encapDecap-FIPS203/prompt.json" > "$VEC_DIR/acvp_mlkem_encap.tsv"

jq -r --slurpfile exp "$ACVP_MLKEM_DIR/ML-KEM-encapDecap-FIPS203/expectedResults.json" '
    ($exp[0].testGroups | map({key: (.tgId|tostring), value: (.tests | map({key: (.tcId|tostring), value: .}) | from_entries)}) | from_entries) as $em |
    .testGroups[] | select(.function != "encapsulation") | (.tgId|tostring) as $tg | .function as $fn | .parameterSet as $ps |
    .tests[] | ($em[$tg][(.tcId|tostring)]) as $e |
    if $fn=="decapsulation" then [$fn, $ps, (.tcId|tostring), .dk, .c, $e.k]
    elif $fn=="encapsulationKeyCheck" then [$fn, $ps, (.tcId|tostring), .ek, "-", ($e.testPassed|tostring)]
    else [$fn, $ps, (.tcId|tostring), .dk, "-", ($e.testPassed|tostring)] end | @tsv
' "$ACVP_MLKEM_DIR/ML-KEM-encapDecap-FIPS203/prompt.json" > "$VEC_DIR/acvp_mlkem_val.tsv"

# ACVP FIPS 204 ML-DSA keyGen / sigVer / sigGen
jq -r --slurpfile exp "$ACVP_MLDSA_DIR/ML-DSA-keyGen-FIPS204/expectedResults.json" '
    ($exp[0].testGroups | map({key: (.tgId|tostring), value: (.tests | map({key: (.tcId|tostring), value: .}) | from_entries)}) | from_entries) as $em |
    .testGroups[] | (.tgId|tostring) as $tg | .parameterSet as $ps |
    .tests[] | ($em[$tg][(.tcId|tostring)]) as $e |
    [$ps, (.tcId|tostring), .seed, $e.pk, $e.sk] | @tsv
' "$ACVP_MLDSA_DIR/ML-DSA-keyGen-FIPS204/prompt.json" > "$VEC_DIR/acvp_mldsa_keygen.tsv"

jq -r --slurpfile exp "$ACVP_MLDSA_DIR/ML-DSA-sigVer-FIPS204/expectedResults.json" '
    ($exp[0].testGroups | map({key: (.tgId|tostring), value: (.tests | map({key: (.tcId|tostring), value: .}) | from_entries)}) | from_entries) as $em |
    .testGroups[] | (.tgId|tostring) as $tg | .parameterSet as $ps | .signatureInterface as $if | (.preHash // "") as $ph |
    .tests[] | ($em[$tg][(.tcId|tostring)]) as $e |
    (if $if=="external" and $ph=="pure" then "ext_pure"
     elif $if=="external" and $ph=="preHash" then "ext_prehash"
     elif (.mu // "") != "" then "int_mu"
     else "int_msg" end) as $mode |
    [$mode, $ps, (.tcId|tostring), (if (.hashAlg // "")=="" then "-" else .hashAlg end), (if (.context // "")=="" then "-" else .context end), .pk, (if $mode=="int_mu" then .mu elif (.message // "")=="" then "-" else .message end), .signature, ($e.testPassed|tostring)] | @tsv
' "$ACVP_MLDSA_DIR/ML-DSA-sigVer-FIPS204/prompt.json" > "$VEC_DIR/acvp_mldsa_sigver.tsv"

jq -r --slurpfile exp "$ACVP_MLDSA_DIR/ML-DSA-sigGen-FIPS204/expectedResults.json" '
    ($exp[0].testGroups | map({key: (.tgId|tostring), value: (.tests | map({key: (.tcId|tostring), value: .}) | from_entries)}) | from_entries) as $em |
    .testGroups[] | (.tgId|tostring) as $tg | .parameterSet as $ps | .signatureInterface as $if | (.preHash // "") as $ph |
    .tests[] | ($em[$tg][(.tcId|tostring)]) as $e |
    (if $if=="external" and $ph=="pure" then "ext_pure"
     elif $if=="external" and $ph=="preHash" then "ext_prehash"
     elif (.mu // "") != "" then "int_mu"
     else "int_msg" end) as $mode |
    [$mode, $ps, (.tcId|tostring), (if (.hashAlg // "")=="" then "-" else .hashAlg end), (if (.context // "")=="" then "-" else .context end), (if (.rnd // "")=="" then "-" else .rnd end), .sk, (if $mode=="int_mu" then .mu elif (.message // "")=="" then "-" else .message end), $e.signature] | @tsv
' "$ACVP_MLDSA_DIR/ML-DSA-sigGen-FIPS204/prompt.json" > "$VEC_DIR/acvp_mldsa_siggen.tsv"

# ACVP FIPS 205 SLH-DSA keyGen / sigVer / sigGen (all det pure + internal + f-set preHash)
jq -r --slurpfile exp "$ACVP_SLHDSA_DIR/SLH-DSA-keyGen-FIPS205/expectedResults.json" '
    ($exp[0].testGroups | map({key: (.tgId|tostring), value: (.tests | map({key: (.tcId|tostring), value: .}) | from_entries)}) | from_entries) as $em |
    .testGroups[] | (.tgId|tostring) as $tg | .parameterSet as $ps |
    .tests[] | ($em[$tg][(.tcId|tostring)]) as $e |
    [$ps, (.tcId|tostring), .skSeed, .skPrf, .pkSeed, $e.pk, $e.sk] | @tsv
' "$ACVP_SLHDSA_DIR/SLH-DSA-keyGen-FIPS205/prompt.json" > "$VEC_DIR/acvp_slhdsa_keygen.tsv"

jq -r --slurpfile exp "$ACVP_SLHDSA_DIR/SLH-DSA-sigVer-FIPS205/expectedResults.json" '
    ($exp[0].testGroups | map({key: (.tgId|tostring), value: (.tests | map({key: (.tcId|tostring), value: .}) | from_entries)}) | from_entries) as $em |
    .testGroups[] | (.tgId|tostring) as $tg | .parameterSet as $ps | .signatureInterface as $if | (.preHash // "") as $ph |
    .tests[] | ($em[$tg][(.tcId|tostring)]) as $e |
    (if $if=="external" and $ph=="pure" then "ext_pure"
     elif $if=="external" and $ph=="preHash" then "ext_prehash"
     else "int_msg" end) as $mode |
    [$mode, $ps, (.tcId|tostring), (if (.hashAlg // "")=="" then "-" else .hashAlg end), (if (.context // "")=="" then "-" else .context end), .pk, (if (.message // "")=="" then "-" else .message end), .signature, ($e.testPassed|tostring)] | @tsv
' "$ACVP_SLHDSA_DIR/SLH-DSA-sigVer-FIPS205/prompt.json" > "$VEC_DIR/acvp_slhdsa_sigver.tsv"

# SLH-DSA sigGen: all deterministic ext_pure + int_msg across all 6 f-sets (84 vectors)
# plus 1 deterministic ext_pure vector from each of the 6 s-sets (6 vectors) = 90 vectors covering all 12 FIPS 205 sets
jq -r --slurpfile exp "$ACVP_SLHDSA_DIR/SLH-DSA-sigGen-FIPS205/expectedResults.json" '
    ($exp[0].testGroups | map({key: (.tgId|tostring), value: (.tests | map({key: (.tcId|tostring), value: .}) | from_entries)}) | from_entries) as $em |
    .testGroups[] | select(.deterministic == true and ((.signatureInterface == "external" and .preHash == "pure") or .signatureInterface == "internal")) |
    (.tgId|tostring) as $tg | .parameterSet as $ps | .signatureInterface as $if | (.preHash // "") as $ph |
    (if ($ps | endswith("f")) then .tests[]
     elif ($if == "external" and $ph == "pure") then .tests[0]
     else empty end) |
    ($em[$tg][(.tcId|tostring)]) as $e |
    (if $if=="external" and $ph=="pure" then "ext_pure" else "int_msg" end) as $mode |
    [$mode, $ps, (.tcId|tostring), "-", (if (.context // "")=="" then "-" else .context end), "-", .sk, (if (.message // "")=="" then "-" else .message end), $e.signature] | @tsv
' "$ACVP_SLHDSA_DIR/SLH-DSA-sigGen-FIPS205/prompt.json" > "$VEC_DIR/acvp_slhdsa_siggen.tsv"

# Combined empty-context pure ext_pure ACVP sigVer subset for C-ABI runner
awk -F'\t' '$1=="ext_pure" && $5=="-" {print $2"\t"$3"\t"$9"\t"$6"\t"$7"\t"$8}' "$VEC_DIR/acvp_mldsa_sigver.tsv" > "$VEC_DIR/acvp_pq_sigver_emptyctx.tsv"
awk -F'\t' '$1=="ext_pure" && $5=="-" {print $2"\t"$3"\t"$9"\t"$6"\t"$7"\t"$8}' "$VEC_DIR/acvp_slhdsa_sigver.tsv" >> "$VEC_DIR/acvp_pq_sigver_emptyctx.tsv"

# Round 3 / FIPS 206 FN-DSA KATs (unpack sm -> msg + zero-padded Round-3 sig)
: > "$VEC_DIR/acvp_fndsa_kat.tsv"
extract_falcon() {
    local alg="$1" hdr_hex="$2" sig_bytes="$3" rsp="$4"
    awk -v alg="$alg" -v hdr="$hdr_hex" -v sbytes="$sig_bytes" '
        /^count = / { cnt=$3; next }
        /^mlen = / { mlen=$3+0; next }
        /^msg = / { msg=$3; next }
        /^pk = / { pk=$3; next }
        /^sm = / {
            sm=$3
            # sm = slen_be(2) || nonce(40) || msg(mlen) || raw_hdr(1) || comp_s2(slen-1)
            slen_hex = substr(sm, 1, 4)
            slen = strtonum("0x" slen_hex)
            nonce = substr(sm, 5, 80)
            s2_start = 5 + 80 + (mlen * 2) + 2
            s2_len = (slen - 1) * 2
            s2 = substr(sm, s2_start, s2_len)
            sig = hdr nonce s2
            need = (sbytes * 2) - length(sig)
            if (need < 0) {
                printf "  [EXCLUDE] %s count=%s compressed padded_len=%d > %d\n", alg, cnt, length(sig)/2, sbytes > "/dev/stderr"
                next
            }
            for (i = 0; i < need; i++) sig = sig "0"
            m_out = (msg == "") ? "-" : msg
            print alg "\t" cnt "\t" pk "\t" m_out "\t" sig
        }
    ' "$rsp" >> "$VEC_DIR/acvp_fndsa_kat.tsv"
}
extract_falcon "FN-DSA-512" "39" 666 "$FALCON_DIR/falcon512-KAT.rsp"
extract_falcon "FN-DSA-1024" "3a" 1280 "$FALCON_DIR/falcon1024-KAT.rsp"

# ACVP SP 800-90A DRBG (ctrDRBG AES-256 + hmacDRBG SHA2-256)
: > "$VEC_DIR/acvp_drbg.tsv"
jq -r --slurpfile exp "$ACVP_DRBG_DIR/ctrDRBG-SP800-90Ar1/expectedResults.json" '
    ($exp[0].testGroups | map({key: (.tgId|tostring), value: (.tests | map({key: (.tcId|tostring), value: .returnedBits}) | from_entries)}) | from_entries) as $em |
    .testGroups[] | select(.mode == "AES-256") | (.tgId|tostring) as $tg |
    (.derFunc|tostring) as $df | (.predResistance|tostring) as $pr | ((.returnedBitsLen / 8)|tostring) as $outl |
    .tests[] | ($em[$tg][(.tcId|tostring)]) as $rb |
    (.otherInput | map(select(.intendedUse=="reSeed"))) as $rs |
    (.otherInput | map(select(.intendedUse=="generate"))) as $gs |
    ["ctr", $df, $pr, $outl,
     (if .entropyInput=="" then "-" else .entropyInput end),
     (if .nonce=="" then "-" else .nonce end),
     (if .persoString=="" then "-" else .persoString end),
     (if ($rs|length)>0 and $rs[0].entropyInput!="" then $rs[0].entropyInput else "-" end),
     (if ($rs|length)>0 and $rs[0].additionalInput!="" then $rs[0].additionalInput else "-" end),
     (if ($gs|length)>0 and $gs[0].entropyInput!="" then $gs[0].entropyInput else "-" end),
     (if ($gs|length)>0 and $gs[0].additionalInput!="" then $gs[0].additionalInput else "-" end),
     (if ($gs|length)>1 and $gs[1].entropyInput!="" then $gs[1].entropyInput else "-" end),
     (if ($gs|length)>1 and $gs[1].additionalInput!="" then $gs[1].additionalInput else "-" end),
     $rb] | @tsv
' "$ACVP_DRBG_DIR/ctrDRBG-SP800-90Ar1/prompt.json" >> "$VEC_DIR/acvp_drbg.tsv"

jq -r --slurpfile exp "$ACVP_DRBG_DIR/hmacDRBG-SP800-90Ar1/expectedResults.json" '
    ($exp[0].testGroups | map({key: (.tgId|tostring), value: (.tests | map({key: (.tcId|tostring), value: .returnedBits}) | from_entries)}) | from_entries) as $em |
    .testGroups[] | select(.mode == "SHA2-256") | (.tgId|tostring) as $tg |
    (.predResistance|tostring) as $pr | ((.returnedBitsLen / 8)|tostring) as $outl |
    .tests[] | ($em[$tg][(.tcId|tostring)]) as $rb |
    (.otherInput | map(select(.intendedUse=="reSeed"))) as $rs |
    (.otherInput | map(select(.intendedUse=="generate"))) as $gs |
    ["hmac", "false", $pr, $outl,
     (if .entropyInput=="" then "-" else .entropyInput end),
     (if .nonce=="" then "-" else .nonce end),
     (if .persoString=="" then "-" else .persoString end),
     (if ($rs|length)>0 and $rs[0].entropyInput!="" then $rs[0].entropyInput else "-" end),
     (if ($rs|length)>0 and $rs[0].additionalInput!="" then $rs[0].additionalInput else "-" end),
     (if ($gs|length)>0 and $gs[0].entropyInput!="" then $gs[0].entropyInput else "-" end),
     (if ($gs|length)>0 and $gs[0].additionalInput!="" then $gs[0].additionalInput else "-" end),
     (if ($gs|length)>1 and $gs[1].entropyInput!="" then $gs[1].entropyInput else "-" end),
     (if ($gs|length)>1 and $gs[1].additionalInput!="" then $gs[1].additionalInput else "-" end),
     $rb] | @tsv
' "$ACVP_DRBG_DIR/hmacDRBG-SP800-90Ar1/prompt.json" >> "$VEC_DIR/acvp_drbg.tsv"

# Live OpenSSL 4.x DER fixtures for ASN.1/X.509 controls
"$OSSL_BIN" req -x509 -newkey ML-DSA-65 -nodes -keyout "$WORK/mldsa65.key" -out "$WORK/mldsa65.pem" -subj "/CN=M5-ACVP-Pos" -days 365 >/dev/null 2>&1
"$OSSL_BIN" x509 -in "$WORK/mldsa65.pem" -outform DER -out "$VEC_DIR/pos_mldsa65_cert.der"
"$OSSL_BIN" pkey -in "$WORK/mldsa65.key" -pubout -outform DER -out "$VEC_DIR/pos_mldsa65_spki.der"
"$OSSL_BIN" req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout "$WORK/p256.key" -out "$WORK/p256.pem" -subj "/CN=M5-Neg-P256" -days 365 >/dev/null 2>&1
"$OSSL_BIN" x509 -in "$WORK/p256.pem" -outform DER -out "$VEC_DIR/neg_p256_cert.der"
"$OSSL_BIN" req -x509 -newkey rsa:2048 -nodes -keyout "$WORK/rsa.key" -out "$WORK/rsa.pem" -subj "/CN=M5-Neg-RSA" -days 365 >/dev/null 2>&1
"$OSSL_BIN" x509 -in "$WORK/rsa.pem" -outform DER -out "$VEC_DIR/neg_rsa_cert.der"

if [[ -n "$VECTORS_ONLY" ]]; then
    echo "Extracted vectors into $VEC_DIR"
    wc -l "$VEC_DIR"/*.tsv
    exit 0
fi

echo "  Vector line counts:"
wc -l "$VEC_DIR"/*.tsv | sed 's/^/    /'

echo "=== 3. Build libcrypto.so.3, C11 runner (O2 + ASan/UBSan/LSan), and Clef runner ==="
if [[ "$REBUILD" -eq 1 || ! -f build/libcrypto.so.3 ]]; then
    clef compile --no-cache --analysis \
        --shared \
        --soname libcrypto.so.3 \
        --version-script exports/libcrypto.ver \
        --export-bare exports/libcrypto.fbare \
        src/CAbi/SafrSSL.LibCrypto.fidproj \
        -o build/libcrypto.so.3
    ln -sf libcrypto.so.3 build/libcrypto.so
fi
CLEAN_SO_SHA="$(sha256sum build/libcrypto.so.3 | awk '{print $1}')"
echo "  libcrypto.so.3 sha256: $CLEAN_SO_SHA"

cc -std=c11 -Wall -Wextra -Werror -O2 -Iinclude tests/cabi_acvp_wycheproof_runner.c \
    -Lbuild -Wl,-rpath,"$ROOT_DIR/build" -lcrypto -o tests/build/cabi_acvp_wycheproof_runner
CLEAN_C11_SHA="$(sha256sum tests/build/cabi_acvp_wycheproof_runner | awk '{print $1}')"
echo "  cabi_acvp_wycheproof_runner sha256: $CLEAN_C11_SHA"
cc -std=c11 -Wall -Wextra -Werror -O1 -g -fsanitize=address,undefined -Iinclude tests/cabi_acvp_wycheproof_runner.c \
    -Lbuild -Wl,-rpath,"$ROOT_DIR/build" -lcrypto -o "$WORK/cabi_acvp_wycheproof_asan"

clef compile --check-only --analysis tests/AcvpWycheproofTests.fidproj > "$WORK/clef_analysis.txt"
rm -f tests/build/SafrSSL.AcvpWycheproofTests
clef build --no-cache tests/AcvpWycheproofTests.fidproj
CLEAN_CLEF_SHA="$(sha256sum tests/build/SafrSSL.AcvpWycheproofTests | awk '{print $1}')"
echo "  SafrSSL.AcvpWycheproofTests sha256: $CLEAN_CLEF_SHA"

echo "=== 4. Execute C11 runner (O2 + ASan/UBSan/LSan 0-leak) & Clef runner ==="
CABI_OUT="$WORK/cabi_out.txt"
ASAN_OUT="$ROOT_DIR/build/m5-acvp-wycheproof-asan.log"
CLEF_OUT="$WORK/clef_out.txt"

./tests/build/cabi_acvp_wycheproof_runner "$VEC_DIR" all | tee "$CABI_OUT"
if ! ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1 \
    "$WORK/cabi_acvp_wycheproof_asan" "$VEC_DIR" all > "$ASAN_OUT" 2>&1; then
    echo "  [FAIL] ASan+UBSan+LSan C11 run failed:" >&2
    tail -n 60 "$ASAN_OUT" >&2
    exit 1
fi
grep -q '^TOTAL_FAIL 0$' "$ASAN_OUT"
echo "  [PASS] ASan+UBSan+LSan C11 run clean (0 leaks, 0 UB; log retained at build/m5-acvp-wycheproof-asan.log)"

./tests/build/SafrSSL.AcvpWycheproofTests "$VEC_DIR" all | tee "$CLEF_OUT"

echo "=== 5. OpenSSL 4.x live oracle cross-checks (SHA-384/512, HMAC-384/512, HKDF-384/512) ==="
cat > "$WORK/ossl_crosscheck.c" <<'EOF'
#include <openssl/safrssl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static int hv(char c){return c>='0'&&c<='9'?c-'0':c>='a'&&c<='f'?c-'a'+10:c-'A'+10;}
static void prhex(const unsigned char *b, size_t n){for(size_t i=0;i<n;i++) printf("%02x", b[i]);}
int main(int argc, char **argv){
    (void)argc;
    const char *op = argv[1];
    unsigned char msg[64]; size_t ml = strlen(argv[2])/2;
    for(size_t i=0;i<ml;i++) msg[i]=(hv(argv[2][2*i])<<4)|hv(argv[2][2*i+1]);
    unsigned char out[64]; size_t ol=0; unsigned int uol=0;
    if (!strcmp(op,"sha384")) {
        if (EVP_Digest(msg, ml, out, &uol, EVP_sha384(), NULL) != 1 || uol != 48) return 1;
        prhex(out, uol);
    } else if (!strcmp(op,"sha512")) {
        if (EVP_Digest(msg, ml, out, &uol, EVP_sha512(), NULL) != 1 || uol != 64) return 1;
        prhex(out, uol);
    } else if (!strcmp(op,"hmac384")) {
        unsigned char key[32]; for(int i=0;i<32;i++) key[i]=(unsigned char)i;
        if (!EVP_Q_mac(NULL,"HMAC",NULL,"SHA384",NULL,key,32,msg,ml,out,sizeof(out),&ol) || ol != 48) return 1;
        prhex(out,ol);
    } else if (!strcmp(op,"hmac512")) {
        unsigned char key[32]; for(int i=0;i<32;i++) key[i]=(unsigned char)i;
        if (!EVP_Q_mac(NULL,"HMAC",NULL,"SHA512",NULL,key,32,msg,ml,out,sizeof(out),&ol) || ol != 64) return 1;
        prhex(out,ol);
    } else if (!strcmp(op,"hkdf384")) {
        unsigned char salt[16]={1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16};
        unsigned char info[4]={'m','5','k','d'};
        if (SAFRSSL_KDF_hkdf(EVP_sha384(), salt, 16, msg, ml, info, 4, out, 48) != 1) return 1;
        prhex(out,48);
    } else if (!strcmp(op,"hkdf512")) {
        unsigned char salt[16]={1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16};
        unsigned char info[4]={'m','5','k','d'};
        if (SAFRSSL_KDF_hkdf(EVP_sha512(), salt, 16, msg, ml, info, 4, out, 64) != 1) return 1;
        prhex(out,64);
    } else {
        return 2;
    }
    printf("\n");
    return 0;
}
EOF
cc -std=c11 -Wall -Wextra -Werror -O2 -Iinclude "$WORK/ossl_crosscheck.c" -Lbuild -Wl,-rpath,"$ROOT_DIR/build" -lcrypto -o "$WORK/ossl_crosscheck"
ORACLE_PASS=0
MSG_HEX="6162636465666768696a6b6c6d6e6f70"
KEY_HEX="000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
SALT_HEX="0102030405060708090a0b0c0d0e0f10"
INFO_HEX="6d356b64"
printf '%s' "$MSG_HEX" | sed 's/../\\x&/g' | xargs -0 printf '%b' > "$WORK/msg.bin"
check_eq_hex() {
    local name="$1" exp_len="$2" got_file="$3" want_file="$4"
    local got want
    got="$(tr -d '\r\n' < "$got_file")"
    want="$(tr -d '\r\n' < "$want_file")"
    if [[ -n "$got" && -n "$want" && "${#got}" -eq "$exp_len" && "${#want}" -eq "$exp_len" && "$got" =~ ^[0-9a-f]+$ && "$got" == "$want" ]]; then
        ORACLE_PASS=$((ORACLE_PASS + 1))
        echo "  [PASS] oracle $name (hex_len=${#got})"
    else
        echo "  [FAIL] oracle $name: exp_len=$exp_len got='$got' want='$want'" >&2
        exit 1
    fi
}
run_oracle_pair() {
    local name="$1" exp_len="$2" safr_op="$3"
    shift 3
    "$WORK/ossl_crosscheck" "$safr_op" "$MSG_HEX" > "$WORK/got_${safr_op}.txt"
    "$@" > "$WORK/want_${safr_op}.txt"
    check_eq_hex "$name" "$exp_len" "$WORK/got_${safr_op}.txt" "$WORK/want_${safr_op}.txt"
}
run_oracle_pair "SHA-384" 96 sha384 bash -euo pipefail -c '"$1" dgst -sha384 -r "$2" | awk "{print \$1}"' _ "$OSSL_BIN" "$WORK/msg.bin"
run_oracle_pair "SHA-512" 128 sha512 bash -euo pipefail -c '"$1" dgst -sha512 -r "$2" | awk "{print \$1}"' _ "$OSSL_BIN" "$WORK/msg.bin"
run_oracle_pair "HMAC-SHA384" 96 hmac384 bash -euo pipefail -c '"$1" mac -digest SHA384 -macopt "hexkey:$2" -in "$3" HMAC | tr "A-F" "a-f"' _ "$OSSL_BIN" "$KEY_HEX" "$WORK/msg.bin"
run_oracle_pair "HMAC-SHA512" 128 hmac512 bash -euo pipefail -c '"$1" mac -digest SHA512 -macopt "hexkey:$2" -in "$3" HMAC | tr "A-F" "a-f"' _ "$OSSL_BIN" "$KEY_HEX" "$WORK/msg.bin"
run_oracle_pair "HKDF-SHA384" 96 hkdf384 bash -euo pipefail -c '"$1" kdf -keylen 48 -kdfopt digest:SHA384 -kdfopt "hexsalt:$2" -kdfopt "hexkey:$3" -kdfopt "hexinfo:$4" -binary HKDF | od -An -tx1 | tr -d " \n"' _ "$OSSL_BIN" "$SALT_HEX" "$MSG_HEX" "$INFO_HEX"
run_oracle_pair "HKDF-SHA512" 128 hkdf512 bash -euo pipefail -c '"$1" kdf -keylen 64 -kdfopt digest:SHA512 -kdfopt "hexsalt:$2" -kdfopt "hexkey:$3" -kdfopt "hexinfo:$4" -binary HKDF | od -An -tx1 | tr -d " \n"' _ "$OSSL_BIN" "$SALT_HEX" "$MSG_HEX" "$INFO_HEX"
echo "SUITE openssl_4x_hash_mac_kdf_oracle pass=$ORACLE_PASS fail=0 skip=0" | tee "$WORK/oracle_out.txt"

echo "=== 6. Emit machine-readable JSON report & retain detached ML-DSA-87 signature ==="
SUITES_JSON="$(grep -h '^SUITE ' "$CABI_OUT" "$CLEF_OUT" "$WORK/oracle_out.txt" | awk '{
    name=$2
    p=$3; sub(/^pass=/, "", p)
    f=$4; sub(/^fail=/, "", f)
    sk=$5; sub(/^skip=/, "", sk)
    printf "%s{\"suite\":\"%s\",\"pass\":%d,\"fail\":%d,\"skip\":%d}", (NR>1?",":""), name, p+0, f+0, sk+0
}' | awk '{print "[" $0 "]"}')"

LOG_PASS_SUM="$(grep -h '^SUITE ' "$CABI_OUT" "$CLEF_OUT" "$WORK/oracle_out.txt" | awk '{p=$3; sub(/^pass=/,"",p); s+=p+0} END{print s+0}')"
LOG_FAIL_SUM="$(grep -h '^SUITE ' "$CABI_OUT" "$CLEF_OUT" "$WORK/oracle_out.txt" | awk '{f=$4; sub(/^fail=/,"",f); s+=f+0} END{print s+0}')"
LOG_SKIP_SUM="$(grep -h '^SUITE ' "$CABI_OUT" "$CLEF_OUT" "$WORK/oracle_out.txt" | awk '{k=$5; sub(/^skip=/,"",k); s+=k+0} END{print s+0}')"
LOG_SUITE_CNT="$(grep -hc '^SUITE ' "$CABI_OUT" "$CLEF_OUT" "$WORK/oracle_out.txt" | awk '{s+=$1} END{print s+0}')"

jq -n \
    --arg schema "safrssl.m5.acvp-wycheproof.v2" \
    --arg wyche_commit "$WYCHE_COMMIT" \
    --arg acvp_commit "$ACVP_COMMIT" \
    --arg falcon_commit "$FALCON_COMMIT" \
    --arg libcrypto_sha256 "$CLEAN_SO_SHA" \
    --arg c11_runner_sha256 "$CLEAN_C11_SHA" \
    --arg clef_runner_sha256 "$CLEAN_CLEF_SHA" \
    --arg openssl_version "$("$OSSL_BIN" version)" \
    --argjson input_hashes "$INPUT_HASHES_JSON" \
    --argjson suites "$SUITES_JSON" \
    '{
        schema: $schema,
        pinnedCommits: {
            wycheproof: $wyche_commit,
            nistAcvp: $acvp_commit,
            falconRound3Kat: $falcon_commit
        },
        inputVectorSha256: $input_hashes,
        artifacts: {
            libcryptoSo3Sha256: $libcrypto_sha256,
            c11RunnerSha256: $c11_runner_sha256,
            clefRunnerSha256: $clef_runner_sha256,
            opensslOracle: $openssl_version
        },
        asanUbsanLsan: "clean_0_leaks",
        totals: {
            suiteCount: ($suites | length),
            pass: ($suites | map(.pass) | add),
            fail: ($suites | map(.fail) | add),
            skip: ($suites | map(.skip) | add)
        },
        suites: $suites,
        deferredCoverage: [
            "BoringSSL BoGo shim and TLS 1.3 + PQ catalog (deferred to SafrSSL#15 Tranche 2; issue remains OPEN)",
            "TLS-Anvil combinatorial RFC 8446 fuzzing (deferred to SafrSSL#15 Tranche 2; issue remains OPEN)",
            "NIST ACVP AES-256-GCM, SHA-384, SHA-512, HMAC, and HKDF JSON archives absent from pinned upstream-cache (exercised here via Wycheproof AES-GCM 316, HMAC-SHA256 174, HKDF-SHA256 86, and 6 live OpenSSL 4.1.1 cross-checks)",
            "NIST FIPS 206 FN-DSA ACVP vectors not yet published (exercised here via Round-3 falcon512/falcon1024 KATs)",
            "Google Wycheproof ASN.1/X.509 JSON archive absent from pinned upstream-cache (exercised here via local_asn1_x509_controls_cabi and local_asn1_x509_controls_clef)"
        ],
        explicitExclusions: [
            "Non-byte-aligned NIST ACVP hash/XOF bit-length inputs, SHAKE-256 non-byte-aligned outLen (196 tests), and 12 ACVP hash/XOF LDT tests",
            "ML-DSA/SLH-DSA preHash algorithms outside Fidelity.Cryptography native HashAlgorithm/strength matrix ({Sha256,Sha3_256,Sha3_512,Shake128,Shake256} + Sha512 for SLH-DSA; FIPS 204/205 sec.5.4 strength >= SecurityLevelBits)",
            "SLH-DSA sigGen budgeted to all 84 deterministic ext_pure + int_msg f-set vectors plus 1 deterministic ext_pure vector per s-set (90 total covering all 12 FIPS 205 sets)",
            "Tier Red ACVP/Wycheproof groups (TDES/AES-128/AES-192 CTR_DRBG, SHA-1/224 HMAC_DRBG, ECDSA P-256, Ed25519)",
            "HMAC_DRBG SHA-384/512 (120 vectors) and SHA2-512/224, SHA2-512/256, SHA3-224/256/384/512 (360 vectors) deferred beyond Fidelity.Cryptography SHA-256 HMAC_DRBG entrypoints",
            "Wycheproof ML-DSA non-empty-context and preHash cases deferred at C-ABI layer (covered at Clef layer by ACVP sigVer)",
            "Round-3 falcon1024-KAT.rsp count=82 (compressed 1281B > fixed padded 1280B FIPS 206 wire profile)"
        ]
    }' > build/m5-acvp-wycheproof-report.json

# Self-verify JSON report integrity and exact vector cardinalities against raw execution logs
jq -e \
    --argjson cnt "$LOG_SUITE_CNT" \
    --argjson psum "$LOG_PASS_SUM" \
    --argjson fsum "$LOG_FAIL_SUM" \
    --argjson sksum "$LOG_SKIP_SUM" \
    'def exp: {
        "wycheproof_aesgcm_cabi": {"p": 319, "s": 0},
        "wycheproof_chacha20_poly1305_cabi": {"p": 325, "s": 0},
        "wycheproof_hmac_sha256_cabi": {"p": 174, "s": 0},
        "wycheproof_hkdf_sha256_cabi": {"p": 86, "s": 0},
        "wycheproof_x25519_hybrid_loworder_cabi": {"p": 31, "s": 0},
        "local_tier_red_classical_refusal_cabi": {"p": 22, "s": 0},
        "wycheproof_mldsa_verify_cabi": {"p": 224, "s": 0},
        "acvp_hash_xof_aft_cabi": {"p": 1059, "s": 0},
        "acvp_hash_mct_cabi": {"p": 3, "s": 0},
        "acvp_mlkem_val_cabi": {"p": 90, "s": 0},
        "acvp_pq_sigver_emptyctx_cabi": {"p": 17, "s": 0},
        "local_asn1_x509_controls_cabi": {"p": 14, "s": 0},
        "cabi_boundary_controls": {"p": 24, "s": 0},
        "acvp_mlkem_keygen_clef": {"p": 75, "s": 0},
        "acvp_mlkem_encap_clef": {"p": 75, "s": 0},
        "acvp_mlkem_val_clef": {"p": 90, "s": 0},
        "acvp_mldsa_keygen_clef": {"p": 75, "s": 0},
        "acvp_mldsa_sigver_clef": {"p": 146, "s": 34},
        "acvp_mldsa_siggen_clef": {"p": 293, "s": 67},
        "acvp_slhdsa_keygen_clef": {"p": 120, "s": 0},
        "acvp_slhdsa_sigver_clef": {"p": 392, "s": 112},
        "acvp_slhdsa_siggen_clef": {"p": 90, "s": 0},
        "falcon_r3_kat_clef": {"p": 199, "s": 0},
        "acvp_sp800_90a_drbg_clef": {"p": 150, "s": 0},
        "wycheproof_x25519_clef": {"p": 518, "s": 0},
        "local_asn1_x509_controls_clef": {"p": 12, "s": 0},
        "openssl_4x_hash_mac_kdf_oracle": {"p": 6, "s": 0}
    };
    (.suites | length) == 27 and
     (.suites | map(.suite) | unique | length) == 27 and
     (.suites | all(.fail == 0 and .pass > 0 and (.suite | test("[:/]") | not) and exp[.suite].p == .pass and exp[.suite].s == .skip)) and
     .totals.suiteCount == $cnt and
     .totals.pass == $psum and
     .totals.fail == $fsum and
     .totals.skip == $sksum and
     .totals.fail == 0' build/m5-acvp-wycheproof-report.json >/dev/null
echo "  [PASS] JSON report self-check exact match: suites=$LOG_SUITE_CNT pass=$LOG_PASS_SUM fail=$LOG_FAIL_SUM skip=$LOG_SKIP_SUM"

# Retain detached ML-DSA-87 signature and public key; delete ephemeral private key
"$OSSL_BIN" genpkey -algorithm ML-DSA-87 -out "$WORK/rep_mldsa87.key" >/dev/null 2>&1
"$OSSL_BIN" pkey -in "$WORK/rep_mldsa87.key" -pubout -out build/m5-acvp-wycheproof-report.mldsa87.pub >/dev/null 2>&1
"$OSSL_BIN" dgst -sign "$WORK/rep_mldsa87.key" -out build/m5-acvp-wycheproof-report.json.mldsa87.sig build/m5-acvp-wycheproof-report.json >/dev/null 2>&1
rm -f "$WORK/rep_mldsa87.key"
"$OSSL_BIN" dgst -verify build/m5-acvp-wycheproof-report.mldsa87.pub -signature build/m5-acvp-wycheproof-report.json.mldsa87.sig build/m5-acvp-wycheproof-report.json >/dev/null 2>&1
echo "  [PASS] report JSON emitted, self-verified, and detached ML-DSA-87 signature retained & verified"

if [[ "$SKIP_MUTANTS" -eq 1 ]]; then
    echo "=== Skipping mutants (--skip-mutants) ==="
    exit 0
fi

echo "=== 7. Discriminating Fault-Injection Mutants (7/7 must exit=1 with exact diagnostic) ==="
MUT_PASS=0
MUT_REPORT="$ROOT_DIR/build/m5-acvp-wycheproof-mutants.log"
: > "$MUT_REPORT"
expect_mut_fail() {
    local name="$1"
    local expect_re="$2"
    shift 2
    set +e
    "$@" > "$WORK/mut_${name}.log" 2>&1
    local rc=$?
    set -e
    {
        echo "=== MUTANT $name (exit=$rc, expect_re=$expect_re) ==="
        cat "$WORK/mut_${name}.log"
    } >> "$MUT_REPORT"
    if [[ "$rc" -eq 1 ]] && grep -Eq "$expect_re" "$WORK/mut_${name}.log"; then
        local hit
        hit="$(grep -Em 1 "$expect_re" "$WORK/mut_${name}.log")"
        MUT_PASS=$((MUT_PASS + 1))
        echo "  [KILLED] $name (exit=$rc, hit='$hit')"
    else
        echo "  [FAIL_MUTANT] $name (exit=$rc, expected exit=1 + regex '$expect_re')" >&2
        tail -n 20 "$WORK/mut_${name}.log" >&2 || true
        exit 1
    fi
}

mkdir -p "$WORK/mut_vecs"
cp "$VEC_DIR"/* "$WORK/mut_vecs/"

# M1: Flip one tag byte on first valid AES-256-GCM Wycheproof vector
awk -F'\t' 'BEGIN{OFS="\t"; d=0} !d && $2=="valid" && length($3)==64 {
    c=substr($8,1,1); nc=(c=="0"?"1":"0"); $8=nc substr($8,2); d=1
} {print}' "$VEC_DIR/wycheproof_aesgcm.tsv" > "$WORK/mut_vecs/wycheproof_aesgcm.tsv"
expect_mut_fail "M_M5_AESGCM_TAG_FLIP" '^FAIL aesgcm valid ' ./tests/build/cabi_acvp_wycheproof_runner "$WORK/mut_vecs" aesgcm

# M2: Mutate first valid ChaCha20-Poly1305 vector IV from 12B to 11B (preserving 16B tag & pt/ct lengths)
# so rejection is strictly isolated to ChaCha20-Poly1305 update IV-length check (e_stage=5 d_stage=5), not tag-length mismatch
awk -F'\t' 'BEGIN{OFS="\t"; d=0} !d && $2=="valid" && length($4)==24 && length($8)==32 && $6!="-" && length($6)>0 {
    $4=substr($4,1,22); d=1
} {print}' "$VEC_DIR/wycheproof_chacha.tsv" > "$WORK/mut_vecs/wycheproof_chacha.tsv"
expect_mut_fail "M_M5_CHACHA_ACCEPT_BAD_IV" '^FAIL chacha valid .* ivl=11 eok=0 dok=0 e_stage=5 d_stage=5 ' ./tests/build/cabi_acvp_wycheproof_runner "$WORK/mut_vecs" chacha

# M3: Mark HKDF-SHA256 8161-byte invalid vector as valid with a matching-length 8161B dummy OKM
# so out_sz==okml holds and failure is strictly isolated to rc=0
awk -F'\t' 'BEGIN{OFS="\t"; d=0; z=""; for(i=0;i<16322;i++) z=z"0"} !d && $2=="invalid" && $3=="8161" {
    $2="valid"; $7=z; d=1
} {print}' "$VEC_DIR/wycheproof_hkdf.tsv" > "$WORK/mut_vecs/wycheproof_hkdf.tsv"
expect_mut_fail "M_M5_HKDF_8161_EXPECT_VALID" '^FAIL hkdf valid .* size=8161 rc=0$' ./tests/build/cabi_acvp_wycheproof_runner "$WORK/mut_vecs" hkdf

# M4: Flip one expected byte in ACVP ML-KEM decapsulation shared secret
awk -F'\t' 'BEGIN{OFS="\t"; d=0} !d && $1=="decapsulation" {
    c=substr($6,1,1); nc=(c=="0"?"1":"0"); $6=nc substr($6,2); d=1
} {print}' "$VEC_DIR/acvp_mlkem_val.tsv" > "$WORK/mut_vecs/acvp_mlkem_val.tsv"
expect_mut_fail "M_M5_ACVP_MLKEM_DECAP_FLIP" '^FAIL mlkem decap ' ./tests/build/cabi_acvp_wycheproof_runner "$WORK/mut_vecs" acvp_mlkem_val

# M5: Flip expectation on first Wycheproof X25519 low-order point to non-zero valid
awk -F'\t' 'BEGIN{OFS="\t"; d=0} !d && $2=="true" { $2="false"; d=1 } {print}' \
    "$VEC_DIR/wycheproof_x25519.tsv" > "$WORK/mut_vecs/wycheproof_x25519.tsv"
expect_mut_fail "M_M5_WYCHEPROOF_X25519_LOWORDER_ACCEPT" '^FAIL wycheproof_x25519 ' ./tests/build/SafrSSL.AcvpWycheproofTests "$WORK/mut_vecs" x25519

# M6: Flip one byte of expected output in ACVP SP 800-90A DRBG
awk -F'\t' 'BEGIN{OFS="\t"; d=0} !d && $1=="ctr" {
    c=substr($14,1,1); nc=(c=="0"?"1":"0"); $14=nc substr($14,2); d=1
} {print}' "$VEC_DIR/acvp_drbg.tsv" > "$WORK/mut_vecs/acvp_drbg.tsv"
expect_mut_fail "M_M5_ACVP_DRBG_FLIP" '^FAIL acvp_drbg$' ./tests/build/SafrSSL.AcvpWycheproofTests "$WORK/mut_vecs" drbg

# M7: Tamper 1 byte of copied JSON report and verify ML-DSA-87 detached signature rejects it (zero live-source mutation)
cp build/m5-acvp-wycheproof-report.json "$WORK/tampered_report.json"
printf ' ' >> "$WORK/tampered_report.json"
expect_mut_fail "M_M5_REPORT_SIG_TAMPER" 'Verification [Ff]ailure' \
    "$OSSL_BIN" dgst -verify build/m5-acvp-wycheproof-report.mldsa87.pub \
    -signature build/m5-acvp-wycheproof-report.json.mldsa87.sig \
    "$WORK/tampered_report.json"

echo "=== M5 ACVP + Wycheproof Gate PASS (mutants killed: $MUT_PASS/7) ==="
