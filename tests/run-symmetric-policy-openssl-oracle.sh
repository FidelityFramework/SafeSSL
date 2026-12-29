#!/usr/bin/env bash
# Reproducible Live OpenSSL 4.1.1 Oracle Cross-Check for SafrSSL#24 Phase 2 (SafrSSL.Symmetric)
# Verifies policy-gated SafrSSL.Symmetric wrappers end-to-end against live OpenSSL 4.1.1
# (CLI + linked libcrypto OpenSSL_version both asserted), including exact SAFRSSL_WARN_* tags.
set -euo pipefail

BIN="$(realpath "${1:-$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/build/SafrSSL.SymmetricPolicyTests}")"
echo "SYMMETRIC_BIN=$BIN"
echo "SYMMETRIC_BIN_SHA256=$(sha256sum "$BIN" | awk '{print $1}')"
OSSL_VER="$(openssl version)"
echo "OPENSSL_VERSION=$OSSL_VER"
echo "$OSSL_VER" | grep -q "^OpenSSL 4\.1\.1 "

TMPDIR=$(mktemp -d)
trap 'rm -rf "$TMPDIR"' EXIT

cat > "$TMPDIR/evp_oracle.c" << 'EOF'
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/evp.h>
#include <openssl/crypto.h>

static int hex_val(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int parse_hex(const char *s, unsigned char *out, int max_len) {
    if (strcmp(s, "empty") == 0) return 0;
    size_t n = strlen(s);
    if ((n & 1) != 0 || (int)(n / 2) > max_len) return -1;
    for (size_t i = 0; i < n / 2; i++) {
        int hi = hex_val(s[2*i]), lo = hex_val(s[2*i+1]);
        if (hi < 0 || lo < 0) return -1;
        out[i] = (unsigned char)((hi << 4) | lo);
    }
    return (int)(n / 2);
}

static void print_hex(const unsigned char *buf, int len) {
    for (int i = 0; i < len; i++) printf("%02x", buf[i]);
}

int main(int argc, char **argv) {
    if (argc < 2) return 2;
    if (strcmp(argv[1], "version") == 0) {
        printf("%s\n", OpenSSL_version(OPENSSL_VERSION));
        return 0;
    }
    unsigned char key[64], iv[32], aad[256], pt[512], ct[544], tag[16];

    if (strcmp(argv[1], "gcm256") == 0 || strcmp(argv[1], "gcm128") == 0 || strcmp(argv[1], "chacha") == 0) {
        const char *alg = (strcmp(argv[1], "gcm256") == 0) ? "AES-256-GCM"
                        : (strcmp(argv[1], "gcm128") == 0) ? "AES-128-GCM" : "ChaCha20-Poly1305";
        int klen = parse_hex(argv[2], key, sizeof(key));
        int ivlen = parse_hex(argv[3], iv, sizeof(iv));
        int aadlen = parse_hex(argv[4], aad, sizeof(aad));
        int ptlen = parse_hex(argv[5], pt, sizeof(pt));
        (void)klen;
        EVP_CIPHER *c = EVP_CIPHER_fetch(NULL, alg, NULL);
        EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
        int l1 = 0, l2 = 0, lt = 0;
        if (!c || !ctx || !EVP_EncryptInit_ex2(ctx, c, NULL, NULL, NULL)) return 1;
        if (!EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, ivlen, NULL)) return 1;
        if (!EVP_EncryptInit_ex2(ctx, NULL, key, iv, NULL)) return 1;
        if (aadlen > 0 && !EVP_EncryptUpdate(ctx, NULL, &lt, aad, aadlen)) return 1;
        if (!EVP_EncryptUpdate(ctx, ct, &l1, pt, ptlen)) return 1;
        if (!EVP_EncryptFinal_ex(ctx, ct + l1, &l2)) return 1;
        if (!EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, 16, tag)) return 1;
        print_hex(ct, l1 + l2);
        printf(":");
        print_hex(tag, 16);
        printf("\n");
        EVP_CIPHER_CTX_free(ctx); EVP_CIPHER_free(c);
        return 0;
    }

    if (strcmp(argv[1], "kw") == 0) {
        int klen = parse_hex(argv[2], key, sizeof(key));
        int ptlen = parse_hex(argv[3], pt, sizeof(pt));
        (void)klen;
        EVP_CIPHER *c = EVP_CIPHER_fetch(NULL, "AES-256-WRAP", NULL);
        EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
        int l1 = 0, l2 = 0;
        if (!c || !ctx || !EVP_EncryptInit_ex2(ctx, c, key, NULL, NULL) ||
            !EVP_EncryptUpdate(ctx, ct, &l1, pt, ptlen) ||
            !EVP_EncryptFinal_ex(ctx, ct + l1, &l2)) return 1;
        print_hex(ct, l1 + l2);
        printf("\n");
        EVP_CIPHER_CTX_free(ctx); EVP_CIPHER_free(c);
        return 0;
    }

    if (strcmp(argv[1], "xts") == 0 || strcmp(argv[1], "ctr") == 0 || strcmp(argv[1], "cbc-enc") == 0) {
        const char *alg = (strcmp(argv[1], "xts") == 0) ? "AES-256-XTS"
                        : (strcmp(argv[1], "ctr") == 0) ? "AES-256-CTR" : "AES-256-CBC";
        int klen = parse_hex(argv[2], key, sizeof(key));
        int ivlen = parse_hex(argv[3], iv, sizeof(iv));
        int ptlen = parse_hex(argv[4], pt, sizeof(pt));
        (void)klen; (void)ivlen;
        EVP_CIPHER *c = EVP_CIPHER_fetch(NULL, alg, NULL);
        EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
        int l1 = 0, l2 = 0;
        if (!c || !ctx || !EVP_EncryptInit_ex2(ctx, c, key, iv, NULL) ||
            !EVP_EncryptUpdate(ctx, ct, &l1, pt, ptlen) ||
            !EVP_EncryptFinal_ex(ctx, ct + l1, &l2)) return 1;
        print_hex(ct, l1 + l2);
        printf("\n");
        EVP_CIPHER_CTX_free(ctx); EVP_CIPHER_free(c);
        return 0;
    }
    return 2;
}
EOF
cc -O2 "$TMPDIR/evp_oracle.c" -lcrypto -o "$TMPDIR/evp_oracle"
LIBCRYPTO_VER="$("$TMPDIR/evp_oracle" version)"
echo "LIBCRYPTO_VERSION=$LIBCRYPTO_VER"
echo "$LIBCRYPTO_VER" | grep -q "^OpenSSL 4\.1\.1 "

hex_to_bin() { perl -e 'print pack("H*", $ARGV[0])' "$1"; }

run_check() {
    local label="$1"
    local expected_warn="$2"
    local cand_cmd="$3"
    local oracle_cmd="$4"
    local got="" exp="" crc=0 orc=0
    set +e
    got=$(eval "$cand_cmd")
    crc=$?
    exp=$(eval "$oracle_cmd")
    orc=$?
    set -e
    if [ "$crc" -ne 0 ] || [ "$orc" -ne 0 ]; then
        echo "CMD_FAIL [$label]: cand_rc=$crc oracle_rc=$orc" >&2
        exit 1
    fi
    local full_exp="${expected_warn}|${exp}"
    if [ -z "$got" ] || [ -z "$exp" ] || [ "$got" != "$full_exp" ]; then
        echo "MISMATCH [$label]: got='$got' exp='$full_exp'" >&2
        exit 1
    fi
    echo "MATCH [$label]: $got"
}

K32=000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
K16=feffe9928665731c6d6a8f9467308308
K64=27182818284590452353602874713526624977572470936999595749669676273141592653589793238462643383279502884197169399375105820974944592
IV12=cafebabefacedbaddecaf888
IV16=00faac24c1585ef15a43d87500000001
AAD=feedfacedeadbeeffeedfacedeadbeefabaddad2
PT32=00112233445566778899aabbccddeeff000102030405060708090a0b0c0d0e0f
PT17=000102030405060708090a0b0c0d0e0f10
PT5=68656c6c6f

run_check "green_aes256_gcm" "" "\"$BIN\" --gcm256 \"$K32\" \"$IV12\" \"$AAD\" \"$PT32\"" "\"$TMPDIR/evp_oracle\" gcm256 \"$K32\" \"$IV12\" \"$AAD\" \"$PT32\""
run_check "green_chacha20_poly1305" "" "\"$BIN\" --chacha \"$K32\" \"$IV12\" \"$AAD\" \"$PT32\"" "\"$TMPDIR/evp_oracle\" chacha \"$K32\" \"$IV12\" \"$AAD\" \"$PT32\""
run_check "green_aes256_kw" "" "\"$BIN\" --kw \"$K32\" \"$PT32\"" "\"$TMPDIR/evp_oracle\" kw \"$K32\" \"$PT32\""
run_check "green_aes256_cmac" "" "\"$BIN\" --cmac \"$K32\" \"$PT32\"" "hex_to_bin \"$PT32\" | openssl mac -cipher AES-256-CBC -macopt hexkey:$K32 CMAC | tr 'A-F' 'a-f'"
run_check "amber_aes128_gcm_optin" "SAFRSSL_WARN_REDUCED_SYMMETRIC_MARGIN" "\"$BIN\" --gcm128-optin \"$K16\" \"$IV12\" \"$AAD\" \"$PT32\"" "\"$TMPDIR/evp_oracle\" gcm128 \"$K16\" \"$IV12\" \"$AAD\" \"$PT32\""
run_check "amber_aes256_xts_optin" "SAFRSSL_WARN_UNAUTHENTICATED_CIPHER_MODE" "\"$BIN\" --xts-optin \"$K64\" 00000000000000000000000000000000 \"$PT17\"" "\"$TMPDIR/evp_oracle\" xts \"$K64\" 00000000000000000000000000000000 \"$PT17\""
run_check "amber_aes256_ctr_optin" "SAFRSSL_WARN_UNAUTHENTICATED_CIPHER_MODE" "\"$BIN\" --ctr-optin \"$K32\" \"$IV16\" \"$PT32\"" "\"$TMPDIR/evp_oracle\" ctr \"$K32\" \"$IV16\" \"$PT32\""
CBC_CT5=$("$TMPDIR/evp_oracle" cbc-enc "$K32" "$IV16" "$PT5")
echo "ORACLE_CBC_CT_HEX [amber_aes256_cbc_dec_optin]: $CBC_CT5"
run_check "amber_aes256_cbc_dec_optin" "SAFRSSL_WARN_CBC_PADDING_RISK" "\"$BIN\" --cbc-dec-optin \"$K32\" \"$IV16\" \"$CBC_CT5\"" "printf '%s\n' \"$PT5\""

echo "ALL_8_SAFRSSL_SYMMETRIC_OPENSSL_411_ORACLE_CHECKS_PASSED"
