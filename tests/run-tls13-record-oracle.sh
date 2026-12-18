#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
BIN="$REPO_ROOT/tests/build/SafeSSL.Tls13RecordTests"
OPENSSL_BIN="${OPENSSL_BIN:-$(command -v openssl)}"
CC_BIN="${CC_BIN:-$(command -v cc)}"
WORKDIR="$REPO_ROOT/tests/build/tls13-record-oracle-work"
rm -rf "$WORKDIR"
mkdir -p "$WORKDIR"
trap 'rm -rf "$WORKDIR"' EXIT

if [[ ! -x "$BIN" ]]; then
    echo "FATAL: missing $BIN (build tests/Tls13RecordTests.fidproj first)" >&2
    exit 1
fi

PASS=0
EXPECTED=42

sym_of_suffix() {
    local suf="$1"
    nm "$BIN" | awk -v s="_${suf}$" '$3 ~ s {if (r == "") r = $3} END {print r}'
}

assert_exact() {
    local name="$1"
    local got="$2"
    local want="$3"
    if [[ "$got" != "$want" ]]; then
        echo "FAIL [$name]: expected='$want' got='$got'" >&2
        exit 1
    fi
    PASS=$((PASS + 1))
    echo "PASS [$name]"
}

echo "OPENSSL_BIN=$OPENSSL_BIN"
"$OPENSSL_BIN" version

# 1. Strict Zone A / libc-only linkage check on SafeSSL.Tls13RecordTests (zero libcrypto/libssl!)
readelf -d "$BIN" | grep "(NEEDED)" > "$WORKDIR/needed.txt"
NEEDED_COUNT="$(wc -l < "$WORKDIR/needed.txt")"
if [[ "$NEEDED_COUNT" -ne 1 ]] || ! grep -Fq "Shared library: [libc.so.6]" "$WORKDIR/needed.txt"; then
    echo "FAIL [elf_no_host_tls_link]: expected strictly 1 DT_NEEDED [libc.so.6], got:" >&2
    cat "$WORKDIR/needed.txt" >&2
    exit 1
fi
PASS=$((PASS + 1))
echo "PASS [elf_no_host_tls_link]"

# 1b. Emitted ELF zeroize-retention checks (SAFESSL-ADL-08, SafeSSL#34):
#     Confirm Octets.zeroize retains its exact indexed store-zero loop (movq $0x0, (%r*,%r*,8)),
#     rejecting broad non-indexed movq $0x0 instructions, and confirm defaultRecordWipe calls
#     Octets.zeroize while every RecordLayer key/scratch teardown boundary retains exact minimum
#     st.WipeBuf (__clef_apply_0) and scratch/retire calls.
ZERO_FN="$(sym_of_suffix zeroize)"
ZERO_LOOP_REGEX='movq[[:space:]]+\$0x0,[[:space:]]*\(%r[a-z0-9]+,%r[a-z0-9]+,8\)'
llvm-objdump -d --disassemble-symbols="$ZERO_FN" "$BIN" > "$WORKDIR/zero_fn.txt"
if ! grep -Eq "$ZERO_LOOP_REGEX" "$WORKDIR/zero_fn.txt"; then
    echo "FAIL [elf_octets_zeroize_store_loop]: missing indexed movq \$0x0, (%r*,%r*,8) store loop in $ZERO_FN" >&2
    exit 1
fi
PASS=$((PASS + 1))
echo "PASS [elf_octets_zeroize_store_loop]"

# Negative self-check: non-indexed movq $0x0, (%rax) MUST NOT satisfy ZERO_LOOP_REGEX
if printf '  205d3b: 48 c7 00 00 00 00 00  movq $0x0, (%%rax)\n' | grep -Eq "$ZERO_LOOP_REGEX"; then
    echo "FAIL [elf_zeroize_regex_rejects_non_indexed]: regex falsely matched non-indexed movq \$0x0" >&2
    exit 1
fi
PASS=$((PASS + 1))
echo "PASS [elf_zeroize_regex_rejects_non_indexed]"

ZALL_FN="$(sym_of_suffix zeroizeAllState)"
MOD_PFX="${ZALL_FN%_zeroizeAllState}"
DEFWIPE_FN="${MOD_PFX}_defaultRecordWipe"
llvm-objdump -d --disassemble-symbols="$DEFWIPE_FN" "$BIN" > "$WORKDIR/defwipe_fn.txt"
if ! grep -Eq "callq?[[:space:]].*<${ZERO_FN}>" "$WORKDIR/defwipe_fn.txt"; then
    echo "FAIL [elf_defaultRecordWipe_calls_zeroize]: missing <${ZERO_FN}> in $DEFWIPE_FN" >&2
    exit 1
fi
PASS=$((PASS + 1))
echo "PASS [elf_defaultRecordWipe_calls_zeroize]"

ZSCRATCH_FN="${MOD_PFX}_zeroizeScratch"
llvm-objdump -d --disassemble-symbols="$ZSCRATCH_FN" "$BIN" > "$WORKDIR/zscratch_fn.txt"
ZSCRATCH_CALLS="$(grep -Ec "callq?[[:space:]].*<(__clef_apply_0|${ZERO_FN})>" "$WORKDIR/zscratch_fn.txt" || true)"
if [[ "$ZSCRATCH_CALLS" -lt 5 ]]; then
    echo "FAIL [elf_zeroizeScratch_5_calls]: expected >=5 WipeBuf calls in $ZSCRATCH_FN, got $ZSCRATCH_CALLS" >&2
    exit 1
fi
PASS=$((PASS + 1))
echo "PASS [elf_zeroizeScratch_5_calls]"

llvm-objdump -d --disassemble-symbols="$ZALL_FN" "$BIN" > "$WORKDIR/zall_fn.txt"
ZALL_KEY_CALLS="$(grep -Ec "callq?[[:space:]].*<(__clef_apply_0|${ZERO_FN})>" "$WORKDIR/zall_fn.txt" || true)"
ZALL_SCR_CALLS="$(grep -Ec "callq?[[:space:]].*<${ZSCRATCH_FN}>" "$WORKDIR/zall_fn.txt" || true)"
if [[ "$ZALL_KEY_CALLS" -lt 2 || "$ZALL_SCR_CALLS" -lt 1 ]]; then
    echo "FAIL [elf_zeroizeAllState_calls]: expected >=2 WipeBuf and >=1 <${ZSCRATCH_FN}> in $ZALL_FN, got key=$ZALL_KEY_CALLS scratch=$ZALL_SCR_CALLS" >&2
    exit 1
fi
PASS=$((PASS + 1))
echo "PASS [elf_zeroizeAllState_calls]"

REKEY_FN="$(sym_of_suffix rekeyRecordState)"
llvm-objdump -d --disassemble-symbols="$REKEY_FN" "$BIN" > "$WORKDIR/rekey_fn.txt"
REKEY_KEY_CALLS="$(grep -Ec "callq?[[:space:]].*<(__clef_apply_0|${ZERO_FN})>" "$WORKDIR/rekey_fn.txt" || true)"
REKEY_SCR_CALLS="$(grep -Ec "callq?[[:space:]].*<${ZSCRATCH_FN}>" "$WORKDIR/rekey_fn.txt" || true)"
if [[ "$REKEY_KEY_CALLS" -lt 2 || "$REKEY_SCR_CALLS" -lt 1 ]]; then
    echo "FAIL [elf_rekeyRecordState_zeroizes]: expected >=2 WipeBuf and >=1 <${ZSCRATCH_FN}> in $REKEY_FN, got key=$REKEY_KEY_CALLS scratch=$REKEY_SCR_CALLS" >&2
    exit 1
fi
PASS=$((PASS + 1))
echo "PASS [elf_rekeyRecordState_zeroizes]"

RETIRE_FN="$(sym_of_suffix retireWithTerminalError)"
llvm-objdump -d --disassemble-symbols="$RETIRE_FN" "$BIN" > "$WORKDIR/retire_fn.txt"
if ! grep -Eq "callq?[[:space:]].*<${ZALL_FN}>" "$WORKDIR/retire_fn.txt"; then
    echo "FAIL [elf_retireWithTerminalError_zeroizes]: missing <${ZALL_FN}> in $RETIRE_FN" >&2
    exit 1
fi
PASS=$((PASS + 1))
echo "PASS [elf_retireWithTerminalError_zeroizes]"

ENC_FN="${MOD_PFX}_encryptRecordBytesInto"
llvm-objdump -d --disassemble-symbols="$ENC_FN" "$BIN" > "$WORKDIR/enc_fn.txt"
if ! grep -Eq "callq?[[:space:]].*<${ZSCRATCH_FN}>" "$WORKDIR/enc_fn.txt" || ! grep -Eq "callq?[[:space:]].*<${RETIRE_FN}>" "$WORKDIR/enc_fn.txt"; then
    echo "FAIL [elf_encryptRecordInto_zeroizes]: missing <${ZSCRATCH_FN}> or <${RETIRE_FN}> in $ENC_FN" >&2
    exit 1
fi
PASS=$((PASS + 1))
echo "PASS [elf_encryptRecordInto_zeroizes]"

DEC_FN="${MOD_PFX}_decryptRecordFlatInto"
llvm-objdump -d --disassemble-symbols="$DEC_FN" "$BIN" > "$WORKDIR/dec_fn.txt"
if ! grep -Eq "callq?[[:space:]].*<${ZSCRATCH_FN}>" "$WORKDIR/dec_fn.txt" || ! grep -Eq "callq?[[:space:]].*<${RETIRE_FN}>" "$WORKDIR/dec_fn.txt"; then
    echo "FAIL [elf_decryptRecordInto_zeroizes]: missing <${ZSCRATCH_FN}> or <${RETIRE_FN}> in $DEC_FN" >&2
    exit 1
fi
PASS=$((PASS + 1))
echo "PASS [elf_decryptRecordInto_zeroizes]"

# 2. Build test-only live OpenSSL 4.1.1 EVP AEAD record oracle helper (NEVER linked into SafeSSL!)
cat > "$WORKDIR/ossl_tls13_oracle.c" <<'EOF'
#include <openssl/evp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int hexval(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int hex_decode(const char *s, uint8_t *out, size_t max_len, size_t *out_len) {
    size_t slen = strlen(s);
    if (slen % 2 != 0 || slen / 2 > max_len) return 0;
    for (size_t i = 0; i < slen / 2; i++) {
        int hi = hexval(s[2 * i]), lo = hexval(s[2 * i + 1]);
        if (hi < 0 || lo < 0) return 0;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    *out_len = slen / 2;
    return 1;
}

static void print_hex(const uint8_t *buf, size_t len) {
    for (size_t i = 0; i < len; i++) printf("%02x", buf[i]);
}

static const EVP_CIPHER *pick_cipher(const char *name) {
    if (strcmp(name, "aes256gcm") == 0) return EVP_aes_256_gcm();
    if (strcmp(name, "chacha20") == 0) return EVP_chacha20_poly1305();
    if (strcmp(name, "aes128gcm") == 0) return EVP_aes_128_gcm();
    return NULL;
}

static void build_nonce(const uint8_t iv[12], uint32_t hi, uint32_t lo, uint8_t nonce[12]) {
    memcpy(nonce, iv, 12);
    nonce[4] ^= (uint8_t)((hi >> 24) & 0xff);
    nonce[5] ^= (uint8_t)((hi >> 16) & 0xff);
    nonce[6] ^= (uint8_t)((hi >> 8) & 0xff);
    nonce[7] ^= (uint8_t)(hi & 0xff);
    nonce[8] ^= (uint8_t)((lo >> 24) & 0xff);
    nonce[9] ^= (uint8_t)((lo >> 16) & 0xff);
    nonce[10] ^= (uint8_t)((lo >> 8) & 0xff);
    nonce[11] ^= (uint8_t)(lo & 0xff);
}

int main(int argc, char **argv) {
    if (argc < 2) return 2;
    static uint8_t key[64], iv[16], nonce[12], inbuf[20000], outbuf[20000], tag[16];
    size_t key_len = 0, iv_len = 0, in_len = 0;

    if (strcmp(argv[1], "open") == 0 && argc == 7) {
        /* open <suite> <keyHex> <ivHex> <seqHi> <seqLo> <wireHex> */
        const EVP_CIPHER *c = pick_cipher(argv[2]);
        if (!c) return 2;
        if (!hex_decode(argv[3], key, sizeof(key), &key_len)) return 2;
        if (!hex_decode(argv[4], iv, sizeof(iv), &iv_len) || iv_len != 12) return 2;
        uint32_t hi = (uint32_t)strtoul(argv[5], NULL, 10);
        uint32_t lo = (uint32_t)strtoul(argv[6], NULL, 10);
        char *line = NULL;
        size_t cap = 0;
        ssize_t nread = getline(&line, &cap, stdin);
        if (nread <= 0) return 2;
        while (nread > 0 && (line[nread - 1] == '\n' || line[nread - 1] == '\r')) line[--nread] = '\0';
        if (!hex_decode(line, inbuf, sizeof(inbuf), &in_len) || in_len < 22) { free(line); return 3; }
        free(line);
        size_t rec_len = ((size_t)inbuf[3] << 8) | inbuf[4];
        if (in_len != 5 + rec_len) return 4;
        size_t inner_len = rec_len - 16;
        build_nonce(iv, hi, lo, nonce);
        EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
        int outl = 0, finl = 0;
        if (!EVP_DecryptInit_ex(ctx, c, NULL, NULL, NULL)
            || !EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, 12, NULL)
            || !EVP_DecryptInit_ex(ctx, NULL, NULL, key, nonce)
            || !EVP_DecryptUpdate(ctx, NULL, &outl, inbuf, 5)
            || !EVP_DecryptUpdate(ctx, outbuf, &outl, inbuf + 5, (int)inner_len)
            || !EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, 16, inbuf + 5 + inner_len)
            || EVP_DecryptFinal_ex(ctx, outbuf + outl, &finl) != 1) {
            EVP_CIPHER_CTX_free(ctx);
            printf("OSSL_OPEN_FAIL\n");
            return 1;
        }
        EVP_CIPHER_CTX_free(ctx);
        printf("OSSL_OPEN_OK %zu ", inner_len);
        print_hex(outbuf, inner_len);
        printf("\n");
        return 0;
    }

    if (strcmp(argv[1], "seal_inner") == 0 && argc == 8) {
        /* seal_inner <suite> <keyHex> <ivHex> <seqHi> <seqLo> <innerHex> */
        const EVP_CIPHER *c = pick_cipher(argv[2]);
        if (!c) return 2;
        if (!hex_decode(argv[3], key, sizeof(key), &key_len)) return 2;
        if (!hex_decode(argv[4], iv, sizeof(iv), &iv_len) || iv_len != 12) return 2;
        uint32_t hi = (uint32_t)strtoul(argv[5], NULL, 10);
        uint32_t lo = (uint32_t)strtoul(argv[6], NULL, 10);
        if (strcmp(argv[7], "OVERFLOW_16385") == 0) {
            memset(inbuf, 0x42, 16385);
            inbuf[16385] = 0x17;
            in_len = 16386;
        } else if (strcmp(argv[7], "PADDED_OVERFLOW_16386") == 0) {
            memset(inbuf, 0x42, 16384);
            inbuf[16384] = 0x17;
            inbuf[16385] = 0x00;
            in_len = 16386;
        } else {
            if (!hex_decode(argv[7], inbuf, sizeof(inbuf), &in_len)) return 2;
        }
        size_t enc_len = in_len + 16;
        uint8_t aad[5] = { 0x17, 0x03, 0x03, (uint8_t)((enc_len >> 8) & 0xff), (uint8_t)(enc_len & 0xff) };
        build_nonce(iv, hi, lo, nonce);
        EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
        int outl = 0, finl = 0;
        if (!EVP_EncryptInit_ex(ctx, c, NULL, NULL, NULL)
            || !EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, 12, NULL)
            || !EVP_EncryptInit_ex(ctx, NULL, NULL, key, nonce)
            || !EVP_EncryptUpdate(ctx, NULL, &outl, aad, 5)
            || !EVP_EncryptUpdate(ctx, outbuf, &outl, inbuf, (int)in_len)
            || !EVP_EncryptFinal_ex(ctx, outbuf + outl, &finl)
            || !EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, 16, tag)) {
            EVP_CIPHER_CTX_free(ctx);
            return 5;
        }
        EVP_CIPHER_CTX_free(ctx);
        print_hex(aad, 5);
        print_hex(outbuf, in_len);
        print_hex(tag, 16);
        printf("\n");
        return 0;
    }

    return 2;
}
EOF
"$CC_BIN" -O2 "$WORKDIR/ossl_tls13_oracle.c" -o "$WORKDIR/ossl_tls13_oracle" -lcrypto

K32="00112233445566778899aabbccddeeff102132435465768798a9bacbdcedfe0f"
K16="88b96ad686c84be55ace18a59cce5c87"
IV12="b99dc58cd5ff5ab082fdad19"
PT_HELLO="48656c6c6f205361666553534c20544c5320312e33"

# 3. SafeSSL -> OpenSSL 4.1.1 live cross-verify: AES-256-GCM (CNSA-2.0, seq=0, pad=5)
OUT="$("$BIN" --encrypt cnsa20 aes256gcm "$K32" "$IV12" 0 0 appdata "$PT_HELLO" 5)"
WIRE="$(awk '{print $4}' <<< "$OUT")"
WTAG="$(awk '{print $3}' <<< "$OUT")"
assert_exact "safessl_aes256_warn_none" "$WTAG" "NONE"
OSSL_DEC="$(printf '%s\n' "$WIRE" | "$WORKDIR/ossl_tls13_oracle" open aes256gcm "$K32" "$IV12" 0 0 || true)"
assert_exact "ossl_opens_safessl_aes256_seq0" "$OSSL_DEC" "OSSL_OPEN_OK 27 ${PT_HELLO}170000000000"

# 4. SafeSSL -> OpenSSL 4.1.1 live cross-verify: ChaCha20-Poly1305 (DefaultPq, 32-bit carry seq=(1,0), pad=3)
OUT="$("$BIN" --encrypt default chacha20 "$K32" "$IV12" 1 0 handshake "$PT_HELLO" 3)"
WIRE="$(awk '{print $4}' <<< "$OUT")"
OSSL_DEC="$(printf '%s\n' "$WIRE" | "$WORKDIR/ossl_tls13_oracle" open chacha20 "$K32" "$IV12" 1 0 || true)"
assert_exact "ossl_opens_safessl_chacha20_seq_carry" "$OSSL_DEC" "OSSL_OPEN_OK 25 ${PT_HELLO}16000000"

# 5. SafeSSL -> OpenSSL 4.1.1 live cross-verify: AES-256-GCM at max valid sequence (2^64 - 2)
OUT="$("$BIN" --encrypt cnsa20 aes256gcm "$K32" "$IV12" 4294967295 4294967294 appdata "$PT_HELLO" 0)"
WIRE="$(awk '{print $4}' <<< "$OUT")"
OSSL_DEC="$(printf '%s\n' "$WIRE" | "$WORKDIR/ossl_tls13_oracle" open aes256gcm "$K32" "$IV12" 4294967295 4294967294 || true)"
assert_exact "ossl_opens_safessl_seq_max_minus_1" "$OSSL_DEC" "OSSL_OPEN_OK 22 ${PT_HELLO}17"

# 6. SafeSSL -> OpenSSL 4.1.1 live cross-verify: RFC 8446 §5.4 max TLSInnerPlaintext = 16385
#    (16384B plaintext + 0B pad -> 16406B wire, and 16000B plaintext + 384B pad -> 16406B wire)
OUT="$("$BIN" --encrypt-max cnsa20 aes256gcm "$K32" "$IV12" 16384 0)"
WLEN="$(awk '{print $2}' <<< "$OUT")"
WIRE="$(awk '{print $3}' <<< "$OUT")"
assert_exact "safessl_max_wire_16406" "$WLEN" "16406"
OSSL_MAX_LEN="$(printf '%s\n' "$WIRE" | ("$WORKDIR/ossl_tls13_oracle" open aes256gcm "$K32" "$IV12" 0 0 || true) | awk '{print $1 " " $2}')"
assert_exact "ossl_opens_safessl_max_16384_plus_0_pad" "$OSSL_MAX_LEN" "OSSL_OPEN_OK 16385"

OUT_MID="$("$BIN" --encrypt-max cnsa20 aes256gcm "$K32" "$IV12" 16000 384)"
WIRE_MID="$(awk '{print $3}' <<< "$OUT_MID")"
OSSL_MID_LEN="$(printf '%s\n' "$WIRE_MID" | ("$WORKDIR/ossl_tls13_oracle" open aes256gcm "$K32" "$IV12" 0 0 || true) | awk '{print $1 " " $2}')"
assert_exact "ossl_opens_safessl_max_16000_plus_384_pad" "$OSSL_MID_LEN" "OSSL_OPEN_OK 16385"

# 7. SafeSSL -> OpenSSL 4.1.1 live cross-verify: Tier Amber AES-128-GCM opt-in + exact SAFESSL_WARN_REDUCED_SYMMETRIC_MARGIN
OUT="$("$BIN" --encrypt amber128 aes128gcm "$K16" "$IV12" 0 7 appdata "" 4)"
WTAG="$(awk '{print $3}' <<< "$OUT")"
WIRE="$(awk '{print $4}' <<< "$OUT")"
assert_exact "safessl_amber_aes128_warn_tag" "$WTAG" "SAFESSL_WARN_REDUCED_SYMMETRIC_MARGIN"
OSSL_DEC="$(printf '%s\n' "$WIRE" | "$WORKDIR/ossl_tls13_oracle" open aes128gcm "$K16" "$IV12" 0 7 || true)"
assert_exact "ossl_opens_safessl_amber_empty_appdata" "$OSSL_DEC" "OSSL_OPEN_OK 5 1700000000"

# 8. OpenSSL 4.1.1 -> SafeSSL bidirectional decrypt for ALL THREE suites (AES-256-GCM, ChaCha20-Poly1305, AES-128-GCM)
OSSL_WIRE_256="$("$WORKDIR/ossl_tls13_oracle" seal_inner aes256gcm "$K32" "$IV12" 0 42 "${PT_HELLO}170000")"
SAFE_DEC_256="$("$BIN" --decrypt cnsa20 aes256gcm "$K32" "$IV12" 0 42 "$OSSL_WIRE_256")"
assert_exact "safessl_opens_ossl_aes256gcm" "$SAFE_DEC_256" "DEC_OK 23 21 2 NONE $PT_HELLO"

OSSL_WIRE_CC="$("$WORKDIR/ossl_tls13_oracle" seal_inner chacha20 "$K32" "$IV12" 9 13 "${PT_HELLO}1600")"
SAFE_DEC_CC="$("$BIN" --decrypt default chacha20 "$K32" "$IV12" 9 13 "$OSSL_WIRE_CC")"
assert_exact "safessl_opens_ossl_chacha20" "$SAFE_DEC_CC" "DEC_OK 22 21 1 NONE $PT_HELLO"

OSSL_WIRE_128="$("$WORKDIR/ossl_tls13_oracle" seal_inner aes128gcm "$K16" "$IV12" 0 1 "010015")"
SAFE_DEC_128="$("$BIN" --decrypt amber128 aes128gcm "$K16" "$IV12" 0 1 "$OSSL_WIRE_128")"
assert_exact "safessl_opens_ossl_aes128_closenotify" "$SAFE_DEC_128" "DEC_OK 21 2 0 SAFESSL_WARN_REDUCED_SYMMETRIC_MARGIN 0100"

# 9. Policy negative controls via CLI (Tier Amber without opt-in, CNSA-2.0 / PQ-STRICT with opt-in)
set +e
R1="$("$BIN" --encrypt default aes128gcm "$K16" "$IV12" 0 0 appdata "$PT_HELLO" 0)"
RC1=$?
R2="$("$BIN" --encrypt cnsa20_amber128 aes128gcm "$K16" "$IV12" 0 0 appdata "$PT_HELLO" 0)"
RC2=$?
R3="$("$BIN" --encrypt pqstrict_amber128 aes128gcm "$K16" "$IV12" 0 0 appdata "$PT_HELLO" 0)"
RC3=$?
R4="$("$BIN" --encrypt cnsa20 chacha20 "$K32" "$IV12" 0 0 appdata "$PT_HELLO" 0)"
RC4=$?
set -e
assert_exact "policy_default_blocks_aes128_rc1" "$RC1 $R1" "1 REC_ERR 104 40 POLICY_AMBER_OPT_IN_REQUIRED"
assert_exact "policy_cnsa20_blocks_aes128_rc1" "$RC2 $R2" "1 REC_ERR 101 71 POLICY_BLOCKED_BY_PROFILE"
assert_exact "policy_pqstrict_blocks_aes128_rc1" "$RC3 $R3" "1 REC_ERR 101 71 POLICY_BLOCKED_BY_PROFILE"
assert_exact "policy_cnsa20_blocks_chacha20_rc1" "$RC4 $R4" "1 REC_ERR 101 71 POLICY_BLOCKED_BY_PROFILE"

# 10. Sequence wrap boundary at 2^64 - 1 via CLI -> 609 REC_SEQUENCE_EXHAUSTED
set +e
R_SEQ="$("$BIN" --encrypt cnsa20 aes256gcm "$K32" "$IV12" 4294967295 4294967295 appdata "$PT_HELLO" 0)"
RC_SEQ=$?
set -e
assert_exact "seq_wrap_refused_at_max" "$RC_SEQ $R_SEQ" "1 REC_ERR 609 80 REC_SEQUENCE_EXHAUSTED"

# 11. OpenSSL-generated valid-MAC adversarial TLS 1.3 inner-plaintext records (RFC 8446 §5.4):
# 11a. Unpadded 16385B inner content overflow AND padded 16386B TLSInnerPlaintext overflow (RFC 8446 §5.4) -> 606 alert=22 RETIRED=1
OSSL_OVER="$("$WORKDIR/ossl_tls13_oracle" seal_inner aes256gcm "$K32" "$IV12" 0 0 OVERFLOW_16385)"
set +e
R_OVER="$("$BIN" --decrypt cnsa20 aes256gcm "$K32" "$IV12" 0 0 "$OSSL_OVER")"
RC_OVER=$?
set -e
assert_exact "ossl_adversarial_unpadded_16385_overflow" "$RC_OVER $R_OVER" "1 REC_ERR 606 22 REC_RECORD_OVERFLOW RETIRED=1"

OSSL_POVER="$("$WORKDIR/ossl_tls13_oracle" seal_inner aes256gcm "$K32" "$IV12" 0 0 PADDED_OVERFLOW_16386)"
set +e
R_POVER="$("$BIN" --decrypt cnsa20 aes256gcm "$K32" "$IV12" 0 0 "$OSSL_POVER")"
RC_POVER=$?
set -e
assert_exact "ossl_adversarial_padded_16386_overflow" "$RC_POVER $R_POVER" "1 REC_ERR 606 22 REC_RECORD_OVERFLOW RETIRED=1"

# 11b. All-zero TLSInnerPlaintext -> 604 alert=10 RETIRED=1
OSSL_ZERO="$("$WORKDIR/ossl_tls13_oracle" seal_inner aes256gcm "$K32" "$IV12" 0 0 "0000000000000000")"
set +e
R_ZERO="$("$BIN" --decrypt cnsa20 aes256gcm "$K32" "$IV12" 0 0 "$OSSL_ZERO")"
RC_ZERO=$?
set -e
assert_exact "ossl_adversarial_all_zero_inner" "$RC_ZERO $R_ZERO" "1 REC_ERR 604 10 REC_UNEXPECTED_MESSAGE RETIRED=1"

# 11c. Encrypted ChangeCipherSpec (0x14) -> 604 alert=10 RETIRED=1
OSSL_CCS="$("$WORKDIR/ossl_tls13_oracle" seal_inner aes256gcm "$K32" "$IV12" 0 0 "0114")"
set +e
R_CCS="$("$BIN" --decrypt cnsa20 aes256gcm "$K32" "$IV12" 0 0 "$OSSL_CCS")"
RC_CCS=$?
set -e
assert_exact "ossl_adversarial_encrypted_ccs" "$RC_CCS $R_CCS" "1 REC_ERR 604 10 REC_UNEXPECTED_MESSAGE RETIRED=1"

# 11d. Encrypted empty Handshake -> 604 alert=10 RETIRED=1
OSSL_EHS="$("$WORKDIR/ossl_tls13_oracle" seal_inner chacha20 "$K32" "$IV12" 0 0 "160000")"
set +e
R_EHS="$("$BIN" --decrypt default chacha20 "$K32" "$IV12" 0 0 "$OSSL_EHS")"
RC_EHS=$?
set -e
assert_exact "ossl_adversarial_empty_handshake" "$RC_EHS $R_EHS" "1 REC_ERR 604 10 REC_UNEXPECTED_MESSAGE RETIRED=1"

# 11e. Encrypted 1-byte Alert -> 604 alert=10 RETIRED=1
OSSL_A1="$("$WORKDIR/ossl_tls13_oracle" seal_inner chacha20 "$K32" "$IV12" 0 0 "0215")"
set +e
R_A1="$("$BIN" --decrypt default chacha20 "$K32" "$IV12" 0 0 "$OSSL_A1")"
RC_A1=$?
set -e
assert_exact "ossl_adversarial_1byte_alert" "$RC_A1 $R_A1" "1 REC_ERR 604 10 REC_UNEXPECTED_MESSAGE RETIRED=1"

# 12. TLS 1.3 single-bit record corruption controls (ciphertext, tag, wrong seq, wrong outer version, wrong outer type):
flip_hex_byte() {
    local hex="$1"
    local byte_idx="$2"
    local pos=$((byte_idx * 2))
    local b=$((16#${hex:pos:2} ^ 1))
    printf '%s%02x%s' "${hex:0:pos}" "$b" "${hex:pos+2}"
}

FLIP_CT_256="$(flip_hex_byte "$OSSL_WIRE_256" 10)"
FLIP_TAG_256="$(flip_hex_byte "$OSSL_WIRE_256" $((${#OSSL_WIRE_256} / 2 - 1)))"
FLIP_CT_CC="$(flip_hex_byte "$OSSL_WIRE_CC" 10)"
FLIP_TAG_CC="$(flip_hex_byte "$OSSL_WIRE_CC" $((${#OSSL_WIRE_CC} / 2 - 1)))"
FLIP_VER_256="$(flip_hex_byte "$OSSL_WIRE_256" 2)"
FLIP_TYPE_256="$(flip_hex_byte "$OSSL_WIRE_256" 0)"

set +e
RC_F1_OUT="$("$BIN" --decrypt cnsa20 aes256gcm "$K32" "$IV12" 0 42 "$FLIP_CT_256")"; RC_F1=$?
RC_F2_OUT="$("$BIN" --decrypt cnsa20 aes256gcm "$K32" "$IV12" 0 42 "$FLIP_TAG_256")"; RC_F2=$?
RC_F3_OUT="$("$BIN" --decrypt default chacha20 "$K32" "$IV12" 9 13 "$FLIP_CT_CC")"; RC_F3=$?
RC_F4_OUT="$("$BIN" --decrypt default chacha20 "$K32" "$IV12" 9 13 "$FLIP_TAG_CC")"; RC_F4=$?
RC_F5_OUT="$("$BIN" --decrypt cnsa20 aes256gcm "$K32" "$IV12" 0 43 "$OSSL_WIRE_256")"; RC_F5=$?
RC_F6_OUT="$("$BIN" --decrypt cnsa20 aes256gcm "$K32" "$IV12" 0 42 "$FLIP_VER_256")"; RC_F6=$?
RC_F7_OUT="$("$BIN" --decrypt cnsa20 aes256gcm "$K32" "$IV12" 0 42 "$FLIP_TYPE_256")"; RC_F7=$?
set -e
assert_exact "corrupt_ossl_aes256_ct_flip" "$RC_F1 $RC_F1_OUT" "1 REC_ERR 605 20 REC_BAD_RECORD_MAC RETIRED=1"
assert_exact "corrupt_ossl_aes256_tag_flip" "$RC_F2 $RC_F2_OUT" "1 REC_ERR 605 20 REC_BAD_RECORD_MAC RETIRED=1"
assert_exact "corrupt_ossl_chacha20_ct_flip" "$RC_F3 $RC_F3_OUT" "1 REC_ERR 605 20 REC_BAD_RECORD_MAC RETIRED=1"
assert_exact "corrupt_ossl_chacha20_tag_flip" "$RC_F4 $RC_F4_OUT" "1 REC_ERR 605 20 REC_BAD_RECORD_MAC RETIRED=1"
assert_exact "corrupt_ossl_aes256_wrong_seq" "$RC_F5 $RC_F5_OUT" "1 REC_ERR 605 20 REC_BAD_RECORD_MAC RETIRED=1"
assert_exact "corrupt_ossl_outer_version_flip" "$RC_F6 $RC_F6_OUT" "1 REC_ERR 603 70 REC_INVALID_VERSION RETIRED=1"
assert_exact "corrupt_ossl_outer_type_flip" "$RC_F7 $RC_F7_OUT" "1 REC_ERR 604 10 REC_UNEXPECTED_MESSAGE RETIRED=1"

# 13. Pinned official Google Wycheproof AEAD corpus (aes_gcm_test.json 133 TLS-1.3 vectors + chacha20_poly1305_test.json 316 vectors = 449 vectors)
WP_DIR="${WYCHEPROOF_DIR:-$REPO_ROOT/../Fidelity.Cryptography/artifacts/upstream-cache/wycheproof-classical-and-aead/c0cfeee0654850a5f407628a00381e6e685227cd/testvectors_v1}"
if [[ ! -f "$WP_DIR/aes_gcm_test.json" || ! -f "$WP_DIR/chacha20_poly1305_test.json" ]]; then
    echo "FAIL [wycheproof_corpus_missing]: missing Wycheproof JSON files in $WP_DIR" >&2
    exit 1
fi

WP_GCM_COUNT=0
while IFS=$'\t' read -r ks key iv aad ct tag msg res; do
    suite="aes256gcm"
    if [[ "$ks" == "128" ]]; then suite="aes128gcm"; fi
    set +e
    out="$("$BIN" --wycheproof-aead "$suite" "$key" "$iv" "${aad:-EMPTY}" "${ct:-EMPTY}" "$tag" "${msg:-EMPTY}" "$res")"
    wp_rc=$?
    set -e
    if [[ "$wp_rc" -ne 0 || "$out" != "WP_OK" ]]; then
        echo "FAIL [wycheproof_aes_gcm_133]: suite=$suite res=$res rc=$wp_rc got=$out" >&2
        exit 1
    fi
    WP_GCM_COUNT=$((WP_GCM_COUNT + 1))
done < <(jq -r '.testGroups[] | select((.keySize == 128 or .keySize == 256) and .ivSize == 96 and .tagSize == 128) | .keySize as $ks | .tests[] | [$ks, .key, .iv, (if .aad == "" then "EMPTY" else .aad end), (if .ct == "" then "EMPTY" else .ct end), .tag, (if .msg == "" then "EMPTY" else .msg end), .result] | @tsv' "$WP_DIR/aes_gcm_test.json")
assert_exact "wycheproof_aes_gcm_133" "WP_AES_GCM_OK $WP_GCM_COUNT" "WP_AES_GCM_OK 133"

WP_CC_COUNT=0
while IFS=$'\t' read -r key iv aad ct tag msg res; do
    set +e
    out="$("$BIN" --wycheproof-aead chacha20 "$key" "$iv" "${aad:-EMPTY}" "${ct:-EMPTY}" "$tag" "${msg:-EMPTY}" "$res")"
    wp_rc=$?
    set -e
    if [[ "$wp_rc" -ne 0 || "$out" != "WP_OK" ]]; then
        echo "FAIL [wycheproof_chacha20_poly1305_316]: res=$res rc=$wp_rc got=$out" >&2
        exit 1
    fi
    WP_CC_COUNT=$((WP_CC_COUNT + 1))
done < <(jq -r '.testGroups[] | select(.keySize == 256 and .ivSize == 96 and .tagSize == 128) | .tests[] | [.key, .iv, (if .aad == "" then "EMPTY" else .aad end), (if .ct == "" then "EMPTY" else .ct end), .tag, (if .msg == "" then "EMPTY" else .msg end), .result] | @tsv' "$WP_DIR/chacha20_poly1305_test.json")
assert_exact "wycheproof_chacha20_poly1305_316" "WP_CHACHA20_OK $WP_CC_COUNT" "WP_CHACHA20_OK 316"

if [[ "$PASS" -ne "$EXPECTED" ]]; then
    echo "FAIL: passed=$PASS expected=$EXPECTED" >&2
    exit 1
fi
echo "TLS13_RECORD_ORACLE_OK passed=$PASS expected=$EXPECTED"
