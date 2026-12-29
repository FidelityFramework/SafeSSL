#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
BIN="$REPO_ROOT/tests/build/SafrSSL.Tls13KeyScheduleTests"
OPENSSL_BIN="${OPENSSL_BIN:-$(command -v openssl)}"
CC_BIN="${CC_BIN:-$(command -v cc)}"
ACVP_FILE="${ACVP_TLS13_FILE:-$REPO_ROOT/../openssl-oracle/test/recipes/30-test_evp_data/evpkdf_tls13_kdf.txt}"
WORKDIR="$REPO_ROOT/tests/build/tls13-ks-oracle-work"
rm -rf "$WORKDIR"
mkdir -p "$WORKDIR"
trap 'rm -rf "$WORKDIR"' EXIT

if [[ ! -x "$BIN" ]]; then
    echo "FATAL: missing $BIN (build tests/Tls13KeyScheduleTests.fidproj first)" >&2
    exit 1
fi

PASS=0
EXPECTED=31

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

OSSL_CLI_VER="$("$OPENSSL_BIN" version)"
echo "OPENSSL_BIN=$OPENSSL_BIN"
echo "$OSSL_CLI_VER"

# 1. Strict Zone A / libc-only linkage check on SafrSSL.Tls13KeyScheduleTests (zero libcrypto/libssl!)
readelf -d "$BIN" | grep "(NEEDED)" > "$WORKDIR/needed.txt"
NEEDED_COUNT="$(wc -l < "$WORKDIR/needed.txt")"
if [[ "$NEEDED_COUNT" -ne 1 ]] || ! grep -Fq "Shared library: [libc.so.6]" "$WORKDIR/needed.txt"; then
    echo "FAIL [elf_no_host_tls_link]: expected strictly 1 DT_NEEDED [libc.so.6], got:" >&2
    cat "$WORKDIR/needed.txt" >&2
    exit 1
fi
PASS=$((PASS + 1))
echo "PASS [elf_no_host_tls_link]"

# 2. Exact indexed-store ELF zeroize-retention checks (SAFRSSL-ADL-08):
#    Matches indexed array store `movq $0x0, (%r*,%r*,8)` in Octets.zeroize (not scalar init!)
#    and exact <clef_m*_zeroize> call counts in KeySchedule secret teardown and epoch transitions.
ZERO_FN="$(sym_of_suffix zeroize)"
llvm-objdump -d --disassemble-symbols="$ZERO_FN" "$BIN" > "$WORKDIR/zero_fn.txt"
if ! grep -Eq 'movq[[:space:]]+\$0x0,[[:space:]]*\(%[a-z0-9]+,%[a-z0-9]+,8\)' "$WORKDIR/zero_fn.txt"; then
    echo "FAIL [elf_octets_zeroize_indexed_store]: missing indexed movq \$0x0,(%r,%r,8) in $ZERO_FN" >&2
    exit 1
fi
PASS=$((PASS + 1))
echo "PASS [elf_octets_zeroize_indexed_store]"

ZEARLY_FN="$(sym_of_suffix zeroizeEarlySecrets)"
MOD_PFX="${ZEARLY_FN%_zeroizeEarlySecrets}"
DEFWIPE_FN="${MOD_PFX}_defaultKsWipe"
ZHS_FN="${MOD_PFX}_zeroizeHandshakeSecrets"
ZMS_FN="${MOD_PFX}_zeroizeMasterAndAppSecrets"
ZSCR_FN="${MOD_PFX}_zeroizeScratch"
ADV_HS_FN="${MOD_PFX}_advanceToHandshakeSecret"
ADV_MS_FN="${MOD_PFX}_advanceToMasterSecret"
ADV_RES_FN="${MOD_PFX}_deriveResumptionMasterSecret"
RATCHET_FN="${MOD_PFX}_ratchetAppSecretWithLabel"
FIN_FN="${MOD_PFX}_computeFinishedVerifyDataWithWipe"
VFIN_FN="${MOD_PFX}_verifyFinishedVerifyDataWithWipe"
RET_TS_FN="${MOD_PFX}_retireTranscript"
EMPTY_FN="${MOD_PFX}_emptyOctetBuf"
SHA384_INTO_FN="$(sym_of_suffix sha384Into)"
SHA384_Z_FN="${SHA384_INTO_FN%_sha384Into}_zeroizeState"
SHA256_INTO_FN="$(sym_of_suffix hashViewInto)"
SHA256_Z_FN="${SHA256_INTO_FN%_hashViewInto}_zeroizeState"

llvm-objdump -d --disassemble-symbols="$DEFWIPE_FN" "$BIN" > "$WORKDIR/defwipe_fn.txt"
if ! grep -Eq "callq?[[:space:]].*<${ZERO_FN}>" "$WORKDIR/defwipe_fn.txt"; then
    echo "FAIL [elf_defaultKsWipe_calls_zeroize]: missing <${ZERO_FN}> in $DEFWIPE_FN" >&2
    exit 1
fi
PASS=$((PASS + 1))
echo "PASS [elf_defaultKsWipe_calls_zeroize]"

EXACT_ZHS=3
llvm-objdump -d --disassemble-symbols="$ZHS_FN" "$BIN" > "$WORKDIR/zhs_fn.txt"
ZHS_CALLS="$(grep -Ec "callq?[[:space:]].*<(__clef_apply_0|${ZERO_FN})>" "$WORKDIR/zhs_fn.txt" || true)"
if [[ "$ZHS_CALLS" -ne "$EXACT_ZHS" ]]; then
    echo "FAIL [elf_zeroizeHandshakeSecrets_3_calls]: expected ==$EXACT_ZHS WipeBuf in $ZHS_FN, got $ZHS_CALLS" >&2
    exit 1
fi
PASS=$((PASS + 1))
echo "PASS [elf_zeroizeHandshakeSecrets_3_calls]"

EXACT_ZMS=7
llvm-objdump -d --disassemble-symbols="$ZMS_FN" "$BIN" > "$WORKDIR/zms_fn.txt"
ZMS_CALLS="$(grep -Ec "callq?[[:space:]].*<(__clef_apply_0|${ZERO_FN})>" "$WORKDIR/zms_fn.txt" || true)"
if [[ "$ZMS_CALLS" -ne "$EXACT_ZMS" ]]; then
    echo "FAIL [elf_zeroizeMasterAndAppSecrets_7_calls]: expected ==$EXACT_ZMS WipeBuf in $ZMS_FN, got $ZMS_CALLS" >&2
    exit 1
fi
PASS=$((PASS + 1))
echo "PASS [elf_zeroizeMasterAndAppSecrets_7_calls]"

EXACT_ADV_HS=2
llvm-objdump -d --disassemble-symbols="$ADV_HS_FN" "$BIN" > "$WORKDIR/adv_hs_fn.txt"
ADV_HS_CALLS="$(grep -Ec "callq?[[:space:]].*<(__clef_apply_0|${ZERO_FN})>" "$WORKDIR/adv_hs_fn.txt" || true)"
if [[ "$ADV_HS_CALLS" -ne "$EXACT_ADV_HS" ]] || ! grep -Eq "callq?[[:space:]].*<${ZSCR_FN}>" "$WORKDIR/adv_hs_fn.txt"; then
    echo "FAIL [elf_advanceToHandshake_erases_early]: expected ==$EXACT_ADV_HS WipeBuf and <${ZSCR_FN}> in $ADV_HS_FN, got $ADV_HS_CALLS" >&2
    exit 1
fi
PASS=$((PASS + 1))
echo "PASS [elf_advanceToHandshake_erases_early]"

EXACT_ADV_MS=6
llvm-objdump -d --disassemble-symbols="$ADV_MS_FN" "$BIN" > "$WORKDIR/adv_ms_fn.txt"
ADV_MS_CALLS="$(grep -Ec "callq?[[:space:]].*<(__clef_apply_0|${ZERO_FN})>" "$WORKDIR/adv_ms_fn.txt" || true)"
if [[ "$ADV_MS_CALLS" -ne "$EXACT_ADV_MS" ]] || ! grep -Eq "callq?[[:space:]].*<${ZSCR_FN}>" "$WORKDIR/adv_ms_fn.txt"; then
    echo "FAIL [elf_advanceToMaster_erases_3_hs_secrets]: expected ==$EXACT_ADV_MS WipeBuf and <${ZSCR_FN}> in $ADV_MS_FN, got $ADV_MS_CALLS" >&2
    exit 1
fi
PASS=$((PASS + 1))
echo "PASS [elf_advanceToMaster_erases_3_hs_secrets]"

EXACT_ADV_RES=2
llvm-objdump -d --disassemble-symbols="$ADV_RES_FN" "$BIN" > "$WORKDIR/adv_res_fn.txt"
ADV_RES_CALLS="$(grep -Ec "callq?[[:space:]].*<(__clef_apply_0|${ZERO_FN})>" "$WORKDIR/adv_res_fn.txt" || true)"
if [[ "$ADV_RES_CALLS" -ne "$EXACT_ADV_RES" ]] || ! grep -Eq "callq?[[:space:]].*<${ZSCR_FN}>" "$WORKDIR/adv_res_fn.txt"; then
    echo "FAIL [elf_deriveResumption_erases_master]: expected ==$EXACT_ADV_RES WipeBuf and <${ZSCR_FN}> in $ADV_RES_FN, got $ADV_RES_CALLS" >&2
    exit 1
fi
PASS=$((PASS + 1))
echo "PASS [elf_deriveResumption_erases_master]"

EXACT_RATCHET=1
llvm-objdump -d --disassemble-symbols="$RATCHET_FN" "$BIN" > "$WORKDIR/ratchet_fn.txt"
RATCHET_CALLS="$(grep -Ec "callq?[[:space:]].*<(__clef_apply_0|${ZERO_FN})>" "$WORKDIR/ratchet_fn.txt" || true)"
RATCHET_ZERO_LINE="$(grep -En "callq?[[:space:]].*<(__clef_apply_0|${ZERO_FN})>" "$WORKDIR/ratchet_fn.txt" | head -n 1 | cut -d: -f1 || true)"
RATCHET_SCR_LINE="$(grep -En "callq?[[:space:]].*<${ZSCR_FN}>" "$WORKDIR/ratchet_fn.txt" | head -n 1 | cut -d: -f1 || true)"
if [[ "$RATCHET_CALLS" -ne "$EXACT_RATCHET" ]] || [[ -z "$RATCHET_ZERO_LINE" ]] || [[ -z "$RATCHET_SCR_LINE" ]] || [[ "$RATCHET_ZERO_LINE" -ge "$RATCHET_SCR_LINE" ]]; then
    echo "FAIL [elf_ratchet_erases_superseded_secret]: expected ==$EXACT_RATCHET WipeBuf preceding <${ZSCR_FN}> in $RATCHET_FN, got calls=$RATCHET_CALLS zline=$RATCHET_ZERO_LINE sline=$RATCHET_SCR_LINE" >&2
    exit 1
fi
PASS=$((PASS + 1))
echo "PASS [elf_ratchet_erases_superseded_secret]"

EXACT_FIN=8
llvm-objdump -d --disassemble-symbols="$FIN_FN" "$BIN" > "$WORKDIR/fin_fn.txt"
FIN_CALLS="$(grep -Ec "callq?[[:space:]].*<(__clef_apply_0|${ZERO_FN})>" "$WORKDIR/fin_fn.txt" || true)"
if [[ "$FIN_CALLS" -ne "$EXACT_FIN" ]]; then
    echo "FAIL [elf_computeFinished_erases_finkey]: expected ==$EXACT_FIN WipeBuf/zeroize in $FIN_FN, got $FIN_CALLS" >&2
    exit 1
fi
PASS=$((PASS + 1))
echo "PASS [elf_computeFinished_erases_finkey]"

EXACT_VFIN=2
llvm-objdump -d --disassemble-symbols="$VFIN_FN" "$BIN" > "$WORKDIR/vfin_fn.txt"
VFIN_CALLS="$(grep -Ec "callq?[[:space:]].*<(__clef_apply_0|${ZERO_FN})>" "$WORKDIR/vfin_fn.txt" || true)"
if [[ "$VFIN_CALLS" -ne "$EXACT_VFIN" ]]; then
    echo "FAIL [elf_verifyFinished_erases_expected]: expected ==$EXACT_VFIN WipeBuf in $VFIN_FN, got $VFIN_CALLS" >&2
    exit 1
fi
PASS=$((PASS + 1))
echo "PASS [elf_verifyFinished_erases_expected]"

EXACT_TS_SHA384=1
EXACT_TS_SHA256=1
llvm-objdump -d --disassemble-symbols="$RET_TS_FN" "$BIN" > "$WORKDIR/ret_ts_fn.txt"
TS_384_CALLS="$(grep -Ec "callq?[[:space:]].*<${SHA384_Z_FN}>" "$WORKDIR/ret_ts_fn.txt" || true)"
TS_256_CALLS="$(grep -Ec "callq?[[:space:]].*<${SHA256_Z_FN}>" "$WORKDIR/ret_ts_fn.txt" || true)"
if [[ "$SHA384_Z_FN" == "$SHA256_Z_FN" ]] || [[ "$TS_384_CALLS" -ne "$EXACT_TS_SHA384" ]] || [[ "$TS_256_CALLS" -ne "$EXACT_TS_SHA256" ]]; then
    echo "FAIL [elf_retireTranscript_erases_both_hashes]: expected ==$EXACT_TS_SHA384 <${SHA384_Z_FN}> and ==$EXACT_TS_SHA256 <${SHA256_Z_FN}> in $RET_TS_FN, got 384=$TS_384_CALLS 256=$TS_256_CALLS" >&2
    exit 1
fi
PASS=$((PASS + 1))
echo "PASS [elf_retireTranscript_erases_both_hashes]"

# Non-vacuous malloc(0) detector: scans up to 4 instructions preceding each `callq <malloc@plt>`
# for zeroing %edi directly or via `xorl %eax, %eax; movl %eax, %edi`.
count_malloc_zero() {
    local dis_file="$1"
    awk '
        { buf[NR % 5] = $0; idx[NR % 5] = NR }
        /callq?[[:space:]].*<malloc(@plt)?>/ {
            zero_arg = 0
            for (k = 1; k <= 4; k++) {
                ln = buf[(NR - k) % 5]
                if (ln ~ /xorl[[:space:]]+%edi,[[:space:]]+%edi/ || ln ~ /movl[[:space:]]+\$0x0,[[:space:]]+%edi/) zero_arg = 1
                if (ln ~ /movl[[:space:]]+%eax,[[:space:]]+%edi/) {
                    for (j = k + 1; j <= 4; j++) {
                        ln2 = buf[(NR - j) % 5]
                        if (ln2 ~ /xorl[[:space:]]+%eax,[[:space:]]+%eax/ || ln2 ~ /movl[[:space:]]+\$0x0,[[:space:]]+%eax/) zero_arg = 1
                    }
                }
            }
            if (zero_arg) count++
        }
        END { print count + 0 }
    ' "$dis_file"
}

# Positive control: cached module-level `emptyOctetBuf` initializer DOES contain a single malloc(0),
# proving count_malloc_zero is non-vacuous against Clef 0.5.0 x86-64 codegen.
EMPTY_BUF_FN="${MOD_PFX}_emptyOctetBuf"
EXACT_CACHED_MZ=1
llvm-objdump -d --disassemble-symbols="$EMPTY_BUF_FN" "$BIN" > "$WORKDIR/empty_buf.txt"
CACHED_MZ="$(count_malloc_zero "$WORKDIR/empty_buf.txt")"
if [[ "$CACHED_MZ" -ne "$EXACT_CACHED_MZ" ]]; then
    echo "FAIL [elf_malloc0_detector_positive_control]: expected ==$EXACT_CACHED_MZ malloc(0) in $EMPTY_BUF_FN, got $CACHED_MZ" >&2
    exit 1
fi
PASS=$((PASS + 1))
echo "PASS [elf_malloc0_detector_positive_control]"

EXACT_HOT_MZ=0
EXACT_EMPTY_CALLS=1
for hot_suf in deriveTrafficKeyIvInternal deriveFinishedKeyInternal deriveEmptyDerivedSecret ratchetAppSecretWithLabel deriveExporterInto; do
    hot_fn="${MOD_PFX}_${hot_suf}"
    llvm-objdump -d --disassemble-symbols="$hot_fn" "$BIN" > "$WORKDIR/hot_${hot_suf}.txt"
    mz_calls="$(count_malloc_zero "$WORKDIR/hot_${hot_suf}.txt")"
    ec_calls="$(grep -Ec "callq?[[:space:]].*<${EMPTY_FN}>" "$WORKDIR/hot_${hot_suf}.txt" || true)"
    if [[ "$mz_calls" -ne "$EXACT_HOT_MZ" ]] || [[ "$ec_calls" -ne "$EXACT_EMPTY_CALLS" ]]; then
        echo "FAIL [elf_no_zero_alloc_hot_paths]: $hot_fn expected malloc(0)==$EXACT_HOT_MZ and <${EMPTY_FN}>==$EXACT_EMPTY_CALLS, got mz=$mz_calls ec=$ec_calls" >&2
        exit 1
    fi
done
PASS=$((PASS + 1))
echo "PASS [elf_no_zero_alloc_hot_paths]"

# 3. Build test-only live OpenSSL 4.1.1 EVP_KDF(TLS13-KDF) + EVP_Digest + HMAC oracle helper
cat > "$WORKDIR/ossl_tls13_ks_oracle.c" <<'EOF'
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/kdf.h>
#include <openssl/params.h>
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
    if (strcmp(s, "EMPTY") == 0) { *out_len = 0; return 1; }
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

static int tls13_extract(const char *md_name, const uint8_t *salt, size_t salt_len,
                         const uint8_t *key, size_t key_len, int use_derived,
                         uint8_t *out, size_t hlen) {
    EVP_KDF *kdf = EVP_KDF_fetch(NULL, "TLS13-KDF", NULL);
    if (!kdf) return 0;
    EVP_KDF_CTX *ctx = EVP_KDF_CTX_new(kdf);
    EVP_KDF_free(kdf);
    if (!ctx) return 0;
    int mode = EVP_KDF_HKDF_MODE_EXTRACT_ONLY;
    OSSL_PARAM params[8];
    size_t n = 0;
    params[n++] = OSSL_PARAM_construct_int(OSSL_KDF_PARAM_MODE, &mode);
    params[n++] = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, (char *)md_name, 0);
    if (salt && salt_len > 0)
        params[n++] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT, (void *)salt, salt_len);
    if (key && key_len > 0)
        params[n++] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY, (void *)key, key_len);
    if (use_derived) {
        params[n++] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_PREFIX, (void *)"tls13 ", 6);
        params[n++] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_LABEL, (void *)"derived", 7);
    }
    params[n++] = OSSL_PARAM_construct_end();
    int ok = EVP_KDF_derive(ctx, out, hlen, params) == 1;
    EVP_KDF_CTX_free(ctx);
    return ok;
}

static int tls13_expand(const char *md_name, const uint8_t *secret, size_t hlen,
                        const uint8_t *label, size_t label_len,
                        const uint8_t *ctx_data, size_t ctx_len,
                        uint8_t *out, size_t out_len) {
    EVP_KDF *kdf = EVP_KDF_fetch(NULL, "TLS13-KDF", NULL);
    if (!kdf) return 0;
    EVP_KDF_CTX *ctx = EVP_KDF_CTX_new(kdf);
    EVP_KDF_free(kdf);
    if (!ctx) return 0;
    int mode = EVP_KDF_HKDF_MODE_EXPAND_ONLY;
    OSSL_PARAM params[8];
    size_t n = 0;
    params[n++] = OSSL_PARAM_construct_int(OSSL_KDF_PARAM_MODE, &mode);
    params[n++] = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, (char *)md_name, 0);
    params[n++] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY, (void *)secret, hlen);
    params[n++] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_PREFIX, (void *)"tls13 ", 6);
    params[n++] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_LABEL, (void *)label, label_len);
    if (ctx_data && ctx_len > 0)
        params[n++] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_DATA, (void *)ctx_data, ctx_len);
    params[n++] = OSSL_PARAM_construct_end();
    int ok = EVP_KDF_derive(ctx, out, out_len, params) == 1;
    EVP_KDF_CTX_free(ctx);
    return ok;
}

static int hash_buf(const EVP_MD *md, const uint8_t *in, size_t len, uint8_t *out) {
    unsigned int olen = 0;
    return EVP_Digest(in, len, out, &olen, md, NULL) == 1;
}

static int compute_finished(const char *md_name, const EVP_MD *md,
                            const uint8_t *base_secret, size_t hlen,
                            const uint8_t *th, uint8_t *out_fin) {
    uint8_t fin_key[48];
    if (!tls13_expand(md_name, base_secret, hlen, (const uint8_t *)"finished", 8, NULL, 0, fin_key, hlen))
        return 0;
    unsigned int mac_len = 0;
    return HMAC(md, fin_key, (int)hlen, th, hlen, out_fin, &mac_len) != NULL && mac_len == hlen;
}

int main(int argc, char **argv) {
    if (argc == 2 && strcmp(argv[1], "--version") == 0) {
        printf("OPENSSL_LINKED_VERSION=%s\n", OpenSSL_version(OPENSSL_VERSION));
        return 0;
    }
    if (argc != 12) return 2;
    /* <suite> <psk|EMPTY> <ss> <ch1> <hrr|NONE> <ch2|NONE> <sh> <eeToCv> <expLblHex> <expCtx|EMPTY> <ticketNonce> */
    const char *suite = argv[1];
    const char *md_name = NULL;
    const EVP_MD *md = NULL;
    size_t hlen = 0, klen = 0;
    if (strcmp(suite, "aes256gcm") == 0) { md_name = "SHA2-384"; md = EVP_sha384(); hlen = 48; klen = 32; }
    else if (strcmp(suite, "chacha20") == 0) { md_name = "SHA2-256"; md = EVP_sha256(); hlen = 32; klen = 32; }
    else if (strcmp(suite, "aes128gcm") == 0) { md_name = "SHA2-256"; md = EVP_sha256(); hlen = 32; klen = 16; }
    else return 2;

    uint8_t psk[64], ss[128], ch1[512], hrr[512], ch2[512], sh[512], eetocv[512], explbl[256], expctx[256], tnonce[64];
    size_t psk_l=0, ss_l=0, ch1_l=0, hrr_l=0, ch2_l=0, sh_l=0, ee_l=0, explbl_l=0, expctx_l=0, tnonce_l=0;
    int has_hrr = strcmp(argv[5], "NONE") != 0;
    if (!hex_decode(argv[2], psk, sizeof(psk), &psk_l)
        || !hex_decode(argv[3], ss, sizeof(ss), &ss_l)
        || !hex_decode(argv[4], ch1, sizeof(ch1), &ch1_l)
        || (has_hrr && (!hex_decode(argv[5], hrr, sizeof(hrr), &hrr_l) || !hex_decode(argv[6], ch2, sizeof(ch2), &ch2_l)))
        || !hex_decode(argv[7], sh, sizeof(sh), &sh_l)
        || !hex_decode(argv[8], eetocv, sizeof(eetocv), &ee_l)
        || !hex_decode(argv[9], explbl, sizeof(explbl), &explbl_l)
        || !hex_decode(argv[10], expctx, sizeof(expctx), &expctx_l)
        || !hex_decode(argv[11], tnonce, sizeof(tnonce), &tnonce_l))
        return 3;

    EVP_MD_CTX *mctx = EVP_MD_CTX_new();
    EVP_DigestInit_ex(mctx, md, NULL);
    if (has_hrr) {
        uint8_t ch1_h[48];
        hash_buf(md, ch1, ch1_l, ch1_h);
        uint8_t syn_hdr[4] = { 254, 0, 0, (uint8_t)hlen };
        EVP_DigestUpdate(mctx, syn_hdr, 4);
        EVP_DigestUpdate(mctx, ch1_h, hlen);
        EVP_DigestUpdate(mctx, hrr, hrr_l);
        EVP_DigestUpdate(mctx, ch2, ch2_l);
    } else {
        EVP_DigestUpdate(mctx, ch1, ch1_l);
    }
    EVP_DigestUpdate(mctx, sh, sh_l);

    uint8_t h_ch_sh[48], h_cv[48], h_sf[48], h_cf[48], empty_h[48];
    unsigned int olen = 0;
    EVP_MD_CTX *snap = EVP_MD_CTX_new();
    EVP_MD_CTX_copy_ex(snap, mctx);
    EVP_DigestFinal_ex(snap, h_ch_sh, &olen);

    uint8_t early[48], hs[48], c_hs[48], s_hs[48], c_hs_k[32], c_hs_iv[12], s_hs_k[32], s_hs_iv[12];
    uint8_t s_fin[48], c_fin[48], master[48], c_ap0[48], s_ap0[48], c_ap0_k[32], c_ap0_iv[12], s_ap0_k[32], s_ap0_iv[12];
    uint8_t c_ap1[48], c_ap1_k[32], c_ap1_iv[12], c_ap2[48], c_ap2_k[32], c_ap2_iv[12], s_ap1[48], s_ap1_k[32], s_ap1_iv[12];
    uint8_t exp_m[48], res_m[48], exp_der[48], ctx_h[48], exp_out[32], res_psk[48];

    if (!tls13_extract(md_name, NULL, 0, psk_l ? psk : NULL, psk_l, 0, early, hlen)) return 10;
    if (!tls13_extract(md_name, early, hlen, ss, ss_l, 1, hs, hlen)) return 11;
    if (!tls13_expand(md_name, hs, hlen, (const uint8_t *)"c hs traffic", 12, h_ch_sh, hlen, c_hs, hlen)) return 12;
    if (!tls13_expand(md_name, hs, hlen, (const uint8_t *)"s hs traffic", 12, h_ch_sh, hlen, s_hs, hlen)) return 13;
    if (!tls13_expand(md_name, c_hs, hlen, (const uint8_t *)"key", 3, NULL, 0, c_hs_k, klen)) return 14;
    if (!tls13_expand(md_name, c_hs, hlen, (const uint8_t *)"iv", 2, NULL, 0, c_hs_iv, 12)) return 15;
    if (!tls13_expand(md_name, s_hs, hlen, (const uint8_t *)"key", 3, NULL, 0, s_hs_k, klen)) return 16;
    if (!tls13_expand(md_name, s_hs, hlen, (const uint8_t *)"iv", 2, NULL, 0, s_hs_iv, 12)) return 17;

    if (!EVP_DigestUpdate(mctx, eetocv, ee_l)) return 18;
    if (!EVP_MD_CTX_copy_ex(snap, mctx)) return 19;
    if (!EVP_DigestFinal_ex(snap, h_cv, &olen)) return 20;
    if (!compute_finished(md_name, md, s_hs, hlen, h_cv, s_fin)) return 21;

    uint8_t sf_hdr[4] = { 20, 0, 0, (uint8_t)hlen };
    if (!EVP_DigestUpdate(mctx, sf_hdr, 4)) return 22;
    if (!EVP_DigestUpdate(mctx, s_fin, hlen)) return 23;
    if (!EVP_MD_CTX_copy_ex(snap, mctx)) return 24;
    if (!EVP_DigestFinal_ex(snap, h_sf, &olen)) return 25;
    if (!compute_finished(md_name, md, c_hs, hlen, h_sf, c_fin)) return 26;

    if (!tls13_extract(md_name, hs, hlen, NULL, 0, 1, master, hlen)) return 27;
    if (!tls13_expand(md_name, master, hlen, (const uint8_t *)"c ap traffic", 12, h_sf, hlen, c_ap0, hlen)) return 28;
    if (!tls13_expand(md_name, master, hlen, (const uint8_t *)"s ap traffic", 12, h_sf, hlen, s_ap0, hlen)) return 29;
    if (!tls13_expand(md_name, c_ap0, hlen, (const uint8_t *)"key", 3, NULL, 0, c_ap0_k, klen)) return 30;
    if (!tls13_expand(md_name, c_ap0, hlen, (const uint8_t *)"iv", 2, NULL, 0, c_ap0_iv, 12)) return 31;
    if (!tls13_expand(md_name, s_ap0, hlen, (const uint8_t *)"key", 3, NULL, 0, s_ap0_k, klen)) return 32;
    if (!tls13_expand(md_name, s_ap0, hlen, (const uint8_t *)"iv", 2, NULL, 0, s_ap0_iv, 12)) return 33;
    if (!tls13_expand(md_name, master, hlen, (const uint8_t *)"exp master", 10, h_sf, hlen, exp_m, hlen)) return 34;

    if (!EVP_DigestUpdate(mctx, sf_hdr, 4)) return 35;
    if (!EVP_DigestUpdate(mctx, c_fin, hlen)) return 36;
    if (!EVP_MD_CTX_copy_ex(snap, mctx)) return 37;
    if (!EVP_DigestFinal_ex(snap, h_cf, &olen)) return 38;
    if (!tls13_expand(md_name, master, hlen, (const uint8_t *)"res master", 10, h_cf, hlen, res_m, hlen)) return 39;

    if (!tls13_expand(md_name, c_ap0, hlen, (const uint8_t *)"traffic upd", 11, NULL, 0, c_ap1, hlen)) return 40;
    if (!tls13_expand(md_name, c_ap1, hlen, (const uint8_t *)"key", 3, NULL, 0, c_ap1_k, klen)) return 41;
    if (!tls13_expand(md_name, c_ap1, hlen, (const uint8_t *)"iv", 2, NULL, 0, c_ap1_iv, 12)) return 42;
    if (!tls13_expand(md_name, c_ap1, hlen, (const uint8_t *)"traffic upd", 11, NULL, 0, c_ap2, hlen)) return 48;
    if (!tls13_expand(md_name, c_ap2, hlen, (const uint8_t *)"key", 3, NULL, 0, c_ap2_k, klen)) return 49;
    if (!tls13_expand(md_name, c_ap2, hlen, (const uint8_t *)"iv", 2, NULL, 0, c_ap2_iv, 12)) return 50;
    if (!tls13_expand(md_name, s_ap0, hlen, (const uint8_t *)"traffic upd", 11, NULL, 0, s_ap1, hlen)) return 51;
    if (!tls13_expand(md_name, s_ap1, hlen, (const uint8_t *)"key", 3, NULL, 0, s_ap1_k, klen)) return 52;
    if (!tls13_expand(md_name, s_ap1, hlen, (const uint8_t *)"iv", 2, NULL, 0, s_ap1_iv, 12)) return 53;

    if (!hash_buf(md, (const uint8_t *)"", 0, empty_h)) return 43;
    if (!tls13_expand(md_name, exp_m, hlen, explbl, explbl_l, empty_h, hlen, exp_der, hlen)) return 44;
    if (!hash_buf(md, expctx, expctx_l, ctx_h)) return 45;
    if (!tls13_expand(md_name, exp_der, hlen, (const uint8_t *)"exporter", 8, ctx_h, hlen, exp_out, 32)) return 46;
    if (!tls13_expand(md_name, res_m, hlen, (const uint8_t *)"resumption", 10, tnonce, tnonce_l, res_psk, hlen)) return 47;

    EVP_MD_CTX_free(snap);
    EVP_MD_CTX_free(mctx);

    printf("H_CH_SH="); print_hex(h_ch_sh, hlen); printf("\n");
    printf("EARLY="); print_hex(early, hlen); printf("\n");
    printf("HS="); print_hex(hs, hlen); printf("\n");
    printf("C_HS="); print_hex(c_hs, hlen); printf("\n");
    printf("S_HS="); print_hex(s_hs, hlen); printf("\n");
    printf("C_HS_KEY="); print_hex(c_hs_k, klen); printf(" C_HS_IV="); print_hex(c_hs_iv, 12); printf("\n");
    printf("S_HS_KEY="); print_hex(s_hs_k, klen); printf(" S_HS_IV="); print_hex(s_hs_iv, 12); printf("\n");
    printf("S_FIN="); print_hex(s_fin, hlen); printf("\n");
    printf("C_FIN="); print_hex(c_fin, hlen); printf("\n");
    printf("MASTER="); print_hex(master, hlen); printf("\n");
    printf("C_AP0="); print_hex(c_ap0, hlen); printf("\n");
    printf("S_AP0="); print_hex(s_ap0, hlen); printf("\n");
    printf("C_AP0_KEY="); print_hex(c_ap0_k, klen); printf(" C_AP0_IV="); print_hex(c_ap0_iv, 12); printf("\n");
    printf("S_AP0_KEY="); print_hex(s_ap0_k, klen); printf(" S_AP0_IV="); print_hex(s_ap0_iv, 12); printf("\n");
    printf("C_AP1="); print_hex(c_ap1, hlen); printf("\n");
    printf("C_AP1_KEY="); print_hex(c_ap1_k, klen); printf(" C_AP1_IV="); print_hex(c_ap1_iv, 12); printf("\n");
    printf("C_AP2="); print_hex(c_ap2, hlen); printf("\n");
    printf("C_AP2_KEY="); print_hex(c_ap2_k, klen); printf(" C_AP2_IV="); print_hex(c_ap2_iv, 12); printf("\n");
    printf("S_AP1="); print_hex(s_ap1, hlen); printf("\n");
    printf("S_AP1_KEY="); print_hex(s_ap1_k, klen); printf(" S_AP1_IV="); print_hex(s_ap1_iv, 12); printf("\n");
    printf("EXP_MASTER="); print_hex(exp_m, hlen); printf("\n");
    printf("RES_MASTER="); print_hex(res_m, hlen); printf("\n");
    printf("EXPORTER="); print_hex(exp_out, 32); printf("\n");
    printf("RES_PSK="); print_hex(res_psk, hlen); printf("\n");
    return 0;
}
EOF
"$CC_BIN" -O2 "$WORKDIR/ossl_tls13_ks_oracle.c" -o "$WORKDIR/ossl_tls13_ks_oracle" -lcrypto
echo "OSSL_HELPER_BIN_SHA256=$(sha256sum "$WORKDIR/ossl_tls13_ks_oracle" | awk '{print $1}')"
OSSL_HELPER_VER="$("$WORKDIR/ossl_tls13_ks_oracle" --version)"
echo "$OSSL_HELPER_VER"
OSSL_HELPER_STR="${OSSL_HELPER_VER#OPENSSL_LINKED_VERSION=}"
if [[ "$OSSL_HELPER_VER" != OPENSSL_LINKED_VERSION=OpenSSL* ]] || [[ "$OSSL_CLI_VER" != *"$OSSL_HELPER_STR"* ]]; then
    echo "FAIL [ossl_linked_version_printed]: unexpected helper version '$OSSL_HELPER_VER' vs cli '$OSSL_CLI_VER'" >&2
    exit 1
fi
PASS=$((PASS + 1))
echo "PASS [ossl_linked_version_printed]"

compare_session() {
    local name="$1"
    local prof="$2"
    local suite="$3"
    local want_warn="$4"
    local psk="$5"
    local ss="$6"
    local ch1="$7"
    local hrr="$8"
    local ch2="$9"
    local sh="${10}"
    local ee="${11}"
    local explbl="${12}"
    local expctx="${13}"
    local tnonce="${14}"

    local safe_out ossl_out safe_hdr safe_body safe_rc ossl_rc
    set +e
    safe_out="$("$BIN" --session "$prof" "$suite" "$psk" "$ss" "$ch1" "$hrr" "$ch2" "$sh" "$ee" "$explbl" "$expctx" "$tnonce")"
    safe_rc=$?
    ossl_out="$("$WORKDIR/ossl_tls13_ks_oracle" "$suite" "$psk" "$ss" "$ch1" "$hrr" "$ch2" "$sh" "$ee" "$explbl" "$expctx" "$tnonce")"
    ossl_rc=$?
    set -e
    if [[ "$safe_rc" -ne 0 ]]; then
        echo "$safe_out" | grep -E '^KU_ERR=' >&2 || true
        echo "FAIL [${name}_session_exec]: $BIN --session exited rc=$safe_rc" >&2
        exit 1
    fi
    if [[ "$ossl_rc" -ne 0 ]]; then
        echo "FAIL [${name}_ossl_exec]: ossl_tls13_ks_oracle exited rc=$ossl_rc" >&2
        exit 1
    fi
    safe_hdr="$(tail -n 1 <<< "$safe_out")"
    safe_body="$(head -n -1 <<< "$safe_out")"
    assert_exact "${name}_meta" "$safe_hdr" "WARN=${want_warn} ZERO=1,1,1 FIN_VER=1,1"
    assert_exact "${name}_secrets_match_openssl" "$safe_body" "$ossl_out"
}

SS_PQ="0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f40"
PSK_32="f8af6aea2d397baf2948a25b2834200692cff17eee9165e4e27babee9edefd05"
CH1="01000010aabbccddeeff00112233445566778899"
HRR="02000008cf21ad74e59a6111"
CH2="01000012aabbccddeeff001122334455667788990102"
SH="0200000c112233445566778899aabbcc"
EETOCV="08000004000000000b0000060000030102030f000004deadbeef"
EXPLBL="4558504f525445522d7361666573736c"
EXPCTX="6368616e6e656c2d62696e64"
TNONCE="0001"

# 4. Full live OpenSSL 4.1.1 cross-verification across BOTH 256-bit suites, HRR, PSK, KeyUpdate, Exporter, Resumption, and Amber AES-128:
compare_session "ossl_aes256_sha384_1rtt" "cnsa20" "aes256gcm" "NONE" "EMPTY" "$SS_PQ" "$CH1" "NONE" "NONE" "$SH" "$EETOCV" "$EXPLBL" "$EXPCTX" "$TNONCE"
compare_session "ossl_aes256_sha384_hrr" "cnsa20" "aes256gcm" "NONE" "EMPTY" "$SS_PQ" "$CH1" "$HRR" "$CH2" "$SH" "$EETOCV" "$EXPLBL" "EMPTY" "$TNONCE"
compare_session "ossl_chacha20_sha256_hrr_psk" "default" "chacha20" "NONE" "$PSK_32" "$SS_PQ" "$CH1" "$HRR" "$CH2" "$SH" "$EETOCV" "$EXPLBL" "$EXPCTX" "$TNONCE"
compare_session "ossl_amber_aes128_sha256_1rtt" "amber128" "aes128gcm" "SAFRSSL_WARN_REDUCED_SYMMETRIC_MARGIN" "EMPTY" "$SS_PQ" "$CH1" "NONE" "NONE" "$SH" "$EETOCV" "$EXPLBL" "$EXPCTX" "$TNONCE"

# 5. Execute ALL 561 RFC-8446-conformant approved NIST ACVP TLS 1.3 KDF vectors from OpenSSL evpkdf_tls13_kdf.txt
#    (286 SHA2-256 + 275 SHA2-384, flushing END block cleanly; parsed purely via awk, zero Python!)
#    Note: the 1 non-RFC-8446 40-byte salt block at EOF (lines 5029-5036) and the Unapproved=1 11-byte key blocks
#    are explicitly verified as fail-closed refusals below.
if [[ ! -f "$ACVP_FILE" ]]; then
    echo "FAIL [acvp_corpus_missing]: missing $ACVP_FILE" >&2
    exit 1
fi

run_acvp_digest() {
    local name="$1"
    local dig_filter="$2"
    local suite="$3"
    local want_count="$4"
    local hhex_len="$5"
    local count=0
    while IFS=$'\t' read -r mode key salt data lbl out; do
        local got rc
        set +e
        if [[ "$mode" == "mode:EXTRACT_ONLY" ]]; then
            got="$("$BIN" --acvp-extract "$suite" "$salt" "$key" "$lbl")"
            rc=$?
            if [[ "$rc" -ne 0 || "$got" != "EXTRACT_OK $out" ]]; then
                echo "FAIL [$name]: vec=$count mode=$mode rc=$rc expected='EXTRACT_OK $out' got='$got'" >&2
                exit 1
            fi
        else
            local out_len=$((${#out} / 2))
            got="$("$BIN" --acvp-expand "$suite" "$key" "$lbl" "$data" "$out_len")"
            rc=$?
            if [[ "$rc" -ne 0 || "$got" != "EXPAND_OK $out" ]]; then
                echo "FAIL [$name]: vec=$count mode=$mode rc=$rc expected='EXPAND_OK $out' got='$got'" >&2
                exit 1
            fi
        fi
        set -e
        count=$((count + 1))
    done < <(awk -v df="$dig_filter" -v hh="$hhex_len" '
        function flush_blk() {
            if (in_b && dig == df && unapp == 0 && res == "" && out != "" && (mode == "mode:EXTRACT_ONLY" || mode == "mode:EXPAND_ONLY")) {
                if (mode != "mode:EXTRACT_ONLY" || salt == "EMPTY" || length(salt) == hh) {
                    printf "%s\t%s\t%s\t%s\t%s\t%s\n", mode, key, salt, data, lbl, out
                }
            }
            in_b=0
        }
        /^KDF = TLS13-KDF/ { flush_blk(); in_b=1; mode=""; dig=""; key="EMPTY"; salt="EMPTY"; data="EMPTY"; lbl="NONE"; out=""; res=""; unapp=0 }
        in_b && /^Unapproved = 1/ { unapp=1 }
        in_b && /^Ctrl\.mode = / { mode=$3 }
        in_b && /^Ctrl\.digest = / { dig=$3 }
        in_b && /^Ctrl\.key = hexkey:/ { key=substr($3, 8) }
        in_b && /^Ctrl\.salt = hexsalt:/ { salt=substr($3, 9) }
        in_b && /^Ctrl\.data = hexdata:/ { data=substr($3, 9) }
        in_b && /^Ctrl\.label = hexlabel:/ { lbl=substr($3, 10) }
        in_b && /^Output = / { out=tolower($3) }
        in_b && /^Result = / { res=$3 }
        in_b && /^$/ { flush_blk() }
        END { flush_blk() }
    ' "$ACVP_FILE")
    assert_exact "$name" "ACVP_OK $count" "ACVP_OK $want_count"
}

run_acvp_digest "acvp_tls13_kdf_sha256_286" "digest:SHA2-256" "chacha20" 286 64
run_acvp_digest "acvp_tls13_kdf_sha384_275" "digest:SHA2-384" "aes256gcm" 275 96

# 6. CLI negative controls: CNSA-2.0 blocks ChaCha20 & AES-128; Finished mismatch returns 709 alert=51;
#    OpenSSL Unapproved=1 key-check:0 11-byte key vectors (BOTH EXTRACT_ONLY & EXPAND_ONLY) AND non-Hash.length 40-byte salt vector fail closed with 702.
set +e
R_POL1="$("$BIN" --session cnsa20 chacha20 EMPTY "$SS_PQ" "$CH1" NONE NONE "$SH" "$EETOCV" "$EXPLBL" EMPTY "$TNONCE")"; RC_POL1=$?
R_POL2="$("$BIN" --session cnsa20_amber128 aes128gcm EMPTY "$SS_PQ" "$CH1" NONE NONE "$SH" "$EETOCV" "$EXPLBL" EMPTY "$TNONCE")"; RC_POL2=$?
R_FIN_BAD="$("$BIN" --verify-finished aes256gcm "c3e97101f4448df2f04fb235d9b5339d7dc8f36f977c2ec02c504471b0d0e009d7803883cf99923f3585fd65b8061c3d" "53d60b426068e463f9d09308a007d0ef27bc8d2001f045afa2d7a3888d47b1d774ab3e7102ab901065b8e242dac6722d" "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000")"; RC_FIN_BAD=$?
R_SHORT_EXT="$("$BIN" --acvp-extract chacha20 EMPTY "0102030405060708090a0b" NONE)"; RC_SHORT_EXT=$?
R_SHORT_KEY="$("$BIN" --acvp-expand chacha20 "0b0b0b0b0b0b0b0b0b0b0b" "6320652074726166666963" "7c92f68bd5bf3638ea338a6494722e1b44127e1b7e8aad535f2322a644ff22b3" 32)"; RC_SHORT_KEY=$?
R_SALT40="$("$BIN" --acvp-extract chacha20 "00010203040506070809000102030405060708090001020304050607080900010203040506070809" "f8af6aea2d397baf2948a25b2834200692cff17eee9165e4e27babee9edefd05" "64657269766564")"; RC_SALT40=$?
set -e
assert_exact "cli_policy_cnsa20_blocks_chacha20" "$RC_POL1 $R_POL1" "1 KS_ERR 101 71 POLICY_BLOCKED_BY_PROFILE"
assert_exact "cli_policy_cnsa20_blocks_aes128" "$RC_POL2 $R_POL2" "1 KS_ERR 101 71 POLICY_BLOCKED_BY_PROFILE"
assert_exact "cli_finished_bad_mac_refused" "$RC_FIN_BAD $R_FIN_BAD" "1 KS_ERR 709 51 KS_FINISHED_VERIFY_FAILED"
assert_exact "cli_unapproved_short_extract_key_refused" "$RC_SHORT_EXT $R_SHORT_EXT" "1 KS_ERR 702 80 KS_INVALID_SECRET_LENGTH"
assert_exact "cli_unapproved_short_key_refused" "$RC_SHORT_KEY $R_SHORT_KEY" "1 KS_ERR 702 80 KS_INVALID_SECRET_LENGTH"
assert_exact "cli_non_hashlen_40b_salt_refused" "$RC_SALT40 $R_SALT40" "1 KS_ERR 702 80 KS_INVALID_SECRET_LENGTH"

if [[ "$PASS" -ne "$EXPECTED" ]]; then
    echo "FAIL: passed=$PASS expected=$EXPECTED" >&2
    exit 1
fi
echo "TLS13_KEYSCHEDULE_ORACLE_OK passed=$PASS expected=$EXPECTED"
