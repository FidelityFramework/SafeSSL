#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
BIN="$REPO_ROOT/tests/build/SafeSSL.Tls13HandshakeCodecTests"
OPENSSL_BIN="${OPENSSL_BIN:-$(command -v openssl)}"
CC_BIN="${CC_BIN:-$(command -v cc)}"
FNDSA_KAT="$(realpath "$SCRIPT_DIR/../../Fidelity.Cryptography/artifacts/upstream-cache/fixed-point-fndsa-fxp-falcon-py/84002969906f4ec97964bc1eccc3f252e29b77d8/scripts/sign_KAT.py")"
WORKDIR="$REPO_ROOT/tests/build/tls13-hscodec-oracle-work"
rm -rf "$WORKDIR"
mkdir -p "$WORKDIR"
trap 'rm -rf "$WORKDIR"' EXIT

if [[ ! -x "$BIN" ]]; then
    echo "FATAL: missing $BIN (build tests/Tls13HandshakeCodecTests.fidproj first)" >&2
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

echo "BIN_SHA256=$(sha256sum "$BIN" | awk '{print $1}')"
echo "OPENSSL_BIN=$OPENSSL_BIN"
OSSL_VER="$("$OPENSSL_BIN" version)"
echo "$OSSL_VER"
if ! grep -Eq '^OpenSSL (3\.[5-9]|[4-9]\.)' <<< "$OSSL_VER"; then
    echo "FAIL [openssl_version_floor]: expected OpenSSL >= 3.5, got '$OSSL_VER'" >&2
    exit 1
fi

# 1. Strict Zone A / libc-only linkage check (zero libcrypto/libssl!)
readelf -d "$BIN" | grep "(NEEDED)" > "$WORKDIR/needed.txt"
NEEDED_COUNT="$(wc -l < "$WORKDIR/needed.txt")"
if [[ "$NEEDED_COUNT" -ne 1 ]] || ! grep -Fq "Shared library: [libc.so.6]" "$WORKDIR/needed.txt"; then
    echo "FAIL [elf_no_host_tls_link]: expected strictly 1 DT_NEEDED [libc.so.6], got:" >&2
    cat "$WORKDIR/needed.txt" >&2
    exit 1
fi
PASS=$((PASS + 1))
echo "PASS [elf_no_host_tls_link]"

# 2. Exact indexed-store & zeroize/retire call counts in HandshakeCodec ELF (SAFESSL-ADL-08)
ZERO_FN="$(sym_of_suffix zeroize)"
llvm-objdump -d --disassemble-symbols="$ZERO_FN" "$BIN" > "$WORKDIR/zero_fn.txt"
if ! grep -Eq 'movq[[:space:]]+\$0x0,[[:space:]]*\(%[a-z0-9]+,%[a-z0-9]+,8\)' "$WORKDIR/zero_fn.txt"; then
    echo "FAIL [elf_octets_zeroize_indexed_store]: missing indexed movq \$0x0,(%r,%r,8) in $ZERO_FN" >&2
    exit 1
fi
PASS=$((PASS + 1))
echo "PASS [elf_octets_zeroize_indexed_store]"

RET_KS_FN="$(sym_of_suffix retireKeyShareSecret)"
MOD_PFX="${RET_KS_FN%_retireKeyShareSecret}"
DEFWIPE_KS_FN="${MOD_PFX}_defaultKsSecWipe"
GEN_KS_FN="${MOD_PFX}_generateClientKeyShareWithWipe"
ENC_KS_FN="${MOD_PFX}_encapsulateServerKeyShare"
DECAP_FN="${MOD_PFX}_decapsulateClientKeyShare"
SIGN_CV_FN="${MOD_PFX}_signCertificateVerifyPqInto"
SIGN_FNDSA_FN="${MOD_PFX}_signCertificateVerifyFnDsaInto"
VER_CV_FN="${MOD_PFX}_verifyCertificateVerifyPq"
EMPTY_BUF_FN="${MOD_PFX}_emptyOctetBuf"

llvm-objdump -d --disassemble-symbols="$DEFWIPE_KS_FN" "$BIN" > "$WORKDIR/defwipe_ks.txt"
if ! grep -Eq "callq?[[:space:]].*<${ZERO_FN}>" "$WORKDIR/defwipe_ks.txt"; then
    echo "FAIL [elf_defaultKsSecWipe_calls_zeroize]: missing <${ZERO_FN}> in $DEFWIPE_KS_FN" >&2
    exit 1
fi
PASS=$((PASS + 1))
echo "PASS [elf_defaultKsSecWipe_calls_zeroize]"

EXACT_GEN_KS=1
llvm-objdump -d --disassemble-symbols="$GEN_KS_FN" "$BIN" > "$WORKDIR/gen_ks.txt"
GEN_KS_CALLS="$(grep -Ec "callq?[[:space:]].*<${ZERO_FN}>" "$WORKDIR/gen_ks.txt" || true)"
if [[ "$GEN_KS_CALLS" -ne "$EXACT_GEN_KS" ]]; then
    echo "FAIL [elf_generateClientKeyShare_erases_entropy]: expected ==$EXACT_GEN_KS <${ZERO_FN}> in $GEN_KS_FN, got $GEN_KS_CALLS" >&2
    exit 1
fi
PASS=$((PASS + 1))
echo "PASS [elf_generateClientKeyShare_erases_entropy]"

EXACT_ENC_KS=1
llvm-objdump -d --disassemble-symbols="$ENC_KS_FN" "$BIN" > "$WORKDIR/enc_ks.txt"
ENC_KS_CALLS="$(grep -Ec "callq?[[:space:]].*<${ZERO_FN}>" "$WORKDIR/enc_ks.txt" || true)"
if [[ "$ENC_KS_CALLS" -ne "$EXACT_ENC_KS" ]]; then
    echo "FAIL [elf_encapsulateServerKeyShare_erases_entropy]: expected ==$EXACT_ENC_KS <${ZERO_FN}> in $ENC_KS_FN, got $ENC_KS_CALLS" >&2
    exit 1
fi
PASS=$((PASS + 1))
echo "PASS [elf_encapsulateServerKeyShare_erases_entropy]"

EXACT_RET_KS=2
llvm-objdump -d --disassemble-symbols="$RET_KS_FN" "$BIN" > "$WORKDIR/ret_ks.txt"
RET_KS_CALLS="$(grep -Ec "callq?[[:space:]].*<(__clef_apply_0|${ZERO_FN})>" "$WORKDIR/ret_ks.txt" || true)"
if [[ "$RET_KS_CALLS" -ne "$EXACT_RET_KS" ]]; then
    echo "FAIL [elf_retireKeyShareSecret_2_calls]: expected ==$EXACT_RET_KS WipeBuf/zeroize in $RET_KS_FN, got $RET_KS_CALLS" >&2
    exit 1
fi
PASS=$((PASS + 1))
echo "PASS [elf_retireKeyShareSecret_2_calls]"

EXACT_DECAP_RET=11
llvm-objdump -d --disassemble-symbols="$DECAP_FN" "$BIN" > "$WORKDIR/decap.txt"
DECAP_RET_CALLS="$(grep -Ec "callq?[[:space:]].*<${RET_KS_FN}>" "$WORKDIR/decap.txt" || true)"
if [[ "$DECAP_RET_CALLS" -ne "$EXACT_DECAP_RET" ]]; then
    echo "FAIL [elf_decapsulateClientKeyShare_retires]: expected ==$EXACT_DECAP_RET <${RET_KS_FN}> in $DECAP_FN, got $DECAP_RET_CALLS" >&2
    exit 1
fi
PASS=$((PASS + 1))
echo "PASS [elf_decapsulateClientKeyShare_retires]"

EXACT_SIGN_CV=1
llvm-objdump -d --disassemble-symbols="$SIGN_CV_FN" "$BIN" > "$WORKDIR/sign_cv.txt"
SIGN_CV_CALLS="$(grep -Ec "callq?[[:space:]].*<${ZERO_FN}>" "$WORKDIR/sign_cv.txt" || true)"
if [[ "$SIGN_CV_CALLS" -ne "$EXACT_SIGN_CV" ]]; then
    echo "FAIL [elf_signCertVerify_erases_input]: expected ==$EXACT_SIGN_CV <${ZERO_FN}> in $SIGN_CV_FN, got $SIGN_CV_CALLS" >&2
    exit 1
fi
PASS=$((PASS + 1))
echo "PASS [elf_signCertVerify_erases_input]"

EXACT_SIGN_FNDSA=1
llvm-objdump -d --disassemble-symbols="$SIGN_FNDSA_FN" "$BIN" > "$WORKDIR/sign_fndsa.txt"
SIGN_FNDSA_CALLS="$(grep -Ec "callq?[[:space:]].*<${ZERO_FN}>" "$WORKDIR/sign_fndsa.txt" || true)"
if [[ "$SIGN_FNDSA_CALLS" -ne "$EXACT_SIGN_FNDSA" ]]; then
    echo "FAIL [elf_signCertVerifyFnDsa_erases_input]: expected ==$EXACT_SIGN_FNDSA <${ZERO_FN}> in $SIGN_FNDSA_FN, got $SIGN_FNDSA_CALLS" >&2
    exit 1
fi
PASS=$((PASS + 1))
echo "PASS [elf_signCertVerifyFnDsa_erases_input]"

EXACT_VER_CV=1
llvm-objdump -d --disassemble-symbols="$VER_CV_FN" "$BIN" > "$WORKDIR/ver_cv.txt"
VER_CV_CALLS="$(grep -Ec "callq?[[:space:]].*<${ZERO_FN}>" "$WORKDIR/ver_cv.txt" || true)"
if [[ "$VER_CV_CALLS" -ne "$EXACT_VER_CV" ]]; then
    echo "FAIL [elf_verifyCertVerify_erases_input]: expected ==$EXACT_VER_CV <${ZERO_FN}> in $VER_CV_FN, got $VER_CV_CALLS" >&2
    exit 1
fi
PASS=$((PASS + 1))
echo "PASS [elf_verifyCertVerify_erases_input]"

ZSCR_FN="$(sym_of_suffix zeroizeScratch)"
COMP_BINDER_FN="$(sym_of_suffix computePskBinderInto)"
VER_BINDER_FN="$(sym_of_suffix verifyPskBinder)"
EXACT_CB_SCR=1
llvm-objdump -d --disassemble-symbols="$COMP_BINDER_FN" "$BIN" > "$WORKDIR/comp_binder.txt"
CB_SCR_CALLS="$(grep -Ec "callq?[[:space:]].*<${ZSCR_FN}>" "$WORKDIR/comp_binder.txt" || true)"
if [[ "$CB_SCR_CALLS" -ne "$EXACT_CB_SCR" ]]; then
    echo "FAIL [elf_computePskBinder_erases_scratch]: expected ==$EXACT_CB_SCR <${ZSCR_FN}> in $COMP_BINDER_FN, got $CB_SCR_CALLS" >&2
    exit 1
fi
PASS=$((PASS + 1))
echo "PASS [elf_computePskBinder_erases_scratch]"

EXACT_VB_SCR=1
llvm-objdump -d --disassemble-symbols="$VER_BINDER_FN" "$BIN" > "$WORKDIR/ver_binder.txt"
VB_SCR_CALLS="$(grep -Ec "callq?[[:space:]].*<${ZSCR_FN}>" "$WORKDIR/ver_binder.txt" || true)"
if [[ "$VB_SCR_CALLS" -ne "$EXACT_VB_SCR" ]]; then
    echo "FAIL [elf_verifyPskBinder_erases_scratch]: expected ==$EXACT_VB_SCR <${ZSCR_FN}> in $VER_BINDER_FN, got $VB_SCR_CALLS" >&2
    exit 1
fi
PASS=$((PASS + 1))
echo "PASS [elf_verifyPskBinder_erases_scratch]"

# Non-vacuous malloc(0) detector (positive control on emptyOctetBuf + zero in hot paths)
count_malloc_zero() {
    local dis_file="$1"
    awk '
        { buf[NR % 5] = $0 }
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
for hot_suf in signPqRawCore signSlhDsaInternal buildCertVerifySigningInputInto parseClientHello parseServerHello; do
    hot_fn="${MOD_PFX}_${hot_suf}"
    llvm-objdump -d --disassemble-symbols="$hot_fn" "$BIN" > "$WORKDIR/hot_${hot_suf}.txt"
    if ! grep -Fq "<${hot_fn}>:" "$WORKDIR/hot_${hot_suf}.txt"; then
        echo "FAIL [elf_no_zero_alloc_hot_paths]: missing symbol disassembly for $hot_fn" >&2
        exit 1
    fi
    mz_calls="$(count_malloc_zero "$WORKDIR/hot_${hot_suf}.txt")"
    if [[ "$mz_calls" -ne "$EXACT_HOT_MZ" ]]; then
        echo "FAIL [elf_no_zero_alloc_hot_paths]: $hot_fn expected malloc(0)==$EXACT_HOT_MZ, got mz=$mz_calls" >&2
        exit 1
    fi
done
PASS=$((PASS + 1))
echo "PASS [elf_no_zero_alloc_hot_paths]"

# 3. Build test-only live OpenSSL 4.1.1 cross-interop helper (-lssl -lcrypto)
#    Uses OpenSSL 4.1.1's OWN NATIVE X25519MLKEM768, ML-KEM-1024, ML-KEM-768 KEMs,
#    deterministic + hedged ML-DSA / SLH-DSA EVP_DigestSign/Verify, and live SSL_connect ClientHello!
cat > "$WORKDIR/ossl_hscodec_oracle.c" <<'EOF'
#include <openssl/bio.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <openssl/ssl.h>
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
    size_t n = strlen(s);
    if ((n & 1) != 0 || n / 2 > max_len) return 0;
    for (size_t i = 0; i < n / 2; i++) {
        int hi = hexval(s[2 * i]), lo = hexval(s[2 * i + 1]);
        if (hi < 0 || lo < 0) return 0;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    *out_len = n / 2;
    return 1;
}

static void print_hex(const uint8_t *buf, size_t len) {
    for (size_t i = 0; i < len; i++) printf("%02x", buf[i]);
}

static int build_cv_input(const char *role, const uint8_t *th, size_t th_len, uint8_t *out, size_t *out_len) {
    memset(out, 0x20, 64);
    const char *ctx = (strcmp(role, "server") == 0)
        ? "TLS 1.3, server CertificateVerify"
        : "TLS 1.3, client CertificateVerify";
    memcpy(out + 64, ctx, 33);
    out[97] = 0x00;
    memcpy(out + 98, th, th_len);
    *out_len = 98 + th_len;
    return 1;
}

static const char *ossl_kem_name(const char *grp) {
    if (strcmp(grp, "x25519mlkem768") == 0) return "X25519MLKEM768";
    if (strcmp(grp, "mlkem1024") == 0) return "ML-KEM-1024";
    if (strcmp(grp, "mlkem768") == 0) return "ML-KEM-768";
    return NULL;
}

static int do_kem_encaps(const char *grp, const char *cli_hex) {
    const char *alg = ossl_kem_name(grp);
    if (!alg) return 10;
    uint8_t cli[2048];
    size_t cli_len = 0;
    if (!hex_decode(cli_hex, cli, sizeof(cli), &cli_len)) return 11;

    EVP_PKEY *ek = EVP_PKEY_new_raw_public_key_ex(NULL, alg, NULL, cli, cli_len);
    if (!ek) return 12;
    EVP_PKEY_CTX *kctx = EVP_PKEY_CTX_new_from_pkey(NULL, ek, NULL);
    uint8_t ct[2048], ss[64];
    size_t ct_l = sizeof(ct), ss_l = sizeof(ss);
    int ok = kctx && EVP_PKEY_encapsulate_init(kctx, NULL) == 1
             && EVP_PKEY_encapsulate(kctx, ct, &ct_l, ss, &ss_l) == 1;
    EVP_PKEY_CTX_free(kctx);
    EVP_PKEY_free(ek);
    if (!ok) return 13;

    printf("SERVER_SHARE="); print_hex(ct, ct_l); printf("\n");
    printf("SHARED_SECRET="); print_hex(ss, ss_l); printf("\n");
    return 0;
}

static int do_kem_keygen_and_decaps(const char *grp, const char *mode, const char *priv_hex, const char *srv_hex) {
    const char *alg = ossl_kem_name(grp);
    if (!alg) return 20;
    if (strcmp(mode, "gen") == 0) {
        EVP_PKEY *mk = EVP_PKEY_Q_keygen(NULL, NULL, alg);
        if (!mk) return 21;
        uint8_t mpub[2048], mpriv[4096];
        size_t mpl = sizeof(mpub), msl = sizeof(mpriv);
        int ok = EVP_PKEY_get_raw_public_key(mk, mpub, &mpl) == 1
                 && EVP_PKEY_get_raw_private_key(mk, mpriv, &msl) == 1;
        EVP_PKEY_free(mk);
        if (!ok) return 22;
        printf("CLIENT_SHARE="); print_hex(mpub, mpl); printf("\n");
        printf("PRIV_KEY="); print_hex(mpriv, msl); printf("\n");
        return 0;
    } else {
        uint8_t priv[4096], srv[2048];
        size_t priv_l = 0, srv_l = 0;
        if (!hex_decode(priv_hex, priv, sizeof(priv), &priv_l) || !hex_decode(srv_hex, srv, sizeof(srv), &srv_l))
            return 23;
        EVP_PKEY *mk = EVP_PKEY_new_raw_private_key_ex(NULL, alg, NULL, priv, priv_l);
        EVP_PKEY_CTX *kctx = mk ? EVP_PKEY_CTX_new_from_pkey(NULL, mk, NULL) : NULL;
        uint8_t ss[64];
        size_t ssl = sizeof(ss);
        int ok = kctx && EVP_PKEY_decapsulate_init(kctx, NULL) == 1
                 && EVP_PKEY_decapsulate(kctx, ss, &ssl, srv, srv_l) == 1;
        EVP_PKEY_CTX_free(kctx);
        EVP_PKEY_free(mk);
        if (!ok) return 24;
        printf("SHARED_SECRET="); print_hex(ss, ssl); printf("\n");
        return 0;
    }
}

static const char *ossl_sig_name(const char *alg) {
    if (strcmp(alg, "mldsa44") == 0) return "ML-DSA-44";
    if (strcmp(alg, "mldsa65") == 0) return "ML-DSA-65";
    if (strcmp(alg, "mldsa87") == 0) return "ML-DSA-87";
    if (strcmp(alg, "slhdsa_sha2_128f") == 0) return "SLH-DSA-SHA2-128f";
    if (strcmp(alg, "slhdsa_shake_128f") == 0) return "SLH-DSA-SHAKE-128f";
    return NULL;
}

static int do_cv_gen_and_sign(const char *alg, const char *role, const char *th_hex) {
    const char *name = ossl_sig_name(alg);
    if (!name) return 30;
    uint8_t th[64], msg[160];
    size_t th_l = 0, msg_l = 0;
    if (!hex_decode(th_hex, th, sizeof(th), &th_l)) return 31;
    build_cv_input(role, th, th_l, msg, &msg_l);

    EVP_PKEY *kp = EVP_PKEY_Q_keygen(NULL, NULL, name);
    if (!kp) return 32;
    uint8_t pub[4096], priv[8192], sig_hedged[20000], sig_det[20000];
    size_t pub_l = sizeof(pub), priv_l = sizeof(priv), sig_h_l = sizeof(sig_hedged), sig_d_l = sizeof(sig_det);
    if (EVP_PKEY_get_raw_public_key(kp, pub, &pub_l) != 1
        || EVP_PKEY_get_raw_private_key(kp, priv, &priv_l) != 1) {
        EVP_PKEY_free(kp);
        return 33;
    }

    /* Hedged signature */
    EVP_MD_CTX *mctx = EVP_MD_CTX_new();
    int ok = mctx && EVP_DigestSignInit_ex(mctx, NULL, NULL, NULL, NULL, kp, NULL) == 1
             && EVP_DigestSign(mctx, sig_hedged, &sig_h_l, msg, msg_l) == 1;
    EVP_MD_CTX_free(mctx);

    /* Deterministic signature (OSSL_SIGNATURE_PARAM_DETERMINISTIC = 1 -> byte-for-byte match against SafeSSL!) */
    int det = 1;
    OSSL_PARAM params[2] = {
        OSSL_PARAM_construct_int(OSSL_SIGNATURE_PARAM_DETERMINISTIC, &det),
        OSSL_PARAM_construct_end()
    };
    EVP_MD_CTX *dctx = EVP_MD_CTX_new();
    ok = ok && dctx && EVP_DigestSignInit_ex(dctx, NULL, NULL, NULL, NULL, kp, params) == 1
         && EVP_DigestSign(dctx, sig_det, &sig_d_l, msg, msg_l) == 1;
    EVP_MD_CTX_free(dctx);
    EVP_PKEY_free(kp);
    if (!ok) return 34;

    printf("PK="); print_hex(pub, pub_l); printf("\n");
    printf("SK="); print_hex(priv, priv_l); printf("\n");
    printf("SIG="); print_hex(sig_hedged, sig_h_l); printf("\n");
    printf("SIG_DET="); print_hex(sig_det, sig_d_l); printf("\n");
    return 0;
}

static int do_cv_verify(const char *alg, const char *role, const char *pk_hex, const char *th_hex, const char *sig_hex) {
    const char *name = ossl_sig_name(alg);
    if (!name) return 40;
    uint8_t pk[4096], th[64], sig[20000], msg[160];
    size_t pk_l = 0, th_l = 0, sig_l = 0, msg_l = 0;
    if (!hex_decode(pk_hex, pk, sizeof(pk), &pk_l)
        || !hex_decode(th_hex, th, sizeof(th), &th_l)
        || !hex_decode(sig_hex, sig, sizeof(sig), &sig_l))
        return 41;
    build_cv_input(role, th, th_l, msg, &msg_l);
    EVP_PKEY *kp = EVP_PKEY_new_raw_public_key_ex(NULL, name, NULL, pk, pk_l);
    if (!kp) return 42;
    EVP_MD_CTX *mctx = EVP_MD_CTX_new();
    int ok = mctx && EVP_DigestVerifyInit_ex(mctx, NULL, NULL, NULL, NULL, kp, NULL) == 1
             && EVP_DigestVerify(mctx, sig, sig_l, msg, msg_l) == 1;
    EVP_MD_CTX_free(mctx);
    EVP_PKEY_free(kp);
    if (!ok) return 43;
    printf("OSSL_VERIFY_OK\n");
    return 0;
}

static int do_emit_client_hello(const char *profile) {
    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    if (!ctx) return 50;
    if (strcmp(profile, "tls12") == 0) {
        if (SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION) != 1
            || SSL_CTX_set_max_proto_version(ctx, TLS1_2_VERSION) != 1) return 51;
    } else if (strcmp(profile, "classical_x25519") == 0) {
        if (SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION) != 1
            || SSL_CTX_set1_groups_list(ctx, "X25519") != 1) return 52;
    } else if (strcmp(profile, "cnsa20_mlkem1024") == 0) {
        if (SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION) != 1
            || SSL_CTX_set_ciphersuites(ctx, "TLS_AES_256_GCM_SHA384") != 1
            || SSL_CTX_set1_groups_list(ctx, "MLKEM1024") != 1
            || SSL_CTX_set1_sigalgs_list(ctx, "mldsa87") != 1) return 53;
    } else {
        if (SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION) != 1
            || SSL_CTX_set_ciphersuites(ctx, "TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256") != 1
            || SSL_CTX_set1_groups_list(ctx, "X25519MLKEM768:MLKEM1024:MLKEM768") != 1
            || SSL_CTX_set1_sigalgs_list(ctx, "mldsa65:mldsa87:mldsa44") != 1) return 54;
    }
    SSL *ssl = SSL_new(ctx);
    BIO *rbio = BIO_new(BIO_s_mem());
    BIO *wbio = BIO_new(BIO_s_mem());
    SSL_set_bio(ssl, rbio, wbio);
    SSL_set_tlsext_host_name(ssl, "pq.safessl.example");
    (void)SSL_connect(ssl);

    uint8_t rec[8192];
    int got = BIO_read(wbio, rec, sizeof(rec));
    SSL_free(ssl);
    SSL_CTX_free(ctx);
    if (got < 9 || rec[0] != 22) return 55;
    size_t rec_len = ((size_t)rec[3] << 8) | rec[4];
    if (5 + rec_len > (size_t)got) return 56;
    print_hex(rec + 5, rec_len);
    printf("\n");
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 2) return 2;
    if (strcmp(argv[1], "version") == 0) {
        printf("%s\n", OpenSSL_version(OPENSSL_VERSION));
        return 0;
    }
    if (strcmp(argv[1], "kem-encaps") == 0 && argc == 4)
        return do_kem_encaps(argv[2], argv[3]);
    if (strcmp(argv[1], "kem-gen") == 0 && argc == 3)
        return do_kem_keygen_and_decaps(argv[2], "gen", "", "");
    if (strcmp(argv[1], "kem-decaps") == 0 && argc == 5)
        return do_kem_keygen_and_decaps(argv[2], "decaps", argv[3], argv[4]);
    if (strcmp(argv[1], "cv-gen-sign") == 0 && argc == 5)
        return do_cv_gen_and_sign(argv[2], argv[3], argv[4]);
    if (strcmp(argv[1], "cv-verify") == 0 && argc == 7)
        return do_cv_verify(argv[2], argv[3], argv[4], argv[5], argv[6]);
    if (strcmp(argv[1], "emit-ch") == 0 && argc == 3)
        return do_emit_client_hello(argv[2]);
    return 2;
}
EOF
"$CC_BIN" -O2 "$WORKDIR/ossl_hscodec_oracle.c" -o "$WORKDIR/ossl_hscodec_oracle" -lssl -lcrypto
echo "OSSL_HELPER_BIN_SHA256=$(sha256sum "$WORKDIR/ossl_hscodec_oracle" | awk '{print $1}')"
echo "HELPER_OPENSSL_VERSION=$("$WORKDIR/ossl_hscodec_oracle" version)"

# 4. Bidirectional live OpenSSL 4.1.1 NATIVE X25519MLKEM768 + ML-KEM-1024 + ML-KEM-768 cross-interop (6 checks)
ENT96="0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f60"
ENT64="1112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f50"
ENT32="2122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f40"
ENT16="3132333435363738393a3b3c3d3e3f40"
ZERO32="0000000000000000000000000000000000000000000000000000000000000000"

run_kem_interop() {
    local grp="$1"
    local cli_ent="$2"
    local srv_ent="$3"

    # Direction A: SafeSSL Client -> OpenSSL 4.1.1 native KEM Server -> SafeSSL Client Decaps
    local cli_out cli_rc cli_share ossl_enc srv_share ossl_ss dec_out dec_rc safe_ss
    set +e
    cli_out="$("$BIN" --kem-client-share "$grp" "$cli_ent")"
    cli_rc=$?
    set -e
    if [[ "$cli_rc" -ne 0 ]]; then
        echo "FAIL [ossl_${grp}_safessl_client_ossl_server]: --kem-client-share rc=$cli_rc out='$cli_out'" >&2
        exit 1
    fi
    cli_share="$(sed 's/^CLIENT_SHARE=//' <<< "$cli_out")"
    ossl_enc="$("$WORKDIR/ossl_hscodec_oracle" kem-encaps "$grp" "$cli_share")"
    srv_share="$(grep '^SERVER_SHARE=' <<< "$ossl_enc" | sed 's/^SERVER_SHARE=//')"
    ossl_ss="$(grep '^SHARED_SECRET=' <<< "$ossl_enc" | sed 's/^SHARED_SECRET=//')"
    set +e
    dec_out="$("$BIN" --kem-client-decaps "$grp" "$cli_ent" "$srv_share")"
    dec_rc=$?
    set -e
    if [[ "$dec_rc" -ne 0 ]]; then
        echo "FAIL [ossl_${grp}_safessl_client_ossl_server]: --kem-client-decaps rc=$dec_rc out='$dec_out'" >&2
        exit 1
    fi
    safe_ss="$(sed 's/^SHARED_SECRET=//' <<< "$dec_out")"
    assert_exact "ossl_${grp}_safessl_client_ossl_server" "$safe_ss" "$ossl_ss"

    # Direction B: OpenSSL 4.1.1 native KEM Client -> SafeSSL Server Encaps -> OpenSSL 4.1.1 Client Decaps
    local ossl_gen o_cli o_priv safe_enc safe_enc_rc s_srv s_ss o_dec_ss
    ossl_gen="$("$WORKDIR/ossl_hscodec_oracle" kem-gen "$grp")"
    o_cli="$(grep '^CLIENT_SHARE=' <<< "$ossl_gen" | sed 's/^CLIENT_SHARE=//')"
    o_priv="$(grep '^PRIV_KEY=' <<< "$ossl_gen" | sed 's/^PRIV_KEY=//')"
    set +e
    safe_enc="$("$BIN" --kem-server-encaps "$grp" "$o_cli" "$srv_ent")"
    safe_enc_rc=$?
    set -e
    if [[ "$safe_enc_rc" -ne 0 ]]; then
        echo "FAIL [ossl_${grp}_ossl_client_safessl_server]: --kem-server-encaps rc=$safe_enc_rc out='$safe_enc'" >&2
        exit 1
    fi
    s_srv="$(grep '^SERVER_SHARE=' <<< "$safe_enc" | sed 's/^SERVER_SHARE=//')"
    s_ss="$(grep '^SHARED_SECRET=' <<< "$safe_enc" | sed 's/^SHARED_SECRET=//')"
    o_dec_ss="$("$WORKDIR/ossl_hscodec_oracle" kem-decaps "$grp" "$o_priv" "$s_srv" | sed 's/^SHARED_SECRET=//')"
    assert_exact "ossl_${grp}_ossl_client_safessl_server" "$s_ss" "$o_dec_ss"
}

run_kem_interop "x25519mlkem768" "$ENT96" "$ENT64"
run_kem_interop "mlkem1024" "$ENT64" "$ENT32"
run_kem_interop "mlkem768" "$ENT64" "$ENT32"

# 5. Bidirectional + Deterministic BYTE-FOR-BYTE live OpenSSL 4.1.1 RFC 8446 §4.4.3 CertificateVerify (12 + 1 checks)
TH48="53d60b426068e463f9d09308a007d0ef27bc8d2001f045afa2d7a3888d47b1d774ab3e7102ab901065b8e242dac6722d"
TH32="860c06edc07858ee8e78f0e7428c58edd6b43f2ca3e6e95f02ed063cf0e1cad8"

run_cv_interop() {
    local alg="$1"
    local role="$2"
    local th="$3"
    local rnd_hedged="$4"
    local rnd_det="$5"

    local gen pk sk ossl_sig ossl_det_sig safe_ver safe_sig ossl_ver safe_det_sig
    gen="$("$WORKDIR/ossl_hscodec_oracle" cv-gen-sign "$alg" "$role" "$th")"
    pk="$(grep '^PK=' <<< "$gen" | sed 's/^PK=//')"
    sk="$(grep '^SK=' <<< "$gen" | sed 's/^SK=//')"
    ossl_sig="$(grep '^SIG=' <<< "$gen" | sed 's/^SIG=//')"
    ossl_det_sig="$(grep '^SIG_DET=' <<< "$gen" | sed 's/^SIG_DET=//')"

    # Deterministic byte-for-byte signature match against OpenSSL 4.1.1 (OSSL_SIGNATURE_PARAM_DETERMINISTIC=1)!
    safe_det_sig="$("$BIN" --cv-sign "$alg" "$role" "$sk" "$th" "$rnd_det" | sed 's/^SIG=//')"
    assert_exact "ossl_cv_${alg}_${role}_deterministic_sig_byte_exact" "$safe_det_sig" "$ossl_det_sig"

    # OpenSSL 4.1.1 hedged signs (must differ from OpenSSL deterministic sig!) -> SafeSSL verifies
    if [[ "$ossl_sig" == "$ossl_det_sig" ]]; then
        echo "FAIL [ossl_cv_${alg}_${role}_ossl_sign_safessl_verify]: OpenSSL hedged signature unexpectedly equaled deterministic signature!" >&2
        exit 1
    fi
    safe_ver="$("$BIN" --cv-verify "$alg" "$role" "$pk" "$th" "$ossl_sig")"
    assert_exact "ossl_cv_${alg}_${role}_ossl_sign_safessl_verify" "$safe_ver" "VERIFY_OK"

    # SafeSSL hedged signs (non-empty randomness -> distinct from deterministic sig!) -> OpenSSL 4.1.1 verifies
    safe_sig="$("$BIN" --cv-sign "$alg" "$role" "$sk" "$th" "$rnd_hedged" | sed 's/^SIG=//')"
    if [[ "$safe_sig" == "$safe_det_sig" ]]; then
        echo "FAIL [ossl_cv_${alg}_${role}_safessl_sign_ossl_verify]: hedged signature unexpectedly equaled deterministic signature!" >&2
        exit 1
    fi
    ossl_ver="$("$WORKDIR/ossl_hscodec_oracle" cv-verify "$alg" "$role" "$pk" "$th" "$safe_sig")"
    assert_exact "ossl_cv_${alg}_${role}_safessl_sign_ossl_verify" "$ossl_ver" "OSSL_VERIFY_OK"
}

run_cv_interop "mldsa44" "server" "$TH32" "$ENT32" "$ZERO32"
run_cv_interop "mldsa65" "server" "$TH48" "$ENT32" "$ZERO32"
run_cv_interop "mldsa87" "client" "$TH48" "$ENT32" "$ZERO32"
run_cv_interop "slhdsa_sha2_128f" "server" "$TH32" "$ENT16" "EMPTY"
run_cv_interop "slhdsa_shake_128f" "client" "$TH48" "$ENT16" "EMPTY"

# Tampered OpenSSL 4.1.1 ML-DSA-65 CertificateVerify signature MUST fail with 816 / alert 51!
GEN_NEG="$("$WORKDIR/ossl_hscodec_oracle" cv-gen-sign mldsa65 server "$TH48")"
PK_NEG="$(grep '^PK=' <<< "$GEN_NEG" | sed 's/^PK=//')"
SIG_NEG="$(grep '^SIG=' <<< "$GEN_NEG" | sed 's/^SIG=//')"
FIRST_HEX="${SIG_NEG:0:2}"
FLIP_HEX="$(printf '%02x' $((0x$FIRST_HEX ^ 1)))"
BAD_SIG_NEG="${FLIP_HEX}${SIG_NEG:2}"
set +e
R_CV_BAD="$("$BIN" --cv-verify mldsa65 server "$PK_NEG" "$TH48" "$BAD_SIG_NEG")"; RC_CV_BAD=$?
set -e
assert_exact "ossl_cv_mldsa65_tampered_sig_refused" "$RC_CV_BAD $R_CV_BAD" "1 HS_ERR 816 51 HS_SIGNATURE_VERIFY_FAILED"

# 6. FN-DSA-512 & FN-DSA-1024 CertificateVerify E2E (admitted keys from pinned sign_KAT.py; 2 checks)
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
R_FN512="$("$BIN" --cv-fndsa-e2e 512 "$fn512_f" "$fn512_g" "$fn512_F" "$fn512_G")"
assert_exact "fndsa512_certverify_e2e" "$R_FN512" "FNDSA_CV_E2E_OK alg=512 sigLen=666 role=816 tamper=816 cnsa=101"

read -r fn1024_f fn1024_g fn1024_F fn1024_G < <(extract_kat_entry "sign_KAT1024" 4)
R_FN1024="$("$BIN" --cv-fndsa-e2e 1024 "$fn1024_f" "$fn1024_g" "$fn1024_F" "$fn1024_G")"
assert_exact "fndsa1024_certverify_e2e" "$R_FN1024" "FNDSA_CV_E2E_OK alg=1024 sigLen=1280 role=816 tamper=816 cnsa=101"

# 7. Live OpenSSL 4.1.1 SSL_connect REAL wire ClientHello parsing & downgrade rejection (4 checks)
CH_PQ_HEX="$("$WORKDIR/ossl_hscodec_oracle" emit-ch pq_default)"
CH_CNSA_HEX="$("$WORKDIR/ossl_hscodec_oracle" emit-ch cnsa20_mlkem1024)"
CH_TLS12_HEX="$("$WORKDIR/ossl_hscodec_oracle" emit-ch tls12)"
CH_X25519_HEX="$("$WORKDIR/ossl_hscodec_oracle" emit-ch classical_x25519)"

SNI_WANT_HEX="70712e7361666573736c2e6578616d706c65"
R_CH_PQ="$("$BIN" --parse-ch default "$CH_PQ_HEX")"
assert_exact "ossl_live_ch_x25519mlkem768_parsed" "$R_CH_PQ" "CH_OK suite=4866 group=4588 has_ks=1 ks_len=1216 sig=2309 sni=$SNI_WANT_HEX"

R_CH_CNSA="$("$BIN" --parse-ch cnsa20 "$CH_CNSA_HEX")"
assert_exact "ossl_live_ch_mlkem1024_cnsa20_parsed" "$R_CH_CNSA" "CH_OK suite=4866 group=514 has_ks=1 ks_len=1568 sig=2310 sni=$SNI_WANT_HEX"

set +e
R_CH_TLS12="$("$BIN" --parse-ch default "$CH_TLS12_HEX")"; RC_CH_TLS12=$?
R_CH_X25519="$("$BIN" --parse-ch default "$CH_X25519_HEX")"; RC_CH_X25519=$?
set -e
assert_exact "ossl_live_ch_tls12_rejected" "$RC_CH_TLS12 $R_CH_TLS12" "1 HS_ERR 803 70 HS_PROTOCOL_VERSION_REJECTED"
assert_exact "ossl_live_ch_classical_x25519_rejected" "$RC_CH_X25519 $R_CH_X25519" "1 HS_ERR 809 71 HS_CLASSICAL_GROUP_REJECTED"

if [[ "$PASS" -ne "$EXPECTED" ]]; then
    echo "FAIL: passed=$PASS expected=$EXPECTED" >&2
    exit 1
fi
echo "TLS13_HANDSHAKE_CODEC_ORACLE_OK passed=$PASS expected=$EXPECTED"
