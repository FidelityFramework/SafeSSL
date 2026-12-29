/*
 * SafrSSL#15 Tranche 1: ISO C11 NIST ACVP + Google Wycheproof Conformance Runner
 * Exercises build/libcrypto.so.3 strictly via curated OpenSSL 3.5+ headers.
 * Zero Python, zero third-party JSON dependencies: consumes flat TAB-delimited hex
 * streams prepared by tests/run-m5-acvp-wycheproof-gate.sh via jq/awk.
 *
 * Subcommand:
 *   cabi_acvp_wycheproof_runner <vectors_dir> [suite_filter]
 *
 * Optional suite_filter: "all" (default) or one of:
 *   aesgcm, chacha, hmac, hkdf, x25519_hybrid, tier_red, mldsa_wycheproof,
 *   acvp_hash, acvp_mct, acvp_mlkem_val, acvp_pq_sigver, asn1_x509, boundary
 */
#include <openssl/safrssl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <errno.h>

static int g_total_fail = 0;

static void die_msg(const char *msg) {
    fprintf(stderr, "FATAL: %s\n", msg);
    exit(2);
}

static void print_suite(const char *name, int pass, int fail, int skip) {
    if (pass <= 0) {
        fprintf(stderr, "FAIL %s vacuous_zero_pass\n", name);
        fail++;
    }
    printf("SUITE %s pass=%d fail=%d skip=%d\n", name, pass, fail, skip);
    fflush(stdout);
    g_total_fail += fail;
}

static int hex_val(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static unsigned char *hex_decode(const char *hex, size_t *out_len) {
    if (hex == NULL || hex[0] == '\0' || strcmp(hex, "-") == 0) {
        *out_len = 0;
        unsigned char *buf = (unsigned char *)malloc(1);
        if (!buf) die_msg("oom");
        buf[0] = 0;
        return buf;
    }
    size_t hlen = strlen(hex);
    if ((hlen & 1U) != 0) die_msg("odd hex length");
    size_t blen = hlen / 2;
    unsigned char *buf = (unsigned char *)malloc(blen > 0 ? blen : 1);
    if (!buf) die_msg("oom");
    for (size_t i = 0; i < blen; i++) {
        int hi = hex_val(hex[2 * i]);
        int lo = hex_val(hex[2 * i + 1]);
        if (hi < 0 || lo < 0) die_msg("invalid hex char");
        buf[i] = (unsigned char)((hi << 4) | lo);
    }
    *out_len = blen;
    return buf;
}

static int read_line_dyn(FILE *fp, char **buf_ptr, size_t *cap_ptr) {
    if (*buf_ptr == NULL || *cap_ptr == 0) {
        *cap_ptr = 4096;
        *buf_ptr = (char *)malloc(*cap_ptr);
        if (!*buf_ptr) die_msg("oom");
    }
    size_t len = 0;
    int ch;
    while ((ch = fgetc(fp)) != EOF) {
        if (len + 2 >= *cap_ptr) {
            size_t ncap = (*cap_ptr) * 2;
            char *nb = (char *)realloc(*buf_ptr, ncap);
            if (!nb) die_msg("oom");
            *buf_ptr = nb;
            *cap_ptr = ncap;
        }
        if (ch == '\n') break;
        if (ch != '\r') (*buf_ptr)[len++] = (char)ch;
    }
    if (ferror(fp)) die_msg("stream read error");
    if (ch == EOF && len == 0) return 0;
    (*buf_ptr)[len] = '\0';
    return 1;
}

static int split_tabs(char *line, char **cols, int max_cols) {
    int n = 0;
    char *p = line;
    if (max_cols <= 0) return 0;
    cols[n++] = p;
    while (*p != '\0') {
        if (*p == '\t') {
            *p = '\0';
            if (n < max_cols) {
                cols[n++] = p + 1;
            } else {
                return max_cols + 1;
            }
        }
        p++;
    }
    return n;
}

static size_t parse_size_strict(const char *s, const char *label) {
    if (s == NULL || s[0] == '\0' || !isdigit((unsigned char)s[0])) die_msg(label);
    errno = 0;
    char *endp = NULL;
    unsigned long v = strtoul(s, &endp, 10);
    if (errno != 0 || endp == s || *endp != '\0') die_msg(label);
    return (size_t)v;
}

static FILE *open_vec_file(const char *dir, const char *name) {
    size_t plen = strlen(dir) + strlen(name) + 2;
    char *path = (char *)malloc(plen);
    if (!path) die_msg("oom");
    snprintf(path, plen, "%s/%s", dir, name);
    FILE *fp = fopen(path, "r");
    if (!fp) {
        fprintf(stderr, "FATAL: cannot open %s\n", path);
        free(path);
        exit(2);
    }
    free(path);
    return fp;
}

static unsigned char *read_entire_file(const char *dir, const char *name, size_t *out_len) {
    size_t plen = strlen(dir) + strlen(name) + 2;
    char *path = (char *)malloc(plen);
    if (!path) die_msg("oom");
    snprintf(path, plen, "%s/%s", dir, name);
    FILE *fp = fopen(path, "rb");
    free(path);
    if (!fp) {
        *out_len = 0;
        return NULL;
    }
    fseek(fp, 0, SEEK_END);
    long sz = ftell(fp);
    fseek(fp, 0, SEEK_SET);
    if (sz < 0) {
        fclose(fp);
        *out_len = 0;
        return NULL;
    }
    unsigned char *buf = (unsigned char *)malloc((size_t)sz + 1);
    if (!buf) die_msg("oom");
    size_t got = (sz > 0) ? fread(buf, 1, (size_t)sz, fp) : 0;
    fclose(fp);
    if (got != (size_t)sz) {
        free(buf);
        die_msg("short read");
    }
    buf[got] = 0;
    *out_len = got;
    return buf;
}

/* =========================================================================
 * 1. Wycheproof AES-GCM (128 Amber opt-in + 192/256 Green, IVs up to 257 B)
 * ========================================================================= */
static int aead_encrypt_once(
    OSSL_LIB_CTX *lctx, const char *alg,
    const unsigned char *key, size_t key_len,
    const unsigned char *iv, size_t iv_len,
    const unsigned char *aad, size_t aad_len,
    const unsigned char *pt, size_t pt_len,
    unsigned char *ct, unsigned char *tag, size_t tag_len,
    int *stage_out) {
    (void)key_len;
    if (stage_out) *stage_out = 1;
    EVP_CIPHER *ciph = EVP_CIPHER_fetch(lctx, alg, NULL);
    if (!ciph) return 0;
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) { EVP_CIPHER_free(ciph); return 0; }
    int ok = 0;
    int outl = 0, finl = 0;
    if (EVP_EncryptInit_ex2(ctx, ciph, NULL, NULL, NULL) != 1) goto done;
    if (iv_len != 12) {
        if (stage_out) *stage_out = 2;
        if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, (int)iv_len, NULL) != 1) goto done;
    }
    if (stage_out) *stage_out = 3;
    if (EVP_EncryptInit_ex2(ctx, NULL, key, iv, NULL) != 1) goto done;
    if (aad_len > 0) {
        if (stage_out) *stage_out = 4;
        if (EVP_EncryptUpdate(ctx, NULL, &outl, aad, (int)aad_len) != 1) goto done;
    }
    if (pt_len > 0) {
        if (stage_out) *stage_out = 5;
        if (EVP_EncryptUpdate(ctx, ct, &outl, pt, (int)pt_len) != 1) goto done;
    }
    if (stage_out) *stage_out = 6;
    if (EVP_EncryptFinal_ex(ctx, ct + outl, &finl) != 1) goto done;
    if (stage_out) *stage_out = 7;
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, (int)tag_len, tag) != 1) goto done;
    if (stage_out) *stage_out = 0;
    ok = 1;
done:
    EVP_CIPHER_CTX_free(ctx);
    EVP_CIPHER_free(ciph);
    return ok;
}

static int aead_decrypt_once(
    OSSL_LIB_CTX *lctx, const char *alg,
    const unsigned char *key, size_t key_len,
    const unsigned char *iv, size_t iv_len,
    const unsigned char *aad, size_t aad_len,
    const unsigned char *ct, size_t ct_len,
    const unsigned char *tag, size_t tag_len,
    unsigned char *pt,
    int *stage_out) {
    (void)key_len;
    if (stage_out) *stage_out = 1;
    EVP_CIPHER *ciph = EVP_CIPHER_fetch(lctx, alg, NULL);
    if (!ciph) return 0;
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) { EVP_CIPHER_free(ciph); return 0; }
    int ok = 0;
    int outl = 0, finl = 0;
    if (EVP_DecryptInit_ex2(ctx, ciph, NULL, NULL, NULL) != 1) goto done;
    if (iv_len != 12) {
        if (stage_out) *stage_out = 2;
        if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, (int)iv_len, NULL) != 1) goto done;
    }
    if (stage_out) *stage_out = 3;
    if (EVP_DecryptInit_ex2(ctx, NULL, key, iv, NULL) != 1) goto done;
    if (aad_len > 0) {
        if (stage_out) *stage_out = 4;
        if (EVP_DecryptUpdate(ctx, NULL, &outl, aad, (int)aad_len) != 1) goto done;
    }
    if (ct_len > 0) {
        if (stage_out) *stage_out = 5;
        if (EVP_DecryptUpdate(ctx, pt, &outl, ct, (int)ct_len) != 1) goto done;
    }
    if (stage_out) *stage_out = 6;
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, (int)tag_len, (void *)tag) != 1) goto done;
    if (stage_out) *stage_out = 7;
    if (EVP_DecryptFinal_ex(ctx, pt + outl, &finl) != 1) goto done;
    if (stage_out) *stage_out = 0;
    ok = 1;
done:
    EVP_CIPHER_CTX_free(ctx);
    EVP_CIPHER_free(ciph);
    return ok;
}

static void run_wycheproof_aesgcm(const char *dir) {
    int pass = 0, fail = 0;
    OSSL_LIB_CTX *ctx_def = OSSL_LIB_CTX_new();
    OSSL_LIB_CTX *ctx_amber = OSSL_LIB_CTX_new();
    OSSL_LIB_CTX *ctx_cnsa = OSSL_LIB_CTX_new();
    if (!ctx_def || !ctx_amber || !ctx_cnsa) die_msg("OSSL_LIB_CTX_new failed");

    /* Policy controls for Tier Amber AES-128-GCM */
    ERR_clear_error();
    EVP_CIPHER *c_denied = EVP_CIPHER_fetch(ctx_def, "AES-128-GCM", NULL);
    unsigned long e_denied = ERR_get_error();
    if (c_denied == NULL && ERR_GET_REASON(e_denied) == SAFRSSL_ERR_R_AMBER_OPT_IN_REQUIRED) pass++;
    else {
        fprintf(stderr, "FAIL aesgcm policy: AES-128-GCM without opt-in c=%p reason=%d (want %d)\n",
                (void *)c_denied, ERR_GET_REASON(e_denied), SAFRSSL_ERR_R_AMBER_OPT_IN_REQUIRED);
        if (c_denied) EVP_CIPHER_free(c_denied);
        fail++;
    }

    if (SAFRSSL_CTX_set_security_profile(ctx_cnsa, SAFRSSL_PROFILE_CNSA_2_0) != 1) die_msg("set CNSA20 failed");
    if (SAFRSSL_CTX_set_amber_opt_in(ctx_cnsa, SAFRSSL_OPT_ALLOW_AES_128_GCM) != 1) die_msg("set amber opt-in CNSA20 failed");
    ERR_clear_error();
    EVP_CIPHER *c_cnsa = EVP_CIPHER_fetch(ctx_cnsa, "AES-128-GCM", NULL);
    unsigned long e_cnsa = ERR_get_error();
    if (c_cnsa == NULL && ERR_GET_REASON(e_cnsa) == SAFRSSL_ERR_R_BLOCKED_BY_PROFILE) pass++;
    else {
        fprintf(stderr, "FAIL aesgcm policy: AES-128-GCM under CNSA-2.0 c=%p reason=%d (want %d)\n",
                (void *)c_cnsa, ERR_GET_REASON(e_cnsa), SAFRSSL_ERR_R_BLOCKED_BY_PROFILE);
        if (c_cnsa) EVP_CIPHER_free(c_cnsa);
        fail++;
    }

    if (SAFRSSL_CTX_set_amber_opt_in(ctx_amber, SAFRSSL_OPT_ALLOW_AES_128_GCM) != 1) die_msg("set amber opt-in failed");
    SAFRSSL_CTX_clear_warnings(ctx_amber);
    EVP_CIPHER *c_ok = EVP_CIPHER_fetch(ctx_amber, "AES-128-GCM", NULL);
    int warn = SAFRSSL_CTX_get_last_warning(ctx_amber);
    if (c_ok != NULL && warn == SAFRSSL_WARN_GROVER_128_MARGIN) pass++;
    else {
        fprintf(stderr, "FAIL aesgcm policy: amber fetch=%p warn=%d (want %d)\n", (void *)c_ok, warn, SAFRSSL_WARN_GROVER_128_MARGIN);
        fail++;
    }
    if (c_ok) EVP_CIPHER_free(c_ok);

    /* Vector columns: tcId  result  key  iv  aad  msg  ct  tag */
    int vec_count = 0;
    FILE *fp = open_vec_file(dir, "wycheproof_aesgcm.tsv");
    char *line = NULL;
    size_t cap = 0;
    while (read_line_dyn(fp, &line, &cap)) {
        if (line[0] == '\0') continue;
        vec_count++;
        char *cols[8];
        if (split_tabs(line, cols, 8) != 8) die_msg("bad aesgcm tsv");
        const char *tcid = cols[0];
        const char *res = cols[1];
        size_t kl, ivl, aadl, msgl, ctl, tagl;
        unsigned char *key = hex_decode(cols[2], &kl);
        unsigned char *iv = hex_decode(cols[3], &ivl);
        unsigned char *aad = hex_decode(cols[4], &aadl);
        unsigned char *msg = hex_decode(cols[5], &msgl);
        unsigned char *ct = hex_decode(cols[6], &ctl);
        unsigned char *tag = hex_decode(cols[7], &tagl);

        const char *alg = (kl == 16) ? "AES-128-GCM" : (kl == 24) ? "AES-192-GCM" : "AES-256-GCM";
        OSSL_LIB_CTX *lctx = (kl == 16) ? ctx_amber : ctx_def;

        unsigned char *out_ct = (unsigned char *)calloc(ctl > 0 ? ctl : 1, 1);
        unsigned char *out_pt = (unsigned char *)calloc(msgl > 0 ? msgl : 1, 1);
        unsigned char out_tag[16];
        memset(out_tag, 0, sizeof(out_tag));

        if (strcmp(res, "valid") == 0) {
            ERR_clear_error();
            int e_stage = 0, d_stage = 0;
            int eok = aead_encrypt_once(lctx, alg, key, kl, iv, ivl, aad, aadl, msg, msgl, out_ct, out_tag, tagl, &e_stage);
            int dok = aead_decrypt_once(lctx, alg, key, kl, iv, ivl, aad, aadl, ct, ctl, tag, tagl, out_pt, &d_stage);
            int ct_eq = (msgl == ctl) && (ctl == 0 || memcmp(out_ct, ct, ctl) == 0);
            int tag_eq = (tagl == 16) && (memcmp(out_tag, tag, tagl) == 0);
            int pt_eq = (msgl == ctl) && (msgl == 0 || memcmp(out_pt, msg, msgl) == 0);
            if (eok == 1 && dok == 1 && ct_eq && tag_eq && pt_eq) {
                pass++;
            } else {
                fprintf(stderr, "FAIL aesgcm valid tcId=%s alg=%s ivl=%zu eok=%d dok=%d ct_eq=%d tag_eq=%d pt_eq=%d\n",
                        tcid, alg, ivl, eok, dok, ct_eq, tag_eq, pt_eq);
                fail++;
            }
        } else {
            ERR_clear_error();
            int d_stage = 0;
            int dok = aead_decrypt_once(lctx, alg, key, kl, iv, ivl, aad, aadl, ct, ctl, tag, tagl, out_pt, &d_stage);
            unsigned long e_inv = ERR_get_error();
            int r_inv = ERR_GET_REASON(e_inv);
            int want_r = (ivl == 0) ? ERR_R_PASSED_INVALID_ARGUMENT : SAFRSSL_ERR_R_AUTH_TAG_FAILED;
            int want_stage = (ivl == 0) ? 2 : 7;
            if (dok == 0 && e_inv != 0 && r_inv == want_r && d_stage == want_stage) {
                pass++;
            } else {
                fprintf(stderr, "FAIL aesgcm invalid tcId=%s alg=%s ivl=%zu dok=%d stage=%d (want %d) reason=%d (want %d)\n",
                        tcid, alg, ivl, dok, d_stage, want_stage, r_inv, want_r);
                fail++;
            }
        }

        free(out_ct); free(out_pt);
        free(key); free(iv); free(aad); free(msg); free(ct); free(tag);
    }
    free(line);
    fclose(fp);
    if (vec_count == 0) {
        fprintf(stderr, "FAIL aesgcm empty_vectors\n");
        fail++;
    }
    OSSL_LIB_CTX_free(ctx_def);
    OSSL_LIB_CTX_free(ctx_amber);
    OSSL_LIB_CTX_free(ctx_cnsa);
    print_suite("wycheproof_aesgcm_cabi", pass, fail, 0);
}

/* =========================================================================
 * 2. Wycheproof ChaCha20-Poly1305 (325 vectors: 256 valid, 69 invalid)
 * ========================================================================= */
static void run_wycheproof_chacha(const char *dir) {
    int pass = 0, fail = 0;
    OSSL_LIB_CTX *lctx = OSSL_LIB_CTX_new();
    if (!lctx) die_msg("OSSL_LIB_CTX_new failed");

    FILE *fp = open_vec_file(dir, "wycheproof_chacha.tsv");
    char *line = NULL;
    size_t cap = 0;
    while (read_line_dyn(fp, &line, &cap)) {
        if (line[0] == '\0') continue;
        char *cols[8];
        if (split_tabs(line, cols, 8) != 8) die_msg("bad chacha tsv");
        const char *tcid = cols[0];
        const char *res = cols[1];
        size_t kl, ivl, aadl, msgl, ctl, tagl;
        unsigned char *key = hex_decode(cols[2], &kl);
        unsigned char *iv = hex_decode(cols[3], &ivl);
        unsigned char *aad = hex_decode(cols[4], &aadl);
        unsigned char *msg = hex_decode(cols[5], &msgl);
        unsigned char *ct = hex_decode(cols[6], &ctl);
        unsigned char *tag = hex_decode(cols[7], &tagl);

        unsigned char *out_ct = (unsigned char *)calloc(ctl > 0 ? ctl : 1, 1);
        unsigned char *out_pt = (unsigned char *)calloc(msgl > 0 ? msgl : 1, 1);
        unsigned char out_tag[16];
        memset(out_tag, 0, sizeof(out_tag));

        if (strcmp(res, "valid") == 0) {
            ERR_clear_error();
            int e_stage = 0, d_stage = 0;
            int eok = aead_encrypt_once(lctx, "ChaCha20-Poly1305", key, kl, iv, ivl, aad, aadl, msg, msgl, out_ct, out_tag, tagl, &e_stage);
            int dok = aead_decrypt_once(lctx, "ChaCha20-Poly1305", key, kl, iv, ivl, aad, aadl, ct, ctl, tag, tagl, out_pt, &d_stage);
            int ct_eq = (msgl == ctl) && (ctl == 0 || memcmp(out_ct, ct, ctl) == 0);
            int tag_eq = (tagl == 16) && (memcmp(out_tag, tag, tagl) == 0);
            int pt_eq = (msgl == ctl) && (msgl == 0 || memcmp(out_pt, msg, msgl) == 0);
            if (eok == 1 && dok == 1 && ct_eq && tag_eq && pt_eq) pass++;
            else {
                fprintf(stderr, "FAIL chacha valid tcId=%s ivl=%zu eok=%d dok=%d e_stage=%d d_stage=%d ct_eq=%d tag_eq=%d pt_eq=%d\n",
                        tcid, ivl, eok, dok, e_stage, d_stage, ct_eq, tag_eq, pt_eq);
                fail++;
            }
        } else {
            ERR_clear_error();
            int d_stage = 0;
            int dok = aead_decrypt_once(lctx, "ChaCha20-Poly1305", key, kl, iv, ivl, aad, aadl, ct, ctl, tag, tagl, out_pt, &d_stage);
            unsigned long e_inv = ERR_get_error();
            int r_inv = ERR_GET_REASON(e_inv);
            int ok_neg = 0;
            if (ivl == 0) {
                ok_neg = (dok == 0 && e_inv != 0 && r_inv == ERR_R_PASSED_INVALID_ARGUMENT && d_stage == 2);
            } else if (ivl != 12) {
                /* Wycheproof invalid-IV rows (tcId 318..325) have empty tags; also probe with a 16B dummy tag
                 * and 1B ct to prove ChaCha20-Poly1305 itself rejects ivl != 12 at update/final (stage 5 or 7). */
                unsigned char dtag[16], dct[1], dpt[1];
                memset(dtag, 0, sizeof(dtag));
                dct[0] = 0;
                int d_stage2 = 0;
                ERR_clear_error();
                int dok2 = aead_decrypt_once(lctx, "ChaCha20-Poly1305", key, kl, iv, ivl, NULL, 0, dct, 1, dtag, 16, dpt, &d_stage2);
                unsigned long e_inv2 = ERR_get_error();
                int r_inv2 = ERR_GET_REASON(e_inv2);
                ok_neg = (dok == 0 && e_inv != 0 && r_inv == ERR_R_PASSED_INVALID_ARGUMENT &&
                          dok2 == 0 && e_inv2 != 0 && r_inv2 == ERR_R_PASSED_INVALID_ARGUMENT &&
                          (d_stage2 == 5 || d_stage2 == 7));
                if (!ok_neg) {
                    fprintf(stderr, "FAIL chacha invalid-iv probe tcId=%s ivl=%zu dok2=%d stage2=%d reason2=%d\n",
                            tcid, ivl, dok2, d_stage2, r_inv2);
                }
            } else {
                ok_neg = (dok == 0 && e_inv != 0 && r_inv == SAFRSSL_ERR_R_AUTH_TAG_FAILED && d_stage == 7);
            }
            if (ok_neg) pass++;
            else {
                fprintf(stderr, "FAIL chacha invalid tcId=%s ivl=%zu dok=%d stage=%d reason=%d\n",
                        tcid, ivl, dok, d_stage, r_inv);
                fail++;
            }
        }

        free(out_ct); free(out_pt);
        free(key); free(iv); free(aad); free(msg); free(ct); free(tag);
    }
    free(line);
    fclose(fp);
    OSSL_LIB_CTX_free(lctx);
    print_suite("wycheproof_chacha20_poly1305_cabi", pass, fail, 0);
}

/* =========================================================================
 * 3. Wycheproof HMAC-SHA256 (174 vectors: 66 valid, 108 invalid)
 * ========================================================================= */
static void run_wycheproof_hmac(const char *dir) {
    int pass = 0, fail = 0;
    FILE *fp = open_vec_file(dir, "wycheproof_hmac.tsv");
    char *line = NULL;
    size_t cap = 0;
    while (read_line_dyn(fp, &line, &cap)) {
        if (line[0] == '\0') continue;
        char *cols[5];
        if (split_tabs(line, cols, 5) != 5) die_msg("bad hmac tsv");
        const char *tcid = cols[0];
        const char *res = cols[1];
        size_t kl, ml, tl;
        unsigned char *key = hex_decode(cols[2], &kl);
        unsigned char *msg = hex_decode(cols[3], &ml);
        unsigned char *tag = hex_decode(cols[4], &tl);

        unsigned char out[32];
        size_t outlen = 0;
        ERR_clear_error();
        unsigned char *ret = EVP_Q_mac(NULL, "HMAC", NULL, "SHA256", NULL, key, kl, msg, ml, out, sizeof(out), &outlen);
        int ok_eq = (ret != NULL && outlen == 32 && tl <= 32 && CRYPTO_memcmp(out, tag, tl) == 0);
        if (strcmp(res, "valid") == 0) {
            if (ok_eq) pass++;
            else {
                fprintf(stderr, "FAIL hmac valid tcId=%s ret=%p outlen=%zu tl=%zu\n", tcid, (void *)ret, outlen, tl);
                fail++;
            }
        } else {
            if (ret != NULL && !ok_eq) pass++;
            else {
                fprintf(stderr, "FAIL hmac invalid tcId=%s accepted\n", tcid);
                fail++;
            }
        }
        free(key); free(msg); free(tag);
    }
    free(line);
    fclose(fp);
    print_suite("wycheproof_hmac_sha256_cabi", pass, fail, 0);
}

/* =========================================================================
 * 4. Wycheproof HKDF-SHA256 (86 vectors: 83 valid incl 8160B, 3 invalid 8161B)
 * ========================================================================= */
static int run_evp_hkdf_sha256(
    const unsigned char *salt, size_t saltl,
    const unsigned char *ikm, size_t ikml,
    const unsigned char *info, size_t infol,
    unsigned char *out, size_t outl) {
    EVP_KDF *kdf = EVP_KDF_fetch(NULL, "HKDF", NULL);
    if (!kdf) return 0;
    EVP_KDF_CTX *kctx = EVP_KDF_CTX_new(kdf);
    if (!kctx) { EVP_KDF_free(kdf); return 0; }
    char digest_name[] = "SHA256";
    OSSL_PARAM params[5];
    int pi = 0;
    params[pi++] = (OSSL_PARAM)OSSL_PARAM_utf8_string("digest", digest_name, strlen(digest_name));
    params[pi++] = (OSSL_PARAM)OSSL_PARAM_octet_string("key", (void *)ikm, ikml);
    if (saltl > 0) params[pi++] = (OSSL_PARAM)OSSL_PARAM_octet_string("salt", (void *)salt, saltl);
    if (infol > 0) params[pi++] = (OSSL_PARAM)OSSL_PARAM_octet_string("info", (void *)info, infol);
    params[pi] = (OSSL_PARAM)OSSL_PARAM_END;
    int rc = EVP_KDF_derive(kctx, out, outl, params);
    EVP_KDF_CTX_free(kctx);
    EVP_KDF_free(kdf);
    return rc;
}

static void run_wycheproof_hkdf(const char *dir) {
    int pass = 0, fail = 0;
    FILE *fp = open_vec_file(dir, "wycheproof_hkdf.tsv");
    char *line = NULL;
    size_t cap = 0;
    while (read_line_dyn(fp, &line, &cap)) {
        if (line[0] == '\0') continue;
        char *cols[7];
        if (split_tabs(line, cols, 7) != 7) die_msg("bad hkdf tsv");
        const char *tcid = cols[0];
        const char *res = cols[1];
        size_t out_sz = parse_size_strict(cols[2], "bad hkdf out_sz");
        size_t ikml, saltl, infol, okml;
        unsigned char *ikm = hex_decode(cols[3], &ikml);
        unsigned char *salt = hex_decode(cols[4], &saltl);
        unsigned char *info = hex_decode(cols[5], &infol);
        unsigned char *okm = hex_decode(cols[6], &okml);

        unsigned char *out = (unsigned char *)calloc(out_sz > 0 ? out_sz : 1, 1);
        ERR_clear_error();
        int rc = SAFRSSL_KDF_hkdf(EVP_sha256(), salt, saltl, ikm, ikml, info, infol, out, out_sz);

        if (strcmp(res, "valid") == 0) {
            int eq = (rc == 1 && out_sz == okml && (okml == 0 || memcmp(out, okm, okml) == 0));
            if (eq && out_sz == 8160) {
                /* Cross-check full RFC 5869 boundary via EVP_KDF_derive */
                unsigned char *out2 = (unsigned char *)calloc(out_sz, 1);
                ERR_clear_error();
                int rc2 = run_evp_hkdf_sha256(salt, saltl, ikm, ikml, info, infol, out2, out_sz);
                eq = eq && (rc2 == 1) && (memcmp(out2, okm, okml) == 0);
                free(out2);
            }
            if (eq) pass++;
            else {
                fprintf(stderr, "FAIL hkdf valid tcId=%s size=%zu rc=%d\n", tcid, out_sz, rc);
                fail++;
            }
        } else {
            unsigned long e1 = ERR_get_error();
            int rejected = (rc == 0 && e1 != 0 && ERR_GET_REASON(e1) == ERR_R_OPERATION_FAIL);
            if (out_sz == 8161) {
                unsigned char *out2 = (unsigned char *)calloc(out_sz, 1);
                ERR_clear_error();
                int rc2 = run_evp_hkdf_sha256(salt, saltl, ikm, ikml, info, infol, out2, out_sz);
                unsigned long e2 = ERR_get_error();
                rejected = rejected && (rc2 == 0 && e2 != 0 && ERR_GET_REASON(e2) == ERR_R_OPERATION_FAIL);
                free(out2);
            }
            if (rejected) pass++;
            else {
                fprintf(stderr, "FAIL hkdf invalid tcId=%s size=%zu rc=%d reason=%d (want %d)\n",
                        tcid, out_sz, rc, ERR_GET_REASON(e1), ERR_R_OPERATION_FAIL);
                fail++;
            }
        }
        free(out); free(ikm); free(salt); free(info); free(okm);
    }
    free(line);
    fclose(fp);
    print_suite("wycheproof_hkdf_sha256_cabi", pass, fail, 0);
}

/* =========================================================================
 * 5. Wycheproof X25519 Low-Order Points in X25519MLKEM768 Hybrid KEM
 * ========================================================================= */
static void run_wycheproof_x25519_hybrid(const char *dir) {
    int pass = 0, fail = 0;

    /* Generate one valid ML-KEM-768 keypair to form valid hybrid base keys */
    EVP_PKEY_CTX *kctx = EVP_PKEY_CTX_new_from_name(NULL, "ML-KEM-768", NULL);
    EVP_PKEY *mlkem_kp = NULL;
    if (!kctx || EVP_PKEY_keygen_init(kctx) != 1 || EVP_PKEY_keygen(kctx, &mlkem_kp) != 1)
        die_msg("ML-KEM-768 keygen failed");
    EVP_PKEY_CTX_free(kctx);

    unsigned char ml_ek[1184], ml_dk[2400], ml_ct[1088], ml_ss[32];
    size_t ek_l = sizeof(ml_ek), dk_l = sizeof(ml_dk), ct_l = sizeof(ml_ct), ss_l = sizeof(ml_ss);
    if (EVP_PKEY_get_raw_public_key(mlkem_kp, ml_ek, &ek_l) != 1 ||
        EVP_PKEY_get_raw_private_key(mlkem_kp, ml_dk, &dk_l) != 1)
        die_msg("ML-KEM-768 raw extract failed");

    EVP_PKEY_CTX *ectx = EVP_PKEY_CTX_new_from_pkey(NULL, mlkem_kp, NULL);
    if (!ectx || EVP_PKEY_encapsulate_init(ectx, NULL) != 1 ||
        EVP_PKEY_encapsulate(ectx, ml_ct, &ct_l, ml_ss, &ss_l) != 1)
        die_msg("ML-KEM-768 encaps failed");
    EVP_PKEY_CTX_free(ectx);
    EVP_PKEY_free(mlkem_kp);

    /* Build valid X25519MLKEM768 private key (ml_dk || nonzero_x25519_sk) */
    unsigned char hyb_sk[2432];
    memcpy(hyb_sk, ml_dk, 2400);
    if (RAND_bytes(hyb_sk + 2400, 32) != 1) die_msg("RAND_bytes failed");
    EVP_PKEY *hyb_priv = EVP_PKEY_new_raw_private_key_ex(NULL, "X25519MLKEM768", NULL, hyb_sk, sizeof(hyb_sk));
    if (!hyb_priv) die_msg("X25519MLKEM768 priv import failed");

    /* Vector columns: tcId  public_hex */
    FILE *fp = open_vec_file(dir, "wycheproof_x25519_loworder.tsv");
    char *line = NULL;
    size_t cap = 0;
    while (read_line_dyn(fp, &line, &cap)) {
        if (line[0] == '\0') continue;
        char *cols[2];
        if (split_tabs(line, cols, 2) != 2) die_msg("bad x25519 loworder tsv");
        const char *tcid = cols[0];
        size_t ul = 0;
        unsigned char *u = hex_decode(cols[1], &ul);
        if (ul != 32) die_msg("bad x25519 point len");

        /* Test 1: encapsulate against hybrid pk with low-order X25519 share */
        unsigned char hyb_pk[1216];
        memcpy(hyb_pk, ml_ek, 1184);
        memcpy(hyb_pk + 1184, u, 32);
        ERR_clear_error();
        EVP_PKEY *pub = EVP_PKEY_new_raw_public_key_ex(NULL, "X25519MLKEM768", NULL, hyb_pk, sizeof(hyb_pk));
        int enc_rejected = 0;
        if (pub == NULL) {
            unsigned long ee = ERR_get_error();
            if (ee != 0 && ERR_GET_REASON(ee) == ERR_R_PASSED_INVALID_ARGUMENT) enc_rejected = 1;
        } else {
            EVP_PKEY_CTX *ec = EVP_PKEY_CTX_new_from_pkey(NULL, pub, NULL);
            unsigned char out_ct[1120], out_ss[64];
            size_t ocl = sizeof(out_ct), osl = sizeof(out_ss);
            ERR_clear_error();
            if (ec && EVP_PKEY_encapsulate_init(ec, NULL) == 1 &&
                EVP_PKEY_encapsulate(ec, out_ct, &ocl, out_ss, &osl) == 0) {
                unsigned long ee2 = ERR_get_error();
                if (ee2 != 0 && ERR_GET_REASON(ee2) == ERR_R_OPERATION_FAIL) enc_rejected = 1;
            }
            if (ec) EVP_PKEY_CTX_free(ec);
            EVP_PKEY_free(pub);
        }

        /* Test 2: decapsulate hybrid ct with low-order X25519 share */
        unsigned char hyb_ct[1120];
        memcpy(hyb_ct, ml_ct, 1088);
        memcpy(hyb_ct + 1088, u, 32);
        EVP_PKEY_CTX *dc = EVP_PKEY_CTX_new_from_pkey(NULL, hyb_priv, NULL);
        unsigned char out_ss2[64];
        size_t osl2 = sizeof(out_ss2);
        ERR_clear_error();
        int dec_rc = -1;
        unsigned long de = 0;
        if (dc && EVP_PKEY_decapsulate_init(dc, NULL) == 1) {
            dec_rc = EVP_PKEY_decapsulate(dc, out_ss2, &osl2, hyb_ct, sizeof(hyb_ct));
            de = ERR_get_error();
        }
        if (dc) EVP_PKEY_CTX_free(dc);

        if (enc_rejected && dec_rc == 0 && de != 0 && ERR_GET_REASON(de) == ERR_R_OPERATION_FAIL) {
            pass++;
        } else {
            fprintf(stderr, "FAIL x25519_hybrid tcId=%s enc_rej=%d dec_rc=%d dec_reason=%d\n",
                    tcid, enc_rejected, dec_rc, ERR_GET_REASON(de));
            fail++;
        }
        free(u);
    }
    free(line);
    fclose(fp);
    EVP_PKEY_free(hyb_priv);
    OPENSSL_cleanse(hyb_sk, sizeof(hyb_sk));
    print_suite("wycheproof_x25519_hybrid_loworder_cabi", pass, fail, 0);
}

/* =========================================================================
 * 6. Wycheproof Tier Red Classical Refusal Controls
 * ========================================================================= */
static void run_wycheproof_tier_red(const char *dir) {
    (void)dir;
    int pass = 0, fail = 0;
    const char *red_algs[] = { "EC", "ECDSA", "P-256", "P-384", "P-521", "ED25519", "ED448", "RSA", "DSA", "DH", "X25519" };
    unsigned char dummy_pub[65];
    memset(dummy_pub, 0x04, sizeof(dummy_pub));
    for (size_t i = 0; i < sizeof(red_algs) / sizeof(red_algs[0]); i++) {
        ERR_clear_error();
        EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_name(NULL, red_algs[i], NULL);
        unsigned long e1 = ERR_get_error();
        if (c == NULL && ERR_GET_REASON(e1) == ERR_R_UNSUPPORTED) pass++;
        else {
            fprintf(stderr, "FAIL tier_red ctx %s c=%p reason=%d\n", red_algs[i], (void *)c, ERR_GET_REASON(e1));
            if (c) EVP_PKEY_CTX_free(c);
            fail++;
        }

        ERR_clear_error();
        EVP_PKEY *pk = EVP_PKEY_new_raw_public_key_ex(NULL, red_algs[i], NULL, dummy_pub, 32);
        unsigned long e2 = ERR_get_error();
        if (pk == NULL && ERR_GET_REASON(e2) == ERR_R_UNSUPPORTED) pass++;
        else {
            fprintf(stderr, "FAIL tier_red raw_pub %s pk=%p reason=%d\n", red_algs[i], (void *)pk, ERR_GET_REASON(e2));
            if (pk) EVP_PKEY_free(pk);
            fail++;
        }
    }
    print_suite("local_tier_red_classical_refusal_cabi", pass, fail, 0);
}

/* =========================================================================
 * 7. Wycheproof ML-DSA-44/65/87 Verify (pure empty-context via C-ABI)
 * ========================================================================= */
static void run_wycheproof_mldsa(const char *dir) {
    int pass = 0, fail = 0;
    /* Columns: alg  tcId  expect  pk_hex  msg_hex  sig_hex */
    FILE *fp = open_vec_file(dir, "wycheproof_mldsa_verify.tsv");
    char *line = NULL;
    size_t cap = 0;
    while (read_line_dyn(fp, &line, &cap)) {
        if (line[0] == '\0') continue;
        char *cols[6];
        if (split_tabs(line, cols, 6) != 6) die_msg("bad mldsa tsv");
        const char *alg = cols[0];
        const char *tcid = cols[1];
        const char *expect = cols[2];
        size_t pkl, msgl, sigl;
        unsigned char *pk = hex_decode(cols[3], &pkl);
        unsigned char *msg = hex_decode(cols[4], &msgl);
        unsigned char *sig = hex_decode(cols[5], &sigl);

        ERR_clear_error();
        EVP_PKEY *pkey = EVP_PKEY_new_raw_public_key_ex(NULL, alg, NULL, pk, pkl);
        int setup_ok = 0;
        int vrc = -2;
        if (pkey != NULL) {
            EVP_MD_CTX *mctx = EVP_MD_CTX_new();
            if (mctx && EVP_DigestVerifyInit_ex(mctx, NULL, NULL, NULL, NULL, pkey, NULL) == 1) {
                setup_ok = 1;
                vrc = EVP_DigestVerify(mctx, sig, sigl, msg, msgl);
            }
            if (mctx) EVP_MD_CTX_free(mctx);
            EVP_PKEY_free(pkey);
        }

        if (!setup_ok) {
            fprintf(stderr, "FAIL mldsa_wycheproof setup_failed %s tcId=%s pkey=%d\n", alg, tcid, pkey != NULL);
            fail++;
        } else if (strcmp(expect, "valid") == 0) {
            if (vrc == 1) pass++;
            else {
                fprintf(stderr, "FAIL mldsa_wycheproof valid %s tcId=%s vrc=%d\n", alg, tcid, vrc);
                fail++;
            }
        } else {
            if (vrc == 0) pass++;
            else {
                fprintf(stderr, "FAIL mldsa_wycheproof invalid %s tcId=%s vrc=%d\n", alg, tcid, vrc);
                fail++;
            }
        }
        free(pk); free(msg); free(sig);
    }
    free(line);
    fclose(fp);
    print_suite("wycheproof_mldsa_verify_cabi", pass, fail, 0);
}

/* =========================================================================
 * 8. NIST ACVP Byte-Aligned Hash & XOF AFT
 * ========================================================================= */
static const EVP_MD *md_by_acvp_name(const char *alg) {
    if (strcmp(alg, "SHA2-256") == 0) return EVP_sha256();
    if (strcmp(alg, "SHA3-256") == 0) return EVP_sha3_256();
    if (strcmp(alg, "SHA3-512") == 0) return EVP_sha3_512();
    if (strcmp(alg, "SHAKE-128") == 0) return EVP_shake128();
    if (strcmp(alg, "SHAKE-256") == 0) return EVP_shake256();
    return NULL;
}

static void run_acvp_hash(const char *dir) {
    int pass = 0, fail = 0;
    /* Columns: alg  tcId  outBytes  msg_hex  expected_md_hex */
    FILE *fp = open_vec_file(dir, "acvp_hash_aft.tsv");
    char *line = NULL;
    size_t cap = 0;
    while (read_line_dyn(fp, &line, &cap)) {
        if (line[0] == '\0') continue;
        char *cols[5];
        if (split_tabs(line, cols, 5) != 5) die_msg("bad hash aft tsv");
        const char *alg = cols[0];
        const char *tcid = cols[1];
        size_t out_bytes = parse_size_strict(cols[2], "bad hash aft out_bytes");
        size_t ml, el;
        unsigned char *msg = hex_decode(cols[3], &ml);
        unsigned char *exp = hex_decode(cols[4], &el);
        const EVP_MD *md = md_by_acvp_name(alg);
        if (!md || el != out_bytes) die_msg("bad hash aft alg/len");

        unsigned char *got = (unsigned char *)calloc(out_bytes > 0 ? out_bytes : 1, 1);
        EVP_MD_CTX *ctx = EVP_MD_CTX_new();
        int ok = 0;
        if (ctx && EVP_DigestInit_ex(ctx, md, NULL) == 1 &&
            (ml == 0 || EVP_DigestUpdate(ctx, msg, ml) == 1)) {
            if (strncmp(alg, "SHAKE-", 6) == 0) {
                ok = (EVP_DigestFinalXOF(ctx, got, out_bytes) == 1);
            } else {
                unsigned int gl = 0;
                ok = (EVP_DigestFinal_ex(ctx, got, &gl) == 1 && gl == out_bytes);
            }
        }
        if (ctx) EVP_MD_CTX_free(ctx);

        if (ok && memcmp(got, exp, out_bytes) == 0) pass++;
        else {
            fprintf(stderr, "FAIL acvp_hash %s tcId=%s ok=%d ml=%zu out=%zu\n", alg, tcid, ok, ml, out_bytes);
            fail++;
        }
        free(got); free(msg); free(exp);
    }
    free(line);
    fclose(fp);
    print_suite("acvp_hash_xof_aft_cabi", pass, fail, 0);
}

/* =========================================================================
 * 9. NIST ACVP SHA2-256 / SHA3-256 / SHA3-512 Monte Carlo Tests (MCT)
 * ========================================================================= */
static int digest_once_fast(const EVP_MD *md, const unsigned char *in, size_t inl, unsigned char *out, size_t outl) {
    unsigned int gl = 0;
    return EVP_Digest(in, inl, out, &gl, md, NULL) == 1 && gl == outl;
}

static void run_acvp_mct(const char *dir) {
    int pass = 0, fail = 0;
    /* Columns: alg  seed_hex  expected_csv_hex (100 entries) */
    FILE *fp = open_vec_file(dir, "acvp_hash_mct.tsv");
    char *line = NULL;
    size_t cap = 0;
    while (read_line_dyn(fp, &line, &cap)) {
        if (line[0] == '\0') continue;
        char *cols[3];
        if (split_tabs(line, cols, 3) != 3) die_msg("bad mct tsv");
        const char *alg = cols[0];
        size_t seedl = 0;
        unsigned char *seed = hex_decode(cols[1], &seedl);
        const EVP_MD *md = md_by_acvp_name(alg);
        if (!md) die_msg("bad mct alg");
        size_t dlen = (size_t)EVP_MD_get_size(md);

        char *tok = cols[2];
        int ok = 1;
        if (strcmp(alg, "SHA2-256") == 0) {
            /* FIPS 180-4 / ACVP SHA2-256 standard MCT: seed=32B -> 100 outer x 1000 inner */
            unsigned char m0[64], m1[64], m2[64], buf[192], md_out[64];
            if (seedl == dlen) {
                memcpy(m0, seed, dlen);
                memcpy(m1, seed, dlen);
                memcpy(m2, seed, dlen);
                for (int j = 0; j < 100 && ok; j++) {
                    for (int i = 3; i < 1003 && ok; i++) {
                        memcpy(buf, m0, dlen);
                        memcpy(buf + dlen, m1, dlen);
                        memcpy(buf + 2 * dlen, m2, dlen);
                        if (!digest_once_fast(md, buf, 3 * dlen, md_out, dlen)) { ok = 0; break; }
                        memcpy(m0, m1, dlen);
                        memcpy(m1, m2, dlen);
                        memcpy(m2, md_out, dlen);
                    }
                    char *comma = strchr(tok, ',');
                    if (comma) *comma = '\0';
                    size_t el = 0;
                    unsigned char *exp = hex_decode(tok, &el);
                    if (el != dlen || memcmp(m2, exp, dlen) != 0) {
                        fprintf(stderr, "FAIL acvp_mct %s iter=%d\n", alg, j);
                        ok = 0;
                    }
                    free(exp);
                    if (comma) tok = comma + 1;
                    memcpy(m0, m2, dlen);
                    memcpy(m1, m2, dlen);
                }
            } else {
                /* NIST ACVP SHA2-256 alternate MCT (mctVersion = "alternate"):
                 * target = len(initial_seed); for j=0..99: A=B=C=seed_j;
                 * for i=0..999: MSG = leftmost target bytes of (A||B||C), right-zero-padded;
                 * MD = SHA256(MSG); A=B; B=C; C=MD; out[j]=MD; seed_{j+1}=MD. */
                unsigned char *a = (unsigned char *)calloc(seedl, 1);
                unsigned char *b = (unsigned char *)calloc(seedl, 1);
                unsigned char *c = (unsigned char *)calloc(seedl, 1);
                unsigned char *msg = (unsigned char *)calloc(seedl, 1);
                unsigned char *cur_seed = (unsigned char *)calloc(seedl, 1);
                if (!a || !b || !c || !msg || !cur_seed) die_msg("oom");
                memcpy(cur_seed, seed, seedl);
                size_t cur_sl = seedl;
                for (int j = 0; j < 100 && ok; j++) {
                    size_t la = cur_sl, lb = cur_sl, lc = cur_sl;
                    memcpy(a, cur_seed, cur_sl);
                    memcpy(b, cur_seed, cur_sl);
                    memcpy(c, cur_seed, cur_sl);
                    for (int i = 0; i < 1000 && ok; i++) {
                        memset(msg, 0, seedl);
                        size_t pos = 0;
                        size_t t = (la < seedl) ? la : seedl;
                        memcpy(msg + pos, a, t); pos += t;
                        if (pos < seedl) {
                            t = (lb < seedl - pos) ? lb : (seedl - pos);
                            memcpy(msg + pos, b, t); pos += t;
                        }
                        if (pos < seedl) {
                            t = (lc < seedl - pos) ? lc : (seedl - pos);
                            memcpy(msg + pos, c, t); pos += t;
                        }
                        if (!digest_once_fast(md, msg, seedl, md_out, dlen)) { ok = 0; break; }
                        if (lb > 0) memcpy(a, b, lb);
                        la = lb;
                        if (lc > 0) memcpy(b, c, lc);
                        lb = lc;
                        memcpy(c, md_out, dlen);
                        lc = dlen;
                    }
                    char *comma = strchr(tok, ',');
                    if (comma) *comma = '\0';
                    size_t el = 0;
                    unsigned char *exp = hex_decode(tok, &el);
                    if (el != dlen || memcmp(c, exp, dlen) != 0) {
                        fprintf(stderr, "FAIL acvp_mct %s (alternate seedl=%zu) iter=%d\n", alg, seedl, j);
                        ok = 0;
                    }
                    free(exp);
                    if (comma) tok = comma + 1;
                    memcpy(cur_seed, c, dlen);
                    cur_sl = dlen;
                }
                free(a); free(b); free(c); free(msg); free(cur_seed);
            }
        } else {
            /* FIPS 202 SHA3-256 / SHA3-512 MCT: 100 outer x 1000 inner */
            unsigned char cur[64], nxt[64];
            if (seedl != dlen) die_msg("unexpected SHA3 MCT seed len");
            memcpy(cur, seed, dlen);
            for (int j = 0; j < 100 && ok; j++) {
                for (int i = 1; i <= 1000 && ok; i++) {
                    if (!digest_once_fast(md, cur, dlen, nxt, dlen)) { ok = 0; break; }
                    memcpy(cur, nxt, dlen);
                }
                char *comma = strchr(tok, ',');
                if (comma) *comma = '\0';
                size_t el = 0;
                unsigned char *exp = hex_decode(tok, &el);
                if (el != dlen || memcmp(cur, exp, dlen) != 0) {
                    fprintf(stderr, "FAIL acvp_mct %s iter=%d\n", alg, j);
                    ok = 0;
                }
                free(exp);
                if (comma) tok = comma + 1;
            }
        }
        if (ok) pass++; else fail++;
        free(seed);
    }
    free(line);
    fclose(fp);
    print_suite("acvp_hash_mct_cabi", pass, fail, 0);
}

/* =========================================================================
 * 10. NIST ACVP FIPS 203 ML-KEM VAL (ekCheck, dkCheck, decap = 90 vectors)
 * ========================================================================= */
static void run_acvp_mlkem_val(const char *dir) {
    int pass = 0, fail = 0;
    /* Columns: fn  ps  tcId  arg1_hex  arg2_hex  expect */
    FILE *fp = open_vec_file(dir, "acvp_mlkem_val.tsv");
    char *line = NULL;
    size_t cap = 0;
    while (read_line_dyn(fp, &line, &cap)) {
        if (line[0] == '\0') continue;
        char *cols[6];
        if (split_tabs(line, cols, 6) != 6) die_msg("bad mlkem val tsv");
        const char *fn = cols[0];
        const char *ps = cols[1];
        const char *tcid = cols[2];
        size_t a1l, a2l;
        unsigned char *a1 = hex_decode(cols[3], &a1l);
        unsigned char *a2 = hex_decode(cols[4], &a2l);
        const char *expect = cols[5];

        if (strcmp(fn, "encapsulationKeyCheck") == 0) {
            ERR_clear_error();
            EVP_PKEY *pk = EVP_PKEY_new_raw_public_key_ex(NULL, ps, NULL, a1, a1l);
            unsigned long e_pk = ERR_get_error();
            int want = (strcmp(expect, "true") == 0);
            int got = (pk != NULL);
            if (pk) EVP_PKEY_free(pk);
            if (want == 1 && got == 1) pass++;
            else if (want == 0 && got == 0 && e_pk != 0 && ERR_GET_REASON(e_pk) == ERR_R_PASSED_INVALID_ARGUMENT) pass++;
            else {
                fprintf(stderr, "FAIL mlkem ekCheck %s tcId=%s got=%d want=%d reason=%d (want %d)\n",
                        ps, tcid, got, want, ERR_GET_REASON(e_pk), ERR_R_PASSED_INVALID_ARGUMENT);
                fail++;
            }
        } else if (strcmp(fn, "decapsulationKeyCheck") == 0) {
            ERR_clear_error();
            EVP_PKEY *sk = EVP_PKEY_new_raw_private_key_ex(NULL, ps, NULL, a1, a1l);
            unsigned long e_sk = ERR_get_error();
            int want = (strcmp(expect, "true") == 0);
            int got = (sk != NULL);
            if (sk) EVP_PKEY_free(sk);
            if (want == 1 && got == 1) pass++;
            else if (want == 0 && got == 0 && e_sk != 0 && ERR_GET_REASON(e_sk) == ERR_R_PASSED_INVALID_ARGUMENT) pass++;
            else {
                fprintf(stderr, "FAIL mlkem dkCheck %s tcId=%s got=%d want=%d reason=%d (want %d)\n",
                        ps, tcid, got, want, ERR_GET_REASON(e_sk), ERR_R_PASSED_INVALID_ARGUMENT);
                fail++;
            }
        } else if (strcmp(fn, "decapsulation") == 0) {
            size_t el = 0;
            unsigned char *exp_k = hex_decode(expect, &el);
            ERR_clear_error();
            EVP_PKEY *sk = EVP_PKEY_new_raw_private_key_ex(NULL, ps, NULL, a1, a1l);
            unsigned char got_k[32];
            size_t got_kl = sizeof(got_k);
            int ok = 0;
            if (sk) {
                EVP_PKEY_CTX *dc = EVP_PKEY_CTX_new_from_pkey(NULL, sk, NULL);
                if (dc && EVP_PKEY_decapsulate_init(dc, NULL) == 1 &&
                    EVP_PKEY_decapsulate(dc, got_k, &got_kl, a2, a2l) == 1 &&
                    got_kl == el && memcmp(got_k, exp_k, el) == 0) {
                    ok = 1;
                }
                if (dc) EVP_PKEY_CTX_free(dc);
                EVP_PKEY_free(sk);
            }
            if (ok) pass++;
            else {
                fprintf(stderr, "FAIL mlkem decap %s tcId=%s\n", ps, tcid);
                fail++;
            }
            free(exp_k);
        } else {
            die_msg("unknown mlkem val fn");
        }
        free(a1); free(a2);
    }
    free(line);
    fclose(fp);
    print_suite("acvp_mlkem_val_cabi", pass, fail, 0);
}

/* =========================================================================
 * 11. NIST ACVP FIPS 204 ML-DSA & FIPS 205 SLH-DSA Pure Empty-Context sigVer
 * ========================================================================= */
static void run_acvp_pq_sigver(const char *dir) {
    int pass = 0, fail = 0;
    /* Columns: ps  tcId  expect  pk_hex  msg_hex  sig_hex */
    FILE *fp = open_vec_file(dir, "acvp_pq_sigver_emptyctx.tsv");
    char *line = NULL;
    size_t cap = 0;
    while (read_line_dyn(fp, &line, &cap)) {
        if (line[0] == '\0') continue;
        char *cols[6];
        if (split_tabs(line, cols, 6) != 6) die_msg("bad pq sigver tsv");
        const char *ps = cols[0];
        const char *tcid = cols[1];
        const char *expect = cols[2];
        size_t pkl, msgl, sigl;
        unsigned char *pk = hex_decode(cols[3], &pkl);
        unsigned char *msg = hex_decode(cols[4], &msgl);
        unsigned char *sig = hex_decode(cols[5], &sigl);

        ERR_clear_error();
        EVP_PKEY *pkey = EVP_PKEY_new_raw_public_key_ex(NULL, ps, NULL, pk, pkl);
        int setup_ok = 0;
        int vrc = -2;
        if (pkey != NULL) {
            EVP_MD_CTX *mctx = EVP_MD_CTX_new();
            if (mctx && EVP_DigestVerifyInit_ex(mctx, NULL, NULL, NULL, NULL, pkey, NULL) == 1) {
                setup_ok = 1;
                vrc = EVP_DigestVerify(mctx, sig, sigl, msg, msgl);
            }
            if (mctx) EVP_MD_CTX_free(mctx);
            EVP_PKEY_free(pkey);
        }
        int want = (strcmp(expect, "true") == 0);
        int want_vrc = want ? 1 : 0;
        if (!setup_ok) {
            fprintf(stderr, "FAIL acvp_pq_sigver setup_failed %s tcId=%s pkey=%d\n", ps, tcid, pkey != NULL);
            fail++;
        } else if (vrc == want_vrc) pass++;
        else {
            fprintf(stderr, "FAIL acvp_pq_sigver %s tcId=%s vrc=%d want=%d\n", ps, tcid, vrc, want_vrc);
            fail++;
        }
        free(pk); free(msg); free(sig);
    }
    free(line);
    fclose(fp);
    print_suite("acvp_pq_sigver_emptyctx_cabi", pass, fail, 0);
}

/* =========================================================================
 * 12. ASN.1 / X.509 Adversarial Parsing Controls (d2i_X509, d2i_PUBKEY)
 * ========================================================================= */
static void run_asn1_x509_controls(const char *dir) {
    int pass = 0, fail = 0;

    /* Positive control: live OpenSSL ML-DSA-65 self-signed cert + SPKI */
    size_t cert_len = 0, spki_len = 0, p256_len = 0, rsa_len = 0;
    unsigned char *cert_der = read_entire_file(dir, "pos_mldsa65_cert.der", &cert_len);
    unsigned char *spki_der = read_entire_file(dir, "pos_mldsa65_spki.der", &spki_len);
    unsigned char *p256_der = read_entire_file(dir, "neg_p256_cert.der", &p256_len);
    unsigned char *rsa_der = read_entire_file(dir, "neg_rsa_cert.der", &rsa_len);
    if (!cert_der || !spki_der || !p256_der || !rsa_der) die_msg("missing DER fixture files");

    const unsigned char *p = cert_der;
    X509 *x = d2i_X509(NULL, &p, (long)cert_len);
    EVP_PKEY *xpk = x ? X509_get_pubkey(x) : NULL;
    if (x && xpk && X509_verify(x, xpk) == 1) pass++;
    else { fprintf(stderr, "FAIL asn1 pos cert verify\n"); fail++; }
    if (xpk) EVP_PKEY_free(xpk);
    if (x) X509_free(x);

    const unsigned char *sp = spki_der;
    EVP_PKEY *spk = d2i_PUBKEY(NULL, &sp, (long)spki_len);
    if (spk != NULL) { pass++; EVP_PKEY_free(spk); }
    else { fprintf(stderr, "FAIL asn1 pos spki parse\n"); fail++; }

    /* Negative: trailing garbage byte appended to valid cert DER */
    unsigned char *trail = (unsigned char *)malloc(cert_len + 1);
    if (!trail) die_msg("oom");
    memcpy(trail, cert_der, cert_len);
    trail[cert_len] = 0x00;
    const unsigned char *tp = trail;
    X509 *xt = d2i_X509(NULL, &tp, (long)(cert_len + 1));
    /* d2i_X509 parses one TLV and advances tp by exactly cert_len; trailing byte must NOT be consumed */
    if (xt != NULL && (size_t)(tp - trail) == cert_len) pass++;
    else { fprintf(stderr, "FAIL asn1 trailing byte xt=%p consumed=%zu want=%zu\n", (void *)xt, (size_t)(tp - trail), cert_len); fail++; }
    if (xt) X509_free(xt);
    free(trail);

    /* Negative: truncated valid cert DER */
    const unsigned char *trp = cert_der;
    ERR_clear_error();
    X509 *xtr = d2i_X509(NULL, &trp, (long)(cert_len - 5));
    unsigned long e_tr = ERR_get_error();
    if (xtr == NULL && e_tr != 0 && ERR_GET_REASON(e_tr) == ERR_R_NESTED_ASN1_ERROR) pass++;
    else {
        fprintf(stderr, "FAIL asn1 truncated cert x=%p reason=%d\n", (void *)xtr, ERR_GET_REASON(e_tr));
        if (xtr) X509_free(xtr);
        fail++;
    }

    /* Negative: indefinite length, non-minimal length, bad BIT STRING unused bits, bad tag */
    const unsigned char neg_indef[] = { 0x30, 0x80, 0x02, 0x01, 0x01, 0x00, 0x00 };
    const unsigned char neg_nonmin[] = { 0x30, 0x81, 0x03, 0x02, 0x01, 0x01 };
    const unsigned char neg_bitstr[] = { 0x30, 0x05, 0x03, 0x03, 0x08, 0x00, 0x00 };
    const unsigned char neg_badtag[] = { 0x31, 0x03, 0x02, 0x01, 0x01 };
    const unsigned char *negs[] = { neg_indef, neg_nonmin, neg_bitstr, neg_badtag };
    const size_t neg_lens[] = { sizeof(neg_indef), sizeof(neg_nonmin), sizeof(neg_bitstr), sizeof(neg_badtag) };
    for (size_t i = 0; i < 4; i++) {
        const unsigned char *np = negs[i];
        ERR_clear_error();
        X509 *nx = d2i_X509(NULL, &np, (long)neg_lens[i]);
        unsigned long ex = ERR_get_error();
        if (nx == NULL && ex != 0 && ERR_GET_REASON(ex) == ERR_R_NESTED_ASN1_ERROR) pass++;
        else {
            fprintf(stderr, "FAIL asn1 neg x509[%zu] x=%p reason=%d\n", i, (void *)nx, ERR_GET_REASON(ex));
            if (nx) X509_free(nx);
            fail++;
        }
        const unsigned char *np2 = negs[i];
        ERR_clear_error();
        EVP_PKEY *nk = d2i_PUBKEY(NULL, &np2, (long)neg_lens[i]);
        unsigned long ek = ERR_get_error();
        if (nk == NULL && ek != 0 && ERR_GET_REASON(ek) == ERR_R_NESTED_ASN1_ERROR) pass++;
        else {
            fprintf(stderr, "FAIL asn1 neg spki[%zu] pk=%p reason=%d (want %d)\n", i, (void *)nk, ERR_GET_REASON(ek), ERR_R_NESTED_ASN1_ERROR);
            if (nk) EVP_PKEY_free(nk);
            fail++;
        }
    }

    /* Negative: retired classical P-256 and RSA certs */
    const unsigned char *pp = p256_der;
    ERR_clear_error();
    X509 *xp = d2i_X509(NULL, &pp, (long)p256_len);
    unsigned long ep = ERR_get_error();
    if (xp == NULL && ERR_GET_REASON(ep) == SAFRSSL_ERR_R_LEGACY_KEY_RETIRED) pass++;
    else {
        fprintf(stderr, "FAIL asn1 P-256 cert x=%p reason=%d (want %d)\n",
                (void *)xp, ERR_GET_REASON(ep), SAFRSSL_ERR_R_LEGACY_KEY_RETIRED);
        if (xp) X509_free(xp);
        fail++;
    }

    const unsigned char *rp = rsa_der;
    ERR_clear_error();
    X509 *xr = d2i_X509(NULL, &rp, (long)rsa_len);
    unsigned long er = ERR_get_error();
    if (xr == NULL && ERR_GET_REASON(er) == SAFRSSL_ERR_R_LEGACY_KEY_RETIRED) pass++;
    else {
        fprintf(stderr, "FAIL asn1 RSA cert x=%p reason=%d (want %d)\n",
                (void *)xr, ERR_GET_REASON(er), SAFRSSL_ERR_R_LEGACY_KEY_RETIRED);
        if (xr) X509_free(xr);
        fail++;
    }

    free(cert_der); free(spki_der); free(p256_der); free(rsa_der);
    print_suite("local_asn1_x509_controls_cabi", pass, fail, 0);
}

/* =========================================================================
 * 13. C-ABI Boundary & Snapshot-Isolation Controls (M1 + M2)
 * ========================================================================= */
static int run_evp_kdf_named(
    const char *kdf_name, const char *digest_name,
    const unsigned char *salt, size_t saltl,
    const unsigned char *ikm, size_t ikml,
    const unsigned char *info, size_t infol,
    unsigned char *out, size_t outl) {
    EVP_KDF *kdf = EVP_KDF_fetch(NULL, kdf_name, NULL);
    if (!kdf) return 0;
    EVP_KDF_CTX *kctx = EVP_KDF_CTX_new(kdf);
    if (!kctx) { EVP_KDF_free(kdf); return 0; }
    OSSL_PARAM params[6];
    int pi = 0;
    if (digest_name != NULL)
        params[pi++] = (OSSL_PARAM)OSSL_PARAM_utf8_string("digest", (void *)digest_name, strlen(digest_name));
    if (strcmp(kdf_name, "BLAKE3-KDF") == 0) {
        params[pi++] = (OSSL_PARAM)OSSL_PARAM_octet_string("key", (void *)ikm, ikml);
        if (infol > 0) params[pi++] = (OSSL_PARAM)OSSL_PARAM_octet_string("info", (void *)info, infol);
    } else {
        params[pi++] = (OSSL_PARAM)OSSL_PARAM_octet_string("key", (void *)ikm, ikml);
        if (saltl > 0) params[pi++] = (OSSL_PARAM)OSSL_PARAM_octet_string("salt", (void *)salt, saltl);
        if (infol > 0) params[pi++] = (OSSL_PARAM)OSSL_PARAM_octet_string("info", (void *)info, infol);
    }
    params[pi] = (OSSL_PARAM)OSSL_PARAM_END;
    int rc = EVP_KDF_derive(kctx, out, outl, params);
    EVP_KDF_CTX_free(kctx);
    EVP_KDF_free(kdf);
    return rc;
}

static void run_cabi_boundary_controls(const char *dir) {
    (void)dir;
    int pass = 0, fail = 0;
    OSSL_LIB_CTX *lctx = OSSL_LIB_CTX_new();
    if (!lctx) die_msg("OSSL_LIB_CTX_new failed");

    /* AES-256-GCM exact IV boundaries: 512 ok, 513 rejected, 0 rejected */
    unsigned char key32[32], iv512[512], pt[16], ct[16], dec[16], tag[16];
    memset(key32, 0x42, sizeof(key32));
    for (size_t i = 0; i < sizeof(iv512); i++) iv512[i] = (unsigned char)(i & 0xFF);
    memset(pt, 0x5A, sizeof(pt));
    int b_es = 0, b_ds = 0;
    if (aead_encrypt_once(lctx, "AES-256-GCM", key32, 32, iv512, 512, NULL, 0, pt, 16, ct, tag, 16, &b_es) == 1 &&
        aead_decrypt_once(lctx, "AES-256-GCM", key32, 32, iv512, 512, NULL, 0, ct, 16, tag, 16, dec, &b_ds) == 1 &&
        memcmp(pt, dec, 16) == 0) pass++;
    else { fprintf(stderr, "FAIL boundary AES-256-GCM iv=512\n"); fail++; }

    EVP_CIPHER *agcm = EVP_CIPHER_fetch(lctx, "AES-256-GCM", NULL);
    EVP_CIPHER_CTX *cctx = EVP_CIPHER_CTX_new();
    if (agcm && cctx && EVP_EncryptInit_ex2(cctx, agcm, NULL, NULL, NULL) == 1) {
        ERR_clear_error();
        int r513 = EVP_CIPHER_CTX_ctrl(cctx, EVP_CTRL_AEAD_SET_IVLEN, 513, NULL);
        unsigned long e513 = ERR_get_error();
        if (r513 == 0 && ERR_GET_REASON(e513) == ERR_R_PASSED_INVALID_ARGUMENT) pass++;
        else { fprintf(stderr, "FAIL boundary SET_IVLEN=513 rc=%d reason=%d\n", r513, ERR_GET_REASON(e513)); fail++; }

        ERR_clear_error();
        int r0 = EVP_CIPHER_CTX_ctrl(cctx, EVP_CTRL_AEAD_SET_IVLEN, 0, NULL);
        unsigned long e0 = ERR_get_error();
        if (r0 == 0 && ERR_GET_REASON(e0) == ERR_R_PASSED_INVALID_ARGUMENT) pass++;
        else { fprintf(stderr, "FAIL boundary SET_IVLEN=0 rc=%d reason=%d\n", r0, ERR_GET_REASON(e0)); fail++; }
    } else {
        fprintf(stderr, "FAIL boundary AES-256-GCM setup\n"); fail += 2;
    }
    if (cctx) EVP_CIPHER_CTX_free(cctx);
    if (agcm) EVP_CIPHER_free(agcm);

    /* ChaCha20-Poly1305 must reject iv=512 at EVP_EncryptUpdate (stage=5) with ERR_R_PASSED_INVALID_ARGUMENT */
    ERR_clear_error();
    int ch_stage = 0;
    int ch_bad = aead_encrypt_once(lctx, "ChaCha20-Poly1305", key32, 32, iv512, 512, NULL, 0, pt, 16, ct, tag, 16, &ch_stage);
    unsigned long ch_e = ERR_get_error();
    if (ch_bad == 0 && ch_stage == 5 && ERR_GET_REASON(ch_e) == ERR_R_PASSED_INVALID_ARGUMENT) pass++;
    else { fprintf(stderr, "FAIL boundary ChaCha iv=512 rc=%d stage=%d reason=%d\n", ch_bad, ch_stage, ERR_GET_REASON(ch_e)); fail++; }

    /* HKDF RFC 5869 exact boundaries for SHA-256 (8160/8161), SHA-384 (12240/12241), SHA-512 (16320/16321) */
    unsigned char salt[16], info[4] = { 'b', 'n', 'd', 'y' };
    memset(salt, 0x11, sizeof(salt));
    const EVP_MD *mds[3] = { EVP_sha256(), EVP_sha384(), EVP_sha512() };
    const char *dnames[3] = { "SHA256", "SHA384", "SHA512" };
    const size_t maxs[3] = { 8160, 12240, 16320 };
    const int over_reasons[3] = { ERR_R_OPERATION_FAIL, ERR_R_OPERATION_FAIL, ERR_R_PASSED_INVALID_ARGUMENT };
    for (int i = 0; i < 3; i++) {
        size_t sz = maxs[i];
        unsigned char *o1 = (unsigned char *)calloc(sz + 1, 1);
        unsigned char *o2 = (unsigned char *)calloc(sz + 1, 1);
        if (!o1 || !o2) die_msg("oom");
        ERR_clear_error();
        int ok1 = SAFRSSL_KDF_hkdf(mds[i], salt, 16, key32, 32, info, 4, o1, sz);
        int ok2 = run_evp_kdf_named("HKDF", dnames[i], salt, 16, key32, 32, info, 4, o2, sz);
        if (ok1 == 1 && ok2 == 1 && memcmp(o1, o2, sz) == 0) pass++;
        else { fprintf(stderr, "FAIL boundary HKDF-%s len=%zu ok1=%d ok2=%d\n", dnames[i], sz, ok1, ok2); fail++; }

        ERR_clear_error();
        int bad1 = SAFRSSL_KDF_hkdf(mds[i], salt, 16, key32, 32, info, 4, o1, sz + 1);
        unsigned long eb1 = ERR_get_error();
        ERR_clear_error();
        int bad2 = run_evp_kdf_named("HKDF", dnames[i], salt, 16, key32, 32, info, 4, o2, sz + 1);
        unsigned long eb2 = ERR_get_error();
        if (bad1 == 0 && ERR_GET_REASON(eb1) == over_reasons[i] &&
            bad2 == 0 && ERR_GET_REASON(eb2) == over_reasons[i]) pass++;
        else {
            fprintf(stderr, "FAIL boundary HKDF-%s len=%zu bad1=%d(r=%d) bad2=%d(r=%d) want=%d\n",
                    dnames[i], sz + 1, bad1, ERR_GET_REASON(eb1), bad2, ERR_GET_REASON(eb2), over_reasons[i]);
            fail++;
        }
        free(o1); free(o2);
    }

    /* Unchanged non-HKDF 4096-byte bounds (BLAKE3, PBKDF2, EVP_KDF BLAKE3-KDF) */
    unsigned char *kbuf = (unsigned char *)calloc(4097, 1);
    if (!kbuf) die_msg("oom");
    if (SAFRSSL_KDF_blake3("ctx", 3, key32, 32, kbuf, 4096) == 1) pass++;
    else { fprintf(stderr, "FAIL boundary BLAKE3-KDF 4096\n"); fail++; }
    ERR_clear_error();
    int b3_over = SAFRSSL_KDF_blake3("ctx", 3, key32, 32, kbuf, 4097);
    unsigned long b3_e = ERR_get_error();
    if (b3_over == 0 && ERR_GET_REASON(b3_e) == ERR_R_PASSED_INVALID_ARGUMENT) pass++;
    else { fprintf(stderr, "FAIL boundary BLAKE3-KDF 4097 rc=%d r=%d\n", b3_over, ERR_GET_REASON(b3_e)); fail++; }

    if (run_evp_kdf_named("BLAKE3-KDF", NULL, NULL, 0, key32, 32, info, 4, kbuf, 4096) == 1) pass++;
    else { fprintf(stderr, "FAIL boundary EVP_KDF BLAKE3 4096\n"); fail++; }
    ERR_clear_error();
    int eb3_over = run_evp_kdf_named("BLAKE3-KDF", NULL, NULL, 0, key32, 32, info, 4, kbuf, 4097);
    unsigned long eb3_e = ERR_get_error();
    if (eb3_over == 0 && ERR_GET_REASON(eb3_e) == ERR_R_PASSED_INVALID_ARGUMENT) pass++;
    else { fprintf(stderr, "FAIL boundary EVP_KDF BLAKE3 4097 rc=%d r=%d\n", eb3_over, ERR_GET_REASON(eb3_e)); fail++; }

    if (PKCS5_PBKDF2_HMAC("pw", 2, salt, 16, 1000, EVP_sha256(), 4096, kbuf) == 1) pass++;
    else { fprintf(stderr, "FAIL boundary PBKDF2 4096\n"); fail++; }
    ERR_clear_error();
    int pb_over = PKCS5_PBKDF2_HMAC("pw", 2, salt, 16, 1000, EVP_sha256(), 4097, kbuf);
    unsigned long pb_e = ERR_get_error();
    if (pb_over == 0 && ERR_GET_REASON(pb_e) == ERR_R_PASSED_INVALID_ARGUMENT) pass++;
    else { fprintf(stderr, "FAIL boundary PBKDF2 4097 rc=%d r=%d\n", pb_over, ERR_GET_REASON(pb_e)); fail++; }

    /* SafrSSL#78 M1: explicit 4096/4097 EVP_KDF_derive controls for PBKDF2, SCRYPT, ARGON2ID */
    {
        char pw2[3] = "pw";
        char dsha256[7] = "SHA256";
        unsigned char s16[16];
        memcpy(s16, salt, 16);
        uint32_t pb_iter = 1000;
        OSSL_PARAM pb_params[5] = {
            OSSL_PARAM_utf8_string("digest", dsha256, 6),
            OSSL_PARAM_octet_string("pass", pw2, 2),
            OSSL_PARAM_octet_string("salt", s16, 16),
            OSSL_PARAM_uint32("iter", &pb_iter),
            OSSL_PARAM_END
        };
        uint32_t sc_n = 32768, sc_r = 1, sc_p = 1;
        OSSL_PARAM sc_params[6] = {
            OSSL_PARAM_octet_string("pass", pw2, 2),
            OSSL_PARAM_octet_string("salt", s16, 16),
            OSSL_PARAM_uint32("n", &sc_n),
            OSSL_PARAM_uint32("r", &sc_r),
            OSSL_PARAM_uint32("p", &sc_p),
            OSSL_PARAM_END
        };
        uint32_t ar_iter = 2, ar_mem = 64, ar_lanes = 1, ar_threads = 1;
        OSSL_PARAM ar_params[7] = {
            OSSL_PARAM_octet_string("pass", pw2, 2),
            OSSL_PARAM_octet_string("salt", s16, 16),
            OSSL_PARAM_uint32("iter", &ar_iter),
            OSSL_PARAM_uint32("memcost", &ar_mem),
            OSSL_PARAM_uint32("lanes", &ar_lanes),
            OSSL_PARAM_uint32("threads", &ar_threads),
            OSSL_PARAM_END
        };
        const char *kdf_names[3] = { "PBKDF2", "SCRYPT", "ARGON2ID" };
        OSSL_PARAM *kdf_params[3] = { pb_params, sc_params, ar_params };
        for (int ki = 0; ki < 3; ki++) {
            EVP_KDF *kf = EVP_KDF_fetch(lctx, kdf_names[ki], NULL);
            EVP_KDF_CTX *kc = kf ? EVP_KDF_CTX_new(kf) : NULL;
            if (!kf || !kc) {
                fprintf(stderr, "FAIL boundary EVP_KDF %s setup\n", kdf_names[ki]);
                fail += 2;
            } else {
                ERR_clear_error();
                int ok_rc = EVP_KDF_derive(kc, kbuf, 4096, kdf_params[ki]);
                if (ok_rc == 1) pass++;
                else { fprintf(stderr, "FAIL boundary EVP_KDF %s 4096 rc=%d r=%d\n", kdf_names[ki], ok_rc, ERR_GET_REASON(ERR_get_error())); fail++; }
                ERR_clear_error();
                int over_rc = EVP_KDF_derive(kc, kbuf, 4097, kdf_params[ki]);
                unsigned long over_e = ERR_get_error();
                if (over_rc == 0 && ERR_GET_REASON(over_e) == ERR_R_PASSED_INVALID_ARGUMENT) pass++;
                else { fprintf(stderr, "FAIL boundary EVP_KDF %s 4097 rc=%d r=%d\n", kdf_names[ki], over_rc, ERR_GET_REASON(over_e)); fail++; }
            }
            if (kc) EVP_KDF_CTX_free(kc);
            if (kf) EVP_KDF_free(kf);
        }
    }
    free(kbuf);

    /* M2: Raw-key caller-buffer snapshot isolation + repeated rejection leak check */
    EVP_PKEY_CTX *kctx = EVP_PKEY_CTX_new_from_name(lctx, "ML-KEM-768", NULL);
    EVP_PKEY *kp = NULL;
    if (!kctx || EVP_PKEY_keygen_init(kctx) != 1 || EVP_PKEY_keygen(kctx, &kp) != 1) die_msg("boundary keygen failed");
    EVP_PKEY_CTX_free(kctx);
    unsigned char raw_pk[1184], raw_pk_orig[1184], raw_sk[2400], got_pk[1184];
    size_t pkl = sizeof(raw_pk), skl = sizeof(raw_sk), gpkl = sizeof(got_pk);
    if (EVP_PKEY_get_raw_public_key(kp, raw_pk, &pkl) != 1 ||
        EVP_PKEY_get_raw_private_key(kp, raw_sk, &skl) != 1) die_msg("boundary raw extract failed");
    memcpy(raw_pk_orig, raw_pk, sizeof(raw_pk));
    EVP_PKEY_free(kp);

    EVP_PKEY *pub = EVP_PKEY_new_raw_public_key_ex(lctx, "ML-KEM-768", NULL, raw_pk, sizeof(raw_pk));
    EVP_PKEY *priv = EVP_PKEY_new_raw_private_key_ex(lctx, "ML-KEM-768", NULL, raw_sk, sizeof(raw_sk));
    /* Immediately clobber caller buffers to prove snapshot isolation */
    memset(raw_pk, 0xFF, sizeof(raw_pk));
    memset(raw_sk, 0xFF, sizeof(raw_sk));
    if (pub && priv && EVP_PKEY_get_raw_public_key(pub, got_pk, &gpkl) == 1 &&
        gpkl == sizeof(raw_pk_orig) && memcmp(got_pk, raw_pk_orig, sizeof(raw_pk_orig)) == 0) {
        unsigned char ct_k[1088], ss1[32], ss2[32];
        size_t ctl = sizeof(ct_k), ss1l = sizeof(ss1), ss2l = sizeof(ss2);
        EVP_PKEY_CTX *ec = EVP_PKEY_CTX_new_from_pkey(lctx, pub, NULL);
        EVP_PKEY_CTX *dc = EVP_PKEY_CTX_new_from_pkey(lctx, priv, NULL);
        if (ec && dc &&
            EVP_PKEY_encapsulate_init(ec, NULL) == 1 &&
            EVP_PKEY_encapsulate(ec, ct_k, &ctl, ss1, &ss1l) == 1 &&
            EVP_PKEY_decapsulate_init(dc, NULL) == 1 &&
            EVP_PKEY_decapsulate(dc, ss2, &ss2l, ct_k, ctl) == 1 &&
            ss1l == 32 && ss2l == 32 && memcmp(ss1, ss2, 32) == 0) pass++;
        else { fprintf(stderr, "FAIL boundary raw-key snapshot isolation kem\n"); fail++; }
        if (ec) EVP_PKEY_CTX_free(ec);
        if (dc) EVP_PKEY_CTX_free(dc);
    } else {
        fprintf(stderr, "FAIL boundary raw-key snapshot isolation import\n"); fail++;
    }
    if (pub) EVP_PKEY_free(pub);
    if (priv) EVP_PKEY_free(priv);

    /* Repeated invalid raw-key rejections (0xFF coefficients fail FIPS 203 mod q check) */
    int rej_ok = 1;
    for (int i = 0; i < 10; i++) {
        ERR_clear_error();
        if (EVP_PKEY_new_raw_public_key_ex(lctx, "ML-KEM-768", NULL, raw_pk, sizeof(raw_pk)) != NULL ||
            ERR_GET_REASON(ERR_get_error()) != ERR_R_PASSED_INVALID_ARGUMENT) rej_ok = 0;
        ERR_clear_error();
        if (EVP_PKEY_new_raw_private_key_ex(lctx, "ML-KEM-768", NULL, raw_sk, sizeof(raw_sk)) != NULL ||
            ERR_GET_REASON(ERR_get_error()) != ERR_R_PASSED_INVALID_ARGUMENT) rej_ok = 0;
    }
    if (rej_ok) pass++;
    else { fprintf(stderr, "FAIL boundary repeated raw-key rejections\n"); fail++; }

    OSSL_LIB_CTX_free(lctx);
    print_suite("cabi_boundary_controls", pass, fail, 0);
}

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "usage: %s <vectors_dir> [suite_filter]\n", argv[0]);
        return 2;
    }
    const char *dir = argv[1];
    const char *flt = (argc >= 3) ? argv[2] : "all";
    int all = (strcmp(flt, "all") == 0);
    int matched = 0;

    if (all || strcmp(flt, "aesgcm") == 0) { matched++; run_wycheproof_aesgcm(dir); }
    if (all || strcmp(flt, "chacha") == 0) { matched++; run_wycheproof_chacha(dir); }
    if (all || strcmp(flt, "hmac") == 0) { matched++; run_wycheproof_hmac(dir); }
    if (all || strcmp(flt, "hkdf") == 0) { matched++; run_wycheproof_hkdf(dir); }
    if (all || strcmp(flt, "x25519_hybrid") == 0) { matched++; run_wycheproof_x25519_hybrid(dir); }
    if (all || strcmp(flt, "tier_red") == 0) { matched++; run_wycheproof_tier_red(dir); }
    if (all || strcmp(flt, "mldsa_wycheproof") == 0) { matched++; run_wycheproof_mldsa(dir); }
    if (all || strcmp(flt, "acvp_hash") == 0) { matched++; run_acvp_hash(dir); }
    if (all || strcmp(flt, "acvp_mct") == 0) { matched++; run_acvp_mct(dir); }
    if (all || strcmp(flt, "acvp_mlkem_val") == 0) { matched++; run_acvp_mlkem_val(dir); }
    if (all || strcmp(flt, "acvp_pq_sigver") == 0) { matched++; run_acvp_pq_sigver(dir); }
    if (all || strcmp(flt, "asn1_x509") == 0) { matched++; run_asn1_x509_controls(dir); }
    if (all || strcmp(flt, "boundary") == 0) { matched++; run_cabi_boundary_controls(dir); }

    if (matched == 0) {
        fprintf(stderr, "FATAL: unknown suite filter: %s\n", flt);
        return 2;
    }
    printf("TOTAL_FAIL %d\n", g_total_fail);
    return g_total_fail == 0 ? 0 : 1;
}
