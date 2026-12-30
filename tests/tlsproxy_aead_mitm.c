/*
 * SafrSSL#38 / SafrSSL#60: Live Localhost TCP TLS 1.3 AEAD Conformance Proxy
 *
 * Implements the TLS 1.3 record-layer and extension/PSK wire-mutation tests
 * of OpenSSL's upstream test/recipes/70-test_sslrecords.t (Tests 8 to 16),
 * 70-test_tls13kexmodes.t, 70-test_tls13psk.t, 70-test_tls13alerts.t,
 * 70-test_tlspskext.t, and 70-test_sslextension.t over live localhost TCP
 * between `safrssl` / `openssl` endpoints, using real OpenSSL 4.1.1
 * `EVP_aes_256_gcm()` AEAD and RFC 8446 HKDF-Expand-Label (SHA-384) via
 * standard `-keylogfile` (zero null-cipher downgrade, real PQ groups).
 */

#define _POSIX_C_SOURCE 200809L

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/params.h>

#define MAX_REC_BODY 16645
#define MAX_REC_WIRE (5 + MAX_REC_BODY)
#define MAX_FLIGHT_RECS 64
#define SECRET_LEN_SHA384 48
#define AES256_KEY_LEN 32
#define TLS13_IV_LEN 12
#define GCM_TAG_LEN 16

static const uint8_t HRR_MAGIC_RANDOM[32] = {
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11,
    0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
    0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E,
    0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C
};

typedef struct {
    uint8_t type;
    uint8_t ver_hi;
    uint8_t ver_lo;
    size_t len;
    uint8_t body[MAX_REC_BODY];
} TlsRecord;

typedef struct {
    int ready;
    uint8_t secret[SECRET_LEN_SHA384];
    uint8_t key[AES256_KEY_LEN];
    uint8_t iv[TLS13_IV_LEN];
    uint64_t seq;
} TrafficKeyState;

typedef struct {
    int has_client_hs;
    int has_server_hs;
    int has_client_app;
    int has_server_app;
    uint8_t client_hs[SECRET_LEN_SHA384];
    uint8_t server_hs[SECRET_LEN_SHA384];
    uint8_t client_app[SECRET_LEN_SHA384];
    uint8_t server_app[SECRET_LEN_SHA384];
} KeyLogSecrets;

static void sleep_ms(int ms) {
    struct timespec ts;
    ts.tv_sec = ms / 1000;
    ts.tv_nsec = (long)(ms % 1000) * 1000000L;
    nanosleep(&ts, NULL);
}

static int hex_val(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int decode_hex(const char *hex, uint8_t *out, size_t expected_len) {
    size_t n = strlen(hex);
    if (n != expected_len * 2) return 0;
    for (size_t i = 0; i < expected_len; i++) {
        int hi = hex_val(hex[2 * i]);
        int lo = hex_val(hex[2 * i + 1]);
        if (hi < 0 || lo < 0) return 0;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return 1;
}

static int hkdf_expand_label_sha384(const uint8_t *secret, size_t secret_len,
                                    const char *label, uint8_t *out, size_t out_len) {
    uint8_t info[128];
    size_t lbl_len = strlen(label);
    size_t full_lbl = 6 + lbl_len; /* "tls13 " + label */
    if (full_lbl > 64 || out_len > 64) return 0;

    size_t pos = 0;
    info[pos++] = (uint8_t)((out_len >> 8) & 0xff);
    info[pos++] = (uint8_t)(out_len & 0xff);
    info[pos++] = (uint8_t)full_lbl;
    memcpy(info + pos, "tls13 ", 6);
    pos += 6;
    memcpy(info + pos, label, lbl_len);
    pos += lbl_len;
    info[pos++] = 0; /* empty context */

    EVP_KDF *kdf = EVP_KDF_fetch(NULL, "HKDF", NULL);
    if (!kdf) return 0;
    EVP_KDF_CTX *kctx = EVP_KDF_CTX_new(kdf);
    EVP_KDF_free(kdf);
    if (!kctx) return 0;

    int mode = EVP_KDF_HKDF_MODE_EXPAND_ONLY;
    OSSL_PARAM params[5];
    params[0] = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, (char *)"SHA384", 0);
    params[1] = OSSL_PARAM_construct_int(OSSL_KDF_PARAM_MODE, &mode);
    params[2] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY, (void *)secret, secret_len);
    params[3] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO, info, pos);
    params[4] = OSSL_PARAM_construct_end();

    int ok = (EVP_KDF_derive(kctx, out, out_len, params) == 1);
    EVP_KDF_CTX_free(kctx);
    return ok;
}

static int init_traffic_key(TrafficKeyState *ks, const uint8_t *secret) {
    memcpy(ks->secret, secret, SECRET_LEN_SHA384);
    if (!hkdf_expand_label_sha384(secret, SECRET_LEN_SHA384, "key", ks->key, AES256_KEY_LEN)) return 0;
    if (!hkdf_expand_label_sha384(secret, SECRET_LEN_SHA384, "iv", ks->iv, TLS13_IV_LEN)) return 0;
    ks->seq = 0;
    ks->ready = 1;
    return 1;
}

static int ratchet_traffic_key(TrafficKeyState *ks) {
    uint8_t next_secret[SECRET_LEN_SHA384];
    if (!ks->ready) return 0;
    if (!hkdf_expand_label_sha384(ks->secret, SECRET_LEN_SHA384, "traffic upd",
                                  next_secret, SECRET_LEN_SHA384)) {
        OPENSSL_cleanse(next_secret, sizeof(next_secret));
        return 0;
    }
    int ok = init_traffic_key(ks, next_secret);
    OPENSSL_cleanse(next_secret, sizeof(next_secret));
    return ok;
}

static void build_nonce(const uint8_t iv[TLS13_IV_LEN], uint64_t seq, uint8_t nonce[TLS13_IV_LEN]) {
    memcpy(nonce, iv, TLS13_IV_LEN);
    for (int i = 0; i < 8; i++) {
        nonce[TLS13_IV_LEN - 1 - i] ^= (uint8_t)((seq >> (i * 8)) & 0xff);
    }
}

static int decrypt_tls13_record(const TrafficKeyState *ks, uint64_t seq,
                                const TlsRecord *rec,
                                uint8_t *plain_out, size_t *plain_len_out, uint8_t *inner_type_out) {
    if (!ks->ready || rec->type != 23 || rec->len < (size_t)(1 + GCM_TAG_LEN)) return 0;
    size_t ct_len = rec->len - GCM_TAG_LEN;
    uint8_t aad[5] = {
        rec->type, rec->ver_hi, rec->ver_lo,
        (uint8_t)((rec->len >> 8) & 0xff), (uint8_t)(rec->len & 0xff)
    };
    uint8_t nonce[TLS13_IV_LEN];
    build_nonce(ks->iv, seq, nonce);

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return 0;
    int ok = 0, outl = 0, finl = 0;
    if (EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) == 1 &&
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, TLS13_IV_LEN, NULL) == 1 &&
        EVP_DecryptInit_ex(ctx, NULL, NULL, ks->key, nonce) == 1 &&
        EVP_DecryptUpdate(ctx, NULL, &outl, aad, 5) == 1 &&
        EVP_DecryptUpdate(ctx, plain_out, &outl, rec->body, (int)ct_len) == 1 &&
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, GCM_TAG_LEN,
                            (void *)(rec->body + ct_len)) == 1 &&
        EVP_DecryptFinal_ex(ctx, plain_out + outl, &finl) == 1) {
        size_t total = (size_t)(outl + finl);
        while (total > 0 && plain_out[total - 1] == 0) {
            total--;
        }
        if (total >= 1) {
            *inner_type_out = plain_out[total - 1];
            *plain_len_out = total - 1;
            ok = 1;
        }
    }
    EVP_CIPHER_CTX_free(ctx);
    return ok;
}

static int encrypt_tls13_record(const TrafficKeyState *ks, uint64_t seq,
                                uint8_t inner_type, const uint8_t *plain, size_t plain_len,
                                TlsRecord *rec_out) {
    if (!ks->ready || plain_len + 1 + GCM_TAG_LEN > MAX_REC_BODY) return 0;
    uint8_t inner[MAX_REC_BODY];
    if (plain_len > 0) memcpy(inner, plain, plain_len);
    inner[plain_len] = inner_type;
    size_t inner_len = plain_len + 1;
    size_t rec_len = inner_len + GCM_TAG_LEN;

    rec_out->type = 23;
    rec_out->ver_hi = 0x03;
    rec_out->ver_lo = 0x03;
    rec_out->len = rec_len;

    uint8_t aad[5] = {
        23, 0x03, 0x03,
        (uint8_t)((rec_len >> 8) & 0xff), (uint8_t)(rec_len & 0xff)
    };
    uint8_t nonce[TLS13_IV_LEN];
    build_nonce(ks->iv, seq, nonce);

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return 0;
    int ok = 0, outl = 0, finl = 0;
    if (EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) == 1 &&
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, TLS13_IV_LEN, NULL) == 1 &&
        EVP_EncryptInit_ex(ctx, NULL, NULL, ks->key, nonce) == 1 &&
        EVP_EncryptUpdate(ctx, NULL, &outl, aad, 5) == 1 &&
        EVP_EncryptUpdate(ctx, rec_out->body, &outl, inner, (int)inner_len) == 1 &&
        EVP_EncryptFinal_ex(ctx, rec_out->body + outl, &finl) == 1 &&
        (size_t)(outl + finl) == inner_len &&
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, GCM_TAG_LEN,
                            rec_out->body + inner_len) == 1) {
        ok = 1;
    }
    EVP_CIPHER_CTX_free(ctx);
    OPENSSL_cleanse(inner, inner_len);
    return ok;
}

static int parse_keylogfile(const char *path, KeyLogSecrets *out) {
    FILE *fp = fopen(path, "rb");
    if (!fp) return 0;
    char line[512];
    while (fgets(line, sizeof(line), fp) != NULL) {
        char label[64], crand[128], secret_hex[256];
        if (sscanf(line, "%63s %127s %255s", label, crand, secret_hex) == 3) {
            if (strcmp(label, "CLIENT_HANDSHAKE_TRAFFIC_SECRET") == 0) {
                if (decode_hex(secret_hex, out->client_hs, SECRET_LEN_SHA384)) out->has_client_hs = 1;
            } else if (strcmp(label, "SERVER_HANDSHAKE_TRAFFIC_SECRET") == 0) {
                if (decode_hex(secret_hex, out->server_hs, SECRET_LEN_SHA384)) out->has_server_hs = 1;
            } else if (strcmp(label, "CLIENT_TRAFFIC_SECRET_0") == 0) {
                if (decode_hex(secret_hex, out->client_app, SECRET_LEN_SHA384)) out->has_client_app = 1;
            } else if (strcmp(label, "SERVER_TRAFFIC_SECRET_0") == 0) {
                if (decode_hex(secret_hex, out->server_app, SECRET_LEN_SHA384)) out->has_server_app = 1;
            }
        }
        OPENSSL_cleanse(crand, sizeof(crand));
        OPENSSL_cleanse(secret_hex, sizeof(secret_hex));
    }
    OPENSSL_cleanse(line, sizeof(line));
    fclose(fp);
    return 1;
}

static int wait_for_keylog(const char *path, KeyLogSecrets *out, int need_app, int timeout_ms) {
    int elapsed = 0;
    while (elapsed <= timeout_ms) {
        parse_keylogfile(path, out);
        if (!need_app && out->has_client_hs && out->has_server_hs) return 1;
        if (need_app == 1 && out->has_client_app && out->has_server_app) return 1;
        if (need_app == 2 && out->has_server_app) return 1;
        sleep_ms(5);
        elapsed += 5;
    }
    return 0;
}

static int recv_exact_timeout(int fd, uint8_t *buf, size_t n, int timeout_ms) {
    size_t got = 0;
    while (got < n) {
        struct pollfd pfd;
        pfd.fd = fd;
        pfd.events = POLLIN;
        pfd.revents = 0;
        int pr = poll(&pfd, 1, timeout_ms);
        if (pr <= 0) {
            if (pr < 0 && errno == EINTR) continue;
            return (got == 0 && pr == 0) ? 0 : -1;
        }
        ssize_t r = recv(fd, buf + got, n - got, 0);
        if (r == 0) return (got == 0) ? 0 : -1;
        if (r < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        got += (size_t)r;
    }
    return 1;
}

static int recv_record(int fd, TlsRecord *rec, int timeout_ms) {
    uint8_t hdr[5];
    int hr = recv_exact_timeout(fd, hdr, 5, timeout_ms);
    if (hr <= 0) return hr;
    size_t rlen = ((size_t)hdr[3] << 8) | (size_t)hdr[4];
    if (rlen > MAX_REC_BODY) return -1;
    rec->type = hdr[0];
    rec->ver_hi = hdr[1];
    rec->ver_lo = hdr[2];
    rec->len = rlen;
    if (rlen > 0) {
        int br = recv_exact_timeout(fd, rec->body, rlen, timeout_ms);
        if (br <= 0) return -1;
    }
    return 1;
}

static int send_all(int fd, const uint8_t *buf, size_t n) {
    size_t off = 0;
    while (off < n) {
        ssize_t w = send(fd, buf + off, n - off, 0);
        if (w < 0) {
            if (errno == EINTR) continue;
            return 0;
        }
        if (w == 0) return 0;
        off += (size_t)w;
    }
    return 1;
}

static int send_record(int fd, const TlsRecord *rec) {
    uint8_t hdr[5] = {
        rec->type, rec->ver_hi, rec->ver_lo,
        (uint8_t)((rec->len >> 8) & 0xff), (uint8_t)(rec->len & 0xff)
    };
    if (!send_all(fd, hdr, 5)) return 0;
    if (rec->len > 0 && !send_all(fd, rec->body, rec->len)) return 0;
    return 1;
}

static int is_hrr_server_hello(const TlsRecord *rec) {
    if (rec->type != 22 || rec->len < 38) return 0;
    if (rec->body[0] != 0x02) return 0; /* HandshakeType server_hello */
    return memcmp(rec->body + 6, HRR_MAGIC_RANDOM, 32) == 0;
}

static uint16_t read_u16_be(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

static void write_u16_be(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)((v >> 8) & 0xff);
    p[1] = (uint8_t)(v & 0xff);
}

static void write_u24_be(uint8_t *p, size_t v) {
    p[0] = (uint8_t)((v >> 16) & 0xff);
    p[1] = (uint8_t)((v >> 8) & 0xff);
    p[2] = (uint8_t)(v & 0xff);
}

static int find_ch_ext_off(const uint8_t *msg, size_t len, size_t *ext_len_off_out) {
    if (len < 42 || msg[0] != 0x01) return 0;
    size_t body_len = ((size_t)msg[1] << 16) | ((size_t)msg[2] << 8) | (size_t)msg[3];
    if (4 + body_len != len) return 0;
    size_t sid_len = msg[38];
    size_t off = 39 + sid_len;
    if (off + 2 > len) return 0;
    size_t cs_len = read_u16_be(msg + off);
    off += 2 + cs_len;
    if (off + 1 > len) return 0;
    size_t comp_len = msg[off];
    off += 1 + comp_len;
    if (off + 2 > len) return 0;
    size_t ext_total = read_u16_be(msg + off);
    if (off + 2 + ext_total != len) return 0;
    *ext_len_off_out = off;
    return 1;
}

static int find_sh_ext_off(const uint8_t *msg, size_t len, size_t *ext_len_off_out) {
    if (len < 44 || msg[0] != 0x02) return 0;
    size_t body_len = ((size_t)msg[1] << 16) | ((size_t)msg[2] << 8) | (size_t)msg[3];
    if (4 + body_len != len) return 0;
    size_t sid_len = msg[38];
    size_t off = 39 + sid_len + 3; /* cipher_suite(2) + compression_method(1) */
    if (off + 2 > len) return 0;
    size_t ext_total = read_u16_be(msg + off);
    if (off + 2 + ext_total != len) return 0;
    *ext_len_off_out = off;
    return 1;
}

static int msg_find_ext(const uint8_t *msg, size_t len, size_t ext_len_off,
                        uint16_t ext_type, size_t *ext_hdr_off_out, size_t *ext_data_len_out) {
    if (ext_len_off + 2 > len) return 0;
    size_t ext_total = read_u16_be(msg + ext_len_off);
    size_t ext_end = ext_len_off + 2 + ext_total;
    if (ext_end > len) return 0;
    size_t p = ext_len_off + 2;
    while (p + 4 <= ext_end) {
        uint16_t et = read_u16_be(msg + p);
        size_t el = read_u16_be(msg + p + 2);
        if (p + 4 + el > ext_end) return 0;
        if (et == ext_type) {
            if (ext_hdr_off_out) *ext_hdr_off_out = p;
            if (ext_data_len_out) *ext_data_len_out = el;
            return 1;
        }
        p += 4 + el;
    }
    return 0;
}

static int msg_has_ext(const uint8_t *msg, size_t len, size_t ext_len_off, uint16_t ext_type) {
    return msg_find_ext(msg, len, ext_len_off, ext_type, NULL, NULL);
}

static int msg_has_noncore_ch_ext(const uint8_t *msg, size_t len, size_t ext_len_off) {
    if (ext_len_off + 2 > len) return 0;
    size_t ext_total = read_u16_be(msg + ext_len_off);
    size_t ext_end = ext_len_off + 2 + ext_total;
    if (ext_end > len) return 0;
    size_t p = ext_len_off + 2;
    while (p + 4 <= ext_end) {
        uint16_t et = read_u16_be(msg + p);
        size_t el = read_u16_be(msg + p + 2);
        if (p + 4 + el > ext_end) return 0;
        if (et != 0x0000 && et != 0x000a && et != 0x000d && et != 0x0010 &&
            et != 0x0029 && et != 0x002b && et != 0x002c && et != 0x002d &&
            et != 0x0033 && et != 0x0039) {
            return 1;
        }
        p += 4 + el;
    }
    return 0;
}

static int msg_remove_ext(uint8_t *msg, size_t *len_io, size_t ext_len_off, uint16_t ext_type) {
    size_t hdr_off = 0, data_len = 0;
    if (!msg_find_ext(msg, *len_io, ext_len_off, ext_type, &hdr_off, &data_len)) return 0;
    size_t rem_bytes = 4 + data_len;
    size_t ext_total = read_u16_be(msg + ext_len_off);
    size_t msg_body_len = ((size_t)msg[1] << 16) | ((size_t)msg[2] << 8) | (size_t)msg[3];
    if (rem_bytes > ext_total || rem_bytes > msg_body_len) return 0;
    size_t tail_off = hdr_off + rem_bytes;
    memmove(msg + hdr_off, msg + tail_off, *len_io - tail_off);
    *len_io -= rem_bytes;
    write_u16_be(msg + ext_len_off, (uint16_t)(ext_total - rem_bytes));
    write_u24_be(msg + 1, msg_body_len - rem_bytes);
    return 1;
}

static int msg_replace_ext(uint8_t *msg, size_t *len_io, size_t max_len, size_t ext_len_off,
                           uint16_t ext_type, const uint8_t *new_data, size_t new_data_len) {
    size_t hdr_off = 0, old_data_len = 0;
    if (!msg_find_ext(msg, *len_io, ext_len_off, ext_type, &hdr_off, &old_data_len)) return 0;
    size_t ext_total = read_u16_be(msg + ext_len_off);
    size_t msg_body_len = ((size_t)msg[1] << 16) | ((size_t)msg[2] << 8) | (size_t)msg[3];
    if (new_data_len > old_data_len && *len_io + (new_data_len - old_data_len) > max_len) return 0;
    size_t new_ext_total = ext_total - old_data_len + new_data_len;
    size_t new_body_len = msg_body_len - old_data_len + new_data_len;
    if (new_ext_total > 65535 || new_body_len > 16777215) return 0;
    size_t old_tail = hdr_off + 4 + old_data_len;
    size_t new_tail = hdr_off + 4 + new_data_len;
    memmove(msg + new_tail, msg + old_tail, *len_io - old_tail);
    write_u16_be(msg + hdr_off + 2, (uint16_t)new_data_len);
    if (new_data_len > 0 && new_data) {
        memcpy(msg + hdr_off + 4, new_data, new_data_len);
    }
    *len_io = *len_io - old_data_len + new_data_len;
    write_u16_be(msg + ext_len_off, (uint16_t)new_ext_total);
    write_u24_be(msg + 1, new_body_len);
    return 1;
}

static int msg_append_ext(uint8_t *msg, size_t *len_io, size_t max_len, size_t ext_len_off,
                          uint16_t ext_type, const uint8_t *data, size_t data_len) {
    if (ext_len_off + 2 > *len_io) return 0;
    size_t ext_total = read_u16_be(msg + ext_len_off);
    size_t ext_end = ext_len_off + 2 + ext_total;
    if (ext_end > *len_io) return 0;
    size_t add = 4 + data_len;
    if (*len_io + add > max_len) return 0;
    size_t msg_body_len = ((size_t)msg[1] << 16) | ((size_t)msg[2] << 8) | (size_t)msg[3];
    if (ext_total + add > 65535 || msg_body_len + add > 16777215) return 0;
    if (ext_end < *len_io) {
        memmove(msg + ext_end + add, msg + ext_end, *len_io - ext_end);
    }
    write_u16_be(msg + ext_end, ext_type);
    write_u16_be(msg + ext_end + 2, (uint16_t)data_len);
    if (data_len > 0 && data) {
        memcpy(msg + ext_end + 4, data, data_len);
    }
    *len_io += add;
    write_u16_be(msg + ext_len_off, (uint16_t)(ext_total + add));
    write_u24_be(msg + 1, msg_body_len + add);
    return 1;
}

static void capture_and_forward_server_alert(int srv_fd, int cli_fd) {
    TlsRecord rec;
    for (int tries = 0; tries < 8; tries++) {
        int r = recv_record(srv_fd, &rec, 3000);
        if (r <= 0) break;
        if (rec.type == 20) continue;
        if (rec.type == 21 && rec.len == 2) {
            printf("SERVER_ALERT level=%u desc=%u encrypted=0\n",
                   (unsigned)rec.body[0], (unsigned)rec.body[1]);
            fflush(stdout);
            (void)send_record(cli_fd, &rec);
            return;
        }
    }
    printf("SERVER_ALERT level=0 desc=0 encrypted=0\n");
    fflush(stdout);
}

static void capture_server_app_alert(int srv_fd, TrafficKeyState *srv_app_ks) {
    TlsRecord rec;
    uint8_t pt[MAX_REC_BODY];
    if (!srv_app_ks || !srv_app_ks->ready) {
        printf("SERVER_ALERT level=0 desc=0 encrypted=0\n");
        fflush(stdout);
        return;
    }
    for (int tries = 0; tries < 8; tries++) {
        int r = recv_record(srv_fd, &rec, 3000);
        if (r <= 0) break;
        if (rec.type == 20) continue;
        if (rec.type == 21 && rec.len == 2) {
            printf("SERVER_ALERT level=%u desc=%u encrypted=0\n",
                   (unsigned)rec.body[0], (unsigned)rec.body[1]);
            fflush(stdout);
            return;
        }
        if (rec.type == 23) {
            size_t pt_len = 0;
            uint8_t inner_type = 0;
            if (decrypt_tls13_record(srv_app_ks, srv_app_ks->seq, &rec, pt, &pt_len, &inner_type)) {
                srv_app_ks->seq++;
                if (inner_type == 21 && pt_len == 2) {
                    printf("SERVER_ALERT level=%u desc=%u encrypted=1 epoch=app\n",
                           (unsigned)pt[0], (unsigned)pt[1]);
                    fflush(stdout);
                    return;
                }
            }
        }
    }
    printf("SERVER_ALERT level=0 desc=0 encrypted=0\n");
    fflush(stdout);
}

/* Scan decrypted handshake stream bytes (across records) to detect Finished (0x14). */
typedef struct {
    int in_hdr;
    uint8_t hdr[4];
    size_t hdr_have;
    size_t body_rem;
    uint8_t cur_type;
    int saw_finished;
} HsStreamScanner;

static void hs_scanner_feed(HsStreamScanner *st, const uint8_t *buf, size_t len) {
    size_t i = 0;
    while (i < len) {
        if (st->body_rem > 0) {
            size_t take = len - i;
            if (take > st->body_rem) take = st->body_rem;
            st->body_rem -= take;
            i += take;
            if (st->body_rem == 0 && st->cur_type == 0x14) {
                st->saw_finished = 1;
            }
        } else {
            st->hdr[st->hdr_have++] = buf[i++];
            if (st->hdr_have == 4) {
                st->cur_type = st->hdr[0];
                st->body_rem = ((size_t)st->hdr[1] << 16) |
                               ((size_t)st->hdr[2] << 8) |
                               (size_t)st->hdr[3];
                st->hdr_have = 0;
                if (st->body_rem == 0 && st->cur_type == 0x14) {
                    st->saw_finished = 1;
                }
            }
        }
    }
}

static void capture_client_alert(int cli_fd, TrafficKeyState *cli_hs_ks,
                                 TrafficKeyState *cli_app_ks, int use_app) {
    TlsRecord rec;
    uint8_t pt[MAX_REC_BODY];
    for (int tries = 0; tries < 8; tries++) {
        int r = recv_record(cli_fd, &rec, 3000);
        if (r <= 0) break;
        if (rec.type == 20) {
            /* Middlebox CCS */
            continue;
        }
        if (rec.type == 21 && rec.len == 2) {
            printf("CLIENT_ALERT level=%u desc=%u encrypted=0\n",
                   (unsigned)rec.body[0], (unsigned)rec.body[1]);
            fflush(stdout);
            return;
        }
        if (rec.type == 23) {
            TrafficKeyState *ks = use_app ? cli_app_ks : cli_hs_ks;
            if (ks && ks->ready) {
                size_t pt_len = 0;
                uint8_t inner_type = 0;
                if (decrypt_tls13_record(ks, ks->seq, &rec, pt, &pt_len, &inner_type)) {
                    ks->seq++;
                    if (inner_type == 21 && pt_len == 2) {
                        printf("CLIENT_ALERT level=%u desc=%u encrypted=1\n",
                               (unsigned)pt[0], (unsigned)pt[1]);
                        fflush(stdout);
                        return;
                    }
                    /* Otherwise e.g. client's in-flight app-data "PING\n": continue reading */
                    continue;
                }
            }
        }
    }
    printf("CLIENT_ALERT level=0 desc=0 encrypted=0\n");
    fflush(stdout);
}

static int listen_localhost_ephemeral(uint16_t *port_out) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0 || listen(fd, 4) != 0) {
        close(fd);
        return -1;
    }
    socklen_t alen = sizeof(addr);
    if (getsockname(fd, (struct sockaddr *)&addr, &alen) != 0) {
        close(fd);
        return -1;
    }
    *port_out = ntohs(addr.sin_port);
    return fd;
}

static int connect_localhost(uint16_t port) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons(port);
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

/* Read server flight 1 (ServerHello + optional CCS + encrypted handshake records through Finished). */
static int read_server_flight1(int srv_fd, const char *keylog_path,
                               KeyLogSecrets *secrets,
                               TrafficKeyState *srv_hs_ks,
                               TrafficKeyState *cli_hs_ks,
                               TlsRecord *recs, int *rec_count_out,
                               int *saw_hrr_out) {
    *rec_count_out = 0;
    *saw_hrr_out = 0;
    HsStreamScanner scan;
    memset(&scan, 0, sizeof(scan));
    uint8_t pt[MAX_REC_BODY];

    while (*rec_count_out < MAX_FLIGHT_RECS) {
        TlsRecord *cur = &recs[*rec_count_out];
        int r = recv_record(srv_fd, cur, 5000);
        if (r <= 0) return 0;
        (*rec_count_out)++;

        if (cur->type == 22 && cur->len >= 6 && cur->body[0] == 0x02) {
            if (is_hrr_server_hello(cur)) {
                *saw_hrr_out = 1;
                return 1; /* HRR flight complete */
            }
            /* Real ServerHello: s_server wrote handshake traffic secrets to keylog BEFORE sendAllTcp */
            if (!wait_for_keylog(keylog_path, secrets, 0, 2000)) {
                fprintf(stderr, "proxy: timed out waiting for handshake secrets in %s\n", keylog_path);
                return 0;
            }
            if (!init_traffic_key(srv_hs_ks, secrets->server_hs) ||
                !init_traffic_key(cli_hs_ks, secrets->client_hs)) {
                fprintf(stderr, "proxy: failed to derive handshake keys\n");
                return 0;
            }
        } else if (cur->type == 23) {
            if (!srv_hs_ks->ready) {
                fprintf(stderr, "proxy: saw encrypted flight-1 record before handshake keys\n");
                return 0;
            }
            size_t pt_len = 0;
            uint8_t inner_type = 0;
            if (!decrypt_tls13_record(srv_hs_ks, srv_hs_ks->seq, cur, pt, &pt_len, &inner_type)) {
                fprintf(stderr, "proxy: failed to decrypt server flight-1 record seq=%llu\n",
                        (unsigned long long)srv_hs_ks->seq);
                return 0;
            }
            srv_hs_ks->seq++;
            if (inner_type == 22) {
                hs_scanner_feed(&scan, pt, pt_len);
                if (scan.saw_finished) {
                    return 1;
                }
            }
        }
    }
    return 0;
}

static int forward_client_finished(int cli_fd, int srv_fd, TrafficKeyState *cli_hs_ks) {
    TlsRecord rec;
    uint8_t pt[MAX_REC_BODY];
    HsStreamScanner scan;
    memset(&scan, 0, sizeof(scan));

    for (int i = 0; i < 16; i++) {
        int r = recv_record(cli_fd, &rec, 5000);
        if (r <= 0) return 0;
        if (!send_record(srv_fd, &rec)) return 0;
        if (rec.type == 20) continue;
        if (rec.type == 23) {
            size_t pt_len = 0;
            uint8_t inner_type = 0;
            if (!decrypt_tls13_record(cli_hs_ks, cli_hs_ks->seq, &rec, pt, &pt_len, &inner_type)) {
                fprintf(stderr, "proxy: failed to decrypt client flight-2 record seq=%llu\n",
                        (unsigned long long)cli_hs_ks->seq);
                return 0;
            }
            cli_hs_ks->seq++;
            if (inner_type == 22) {
                hs_scanner_feed(&scan, pt, pt_len);
                if (scan.saw_finished) return 1;
            }
        }
    }
    return 0;
}

static void relay_bidirectional_until_eof(int cli_fd, int srv_fd) {
    struct pollfd pfds[2];
    uint8_t buf[16384];
    int cli_open = 1, srv_open = 1;
    while (cli_open || srv_open) {
        pfds[0].fd = cli_open ? cli_fd : -1;
        pfds[0].events = POLLIN;
        pfds[0].revents = 0;
        pfds[1].fd = srv_open ? srv_fd : -1;
        pfds[1].events = POLLIN;
        pfds[1].revents = 0;
        int pr = poll(pfds, 2, 3000);
        if (pr <= 0) break;
        if (cli_open && (pfds[0].revents & (POLLIN | POLLHUP | POLLERR))) {
            ssize_t r = recv(cli_fd, buf, sizeof(buf), 0);
            if (r <= 0) {
                shutdown(srv_fd, SHUT_WR);
                cli_open = 0;
            } else if (!send_all(srv_fd, buf, (size_t)r)) {
                break;
            }
        }
        if (srv_open && (pfds[1].revents & (POLLIN | POLLHUP | POLLERR))) {
            ssize_t r = recv(srv_fd, buf, sizeof(buf), 0);
            if (r <= 0) {
                shutdown(cli_fd, SHUT_WR);
                srv_open = 0;
            } else if (!send_all(cli_fd, buf, (size_t)r)) {
                break;
            }
        }
    }
}

int main(int argc, char **argv) {
    signal(SIGPIPE, SIG_IGN);
    if (argc != 4 && argc != 6) {
        fprintf(stderr, "Usage: %s <server_port> <keylogfile> <mode> [<lock_keylog> <lock_dir>]\n", argv[0]);
        return 2;
    }
    int srv_port_i = atoi(argv[1]);
    if (srv_port_i <= 0 || srv_port_i > 65535) {
        fprintf(stderr, "Invalid server port: %s\n", argv[1]);
        return 2;
    }
    const char *keylog_path = argv[2];
    const char *mode = argv[3];
    const char *lock_kl = (argc == 6) ? argv[4] : NULL;
    const char *lock_dir = (argc == 6) ? argv[5] : NULL;

    uint16_t listen_port = 0;
    int listen_fd = listen_localhost_ephemeral(&listen_port);
    if (listen_fd < 0) {
        perror("listen_localhost_ephemeral");
        return 1;
    }
    printf("LISTEN_PORT=%u\n", (unsigned)listen_port);
    printf("MODE=%s\n", mode);
    printf("LIBCRYPTO_VERSION=%s\n", OpenSSL_version(OPENSSL_VERSION));
    fflush(stdout);

    struct pollfd apfd;
    apfd.fd = listen_fd;
    apfd.events = POLLIN;
    apfd.revents = 0;
    if (poll(&apfd, 1, 10000) <= 0) {
        fprintf(stderr, "proxy: timed out waiting for client\n");
        close(listen_fd);
        return 1;
    }
    int cli_fd = accept(listen_fd, NULL, NULL);
    close(listen_fd);
    if (cli_fd < 0) {
        perror("accept");
        return 1;
    }

    int srv_fd = connect_localhost((uint16_t)srv_port_i);
    if (srv_fd < 0) {
        perror("connect_localhost");
        close(cli_fd);
        return 1;
    }

    int rc = 1;
    KeyLogSecrets secrets;
    memset(&secrets, 0, sizeof(secrets));
    TrafficKeyState srv_hs_ks, cli_hs_ks, srv_app_ks, cli_app_ks, cli_s2c_app_ks;
    memset(&srv_hs_ks, 0, sizeof(srv_hs_ks));
    memset(&cli_hs_ks, 0, sizeof(cli_hs_ks));
    memset(&srv_app_ks, 0, sizeof(srv_app_ks));
    memset(&cli_app_ks, 0, sizeof(cli_app_ks));
    memset(&cli_s2c_app_ks, 0, sizeof(cli_s2c_app_ks));

    TlsRecord *flight1 = calloc(MAX_FLIGHT_RECS, sizeof(TlsRecord));
    if (!flight1) {
        close(cli_fd);
        close(srv_fd);
        return 1;
    }

    /* Step 1: Receive ClientHello(1) */
    TlsRecord ch1;
    if (recv_record(cli_fd, &ch1, 5000) <= 0) {
        fprintf(stderr, "proxy: failed receiving ClientHello(1)\n");
        goto cleanup;
    }

    /* SafrSSL#60 ClientHello inspection & extension/PSK conformance modes */
    if (strcmp(mode, "psk_inspect") == 0) {
        size_t ch_ext_off = 0;
        if (!find_ch_ext_off(ch1.body, ch1.len, &ch_ext_off)) {
            fprintf(stderr, "proxy: psk_inspect invalid ClientHello\n");
            goto cleanup;
        }
        printf("CH_HAS_SNI=%d\n", msg_has_ext(ch1.body, ch1.len, ch_ext_off, 0x0000));
        printf("CH_HAS_PSK=%d\n", msg_has_ext(ch1.body, ch1.len, ch_ext_off, 0x0029));
        printf("CH_HAS_PSK_KEX_MODES=%d\n", msg_has_ext(ch1.body, ch1.len, ch_ext_off, 0x002d));
        printf("CH_HAS_NONCORE_EXT=%d\n", msg_has_noncore_ch_ext(ch1.body, ch1.len, ch_ext_off));
        fflush(stdout);
        if (!send_record(srv_fd, &ch1)) goto cleanup;
        TlsRecord first_srv;
        if (recv_record(srv_fd, &first_srv, 5000) <= 0) {
            fprintf(stderr, "proxy: psk_inspect failed reading server response\n");
            goto cleanup;
        }
        if (first_srv.type == 21 && first_srv.len == 2) {
            printf("SERVER_ALERT level=%u desc=%u encrypted=0\n",
                   (unsigned)first_srv.body[0], (unsigned)first_srv.body[1]);
            fflush(stdout);
            (void)send_record(cli_fd, &first_srv);
            printf("PROXY_OK=1\n");
            fflush(stdout);
            rc = 0;
            goto cleanup;
        }
        size_t sh_ext_off = 0;
        if (first_srv.type == 22 && find_sh_ext_off(first_srv.body, first_srv.len, &sh_ext_off)) {
            printf("SH_HAS_PSK=%d\n", msg_has_ext(first_srv.body, first_srv.len, sh_ext_off, 0x0029));
            fflush(stdout);
        }
        if (!send_record(cli_fd, &first_srv)) goto cleanup;
        relay_bidirectional_until_eof(cli_fd, srv_fd);
        printf("PROXY_OK=1\n");
        fflush(stdout);
        rc = 0;
        goto cleanup;
    }

    if (strcmp(mode, "pskext_bad_sh_len") == 0) {
        /* SafrSSL#60 A5 (RFC 8446 §4.2.11 / §6.2): on a real PSK-offering handshake, replace ServerHello 0x0029 with 4 bytes -> client decode_error (alert 50) */
        size_t ch_ext_off = 0;
        if (!find_ch_ext_off(ch1.body, ch1.len, &ch_ext_off)) goto cleanup;
        int ch_psk = msg_has_ext(ch1.body, ch1.len, ch_ext_off, 0x0029);
        printf("CH_HAS_PSK=%d\n", ch_psk);
        fflush(stdout);
        if (!ch_psk || !send_record(srv_fd, &ch1)) goto cleanup;
        TlsRecord sh;
        if (recv_record(srv_fd, &sh, 5000) <= 0) goto cleanup;
        size_t sh_ext_off = 0;
        if (sh.type != 22 || !find_sh_ext_off(sh.body, sh.len, &sh_ext_off)) goto cleanup;
        int sh_psk = msg_has_ext(sh.body, sh.len, sh_ext_off, 0x0029);
        printf("SH_HAS_PSK=%d\n", sh_psk);
        fflush(stdout);
        const uint8_t psk4[4] = { 0x00, 0x00, 0x00, 0x00 };
        if (!sh_psk || !msg_replace_ext(sh.body, &sh.len, 16384, sh_ext_off, 0x0029, psk4, 4)) goto cleanup;
        if (!send_record(cli_fd, &sh)) goto cleanup;
        capture_client_alert(cli_fd, NULL, NULL, 0);
        printf("PROXY_OK=1\n");
        fflush(stdout);
        rc = 0;
        goto cleanup;
    }

    if (strcmp(mode, "ext_unknown_ch_srv") == 0) {
        size_t ch_ext_off = 0;
        const uint8_t unk2[2] = { 0xab, 0xcd };
        if (!find_ch_ext_off(ch1.body, ch1.len, &ch_ext_off) ||
            !msg_append_ext(ch1.body, &ch1.len, 16384, ch_ext_off, 0xfefe, unk2, 2)) {
            fprintf(stderr, "proxy: ext_unknown_ch_srv failed appending 0xFEFE\n");
            goto cleanup;
        }
        if (!send_record(srv_fd, &ch1)) goto cleanup;
        TlsRecord first_srv;
        if (recv_record(srv_fd, &first_srv, 5000) <= 0) goto cleanup;
        int accepted = (first_srv.type == 22 && first_srv.len >= 6 && first_srv.body[0] == 0x02) ? 1 : 0;
        printf("SRV_ACCEPTED_UNKNOWN_CH_EXT=%d\n", accepted);
        fflush(stdout);
        (void)send_record(cli_fd, &first_srv);
        relay_bidirectional_until_eof(cli_fd, srv_fd);
        printf("PROXY_OK=1\n");
        fflush(stdout);
        rc = 0;
        goto cleanup;
    }

    if (strcmp(mode, "kex_strip_modes") == 0 ||
        strcmp(mode, "kex_empty_modes") == 0 ||
        strcmp(mode, "kex_non_dhe_only") == 0 ||
        strcmp(mode, "kex_unknown_modes") == 0 ||
        strcmp(mode, "psk_not_last") == 0 ||
        strcmp(mode, "psk_bad_binder") == 0 ||
        strcmp(mode, "psk_trunc_ch") == 0 ||
        strcmp(mode, "ext_dup_ch") == 0) {
        size_t ch_ext_off = 0;
        if (!find_ch_ext_off(ch1.body, ch1.len, &ch_ext_off)) {
            fprintf(stderr, "proxy: %s invalid ClientHello\n", mode);
            goto cleanup;
        }
        int ok_mut = 0;
        if (strcmp(mode, "kex_strip_modes") == 0) {
            ok_mut = msg_has_ext(ch1.body, ch1.len, ch_ext_off, 0x0029) &&
                     msg_remove_ext(ch1.body, &ch1.len, ch_ext_off, 0x002d);
        } else if (strcmp(mode, "kex_empty_modes") == 0) {
            const uint8_t empty_m[1] = { 0x00 };
            ok_mut = msg_has_ext(ch1.body, ch1.len, ch_ext_off, 0x0029) &&
                     msg_replace_ext(ch1.body, &ch1.len, 16384, ch_ext_off, 0x002d, empty_m, 1);
        } else if (strcmp(mode, "kex_non_dhe_only") == 0) {
            const uint8_t nondhe[2] = { 0x01, 0x00 };
            ok_mut = msg_has_ext(ch1.body, ch1.len, ch_ext_off, 0x0029) &&
                     msg_replace_ext(ch1.body, &ch1.len, 16384, ch_ext_off, 0x002d, nondhe, 2);
        } else if (strcmp(mode, "kex_unknown_modes") == 0) {
            const uint8_t unk_m[3] = { 0x02, 0xfe, 0xff };
            ok_mut = msg_has_ext(ch1.body, ch1.len, ch_ext_off, 0x0029) &&
                     msg_replace_ext(ch1.body, &ch1.len, 16384, ch_ext_off, 0x002d, unk_m, 3);
        } else if (strcmp(mode, "psk_not_last") == 0) {
            const uint8_t tail2[2] = { 0xaa, 0xbb };
            ok_mut = msg_has_ext(ch1.body, ch1.len, ch_ext_off, 0x0029) &&
                     msg_append_ext(ch1.body, &ch1.len, 16384, ch_ext_off, 0xfefe, tail2, 2);
        } else if (strcmp(mode, "psk_bad_binder") == 0) {
            size_t psk_hdr = 0, psk_dlen = 0;
            if (msg_find_ext(ch1.body, ch1.len, ch_ext_off, 0x0029, &psk_hdr, &psk_dlen) && psk_dlen >= 16) {
                ch1.body[psk_hdr + 4 + psk_dlen - 1] ^= 0x01;
                ok_mut = 1;
            }
        } else if (strcmp(mode, "psk_trunc_ch") == 0) {
            const uint8_t trunc3[3] = { 0x00, 0x10, 0x00 };
            ok_mut = msg_replace_ext(ch1.body, &ch1.len, 16384, ch_ext_off, 0x0029, trunc3, 3);
        } else if (strcmp(mode, "ext_dup_ch") == 0) {
            const uint8_t d2[2] = { 0x11, 0x22 };
            ok_mut = msg_append_ext(ch1.body, &ch1.len, 16384, ch_ext_off, 0xfefe, d2, 2) &&
                     msg_append_ext(ch1.body, &ch1.len, 16384, ch_ext_off, 0xfefe, d2, 2);
        }
        if (!ok_mut) {
            fprintf(stderr, "proxy: %s mutation precondition failed\n", mode);
            goto cleanup;
        }
        if (!send_record(srv_fd, &ch1)) goto cleanup;
        capture_and_forward_server_alert(srv_fd, cli_fd);
        printf("PROXY_OK=1\n");
        fflush(stdout);
        rc = 0;
        goto cleanup;
    }

    if (!send_record(srv_fd, &ch1)) {
        fprintf(stderr, "proxy: failed forwarding ClientHello(1)\n");
        goto cleanup;
    }

    /* Step 2: Read server flight 1 (either HRR or real ServerHello..Finished) */
    int f1_count = 0;
    int saw_hrr = 0;
    if (!read_server_flight1(srv_fd, keylog_path, &secrets, &srv_hs_ks, &cli_hs_ks,
                             flight1, &f1_count, &saw_hrr)) {
        fprintf(stderr, "proxy: failed reading server flight 1\n");
        goto cleanup;
    }

    if (strcmp(mode, "test16") == 0) {
        /* Test 16: Expect genuine PQ HRR, forward CH2, rewrite post-HRR ServerHello version to 0x0301 */
        printf("HRR_OBSERVED=%d\n", saw_hrr);
        fflush(stdout);
        if (!saw_hrr) {
            fprintf(stderr, "proxy: test16 expected HRR but got direct ServerHello\n");
            goto cleanup;
        }
        for (int i = 0; i < f1_count; i++) {
            if (!send_record(cli_fd, &flight1[i])) goto cleanup;
        }
        /* Forward ClientHello(2) (skipping any CCS) */
        TlsRecord ch2;
        int got_ch2 = 0;
        for (int i = 0; i < 4; i++) {
            if (recv_record(cli_fd, &ch2, 5000) <= 0) goto cleanup;
            if (!send_record(srv_fd, &ch2)) goto cleanup;
            if (ch2.type == 22) { got_ch2 = 1; break; }
        }
        if (!got_ch2) goto cleanup;

        /* Read real post-HRR ServerHello..Finished */
        int f3_count = 0;
        int saw_hrr2 = 0;
        if (!read_server_flight1(srv_fd, keylog_path, &secrets, &srv_hs_ks, &cli_hs_ks,
                                 flight1, &f3_count, &saw_hrr2) || saw_hrr2) {
            fprintf(stderr, "proxy: test16 failed reading post-HRR ServerHello flight\n");
            goto cleanup;
        }
        /* Rewrite real post-HRR ServerHello record version 0x0303 -> 0x0301 */
        int rewrote = 0;
        for (int i = 0; i < f3_count; i++) {
            if (!rewrote && flight1[i].type == 22 && flight1[i].len >= 6 && flight1[i].body[0] == 0x02) {
                flight1[i].ver_hi = 0x03;
                flight1[i].ver_lo = 0x01;
                rewrote = 1;
                printf("SH_AFTER_HRR_REWRITTEN=0x%02x%02x\n",
                       (unsigned)flight1[i].ver_hi, (unsigned)flight1[i].ver_lo);
                fflush(stdout);
            }
            if (!send_record(cli_fd, &flight1[i])) goto cleanup;
        }
        if (!rewrote) goto cleanup;
        relay_bidirectional_until_eof(cli_fd, srv_fd);
        printf("PROXY_OK=1\n");
        fflush(stdout);
        rc = 0;
        goto cleanup;
    }

    if (saw_hrr) {
        fprintf(stderr, "proxy: unexpected HRR in mode %s\n", mode);
        goto cleanup;
    }

    if (strcmp(mode, "alert_unenc_from_cli") == 0) {
        /* 70-test_tls13alerts.t: corrupt ServerHello session_id_echo -> client emits unencrypted alert 47 to encrypted server; capture server's encrypted alert 10 on wire */
        if (f1_count < 1 || flight1[0].type != 22 || flight1[0].len < 40 || flight1[0].body[0] != 0x02) {
            goto cleanup;
        }
        uint8_t sid_len = flight1[0].body[38];
        if (sid_len == 0 || (size_t)(39 + sid_len) > flight1[0].len) goto cleanup;
        flight1[0].body[39] ^= 0xff;
        for (int i = 0; i < f1_count; i++) {
            if (!send_record(cli_fd, &flight1[i])) goto cleanup;
        }
        TlsRecord cli_alert;
        int got_unenc = 0;
        for (int tries = 0; tries < 8; tries++) {
            if (recv_record(cli_fd, &cli_alert, 3000) <= 0) break;
            if (cli_alert.type == 20) continue;
            if (cli_alert.type == 21 && cli_alert.len == 2) {
                printf("CLIENT_ALERT level=%u desc=%u encrypted=0\n",
                       (unsigned)cli_alert.body[0], (unsigned)cli_alert.body[1]);
                fflush(stdout);
                if (send_record(srv_fd, &cli_alert)) {
                    printf("FWD_UNENC_ALERT_TO_SRV=1\n");
                    fflush(stdout);
                    /* Post-ServerFinished, SafrSSL server switches write keys to SERVER_TRAFFIC_SECRET_0 (SafrSSL#79, 4f3221e). */
                    if (wait_for_keylog(keylog_path, &secrets, 2, 2000) && secrets.has_server_app &&
                        init_traffic_key(&srv_app_ks, secrets.server_app)) {
                        printf("SERVER_APP_KEY_READY=1\n");
                        fflush(stdout);
                        capture_server_app_alert(srv_fd, &srv_app_ks);
                    } else {
                        printf("SERVER_APP_KEY_READY=0\n");
                        printf("SERVER_ALERT level=0 desc=0 encrypted=0\n");
                        fflush(stdout);
                    }
                }
                got_unenc = 1;
                break;
            }
        }
        if (!got_unenc) {
            printf("CLIENT_ALERT level=0 desc=0 encrypted=0\n");
            printf("SERVER_ALERT level=0 desc=0 encrypted=0\n");
        }
        printf("PROXY_OK=1\n");
        fflush(stdout);
        rc = 0;
        goto cleanup;
    }

    if (strcmp(mode, "alert_unenc_to_cli") == 0) {
        /* 70-test_tls13alerts.t: after valid ServerHello (handshake encryption active), send plaintext alert record */
        if (f1_count < 1 || flight1[0].type != 22 || flight1[0].body[0] != 0x02) goto cleanup;
        if (!send_record(cli_fd, &flight1[0])) goto cleanup;
        TlsRecord plain_alert;
        memset(&plain_alert, 0, sizeof(plain_alert));
        plain_alert.type = 21;
        plain_alert.ver_hi = 0x03;
        plain_alert.ver_lo = 0x03;
        plain_alert.len = 2;
        plain_alert.body[0] = 2;
        plain_alert.body[1] = 10;
        if (!send_record(cli_fd, &plain_alert)) goto cleanup;
        capture_client_alert(cli_fd, &cli_hs_ks, NULL, 0);
        printf("PROXY_OK=1\n");
        fflush(stdout);
        rc = 0;
        goto cleanup;
    }

    if (strcmp(mode, "pskext_unsolicited_sh") == 0 ||
        strcmp(mode, "ext_dup_sh") == 0 ||
        strcmp(mode, "ext_unsolicited_sh") == 0) {
        size_t sh_ext_off = 0;
        if (f1_count < 1 || flight1[0].type != 22 ||
            !find_sh_ext_off(flight1[0].body, flight1[0].len, &sh_ext_off)) {
            goto cleanup;
        }
        int ok_mut = 0;
        if (strcmp(mode, "pskext_unsolicited_sh") == 0) {
            const uint8_t psk0[2] = { 0x00, 0x00 };
            ok_mut = msg_append_ext(flight1[0].body, &flight1[0].len, 16384, sh_ext_off, 0x0029, psk0, 2);
        } else if (strcmp(mode, "ext_dup_sh") == 0) {
            const uint8_t sv13[2] = { 0x03, 0x04 };
            ok_mut = msg_append_ext(flight1[0].body, &flight1[0].len, 16384, sh_ext_off, 0x002b, sv13, 2);
        } else if (strcmp(mode, "ext_unsolicited_sh") == 0) {
            const uint8_t u2[2] = { 0x00, 0x00 };
            ok_mut = msg_append_ext(flight1[0].body, &flight1[0].len, 16384, sh_ext_off, 0xfefe, u2, 2);
        }
        if (!ok_mut) goto cleanup;
        for (int i = 0; i < f1_count; i++) {
            if (!send_record(cli_fd, &flight1[i])) goto cleanup;
        }
        capture_client_alert(cli_fd, &cli_hs_ks, NULL, 0);
        printf("PROXY_OK=1\n");
        fflush(stdout);
        rc = 0;
        goto cleanup;
    }

    if (strcmp(mode, "pskext_in_ee") == 0 ||
        strcmp(mode, "ext_unsolicited_ee_unknown") == 0 ||
        strcmp(mode, "ext_unsolicited_ee_alpn") == 0 ||
        strcmp(mode, "ext_unsolicited_ee_sni") == 0) {
        /* Decrypt EncryptedExtensions (flight1 first encrypted record, seq=0), append extension, re-encrypt with real AEAD */
        int enc_idx = -1;
        for (int i = 0; i < f1_count; i++) {
            if (flight1[i].type == 23) { enc_idx = i; break; }
        }
        if (enc_idx < 0) goto cleanup;
        uint8_t pt[MAX_REC_BODY];
        size_t pt_len = 0;
        uint8_t inner_type = 0;
        if (!decrypt_tls13_record(&srv_hs_ks, 0, &flight1[enc_idx], pt, &pt_len, &inner_type) ||
            inner_type != 22 || pt_len < 6 || pt[0] != 0x08) {
            fprintf(stderr, "proxy: %s failed decrypting EncryptedExtensions\n", mode);
            goto cleanup;
        }
        int ok_mut = 0;
        if (strcmp(mode, "pskext_in_ee") == 0) {
            const uint8_t psk0[2] = { 0x00, 0x00 };
            ok_mut = msg_append_ext(pt, &pt_len, 16384, 4, 0x0029, psk0, 2);
        } else if (strcmp(mode, "ext_unsolicited_ee_unknown") == 0) {
            const uint8_t u2[2] = { 0x00, 0x00 };
            ok_mut = msg_append_ext(pt, &pt_len, 16384, 4, 0xfefe, u2, 2);
        } else if (strcmp(mode, "ext_unsolicited_ee_alpn") == 0) {
            const uint8_t alpn_h2[5] = { 0x00, 0x03, 0x02, (uint8_t)'h', (uint8_t)'2' };
            ok_mut = msg_append_ext(pt, &pt_len, 16384, 4, 0x0010, alpn_h2, 5);
        } else if (strcmp(mode, "ext_unsolicited_ee_sni") == 0) {
            ok_mut = msg_append_ext(pt, &pt_len, 16384, 4, 0x0000, NULL, 0);
        }
        if (!ok_mut) goto cleanup;
        TlsRecord patched;
        if (!encrypt_tls13_record(&srv_hs_ks, 0, 22, pt, pt_len, &patched)) {
            fprintf(stderr, "proxy: %s failed re-encrypting EncryptedExtensions\n", mode);
            goto cleanup;
        }
        for (int i = 0; i < f1_count; i++) {
            const TlsRecord *to_send = (i == enc_idx) ? &patched : &flight1[i];
            if (!send_record(cli_fd, to_send)) goto cleanup;
        }
        capture_client_alert(cli_fd, &cli_hs_ks, NULL, 0);
        printf("PROXY_OK=1\n");
        fflush(stdout);
        rc = 0;
        goto cleanup;
    }

    if (strcmp(mode, "test8") == 0) {
        /* Test 8: change_version — rewrite last flight-1 record version to 0x0302 (TLS 1.1) */
        if (f1_count < 2) goto cleanup;
        flight1[f1_count - 1].ver_hi = 0x03;
        flight1[f1_count - 1].ver_lo = 0x02;
        for (int i = 0; i < f1_count; i++) {
            if (!send_record(cli_fd, &flight1[i])) goto cleanup;
        }
        capture_client_alert(cli_fd, &cli_hs_ks, NULL, 0);
        printf("PROXY_OK=1\n");
        fflush(stdout);
        rc = 0;
        goto cleanup;
    }

    if (strcmp(mode, "test9") == 0) {
        /* Test 9: add_unknown_record_type — inject 0x99 record immediately after ServerHello */
        TlsRecord unk;
        memset(&unk, 0, sizeof(unk));
        unk.type = 0x99;
        unk.ver_hi = 0x03;
        unk.ver_lo = 0x03;
        unk.len = 1;
        unk.body[0] = (uint8_t)'X';
        int injected = 0;
        for (int i = 0; i < f1_count; i++) {
            if (!send_record(cli_fd, &flight1[i])) goto cleanup;
            if (!injected && flight1[i].type == 22 && flight1[i].len >= 6 && flight1[i].body[0] == 0x02) {
                if (!send_record(cli_fd, &unk)) goto cleanup;
                injected = 1;
            }
        }
        if (!injected) goto cleanup;
        capture_client_alert(cli_fd, &cli_hs_ks, NULL, 0);
        printf("PROXY_OK=1\n");
        fflush(stdout);
        rc = 0;
        goto cleanup;
    }

    if (strcmp(mode, "test10") == 0) {
        /* Test 10: change_outer_record_type — rewrite first encrypted record outer type 0x17 -> 0x16 */
        int changed = 0;
        for (int i = 0; i < f1_count; i++) {
            if (!changed && flight1[i].type == 23) {
                flight1[i].type = 22;
                changed = 1;
            }
            if (!send_record(cli_fd, &flight1[i])) goto cleanup;
        }
        if (!changed) goto cleanup;
        capture_client_alert(cli_fd, &cli_hs_ks, NULL, 0);
        printf("PROXY_OK=1\n");
        fflush(stdout);
        rc = 0;
        goto cleanup;
    }

    if (strcmp(mode, "test11") == 0) {
        /* Test 11: DATA_AFTER_SERVER_HELLO — merge ServerHello + decrypted EncryptedExtensions into one plaintext 0x16 record */
        int sh_idx = -1, enc_idx = -1;
        for (int i = 0; i < f1_count; i++) {
            if (sh_idx < 0 && flight1[i].type == 22 && flight1[i].len >= 6 && flight1[i].body[0] == 0x02) {
                sh_idx = i;
            } else if (sh_idx >= 0 && enc_idx < 0 && flight1[i].type == 23) {
                enc_idx = i;
            }
        }
        if (sh_idx < 0 || enc_idx < 0) goto cleanup;
        uint8_t pt[MAX_REC_BODY];
        size_t pt_len = 0;
        uint8_t inner_type = 0;
        if (!decrypt_tls13_record(&srv_hs_ks, 0, &flight1[enc_idx], pt, &pt_len, &inner_type) ||
            inner_type != 22 || pt_len < 4 || pt[0] != 0x08) {
            fprintf(stderr, "proxy: test11 failed decrypting EncryptedExtensions\n");
            goto cleanup;
        }
        size_t ee_msg_len = 4 + (((size_t)pt[1] << 16) | ((size_t)pt[2] << 8) | (size_t)pt[3]);
        if (ee_msg_len > pt_len || flight1[sh_idx].len + ee_msg_len > 16384) goto cleanup;

        TlsRecord merged;
        merged.type = 22;
        merged.ver_hi = 0x03;
        merged.ver_lo = 0x03;
        merged.len = flight1[sh_idx].len + ee_msg_len;
        memcpy(merged.body, flight1[sh_idx].body, flight1[sh_idx].len);
        memcpy(merged.body + flight1[sh_idx].len, pt, ee_msg_len);

        if (!send_record(cli_fd, &merged)) goto cleanup;
        capture_client_alert(cli_fd, &cli_hs_ks, NULL, 0);
        printf("PROXY_OK=1\n");
        fflush(stdout);
        rc = 0;
        goto cleanup;
    }

    if (strcmp(mode, "test12") == 0) {
        /* Test 12: DATA_AFTER_FINISHED — decrypt last flight-1 Finished record, append 5B KeyUpdate, re-encrypt with real AEAD */
        int last_enc = -1;
        uint64_t enc_seq = 0;
        for (int i = 0; i < f1_count; i++) {
            if (flight1[i].type == 23) {
                last_enc = i;
                enc_seq++;
            }
        }
        if (last_enc < 0 || last_enc != f1_count - 1 || enc_seq == 0) goto cleanup;
        uint64_t fin_seq = enc_seq - 1;
        uint8_t pt[MAX_REC_BODY];
        size_t pt_len = 0;
        uint8_t inner_type = 0;
        if (!decrypt_tls13_record(&srv_hs_ks, fin_seq, &flight1[last_enc], pt, &pt_len, &inner_type) ||
            inner_type != 22 || pt_len + 5 > 16384) {
            fprintf(stderr, "proxy: test12 failed decrypting Finished record\n");
            goto cleanup;
        }
        const uint8_t ku5[5] = { 0x18, 0x00, 0x00, 0x01, 0x00 };
        memcpy(pt + pt_len, ku5, 5);
        pt_len += 5;

        TlsRecord patched;
        if (!encrypt_tls13_record(&srv_hs_ks, fin_seq, 22, pt, pt_len, &patched)) {
            fprintf(stderr, "proxy: test12 failed re-encrypting Finished+KeyUpdate\n");
            goto cleanup;
        }
        for (int i = 0; i < f1_count; i++) {
            const TlsRecord *to_send = (i == last_enc) ? &patched : &flight1[i];
            if (!send_record(cli_fd, to_send)) goto cleanup;
        }
        capture_client_alert(cli_fd, &cli_hs_ks, NULL, 0);
        printf("PROXY_OK=1\n");
        fflush(stdout);
        rc = 0;
        goto cleanup;
    }

    if (strcmp(mode, "app_kl_fail_cli") == 0) {
        /* Forward ServerHello first, wait for client's hs-epoch keylog write #1, then lock dir 0500 before EE..Finished */
        if (!lock_kl || !lock_dir || f1_count < 2) goto cleanup;
        if (!send_record(cli_fd, &flight1[0])) goto cleanup;
        KeyLogSecrets cli_sec;
        memset(&cli_sec, 0, sizeof(cli_sec));
        int hs_ok = wait_for_keylog(lock_kl, &cli_sec, 0, 2000);
        OPENSSL_cleanse(&cli_sec, sizeof(cli_sec));
        if (!hs_ok) {
            fprintf(stderr, "proxy: app_kl_fail_cli timed out waiting for client hs keylog\n");
            goto cleanup;
        }
        printf("CLI_HS_KEYLOG_WRITTEN=1\n");
        fflush(stdout);
        (void)unlink(lock_kl);
        if (chmod(lock_dir, 0500) != 0) {
            perror("chmod");
            goto cleanup;
        }
        for (int i = 1; i < f1_count; i++) {
            if (!send_record(cli_fd, &flight1[i])) goto cleanup;
        }
        relay_bidirectional_until_eof(cli_fd, srv_fd);
        printf("PROXY_OK=1\n");
        fflush(stdout);
        rc = 0;
        goto cleanup;
    }

    if (strcmp(mode, "app_kl_fail_srv") == 0) {
        /* Server hs-epoch keylog write #1 already succeeded; lock dir 0500 before forwarding flight 1 & ClientFinished */
        if (!lock_kl || !lock_dir) goto cleanup;
        printf("SRV_HS_KEYLOG_WRITTEN=1\n");
        fflush(stdout);
        (void)unlink(lock_kl);
        if (chmod(lock_dir, 0500) != 0) {
            perror("chmod");
            goto cleanup;
        }
        for (int i = 0; i < f1_count; i++) {
            if (!send_record(cli_fd, &flight1[i])) goto cleanup;
        }
        relay_bidirectional_until_eof(cli_fd, srv_fd);
        printf("PROXY_OK=1\n");
        fflush(stdout);
        rc = 0;
        goto cleanup;
    }

    /* Forward untouched flight 1 for healthy, test13, test14, test15 */
    for (int i = 0; i < f1_count; i++) {
        if (!send_record(cli_fd, &flight1[i])) goto cleanup;
    }

    if (strcmp(mode, "healthy") == 0) {
        relay_bidirectional_until_eof(cli_fd, srv_fd);
        printf("PROXY_OK=1\n");
        fflush(stdout);
        rc = 0;
        goto cleanup;
    }

    /* Post-handshake modes (test13, test14, test15): forward ClientFinished, load EpochMaster secrets */
    if (!forward_client_finished(cli_fd, srv_fd, &cli_hs_ks)) {
        fprintf(stderr, "proxy: failed forwarding ClientFinished\n");
        goto cleanup;
    }
    if (!wait_for_keylog(keylog_path, &secrets, 1, 2000)) {
        fprintf(stderr, "proxy: timed out waiting for application secrets in %s\n", keylog_path);
        goto cleanup;
    }
    if (!init_traffic_key(&srv_app_ks, secrets.server_app) ||
        !init_traffic_key(&cli_s2c_app_ks, secrets.server_app) ||
        !init_traffic_key(&cli_app_ks, secrets.client_app)) {
        fprintf(stderr, "proxy: failed deriving application keys\n");
        goto cleanup;
    }

    if (strcmp(mode, "nst_count_check") == 0) {
        /* SafrSSL#60 A6: decrypt and count post-handshake NewSessionTicket records, verify distinct nonces and full 32-bit ticket_age_add */
        TlsRecord cli_app_rec;
        if (recv_record(cli_fd, &cli_app_rec, 5000) <= 0 || !send_record(srv_fd, &cli_app_rec)) {
            fprintf(stderr, "proxy: nst_count_check failed forwarding client app data\n");
            goto cleanup;
        }
        uint8_t nonces[16][8];
        int nst_count = 0;
        int valid_nonces = 0;
        int distinct_nonces = 0;
        int bad_nonce_shape = 0;
        uint8_t pt[MAX_REC_BODY];
        TlsRecord srec;
        for (int tries = 0; tries < 24; tries++) {
            int rr = recv_record(srv_fd, &srec, 3000);
            if (rr <= 0) break;
            if (!send_record(cli_fd, &srec)) goto cleanup;
            if (srec.type != 23) continue;
            size_t pt_len = 0;
            uint8_t inner_t = 0;
            if (!decrypt_tls13_record(&srv_app_ks, srv_app_ks.seq++, &srec, pt, &pt_len, &inner_t)) {
                fprintf(stderr, "proxy: nst_count_check AEAD decrypt failed\n");
                goto cleanup;
            }
            if (inner_t == 22 && pt_len >= 4 && pt[0] == 0x04) {
                int idx = nst_count++;
                if (pt_len < 18) {
                    bad_nonce_shape++;
                } else {
                    uint32_t age_add = ((uint32_t)pt[8] << 24) | ((uint32_t)pt[9] << 16) |
                                       ((uint32_t)pt[10] << 8) | (uint32_t)pt[11];
                    uint8_t nlen = pt[12];
                    printf("NST_AGE_ADD[%d]=%08x\n", idx, (unsigned)age_add);
                    if (nlen != 8 || (size_t)(13 + nlen) > pt_len || valid_nonces >= 16) {
                        bad_nonce_shape++;
                    } else {
                        int dup = 0;
                        for (int prev = 0; prev < valid_nonces; prev++) {
                            if (memcmp(nonces[prev], pt + 13, 8) == 0) dup = 1;
                        }
                        memcpy(nonces[valid_nonces++], pt + 13, 8);
                        if (!dup) distinct_nonces++;
                    }
                }
            } else if (inner_t == 21 && pt_len == 2 && pt[0] == 1 && pt[1] == 0) {
                /* Server sent close_notify; drain client's close_notify to server */
                TlsRecord c_cn;
                if (recv_record(cli_fd, &c_cn, 3000) > 0) {
                    (void)send_record(srv_fd, &c_cn);
                }
                break;
            }
        }
        printf("NST_COUNT=%d\n", nst_count);
        printf("NST_DISTINCT_NONCES=%d\n", distinct_nonces);
        printf("NST_BAD_NONCE_SHAPE=%d\n", bad_nonce_shape);
        printf("PROXY_OK=1\n");
        fflush(stdout);
        rc = 0;
        goto cleanup;
    }

    if (strcmp(mode, "test13") == 0) {
        /* Test 13: DATA_AFTER_KEY_UPDATE — two coalesced KeyUpdate messages in one encrypted record */
        const uint8_t two_ku[10] = {
            0x18, 0x00, 0x00, 0x01, 0x00,
            0x18, 0x00, 0x00, 0x01, 0x00
        };
        TlsRecord inj;
        if (!encrypt_tls13_record(&cli_s2c_app_ks, cli_s2c_app_ks.seq++, 22, two_ku, sizeof(two_ku), &inj) ||
            !send_record(cli_fd, &inj)) {
            goto cleanup;
        }
        capture_client_alert(cli_fd, &cli_hs_ks, &cli_app_ks, 1);
        printf("PROXY_OK=1\n");
        fflush(stdout);
        rc = 0;
        goto cleanup;
    }

    if (strcmp(mode, "test14") == 0) {
        /* Test 14: DATA_BETWEEN_KEY_UPDATE — 1B KU frag + empty app-data record + 4B KU frag */
        const uint8_t ku_p1[1] = { 0x18 };
        const uint8_t ku_p2[4] = { 0x00, 0x00, 0x01, 0x00 };
        TlsRecord r1, r2, r3;
        if (!encrypt_tls13_record(&cli_s2c_app_ks, cli_s2c_app_ks.seq++, 22, ku_p1, 1, &r1) ||
            !encrypt_tls13_record(&cli_s2c_app_ks, cli_s2c_app_ks.seq++, 23, NULL, 0, &r2) ||
            !encrypt_tls13_record(&cli_s2c_app_ks, cli_s2c_app_ks.seq++, 22, ku_p2, 4, &r3)) {
            goto cleanup;
        }
        if (!send_record(cli_fd, &r1) || !send_record(cli_fd, &r2) || !send_record(cli_fd, &r3)) {
            goto cleanup;
        }
        capture_client_alert(cli_fd, &cli_hs_ks, &cli_app_ks, 1);
        printf("PROXY_OK=1\n");
        fflush(stdout);
        rc = 0;
        goto cleanup;
    }

    if (strcmp(mode, "test15") == 0 || strcmp(mode, "test15_req") == 0 || strcmp(mode, "test15_stall") == 0) {
        int want_cli_reply = (strcmp(mode, "test15_req") == 0);
        int stall_fragment = (strcmp(mode, "test15_stall") == 0);
        /*
         * Test 15 / 15_req / 15_stall: NO_DATA_BETWEEN_KEY_UPDATE — forward client's app data to s_server,
         * decrypt s_server's real reply, inject fragmented 1B+4B KeyUpdate (no interleaved
         * app data), ratchet server->client secret via HKDF-Expand-Label("tls13 traffic upd"),
         * re-encrypt s_server's reply under generation-1 key, and forward to s_client.
         * When mode == test15_req (update_requested=1), also verify s_client emits its gen-0
         * KeyUpdate(0) reply and gen-1 close_notify via OutFlightLength.
         * When mode == test15_stall, send ONLY the 1B KeyUpdate fragment inside a complete TLS record,
         * then stall without completing the handshake message and verify s_client withholds close_notify!
         */
        TlsRecord cli_app_rec;
        if (recv_record(cli_fd, &cli_app_rec, 5000) <= 0 || !send_record(srv_fd, &cli_app_rec)) {
            fprintf(stderr, "proxy: test15 failed forwarding client app data\n");
            goto cleanup;
        }
        /* Account for client app-data record seq=0 under CLIENT_TRAFFIC_SECRET_0 */
        cli_app_ks.seq++;
        TlsRecord srv_reply_rec;
        uint8_t reply_pt[MAX_REC_BODY];
        size_t reply_len = 0;
        uint8_t reply_inner = 0;
        int got_reply = 0;
        for (int tries = 0; tries < 8; tries++) {
            if (recv_record(srv_fd, &srv_reply_rec, 5000) <= 0) break;
            if (srv_reply_rec.type != 23) continue;
            if (!decrypt_tls13_record(&srv_app_ks, srv_app_ks.seq, &srv_reply_rec,
                                      reply_pt, &reply_len, &reply_inner)) {
                fprintf(stderr, "proxy: test15 failed decrypting server record seq=%llu\n",
                        (unsigned long long)srv_app_ks.seq);
                goto cleanup;
            }
            srv_app_ks.seq++;
            if (reply_inner == 23 && reply_len > 0) {
                got_reply = 1;
                break;
            }
            /* Forward any pre-reply NewSessionTicket transparently */
            TlsRecord fwd;
            if (!encrypt_tls13_record(&cli_s2c_app_ks, cli_s2c_app_ks.seq++, reply_inner,
                                      reply_pt, reply_len, &fwd) ||
                !send_record(cli_fd, &fwd)) {
                goto cleanup;
            }
        }
        if (!got_reply) {
            fprintf(stderr, "proxy: test15 did not receive server app-data reply\n");
            goto cleanup;
        }

        const uint8_t ku_p1[1] = { 0x18 };
        if (stall_fragment) {
            TlsRecord f1;
            if (!encrypt_tls13_record(&cli_s2c_app_ks, cli_s2c_app_ks.seq++, 22, ku_p1, 1, &f1) ||
                !send_record(cli_fd, &f1)) {
                goto cleanup;
            }
            /* Wait for s_client to hit 2000ms idle timeout with HsReasmFilled > 0 and verify 0 bytes sent! */
            struct pollfd pfd;
            pfd.fd = cli_fd;
            pfd.events = POLLIN;
            ssize_t c2s_after_stall = 0;
            uint8_t drain[256];
            int pr = poll(&pfd, 1, 3500);
            if (pr > 0 && (pfd.revents & POLLIN)) {
                ssize_t n = recv(cli_fd, drain, sizeof(drain), 0);
                if (n > 0) c2s_after_stall += n;
            }
            printf("C2S_AFTER_STALL=%zd\nPROXY_OK=1\n", c2s_after_stall);
            fflush(stdout);
            rc = 0;
            goto cleanup;
        }
        const uint8_t ku_p2[4] = { 0x00, 0x00, 0x01, (uint8_t)(want_cli_reply ? 0x01 : 0x00) };
        TlsRecord f1, f2, rekeyed_reply;
        if (!encrypt_tls13_record(&cli_s2c_app_ks, cli_s2c_app_ks.seq++, 22, ku_p1, 1, &f1) ||
            !encrypt_tls13_record(&cli_s2c_app_ks, cli_s2c_app_ks.seq++, 22, ku_p2, 4, &f2)) {
            goto cleanup;
        }
        if (!ratchet_traffic_key(&cli_s2c_app_ks)) {
            fprintf(stderr, "proxy: test15 failed ratcheting server->client traffic secret\n");
            goto cleanup;
        }
        if (!encrypt_tls13_record(&cli_s2c_app_ks, cli_s2c_app_ks.seq++, 23,
                                  reply_pt, reply_len, &rekeyed_reply)) {
            goto cleanup;
        }
        if (!send_record(cli_fd, &f1) || !send_record(cli_fd, &f2) ||
            !send_record(cli_fd, &rekeyed_reply)) {
            goto cleanup;
        }
        printf("SERVER_APP_REKEYED=1\n");
        fflush(stdout);
        if (want_cli_reply) {
            TlsRecord cli_ku, cli_cn;
            uint8_t pt[MAX_REC_BODY];
            size_t pt_len = 0;
            uint8_t inner_t = 0;
            const uint8_t expected_ku[5] = { 0x18, 0x00, 0x00, 0x01, 0x00 };
            if (recv_record(cli_fd, &cli_ku, 3000) <= 0 ||
                !decrypt_tls13_record(&cli_app_ks, cli_app_ks.seq++, &cli_ku, pt, &pt_len, &inner_t) ||
                inner_t != 22 || pt_len != 5 || memcmp(pt, expected_ku, 5) != 0) {
                fprintf(stderr, "proxy: test15_req missing or invalid client KeyUpdate reply\n");
                goto cleanup;
            }
            printf("CLIENT_KEYUPDATE_REPLY=1\n");
            if (!ratchet_traffic_key(&cli_app_ks)) {
                fprintf(stderr, "proxy: test15_req failed ratcheting client->server traffic secret\n");
                goto cleanup;
            }
            if (recv_record(cli_fd, &cli_cn, 3000) <= 0 ||
                !decrypt_tls13_record(&cli_app_ks, cli_app_ks.seq++, &cli_cn, pt, &pt_len, &inner_t) ||
                inner_t != 21 || pt_len != 2 || pt[0] != 1 || pt[1] != 0) {
                fprintf(stderr, "proxy: test15_req missing or invalid gen-1 client close_notify\n");
                goto cleanup;
            }
            printf("CLIENT_GEN1_CLOSE_NOTIFY=1\n");
            fflush(stdout);
        } else {
            /* Drain client's close_notify */
            TlsRecord cn;
            if (recv_record(cli_fd, &cn, 3000) > 0) {
                (void)send_record(srv_fd, &cn);
            }
        }
        printf("PROXY_OK=1\n");
        fflush(stdout);
        rc = 0;
        goto cleanup;
    }

    if (strcmp(mode, "bidir_cn_srv") == 0) {
        /*
         * RFC 8446 §6.1 authenticated server reciprocal close_notify:
         * Consume client's app-data record, synthesize and send an authenticated client close_notify
         * (inner_type=21, level=1, desc=0) to safrssl s_server, decrypt s_server's response with
         * OpenSSL 4.1.1 libcrypto AES-256-GCM to prove level=1 desc=0 encrypted=1, then exchange
         * clean close_notify with s_client so all three processes exit 0.
         */
        TlsRecord cli_app_rec;
        uint8_t pt[MAX_REC_BODY];
        size_t pt_len = 0;
        uint8_t inner_t = 0;
        if (recv_record(cli_fd, &cli_app_rec, 3000) <= 0 ||
            !decrypt_tls13_record(&cli_app_ks, 0, &cli_app_rec, pt, &pt_len, &inner_t) ||
            inner_t != 23) {
            fprintf(stderr, "proxy: bidir_cn_srv failed reading client app data\n");
            goto cleanup;
        }
        const uint8_t cn_pt[2] = { 1, 0 };
        TlsRecord cli_cn_rec;
        if (!encrypt_tls13_record(&cli_app_ks, 0, 21, cn_pt, 2, &cli_cn_rec) ||
            !send_record(srv_fd, &cli_cn_rec)) {
            fprintf(stderr, "proxy: bidir_cn_srv failed sending client close_notify\n");
            goto cleanup;
        }
        int saw_srv_cn = 0;
        TlsRecord srv_rec;
        for (int tries = 0; tries < 8; tries++) {
            int rr = recv_record(srv_fd, &srv_rec, 3000);
            if (rr <= 0) break;
            if (srv_rec.type != 23) continue;
            if (!decrypt_tls13_record(&srv_app_ks, srv_app_ks.seq++, &srv_rec, pt, &pt_len, &inner_t)) {
                fprintf(stderr, "proxy: bidir_cn_srv AEAD decrypt failed\n");
                goto cleanup;
            }
            if (inner_t == 21 && pt_len == 2) {
                printf("SERVER_RECIPROCAL_CLOSE_NOTIFY level=%u desc=%u encrypted=1\n",
                       (unsigned)pt[0], (unsigned)pt[1]);
                fflush(stdout);
                if (pt[0] == 1 && pt[1] == 0) saw_srv_cn = 1;
                break;
            }
        }
        /* Send clean close_notify to s_client and drain s_client's reciprocal close_notify so cli_rc == 0 */
        TlsRecord s2c_cn;
        if (encrypt_tls13_record(&cli_s2c_app_ks, cli_s2c_app_ks.seq++, 21, cn_pt, 2, &s2c_cn) &&
            send_record(cli_fd, &s2c_cn)) {
            TlsRecord cli_cn_reply;
            (void)recv_record(cli_fd, &cli_cn_reply, 3000);
        }
        if (!saw_srv_cn) {
            printf("SERVER_RECIPROCAL_CLOSE_NOTIFY level=0 desc=0 encrypted=0\n");
        }
        printf("PROXY_OK=1\n");
        fflush(stdout);
        rc = 0;
        goto cleanup;
    }

    if (strcmp(mode, "test15_stall_srv") == 0) {
        /*
         * Server-side pending handshake-fragment timeout control (SafrSSL#53):
         * Send ONLY a 1-byte encrypted KeyUpdate handshake header fragment inside a complete TLS 1.3 record
         * to safrssl s_server, then stall without completing the 5-byte KeyUpdate message. Verify s_server
         * times out mid-handshake-message, fails closed (exit 1), and transmits 0 bytes (withholds close_notify).
         */
        TlsRecord cli_app_rec;
        if (recv_record(cli_fd, &cli_app_rec, 3000) <= 0) {
            fprintf(stderr, "proxy: test15_stall_srv failed reading client app data\n");
            goto cleanup;
        }
        const uint8_t ku_p1[1] = { 0x18 };
        TlsRecord f1;
        if (!encrypt_tls13_record(&cli_app_ks, cli_app_ks.seq++, 22, ku_p1, 1, &f1) ||
            !send_record(srv_fd, &f1)) {
            fprintf(stderr, "proxy: test15_stall_srv failed sending 1B KeyUpdate fragment\n");
            goto cleanup;
        }
        /* Wait for s_server to hit 2000ms idle timeout with HsReasmFilled > 0 and count any bytes sent! */
        struct pollfd pfd;
        pfd.fd = srv_fd;
        pfd.events = POLLIN;
        ssize_t s2c_after_stall = 0;
        uint8_t drain[256];
        int pr = poll(&pfd, 1, 3500);
        if (pr < 0) {
            fprintf(stderr, "proxy: test15_stall_srv poll failed\n");
            goto cleanup;
        }
        if (pr > 0 && (pfd.revents & POLLIN)) {
            ssize_t n = recv(srv_fd, drain, sizeof(drain), 0);
            if (n < 0) {
                fprintf(stderr, "proxy: test15_stall_srv recv failed\n");
                goto cleanup;
            }
            if (n > 0) s2c_after_stall += n;
        }
        /* Close client cleanly so s_client does not hang */
        const uint8_t cn_pt[2] = { 1, 0 };
        TlsRecord s2c_cn;
        if (encrypt_tls13_record(&cli_s2c_app_ks, cli_s2c_app_ks.seq++, 21, cn_pt, 2, &s2c_cn) &&
            send_record(cli_fd, &s2c_cn)) {
            TlsRecord cli_cn_reply;
            (void)recv_record(cli_fd, &cli_cn_reply, 3000);
        }
        printf("S2C_AFTER_STALL=%zd\nPROXY_OK=1\n", s2c_after_stall);
        fflush(stdout);
        rc = 0;
        goto cleanup;
    }

    if (strcmp(mode, "bidir_cn_cli") == 0) {
        /*
         * RFC 8446 §6.1 authenticated client reciprocal close_notify:
         * Consume client's app-data record (verifying inner_type=23 via OpenSSL 4.1.1 AEAD decrypt),
         * send an authenticated server close_notify (inner_type=21, level=1, desc=0) to safrssl s_client,
         * then decrypt s_client's reciprocal close_notify with OpenSSL 4.1.1 libcrypto AES-256-GCM
         * and prove s_client emits an authenticated close_notify (level=1, desc=0, encrypted=1).
         */
        TlsRecord cli_rec;
        uint8_t pt[MAX_REC_BODY];
        size_t pt_len = 0;
        uint8_t inner_t = 0;
        if (recv_record(cli_fd, &cli_rec, 3000) <= 0 ||
            !decrypt_tls13_record(&cli_app_ks, cli_app_ks.seq++, &cli_rec, pt, &pt_len, &inner_t) ||
            inner_t != 23) {
            fprintf(stderr, "proxy: bidir_cn_cli failed reading/decrypting client app data\n");
            goto cleanup;
        }
        const uint8_t cn_pt[2] = { 1, 0 };
        TlsRecord srv_cn_rec;
        if (!encrypt_tls13_record(&cli_s2c_app_ks, cli_s2c_app_ks.seq++, 21, cn_pt, 2, &srv_cn_rec) ||
            !send_record(cli_fd, &srv_cn_rec)) {
            fprintf(stderr, "proxy: bidir_cn_cli failed sending server close_notify\n");
            goto cleanup;
        }
        int saw_cli_cn = 0;
        if (recv_record(cli_fd, &cli_rec, 3000) > 0 && cli_rec.type == 23 &&
            decrypt_tls13_record(&cli_app_ks, cli_app_ks.seq++, &cli_rec, pt, &pt_len, &inner_t) &&
            inner_t == 21 && pt_len == 2) {
            printf("CLIENT_RECIPROCAL_CLOSE_NOTIFY level=%u desc=%u encrypted=1\n",
                   (unsigned)pt[0], (unsigned)pt[1]);
            fflush(stdout);
            if (pt[0] == 1 && pt[1] == 0) saw_cli_cn = 1;
        }
        if (!saw_cli_cn) {
            printf("CLIENT_RECIPROCAL_CLOSE_NOTIFY level=0 desc=0 encrypted=0\n");
        }
        /* Forward authenticated client close_notify to s_server so s_server exits cleanly */
        TlsRecord c2s_cn;
        if (encrypt_tls13_record(&cli_app_ks, 0, 21, cn_pt, 2, &c2s_cn)) {
            (void)send_record(srv_fd, &c2s_cn);
        }
        printf("PROXY_OK=1\n");
        fflush(stdout);
        rc = 0;
        goto cleanup;
    }

    fprintf(stderr, "proxy: unknown mode '%s'\n", mode);

cleanup:
    OPENSSL_cleanse(&secrets, sizeof(secrets));
    OPENSSL_cleanse(&srv_hs_ks, sizeof(srv_hs_ks));
    OPENSSL_cleanse(&cli_hs_ks, sizeof(cli_hs_ks));
    OPENSSL_cleanse(&srv_app_ks, sizeof(srv_app_ks));
    OPENSSL_cleanse(&cli_app_ks, sizeof(cli_app_ks));
    OPENSSL_cleanse(&cli_s2c_app_ks, sizeof(cli_s2c_app_ks));
    free(flight1);
    close(cli_fd);
    close(srv_fd);
    return rc;
}
