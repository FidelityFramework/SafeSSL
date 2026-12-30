/*
 * SafrSSL#15 Tranche 2: ISO C11 BoringSSL BoGo Shim
 * Links strictly against build/libssl.so.3 and build/libcrypto.so.3 via
 * curated OpenSSL 3.5+ headers (include/openssl/ssl.h, include/openssl/safrssl.h).
 *
 * Implements the BoGo shim dispatcher wire protocol:
 *   - Responds "No\n" to -is-handshaker-supported.
 *   - Connects via TCP to 127.0.0.1 (or ::1 with -ipv6) on -port.
 *   - Immediately transmits 8-byte little-endian uint64_t -shim-id.
 *   - Runs TLS 1.3 handshake, optional exporter/KeyUpdate, 0xFF XOR echo loop,
 *     and clean SSL_shutdown.
 *   - Returns exit code 89 (BoGo unimplemented) for explicitly out-of-scope
 *     features (DTLS, QUIC mock transport, ECH, PAKE, TLS <= 1.2 options,
 *     and unimplemented assertion flags).
 *   - Supports -safrssl-ccs-selftest for deterministic BIO_s_mem wire-level
 *     verification of RFC 8446 D.4 CCS ordering, QUIC exclusion, and slot reuse.
 *   - Prints "--- DONE ---" to stderr on exit so BoGo can separate ASan output.
 */
#define _POSIX_C_SOURCE 200809L
#include <openssl/ssl.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/x509.h>
#include <openssl/safrssl.h>

#include <arpa/inet.h>
#include <errno.h>
#include <inttypes.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define BOGO_EXIT_UNIMPLEMENTED 89

static const unsigned char kMiddleboxCcs[6] = { 0x14, 0x03, 0x03, 0x00, 0x01, 0x01 };

static void print_done_delimiter(void) {
    fprintf(stderr, "--- DONE ---\n");
    fflush(stderr);
}

static void print_safrssl_errors(const char *ctx) {
    unsigned long err;
    int any = 0;
    while ((err = ERR_get_error()) != 0) {
        any = 1;
        int lib = ERR_GET_LIB(err);
        int rsn = ERR_GET_REASON(err);
        char buf[256];
        ERR_error_string_n(err, buf, sizeof(buf));
        fprintf(stderr, "SAFRSSL_ERR ctx=%s lib=%d reason=%d msg=%s\n", ctx, lib, rsn, buf);
    }
    if (!any) {
        fprintf(stderr, "SAFRSSL_ERR ctx=%s none\n", ctx);
    }
}

static void print_ssl_failure(SSL *ssl, const char *ctx) {
    if (ssl != NULL) {
        int qalert = SAFRSSL_SSL_get_quic_alert(ssl);
        if (qalert > 0) {
            fprintf(stderr, "SAFRSSL_ALERT ctx=%s alert=%d;\n", ctx, qalert & 0xFF);
        }
    }
    print_safrssl_errors(ctx);
}

static int parse_int_arg(const char *s, int *out) {
    if (!s || !*s) return 0;
    errno = 0;
    char *end = NULL;
    long v = strtol(s, &end, 10);
    if (errno != 0 || end == s || *end != '\0' || v < INT32_MIN || v > INT32_MAX) return 0;
    *out = (int)v;
    return 1;
}

static int parse_u64_arg(const char *s, uint64_t *out) {
    if (!s || !*s) return 0;
    errno = 0;
    char *end = NULL;
    unsigned long long v = strtoull(s, &end, 10);
    if (errno != 0 || end == s || *end != '\0') return 0;
    *out = (uint64_t)v;
    return 1;
}

static int curve_id_to_name(int cid, const char **name_out) {
    switch (cid) {
        case 0x11ec: *name_out = "X25519MLKEM768"; return 1;
        case 0x0202: *name_out = "MLKEM1024"; return 1;
        case 0x0201: *name_out = "MLKEM768"; return 1;
        /* Classical groups passed through so SafrSSL rejects with ERR_R_UNSUPPORTED */
        case 23: *name_out = "P-256"; return 1;
        case 24: *name_out = "P-384"; return 1;
        case 25: *name_out = "P-521"; return 1;
        case 29: *name_out = "X25519"; return 1;
        default: return 0;
    }
}

static const char *cipher_id_to_name(int cid) {
    switch (cid) {
        case 0x1301: return "TLS_AES_128_GCM_SHA256";
        case 0x1302: return "TLS_AES_256_GCM_SHA384";
        case 0x1303: return "TLS_CHACHA20_POLY1305_SHA256";
        default: return NULL;
    }
}

static int sigalg_id_to_name(int sid, const char **name_out) {
    switch (sid) {
        case 0x0904: *name_out = "ML-DSA-44"; return 1;
        case 0x0905: *name_out = "ML-DSA-65"; return 1;
        case 0x0906: *name_out = "ML-DSA-87"; return 1;
        default: return 0;
    }
}

static int sigalg_name_to_wire(const char *name) {
    if (!name) return 0;
    if (strcmp(name, "ML-DSA-44") == 0 || strcmp(name, "MLDSA44") == 0) return 0x0904;
    if (strcmp(name, "ML-DSA-65") == 0 || strcmp(name, "MLDSA65") == 0) return 0x0905;
    if (strcmp(name, "ML-DSA-87") == 0 || strcmp(name, "MLDSA87") == 0) return 0x0906;
    return 0;
}

typedef struct {
    int port;
    int ipv6;
    uint64_t shim_id;
    int is_server;
    int resume_count;
    int min_version;
    int max_version;
    int expect_version;
    int expect_curve_id;
    int expect_cipher;
    int require_any_client_cert;
    int verify_peer;
    int verify_fail;
    int shim_shuts_down;
    int check_close_notify;
    int key_update;
    int key_update_before_read;
    int export_keying_material;
    int use_export_context;
    const char *export_label;
    const char *export_context;
    const char *cert_file;
    const char *key_file;
    const char *trust_cert;
    const char *host_name;
    const char *expect_server_name;
    int expect_no_server_name;
    const char *cipher;
    const char *advertise_alpn;
    const char *select_alpn;
    const char *expect_alpn;
    int curves[32];
    int curves_len;
    int verify_prefs[16];
    int verify_prefs_len;
    int signing_prefs[16];
    int signing_prefs_len;
    int tls13_ciphers[16];
    int tls13_ciphers_len;
    int read_size;
    int is_handshaker_supported;
    int allow_aes128_opt_in;
    int ccs_selftest;
    int expect_peer_sigalg;
    int expect_no_peer_cert;
    int shim_writes_first;
    int repeat_shim_initial_write;
} ShimConfig;

static int parse_int_list_append(const char *s, int *arr, int *len, int cap) {
    int v = 0;
    if (!parse_int_arg(s, &v)) return 0;
    if (*len >= cap) return 0;
    arr[(*len)++] = v;
    return 1;
}

static int connect_to_runner(const ShimConfig *cfg) {
    struct sockaddr_storage addr;
    socklen_t addr_len = 0;
    memset(&addr, 0, sizeof(addr));
    if (cfg->ipv6) {
        struct sockaddr_in6 *s6 = (struct sockaddr_in6 *)&addr;
        s6->sin6_family = AF_INET6;
        s6->sin6_port = htons((uint16_t)cfg->port);
        if (inet_pton(AF_INET6, "::1", &s6->sin6_addr) != 1) return -1;
        addr_len = sizeof(*s6);
    } else {
        struct sockaddr_in *s4 = (struct sockaddr_in *)&addr;
        s4->sin_family = AF_INET;
        s4->sin_port = htons((uint16_t)cfg->port);
        if (inet_pton(AF_INET, "127.0.0.1", &s4->sin_addr) != 1) return -1;
        addr_len = sizeof(*s4);
    }
    int fd = socket(addr.ss_family, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    int nodelay = 1;
    (void)setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &nodelay, sizeof(nodelay));
    if (connect(fd, (const struct sockaddr *)&addr, addr_len) != 0) {
        fprintf(stderr, "connect failed: %s\n", strerror(errno));
        close(fd);
        return -1;
    }
    /* Transmit 8-byte little-endian shim-id header required by BoGo dispatcher */
    unsigned char hdr[8];
    uint64_t id = cfg->shim_id;
    for (int i = 0; i < 8; i++) {
        hdr[i] = (unsigned char)((id >> (8 * i)) & 0xFFU);
    }
    size_t sent = 0;
    while (sent < sizeof(hdr)) {
        ssize_t n = send(fd, hdr + sent, sizeof(hdr) - sent, 0);
        if (n <= 0) {
            if (n < 0 && errno == EINTR) continue;
            fprintf(stderr, "send shim-id failed: %s\n", strerror(errno));
            close(fd);
            return -1;
        }
        sent += (size_t)n;
    }
    return fd;
}

static int ssl_write_all(SSL *ssl, const unsigned char *buf, size_t len) {
    size_t off = 0;
    while (off < len) {
        int chunk = (len - off > 16384) ? 16384 : (int)(len - off);
        int n = SSL_write(ssl, buf + off, chunk);
        if (n <= 0) {
            int err = SSL_get_error(ssl, n);
            fprintf(stderr, "SSL_write failed rc=%d ssl_err=%d\n", n, err);
            print_ssl_failure(ssl, "SSL_write");
            return -1;
        }
        off += (size_t)n;
    }
    return 1;
}

static int build_group_list(const ShimConfig *cfg, char *out, size_t out_cap) {
    if (cfg->curves_len == 0) return 0;
    size_t pos = 0;
    out[0] = '\0';
    for (int i = 0; i < cfg->curves_len; i++) {
        const char *name = NULL;
        if (!curve_id_to_name(cfg->curves[i], &name)) {
            fprintf(stderr, "SAFRSSL_ERR ctx=curves unsupported_curve_id=0x%x\n", cfg->curves[i]);
            return -1;
        }
        size_t nlen = strlen(name);
        if (pos + (pos > 0 ? 1 : 0) + nlen + 1 > out_cap) return -1;
        if (pos > 0) out[pos++] = ':';
        memcpy(out + pos, name, nlen);
        pos += nlen;
        out[pos] = '\0';
    }
    return 1;
}

static int build_ciphersuite_list(const ShimConfig *cfg, char *out, size_t out_cap, int *requests_aes128) {
    *requests_aes128 = 0;
    if (cfg->tls13_ciphers_len == 0) return 0;
    size_t pos = 0;
    out[0] = '\0';
    for (int i = 0; i < cfg->tls13_ciphers_len; i++) {
        const char *name = cipher_id_to_name(cfg->tls13_ciphers[i]);
        if (!name) {
            fprintf(stderr, "SAFRSSL_ERR ctx=tls13_ciphers unsupported_id=0x%x\n", cfg->tls13_ciphers[i]);
            return -1;
        }
        if (cfg->tls13_ciphers[i] == 0x1301) *requests_aes128 = 1;
        size_t nlen = strlen(name);
        if (pos + (pos > 0 ? 1 : 0) + nlen + 1 > out_cap) return -1;
        if (pos > 0) out[pos++] = ':';
        memcpy(out + pos, name, nlen);
        pos += nlen;
        out[pos] = '\0';
    }
    return 1;
}

static SSL_CTX *setup_ctx(const ShimConfig *cfg) {
    const SSL_METHOD *meth = cfg->is_server ? TLS_server_method() : TLS_client_method();
    SSL_CTX *ctx = SSL_CTX_new(meth);
    if (!ctx) {
        print_safrssl_errors("SSL_CTX_new");
        return NULL;
    }

    int requests_aes128 = 0;
    char cs_buf[256];
    int cs_rc = build_ciphersuite_list(cfg, cs_buf, sizeof(cs_buf), &requests_aes128);
    if (cs_rc < 0) {
        SSL_CTX_free(ctx);
        return NULL;
    }
    /* SAFRSSL-ADL-10: authorize Tier Amber strictly from explicit opt-in flag */
    if (cfg->allow_aes128_opt_in) {
        if (SAFRSSL_SSL_CTX_set_amber_opt_in(ctx, SAFRSSL_OPT_ALLOW_AES_128_GCM) != 1) {
            print_safrssl_errors("SAFRSSL_SSL_CTX_set_amber_opt_in");
            SSL_CTX_free(ctx);
            return NULL;
        }
    }
    if (cs_rc > 0) {
        if (SSL_CTX_set_ciphersuites(ctx, cs_buf) != 1) {
            print_safrssl_errors("SSL_CTX_set_ciphersuites");
            SSL_CTX_free(ctx);
            return NULL;
        }
        if (cfg->allow_aes128_opt_in && requests_aes128) {
            int warn = SAFRSSL_SSL_CTX_get_last_warning(ctx);
            if (warn != SAFRSSL_WARN_GROVER_128_MARGIN) {
                fprintf(stderr, "SAFRSSL_ERR ctx=amber_warning missing_grover_128_warning got=%d want=%d\n",
                        warn, SAFRSSL_WARN_GROVER_128_MARGIN);
                SSL_CTX_free(ctx);
                return NULL;
            }
        }
    }

    /* BoGo -cipher flag (classical suites rejected fail-closed by SafrSSL) */
    if (cfg->cipher != NULL && cfg->cipher[0] != '\0') {
        if (SSL_CTX_set_cipher_list(ctx, cfg->cipher) != 1) {
            print_safrssl_errors("SSL_CTX_set_cipher_list");
            SSL_CTX_free(ctx);
            return NULL;
        }
    }

    /* Protocol versions: TLS <= 1.2 rejected fail-closed by SafrSSL */
    if (cfg->min_version != 0) {
        if (SSL_CTX_set_min_proto_version(ctx, cfg->min_version) != 1) {
            print_safrssl_errors("SSL_CTX_set_min_proto_version");
            SSL_CTX_free(ctx);
            return NULL;
        }
    }
    if (cfg->max_version != 0) {
        if (SSL_CTX_set_max_proto_version(ctx, cfg->max_version) != 1) {
            print_safrssl_errors("SSL_CTX_set_max_proto_version");
            SSL_CTX_free(ctx);
            return NULL;
        }
    }

    /* Named groups */
    char grp_buf[256];
    int grp_rc = build_group_list(cfg, grp_buf, sizeof(grp_buf));
    if (grp_rc < 0) {
        SSL_CTX_free(ctx);
        return NULL;
    }
    if (grp_rc > 0) {
        if (SSL_CTX_set1_groups_list(ctx, grp_buf) != 1) {
            print_safrssl_errors("SSL_CTX_set1_groups_list");
            SSL_CTX_free(ctx);
            return NULL;
        }
    }

    /* BoGo -verify-prefs controls peer signature_algorithms via SSL_CTX_set1_sigalgs_list.
     * -signing-prefs selects local CertificateVerify signing schemes; validate every requested code
     * fail-closed (exit 89 on unsupported/classical) without clobbering peer verification prefs. */
    if (cfg->signing_prefs_len > 0) {
        for (int si = 0; si < cfg->signing_prefs_len; si++) {
            const char *sn = NULL;
            if (!sigalg_id_to_name(cfg->signing_prefs[si], &sn)) {
                fprintf(stderr, "UNIMPLEMENTED unsupported_signing_pref=0x%x\n", (unsigned)cfg->signing_prefs[si]);
                SSL_CTX_free(ctx);
                exit(BOGO_EXIT_UNIMPLEMENTED);
            }
        }
    }
    if (cfg->verify_prefs_len > 0) {
        char sig_buf[256];
        size_t off = 0;
        for (int si = 0; si < cfg->verify_prefs_len; si++) {
            const char *sn = NULL;
            if (!sigalg_id_to_name(cfg->verify_prefs[si], &sn)) {
                fprintf(stderr, "UNIMPLEMENTED unsupported_sigalg=0x%x\n", (unsigned)cfg->verify_prefs[si]);
                SSL_CTX_free(ctx);
                exit(BOGO_EXIT_UNIMPLEMENTED);
            }
            size_t nl = strlen(sn);
            if (off + (off > 0 ? 1 : 0) + nl + 1 > sizeof(sig_buf)) {
                SSL_CTX_free(ctx);
                return NULL;
            }
            if (off > 0) sig_buf[off++] = ':';
            memcpy(sig_buf + off, sn, nl);
            off += nl;
        }
        sig_buf[off] = '\0';
        if (SSL_CTX_set1_sigalgs_list(ctx, sig_buf) != 1) {
            print_safrssl_errors("SSL_CTX_set1_sigalgs_list");
            SSL_CTX_free(ctx);
            return NULL;
        }
    }

    /* Certificates & keys */
    if (cfg->cert_file) {
        if (SSL_CTX_use_certificate_chain_file(ctx, cfg->cert_file) != 1) {
            print_safrssl_errors("SSL_CTX_use_certificate_chain_file");
            SSL_CTX_free(ctx);
            return NULL;
        }
    }
    if (cfg->key_file) {
        if (SSL_CTX_use_PrivateKey_file(ctx, cfg->key_file, SSL_FILETYPE_PEM) != 1) {
            print_safrssl_errors("SSL_CTX_use_PrivateKey_file");
            SSL_CTX_free(ctx);
            return NULL;
        }
    }
    if (cfg->cert_file && cfg->key_file) {
        if (SSL_CTX_check_private_key(ctx) != 1) {
            print_safrssl_errors("SSL_CTX_check_private_key");
            SSL_CTX_free(ctx);
            return NULL;
        }
    }

    /* Trust store & peer verification */
    if (!cfg->is_server && cfg->resume_count > 0) {
        (void)SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_CLIENT);
    }
    if (cfg->trust_cert) {
        if (SSL_CTX_load_verify_locations(ctx, cfg->trust_cert, NULL) != 1) {
            print_safrssl_errors("SSL_CTX_load_verify_locations");
            SSL_CTX_free(ctx);
            return NULL;
        }
    }
    int vmode = SSL_VERIFY_NONE;
    if (cfg->is_server) {
        if (cfg->require_any_client_cert) {
            vmode = SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT;
        } else if (cfg->verify_peer) {
            vmode = SSL_VERIFY_PEER;
        }
    } else {
        if (cfg->trust_cert || cfg->verify_peer) {
            vmode = SSL_VERIFY_PEER;
        }
    }
    SSL_CTX_set_verify(ctx, vmode, NULL);

    /* ALPN: BoGo passes raw length-prefixed wire bytes directly on argv */
    if (cfg->advertise_alpn && cfg->advertise_alpn[0] != '\0') {
        size_t al = strlen(cfg->advertise_alpn);
        int arc = SSL_CTX_set_alpn_protos(ctx, (const unsigned char *)cfg->advertise_alpn, (unsigned int)al);
        if (arc != 0) {
            print_safrssl_errors("SSL_CTX_set_alpn_protos");
            SSL_CTX_free(ctx);
            return NULL;
        }
    }

    return ctx;
}

static int run_one_connection(SSL_CTX *ctx, const ShimConfig *cfg, SSL_SESSION **saved_sess) {
    int fd = connect_to_runner(cfg);
    if (fd < 0) return 1;

    SSL *ssl = SSL_new(ctx);
    if (!ssl) {
        print_safrssl_errors("SSL_new");
        close(fd);
        return 1;
    }

    int rc = 1;
    if (!cfg->is_server && saved_sess && *saved_sess != NULL) {
        if (SSL_set_session(ssl, *saved_sess) != 1) {
            print_ssl_failure(ssl, "SSL_set_session");
            goto cleanup;
        }
        SSL_SESSION_free(*saved_sess);
        *saved_sess = NULL;
    }
    if (SSL_set_fd(ssl, fd) != 1) {
        print_ssl_failure(ssl, "SSL_set_fd");
        goto cleanup;
    }

    if (!cfg->is_server && !cfg->expect_no_server_name) {
        const char *sni = (cfg->host_name && cfg->host_name[0] != '\0') ? cfg->host_name : "test";
        if (SSL_set_tlsext_host_name(ssl, sni) != 1) {
            print_ssl_failure(ssl, "SSL_set_tlsext_host_name");
            goto cleanup;
        }
    }

    int hs_rc = cfg->is_server ? SSL_accept(ssl) : SSL_connect(ssl);
    if (hs_rc != 1) {
        int err = SSL_get_error(ssl, hs_rc);
        fprintf(stderr, "HANDSHAKE_FAIL rc=%d ssl_err=%d\n", hs_rc, err);
        print_ssl_failure(ssl, cfg->is_server ? "SSL_accept" : "SSL_connect");
        goto cleanup;
    }

    /* Post-handshake property assertions */
    if (cfg->expect_version != 0 && SSL_version(ssl) != cfg->expect_version) {
        fprintf(stderr, "EXPECT_FAIL version got=0x%x want=0x%x\n", SSL_version(ssl), cfg->expect_version);
        goto cleanup;
    }
    if (cfg->expect_curve_id != 0) {
        long ng = SSL_get_negotiated_group(ssl);
        int wire_g = (int)(ng & 0xFFFFL);
        if (wire_g != cfg->expect_curve_id) {
            fprintf(stderr, "EXPECT_FAIL curve got=0x%x want=0x%x (raw=0x%lx)\n", wire_g, cfg->expect_curve_id, ng);
            goto cleanup;
        }
    }
    if (cfg->expect_cipher != 0) {
        const char *want_name = cipher_id_to_name(cfg->expect_cipher);
        const char *got_name = SSL_CIPHER_get_name(SSL_get_current_cipher(ssl));
        if (!want_name || !got_name || strcmp(got_name, want_name) != 0) {
            fprintf(stderr, "EXPECT_FAIL cipher got='%s' want=0x%x\n",
                    got_name ? got_name : "(NONE)", cfg->expect_cipher);
            goto cleanup;
        }
    }
    if (cfg->expect_peer_sigalg != 0 || cfg->expect_no_peer_cert) {
        X509 *pc = SSL_get1_peer_certificate(ssl);
        if (cfg->expect_no_peer_cert && pc != NULL) {
            X509_free(pc);
            fprintf(stderr, "EXPECT_FAIL expected_no_peer_cert\n");
            goto cleanup;
        }
        if (cfg->expect_peer_sigalg != 0) {
            int got_alg = 0;
            const char *tname = "";
            EVP_PKEY *pk = pc ? X509_get_pubkey(pc) : NULL;
            if (pk) {
                const char *tn = EVP_PKEY_get0_type_name(pk);
                if (tn) {
                    tname = tn;
                    got_alg = sigalg_name_to_wire(tn);
                }
            }
            if (got_alg != cfg->expect_peer_sigalg) {
                fprintf(stderr, "EXPECT_FAIL peer_sigalg got=0x%x(%s) want=0x%x\n",
                        got_alg, tname, cfg->expect_peer_sigalg);
                if (pk) EVP_PKEY_free(pk);
                if (pc) X509_free(pc);
                goto cleanup;
            }
            if (pk) EVP_PKEY_free(pk);
        }
        if (pc) X509_free(pc);
    }
    if (cfg->expect_server_name) {
        const char *sn = SSL_get_servername(ssl, TLSEXT_NAMETYPE_host_name);
        if (!sn || strcmp(sn, cfg->expect_server_name) != 0) {
            fprintf(stderr, "EXPECT_FAIL server_name got='%s' want='%s'\n", sn ? sn : "", cfg->expect_server_name);
            goto cleanup;
        }
    }
    if (cfg->expect_no_server_name) {
        const char *sn = SSL_get_servername(ssl, TLSEXT_NAMETYPE_host_name);
        if (sn && sn[0] != '\0') {
            fprintf(stderr, "EXPECT_FAIL expected_no_server_name got='%s'\n", sn);
            goto cleanup;
        }
    }
    if (cfg->expect_alpn) {
        const unsigned char *adata = NULL;
        unsigned int alen = 0;
        SSL_get0_alpn_selected(ssl, &adata, &alen);
        size_t want_len = strlen(cfg->expect_alpn);
        if (alen != want_len || (want_len > 0 && memcmp(adata, cfg->expect_alpn, want_len) != 0)) {
            fprintf(stderr, "EXPECT_FAIL alpn got='%.*s' want='%s'\n", (int)alen, adata ? (const char *)adata : "", cfg->expect_alpn);
            goto cleanup;
        }
    }
    if (cfg->export_keying_material > 0) {
        size_t elen = (size_t)cfg->export_keying_material;
        unsigned char *ebuf = (unsigned char *)malloc(elen);
        if (!ebuf) goto cleanup;
        const char *lbl = cfg->export_label ? cfg->export_label : "";
        const char *ctx_s = cfg->export_context ? cfg->export_context : "";
        if (SSL_export_keying_material(
                ssl, ebuf, elen,
                lbl, strlen(lbl),
                (const unsigned char *)ctx_s, strlen(ctx_s),
                cfg->use_export_context) != 1) {
            print_ssl_failure(ssl, "SSL_export_keying_material");
            OPENSSL_cleanse(ebuf, elen);
            free(ebuf);
            goto cleanup;
        }
        int wrc = ssl_write_all(ssl, ebuf, elen);
        OPENSSL_cleanse(ebuf, elen);
        free(ebuf);
        if (wrc != 1) goto cleanup;
    }

    if (cfg->shim_writes_first) {
        static const unsigned char kHello[] = "hello";
        int reps = cfg->repeat_shim_initial_write > 0 ? cfg->repeat_shim_initial_write : 1;
        for (int i = 0; i < reps; i++) {
            if (ssl_write_all(ssl, kHello, sizeof(kHello) - 1) != 1) goto cleanup;
        }
    }

    if (!cfg->shim_shuts_down) {
        size_t rsz = (cfg->read_size > 0 && cfg->read_size <= 65536) ? (size_t)cfg->read_size : 512;
        unsigned char *buf = (unsigned char *)malloc(rsz);
        if (!buf) goto cleanup;
        for (;;) {
            if (cfg->key_update_before_read) {
                if (SSL_key_update(ssl, SSL_KEY_UPDATE_NOT_REQUESTED) != 1) {
                    print_ssl_failure(ssl, "SSL_key_update_before_read");
                    OPENSSL_cleanse(buf, rsz);
                    free(buf);
                    goto cleanup;
                }
            }
            int n = SSL_read(ssl, buf, (int)rsz);
            int err = SSL_get_error(ssl, n);
            if (err == SSL_ERROR_ZERO_RETURN || (n == 0 && err == SSL_ERROR_SYSCALL)) {
                break;
            }
            if (err != SSL_ERROR_NONE || n <= 0) {
                fprintf(stderr, "SSL_read failed n=%d ssl_err=%d\n", n, err);
                print_ssl_failure(ssl, "SSL_read");
                OPENSSL_cleanse(buf, rsz);
                free(buf);
                goto cleanup;
            }
            if (cfg->key_update) {
                if (SSL_key_update(ssl, SSL_KEY_UPDATE_NOT_REQUESTED) != 1) {
                    print_ssl_failure(ssl, "SSL_key_update");
                    OPENSSL_cleanse(buf, rsz);
                    free(buf);
                    goto cleanup;
                }
            }
            for (int i = 0; i < n; i++) buf[i] ^= 0xFFU;
            if (ssl_write_all(ssl, buf, (size_t)n) != 1) {
                OPENSSL_cleanse(buf, rsz);
                free(buf);
                goto cleanup;
            }
        }
        OPENSSL_cleanse(buf, rsz);
        free(buf);
    }

    if (!cfg->is_server && cfg->resume_count > 0 && saved_sess != NULL) {
        SSL_SESSION *got = SSL_get1_session(ssl);
        if (got != NULL) {
            if (*saved_sess != NULL) SSL_SESSION_free(*saved_sess);
            *saved_sess = got;
        }
    }

    int sd = SSL_shutdown(ssl);
    if (cfg->shim_shuts_down && cfg->check_close_notify && sd == 0) {
        sd = SSL_shutdown(ssl);
    }
    if (sd < 0) {
        fprintf(stderr, "SSL_shutdown failed sd=%d\n", sd);
        print_ssl_failure(ssl, "SSL_shutdown");
        goto cleanup;
    }

    rc = 0;
cleanup:
    SSL_free(ssl);
    close(fd);
    return rc;
}

/* ============================================================================
 * Deterministic BIO_s_mem wire-level RFC 8446 D.4 CCS Self-Test
 * ============================================================================ */

static size_t bio_drain_all(BIO *b, unsigned char *out, size_t cap) {
    size_t total = 0;
    while (total < cap) {
        int pend = BIO_pending(b);
        if (pend <= 0) break;
        int want = (int)((cap - total < (size_t)pend) ? (cap - total) : (size_t)pend);
        int n = BIO_read(b, out + total, want);
        if (n <= 0) break;
        total += (size_t)n;
    }
    return total;
}

static int bio_forward_all(BIO *src, BIO *dst) {
    unsigned char tmp[16384];
    size_t moved = 0;
    for (;;) {
        int pend = BIO_pending(src);
        if (pend <= 0) break;
        int want = pend > (int)sizeof(tmp) ? (int)sizeof(tmp) : pend;
        int n = BIO_read(src, tmp, want);
        if (n <= 0) break;
        int w = BIO_write(dst, tmp, n);
        if (w != n) return -1;
        moved += (size_t)w;
    }
    return (int)moved;
}

static int count_ccs_records(const unsigned char *wire, size_t len, size_t *first_ccs_off, int *bad_framing) {
    size_t pos = 0;
    int ccs_count = 0;
    *first_ccs_off = 0;
    *bad_framing = 0;
    while (pos < len) {
        if (len - pos < 5) { *bad_framing = 1; break; }
        unsigned char rtype = wire[pos];
        size_t rlen = ((size_t)wire[pos + 3] << 8) | (size_t)wire[pos + 4];
        if (5 + rlen > len - pos) { *bad_framing = 1; break; }
        if (rtype == 0x14) {
            if (ccs_count == 0) *first_ccs_off = pos;
            if (rlen != 1 || wire[pos + 1] != 0x03 || wire[pos + 2] != 0x03 || wire[pos + 5] != 0x01) {
                *bad_framing = 1;
            }
            ccs_count++;
        }
        pos += 5 + rlen;
    }
    return ccs_count;
}

static int verify_one_bio_handshake_ccs(
    SSL_CTX *cctx,
    SSL_CTX *sctx,
    const char *label,
    int is_reuse)
{
    int ok = 0;
    unsigned char *wire = (unsigned char *)malloc(262144);
    if (!wire) return 0;

    SSL *cli = SSL_new(cctx);
    SSL *srv = SSL_new(sctx);
    if (!cli || !srv) {
        if (cli) SSL_free(cli);
        if (srv) SSL_free(srv);
        free(wire);
        return 0;
    }

    BIO *c2s_w = BIO_new(BIO_s_mem());
    BIO *c2s_r = BIO_new(BIO_s_mem());
    BIO *s2c_w = BIO_new(BIO_s_mem());
    BIO *s2c_r = BIO_new(BIO_s_mem());
    if (!c2s_w || !c2s_r || !s2c_w || !s2c_r) {
        if (c2s_w) BIO_free(c2s_w);
        if (c2s_r) BIO_free(c2s_r);
        if (s2c_w) BIO_free(s2c_w);
        if (s2c_r) BIO_free(s2c_r);
        SSL_free(cli);
        SSL_free(srv);
        free(wire);
        return 0;
    }
    SSL_set_bio(cli, s2c_r, c2s_w);
    SSL_set_bio(srv, c2s_r, s2c_w);
    (void)SSL_set_tlsext_host_name(cli, "test");

    /* 1. Client CH1 flight: must start with 0x16 and carry ZERO CCS records */
    int cr = SSL_connect(cli);
    if (cr == 1 || SSL_get_error(cli, cr) != SSL_ERROR_WANT_READ) {
        fprintf(stderr, "CCS_SELFTEST_FAIL %s_ch1_state cr=%d err=%d\n", label, cr, SSL_get_error(cli, cr));
        goto done;
    }
    size_t ch1_len = bio_drain_all(c2s_w, wire, 262144);
    size_t first_off = 0;
    int bad = 0;
    if (ch1_len < 5 || wire[0] != 0x16 || count_ccs_records(wire, ch1_len, &first_off, &bad) != 0 || bad) {
        fprintf(stderr, "CCS_SELFTEST_FAIL %s_ch1_ccs len=%zu bad=%d\n", label, ch1_len, bad);
        goto done;
    }
    if (BIO_write(c2s_r, wire, (int)ch1_len) != (int)ch1_len) goto done;

    /* 2. Server flight: rec 1 = SH (0x16 0x03 0x03), rec 2 = exact 6-byte CCS, rec 3+ = 0x17, ZERO extra CCS */
    int sr = SSL_accept(srv);
    if (sr == 1 || SSL_get_error(srv, sr) != SSL_ERROR_WANT_READ) {
        fprintf(stderr, "CCS_SELFTEST_FAIL %s_srv_state sr=%d err=%d\n", label, sr, SSL_get_error(srv, sr));
        goto done;
    }
    size_t sf_len = bio_drain_all(s2c_w, wire, 262144);
    if (sf_len < 11 || wire[0] != 0x16 || wire[1] != 0x03 || wire[2] != 0x03) {
        fprintf(stderr, "CCS_SELFTEST_FAIL %s_srv_sh len=%zu\n", label, sf_len);
        goto done;
    }
    size_t sh_rec_len = 5 + (((size_t)wire[3] << 8) | (size_t)wire[4]);
    int sf_ccs = count_ccs_records(wire, sf_len, &first_off, &bad);
    if (bad || sf_ccs != 1 || first_off != sh_rec_len || sh_rec_len + 6 > sf_len ||
        memcmp(wire + sh_rec_len, kMiddleboxCcs, 6) != 0 ||
        (sh_rec_len + 6 < sf_len && wire[sh_rec_len + 6] != 0x17)) {
        fprintf(stderr, "CCS_SELFTEST_FAIL %s%s srv_ccs=%d off=%zu sh=%zu bad=%d\n",
                is_reuse ? "slot_reuse " : "", label, sf_ccs, first_off, sh_rec_len, bad);
        goto done;
    }
    if (BIO_write(s2c_r, wire, (int)sf_len) != (int)sf_len) goto done;

    /* 3. Client second flight: rec 1 = exact 6-byte CCS, rec 2+ = 0x17, ZERO extra CCS */
    cr = SSL_connect(cli);
    if (cr != 1) {
        fprintf(stderr, "CCS_SELFTEST_FAIL %s_cli_finish cr=%d err=%d\n", label, cr, SSL_get_error(cli, cr));
        print_ssl_failure(cli, "selftest_cli_finish");
        goto done;
    }
    size_t cf2_len = bio_drain_all(c2s_w, wire, 262144);
    int cf2_ccs = count_ccs_records(wire, cf2_len, &first_off, &bad);
    if (bad || cf2_ccs != 1 || first_off != 0 || cf2_len < 11 ||
        memcmp(wire, kMiddleboxCcs, 6) != 0 || wire[6] != 0x17) {
        fprintf(stderr, "CCS_SELFTEST_FAIL %s%s cli_ccs=%d off=%zu len=%zu bad=%d\n",
                is_reuse ? "slot_reuse " : "", label, cf2_ccs, first_off, cf2_len, bad);
        goto done;
    }
    if (BIO_write(c2s_r, wire, (int)cf2_len) != (int)cf2_len) goto done;

    sr = SSL_accept(srv);
    if (sr != 1) {
        fprintf(stderr, "CCS_SELFTEST_FAIL %s_srv_finish sr=%d err=%d\n", label, sr, SSL_get_error(srv, sr));
        goto done;
    }

    /* 4. Post-handshake KeyUpdate + SSL_write on both sides: ZERO CCS records */
    if (SSL_key_update(cli, SSL_KEY_UPDATE_NOT_REQUESTED) != 1 ||
        SSL_key_update(srv, SSL_KEY_UPDATE_NOT_REQUESTED) != 1) {
        fprintf(stderr, "CCS_SELFTEST_FAIL %s_key_update\n", label);
        goto done;
    }
    static const unsigned char kPing[] = "ping";
    if (SSL_write(cli, kPing, 4) != 4 || SSL_write(srv, kPing, 4) != 4) {
        fprintf(stderr, "CCS_SELFTEST_FAIL %s_post_hs_write\n", label);
        goto done;
    }
    size_t post_c = bio_drain_all(c2s_w, wire, 262144);
    if (count_ccs_records(wire, post_c, &first_off, &bad) != 0 || bad) {
        fprintf(stderr, "CCS_SELFTEST_FAIL %s_post_hs_cli_ccs bad=%d\n", label, bad);
        goto done;
    }
    size_t post_s = bio_drain_all(s2c_w, wire, 262144);
    if (count_ccs_records(wire, post_s, &first_off, &bad) != 0 || bad) {
        fprintf(stderr, "CCS_SELFTEST_FAIL %s_post_hs_srv_ccs bad=%d\n", label, bad);
        goto done;
    }
    ok = 1;

done:
    SSL_free(cli);
    SSL_free(srv);
    free(wire);
    return ok;
}

static int run_ccs_selftest(const ShimConfig *cfg) {
    if (!cfg->cert_file || !cfg->key_file || !cfg->trust_cert) {
        fprintf(stderr, "CCS_SELFTEST_FAIL missing_cert_key_or_trust\n");
        return 1;
    }

    SSL_CTX *sctx = SSL_CTX_new(TLS_server_method());
    SSL_CTX *cctx = SSL_CTX_new(TLS_client_method());
    SSL_CTX *cctx_untrusted = SSL_CTX_new(TLS_client_method());
    SSL_CTX *qsctx = SSL_CTX_new(TLS_server_method());
    SSL_CTX *qcctx = SSL_CTX_new(TLS_client_method());
    int rc = 1;
    unsigned char *wire = (unsigned char *)malloc(262144);
    if (!sctx || !cctx || !cctx_untrusted || !qsctx || !qcctx || !wire) goto cleanup;

    if (SSL_CTX_use_certificate_chain_file(sctx, cfg->cert_file) != 1 ||
        SSL_CTX_use_PrivateKey_file(sctx, cfg->key_file, SSL_FILETYPE_PEM) != 1 ||
        SSL_CTX_check_private_key(sctx) != 1 ||
        SSL_CTX_load_verify_locations(cctx, cfg->trust_cert, NULL) != 1) {
        print_safrssl_errors("selftest_creds");
        fprintf(stderr, "CCS_SELFTEST_FAIL creds\n");
        goto cleanup;
    }
    SSL_CTX_set_verify(cctx, SSL_VERIFY_PEER, NULL);
    SSL_CTX_set_verify(cctx_untrusted, SSL_VERIFY_PEER, NULL);

    /* Checks 1-4: Initial full handshake + post-handshake KeyUpdate/write */
    if (SSL_CTX_set1_sigalgs_list(sctx, "ML-DSA-65:ML-DSA-87") != 1) {
        fprintf(stderr, "CCS_SELFTEST_FAIL sigalgs_pos\n");
        goto cleanup;
    }
    ERR_clear_error();
    if (SSL_CTX_set1_sigalgs_list(sctx, "RSA-PSS-SHA256") != 0 ||
        ERR_GET_REASON(ERR_get_error()) != ERR_R_UNSUPPORTED) {
        fprintf(stderr, "CCS_SELFTEST_FAIL sigalgs_neg_rsa\n");
        goto cleanup;
    }
    ERR_clear_error();
    if (SSL_CTX_set1_sigalgs_list(sctx, "") != 0 ||
        ERR_GET_REASON(ERR_get_error()) != ERR_R_PASSED_INVALID_ARGUMENT) {
        fprintf(stderr, "CCS_SELFTEST_FAIL sigalgs_neg_empty\n");
        goto cleanup;
    }
    /* Discriminating client sigalgs control: ML-DSA-87 only must fail vs ML-DSA-65 server, then ML-DSA-65 succeeds */
    {
        SSL *cli = SSL_new(cctx);
        SSL *srv = SSL_new(sctx);
        BIO *c2s_w = BIO_new(BIO_s_mem());
        BIO *c2s_r = BIO_new(BIO_s_mem());
        BIO *s2c_w = BIO_new(BIO_s_mem());
        BIO *s2c_r = BIO_new(BIO_s_mem());
        if (!cli || !srv || !c2s_w || !c2s_r || !s2c_w || !s2c_r ||
            SSL_set1_sigalgs_list(cli, "ML-DSA-87") != 1) {
            if (c2s_w) BIO_free(c2s_w);
            if (c2s_r) BIO_free(c2s_r);
            if (s2c_w) BIO_free(s2c_w);
            if (s2c_r) BIO_free(s2c_r);
            if (cli) SSL_free(cli);
            if (srv) SSL_free(srv);
            fprintf(stderr, "CCS_SELFTEST_FAIL sigalgs_cli_setup\n");
            goto cleanup;
        }
        SSL_set_bio(cli, s2c_r, c2s_w);
        SSL_set_bio(srv, c2s_r, s2c_w);
        (void)SSL_set_tlsext_host_name(cli, "test");
        (void)SSL_connect(cli);
        (void)bio_forward_all(c2s_w, c2s_r);
        ERR_clear_error();
        int sr_bad = SSL_accept(srv);
        int sr_err = SSL_get_error(srv, sr_bad);
        unsigned long sr_qerr = ERR_get_error();
        SSL_free(cli);
        SSL_free(srv);
        if (sr_bad != -1 || sr_err != SSL_ERROR_SSL || sr_qerr == 0) {
            fprintf(stderr, "CCS_SELFTEST_FAIL sigalgs_cli_mismatch_not_rejected rc=%d ssl_err=%d qerr=0x%lx\n",
                    sr_bad, sr_err, sr_qerr);
            goto cleanup;
        }
    }
    if (SSL_CTX_set1_sigalgs_list(cctx, "ML-DSA-65") != 1) {
        fprintf(stderr, "CCS_SELFTEST_FAIL sigalgs_cli_pos\n");
        goto cleanup;
    }
    if (!verify_one_bio_handshake_ccs(cctx, sctx, "initial", 0)) goto cleanup;

    /* Check 7: Slot-reuse reset (MiddleboxCcsSent must reset to false on SSL_new) */
    if (!verify_one_bio_handshake_ccs(cctx, sctx, "reuse", 1)) goto cleanup;

    /* Check 5: Client encrypted fatal alert ordering (CCS must precede 0x17 alert) */
    {
        SSL *cli = SSL_new(cctx_untrusted);
        SSL *srv = SSL_new(sctx);
        BIO *c2s_w = BIO_new(BIO_s_mem());
        BIO *c2s_r = BIO_new(BIO_s_mem());
        BIO *s2c_w = BIO_new(BIO_s_mem());
        BIO *s2c_r = BIO_new(BIO_s_mem());
        if (!cli || !srv || !c2s_w || !c2s_r || !s2c_w || !s2c_r) {
            if (c2s_w) BIO_free(c2s_w);
            if (c2s_r) BIO_free(c2s_r);
            if (s2c_w) BIO_free(s2c_w);
            if (s2c_r) BIO_free(s2c_r);
            if (cli) SSL_free(cli);
            if (srv) SSL_free(srv);
            fprintf(stderr, "CCS_SELFTEST_FAIL alert_alloc\n");
            goto cleanup;
        }
        SSL_set_bio(cli, s2c_r, c2s_w);
        SSL_set_bio(srv, c2s_r, s2c_w);
        (void)SSL_set_tlsext_host_name(cli, "test");
        (void)SSL_connect(cli);
        (void)bio_forward_all(c2s_w, c2s_r);
        (void)SSL_accept(srv);
        (void)bio_forward_all(s2c_w, s2c_r);
        int cr = SSL_connect(cli);
        size_t al_len = bio_drain_all(c2s_w, wire, 262144);
        size_t first_off = 0;
        int bad = 0;
        int al_ccs = count_ccs_records(wire, al_len, &first_off, &bad);
        SSL_free(cli);
        SSL_free(srv);
        if (cr == 1 || bad || al_ccs != 1 || first_off != 0 || al_len < 11 ||
            memcmp(wire, kMiddleboxCcs, 6) != 0 || wire[6] != 0x17) {
            fprintf(stderr, "CCS_SELFTEST_FAIL alert_order cr=%d len=%zu ccs=%d off=%zu bad=%d\n",
                    cr, al_len, al_ccs, first_off, bad);
            goto cleanup;
        }
    }

    /* Check 6: QUIC exclusion (RFC 9001 §8.4): zero CCS records in QUIC flights */
    {
        if (SAFRSSL_SSL_CTX_set_quic_mode(qsctx, 1) != 1 ||
            SAFRSSL_SSL_CTX_set_quic_mode(qcctx, 1) != 1 ||
            SSL_CTX_use_certificate_chain_file(qsctx, cfg->cert_file) != 1 ||
            SSL_CTX_use_PrivateKey_file(qsctx, cfg->key_file, SSL_FILETYPE_PEM) != 1 ||
            SSL_CTX_load_verify_locations(qcctx, cfg->trust_cert, NULL) != 1) {
            fprintf(stderr, "CCS_SELFTEST_FAIL quic_setup\n");
            goto cleanup;
        }
        SSL_CTX_set_verify(qcctx, SSL_VERIFY_PEER, NULL);
        static const unsigned char kAlpnH3[] = { 2, 'h', '3' };
        static const unsigned char kTp[] = { 0x04, 0x02, 0x40, 0x00 };
        SSL_CTX_set_alpn_protos(qcctx, kAlpnH3, sizeof(kAlpnH3));
        SSL_CTX_set_alpn_protos(qsctx, kAlpnH3, sizeof(kAlpnH3));
        SSL *qcli = SSL_new(qcctx);
        SSL *qsrv = SSL_new(qsctx);
        if (!qcli || !qsrv) {
            if (qcli) SSL_free(qcli);
            if (qsrv) SSL_free(qsrv);
            fprintf(stderr, "CCS_SELFTEST_FAIL quic_alloc\n");
            goto cleanup;
        }
        (void)SSL_set_tlsext_host_name(qcli, "test");
        (void)SAFRSSL_SSL_set_quic_transport_params(qcli, kTp, sizeof(kTp));
        (void)SAFRSSL_SSL_set_quic_transport_params(qsrv, kTp, sizeof(kTp));
        int ok_q = 1;
        int qstage = 0;
        int lvl = 0;
        size_t flen = 0;
        /* Helper check inline: RFC 9001 QUIC CRYPTO flights carry raw TLS 1.3 handshake messages
         * (msg_type 1B + uint24 length), never TLS record headers or 14 03 03 00 01 01 CCS. */
        #define CHECK_QUIC_FLIGHT_NO_CCS(buf, n) do { \
            size_t qpos = 0; \
            while (qpos < (n)) { \
                if ((n) - qpos < 4) { ok_q = 0; break; } \
                size_t mlen = ((size_t)(buf)[qpos + 1] << 16) | ((size_t)(buf)[qpos + 2] << 8) | (size_t)(buf)[qpos + 3]; \
                if (4 + mlen > (n) - qpos) { ok_q = 0; break; } \
                qpos += 4 + mlen; \
            } \
            if ((n) >= 6) { \
                for (size_t qi = 0; qi + 6 <= (n); qi++) { \
                    if (memcmp((buf) + qi, kMiddleboxCcs, 6) == 0) { ok_q = 0; break; } \
                } \
            } \
        } while (0)
        /* Drive initial flight from client and server (RFC 9001 pure-buffer API) */
        if (SAFRSSL_SSL_provide_quic_flight(qcli, SAFRSSL_QUIC_LEVEL_INITIAL, NULL, 0) != 1) {
            ok_q = 0; qstage = 1;
        } else if (SAFRSSL_SSL_pop_quic_flight(qcli, &lvl, wire, 262144, &flen) == 1 && flen > 0) {
            CHECK_QUIC_FLIGHT_NO_CCS(wire, flen);
            if (!ok_q) { qstage = 2; }
            else if (SAFRSSL_SSL_provide_quic_flight(qsrv, lvl, wire, flen) != 1) { ok_q = 0; qstage = 3; }
        } else {
            ok_q = 0; qstage = 4;
        }
        while (ok_q && SAFRSSL_SSL_pop_quic_flight(qsrv, &lvl, wire, 262144, &flen) == 1 && flen > 0) {
            CHECK_QUIC_FLIGHT_NO_CCS(wire, flen);
            if (!ok_q) { qstage = 5; break; }
            if (SAFRSSL_SSL_provide_quic_flight(qcli, lvl, wire, flen) != 1) { ok_q = 0; qstage = 6; break; }
        }
        while (ok_q && SAFRSSL_SSL_pop_quic_flight(qcli, &lvl, wire, 262144, &flen) == 1 && flen > 0) {
            CHECK_QUIC_FLIGHT_NO_CCS(wire, flen);
            if (!ok_q) { qstage = 7; break; }
            if (SAFRSSL_SSL_provide_quic_flight(qsrv, lvl, wire, flen) != 1) { ok_q = 0; qstage = 8; break; }
        }
        #undef CHECK_QUIC_FLIGHT_NO_CCS
        int qdone = SSL_is_init_finished(qcli) && SSL_is_init_finished(qsrv);
        if (!ok_q || !qdone) {
            print_ssl_failure(qcli, "quic_cli");
            print_ssl_failure(qsrv, "quic_srv");
            fprintf(stderr, "CCS_SELFTEST_FAIL quic_exclusion ok=%d stage=%d done=%d lvl=%d flen=%zu\n",
                    ok_q, qstage, qdone, lvl, flen);
            SSL_free(qcli);
            SSL_free(qsrv);
            goto cleanup;
        }
        SSL_free(qcli);
        SSL_free(qsrv);
    }

    /* Check 8: Client SSL_SESSION resumption, peer cert restoration, single-use replay refusal, stale handle refusal */
    {
        /* Default client mode discards tickets so SSL_get1_session returns NULL */
        SSL *dcli = SSL_new(cctx);
        SSL *dsrv = SSL_new(sctx);
        BIO *dc2s_w = BIO_new(BIO_s_mem());
        BIO *dc2s_r = BIO_new(BIO_s_mem());
        BIO *ds2c_w = BIO_new(BIO_s_mem());
        BIO *ds2c_r = BIO_new(BIO_s_mem());
        if (!dcli || !dsrv || !dc2s_w || !dc2s_r || !ds2c_w || !ds2c_r) {
            if (dc2s_w) BIO_free(dc2s_w);
            if (dc2s_r) BIO_free(dc2s_r);
            if (ds2c_w) BIO_free(ds2c_w);
            if (ds2c_r) BIO_free(ds2c_r);
            if (dcli) SSL_free(dcli);
            if (dsrv) SSL_free(dsrv);
            fprintf(stderr, "CCS_SELFTEST_FAIL sess_default_alloc\n");
            goto cleanup;
        }
        SSL_set_bio(dcli, ds2c_r, dc2s_w);
        SSL_set_bio(dsrv, dc2s_r, ds2c_w);
        (void)SSL_set_tlsext_host_name(dcli, "test");
        (void)SSL_connect(dcli); (void)bio_forward_all(dc2s_w, dc2s_r);
        (void)SSL_accept(dsrv); (void)bio_forward_all(ds2c_w, ds2c_r);
        if (SSL_connect(dcli) != 1) { SSL_free(dcli); SSL_free(dsrv); fprintf(stderr, "CCS_SELFTEST_FAIL sess_def_c1\n"); goto cleanup; }
        (void)bio_forward_all(dc2s_w, dc2s_r);
        if (SSL_accept(dsrv) != 1) { SSL_free(dcli); SSL_free(dsrv); fprintf(stderr, "CCS_SELFTEST_FAIL sess_def_s1\n"); goto cleanup; }
        if (SSL_write(dsrv, "ok", 2) != 2) { SSL_free(dcli); SSL_free(dsrv); fprintf(stderr, "CCS_SELFTEST_FAIL sess_def_write\n"); goto cleanup; }
        (void)bio_forward_all(ds2c_w, ds2c_r);
        unsigned char tmpb[8];
        if (SSL_read(dcli, tmpb, 2) != 2) { SSL_free(dcli); SSL_free(dsrv); fprintf(stderr, "CCS_SELFTEST_FAIL sess_def_read\n"); goto cleanup; }
        SSL_SESSION *def_sess = SSL_get1_session(dcli);
        SSL_free(dcli); SSL_free(dsrv);
        if (def_sess != NULL) { SSL_SESSION_free(def_sess); fprintf(stderr, "CCS_SELFTEST_FAIL sess_default_not_null\n"); goto cleanup; }

        /* Explicit SSL_SESS_CACHE_CLIENT round-trip + peer cert restoration + single-use replay refusal */
        SSL_CTX *rcctx = SSL_CTX_new(TLS_client_method());
        if (!rcctx || SSL_CTX_load_verify_locations(rcctx, cfg->trust_cert, NULL) != 1) {
            if (rcctx) SSL_CTX_free(rcctx);
            fprintf(stderr, "CCS_SELFTEST_FAIL sess_ctx_init\n");
            goto cleanup;
        }
        SSL_CTX_set_verify(rcctx, SSL_VERIFY_PEER, NULL);
        long prev_mode = SSL_CTX_set_session_cache_mode(rcctx, SSL_SESS_CACHE_CLIENT);
        if (prev_mode != SSL_SESS_CACHE_SERVER || SSL_CTX_get_session_cache_mode(rcctx) != SSL_SESS_CACHE_CLIENT) {
            SSL_CTX_free(rcctx);
            fprintf(stderr, "CCS_SELFTEST_FAIL sess_cache_mode prev=%ld\n", prev_mode);
            goto cleanup;
        }
        SSL *c1 = SSL_new(rcctx), *s1 = SSL_new(sctx);
        BIO *b1 = BIO_new(BIO_s_mem()), *b2 = BIO_new(BIO_s_mem()), *b3 = BIO_new(BIO_s_mem()), *b4 = BIO_new(BIO_s_mem());
        if (!c1 || !s1 || !b1 || !b2 || !b3 || !b4) {
            if (b1) BIO_free(b1);
            if (b2) BIO_free(b2);
            if (b3) BIO_free(b3);
            if (b4) BIO_free(b4);
            if (c1) SSL_free(c1);
            if (s1) SSL_free(s1);
            SSL_CTX_free(rcctx);
            fprintf(stderr, "CCS_SELFTEST_FAIL sess_c1_alloc\n");
            goto cleanup;
        }
        SSL_set_bio(c1, b4, b1); SSL_set_bio(s1, b2, b3);
        (void)SSL_set_tlsext_host_name(c1, "test");
        (void)SSL_connect(c1); (void)bio_forward_all(b1, b2);
        (void)SSL_accept(s1); (void)bio_forward_all(b3, b4);
        if (SSL_connect(c1) != 1) { SSL_free(c1); SSL_free(s1); SSL_CTX_free(rcctx); fprintf(stderr, "CCS_SELFTEST_FAIL sess_c1_hs\n"); goto cleanup; }
        (void)bio_forward_all(b1, b2);
        if (SSL_accept(s1) != 1) { SSL_free(c1); SSL_free(s1); SSL_CTX_free(rcctx); fprintf(stderr, "CCS_SELFTEST_FAIL sess_s1_hs\n"); goto cleanup; }
        (void)SSL_write(s1, "t1", 2); (void)bio_forward_all(b3, b4);
        if (SSL_read(c1, tmpb, 2) != 2) { SSL_free(c1); SSL_free(s1); SSL_CTX_free(rcctx); fprintf(stderr, "CCS_SELFTEST_FAIL sess_c1_read\n"); goto cleanup; }
        SSL_SESSION *sess = SSL_get1_session(c1);
        SSL_free(c1); SSL_free(s1);
        if (!sess) { SSL_CTX_free(rcctx); fprintf(stderr, "CCS_SELFTEST_FAIL sess_capture_null\n"); goto cleanup; }

        SSL *c2 = SSL_new(rcctx), *c2_dup = SSL_new(rcctx), *s2 = SSL_new(sctx);
        BIO *d1 = BIO_new(BIO_s_mem()), *d2 = BIO_new(BIO_s_mem()), *d3 = BIO_new(BIO_s_mem()), *d4 = BIO_new(BIO_s_mem());
        if (!c2 || !c2_dup || !s2 || !d1 || !d2 || !d3 || !d4) {
            if (d1) BIO_free(d1);
            if (d2) BIO_free(d2);
            if (d3) BIO_free(d3);
            if (d4) BIO_free(d4);
            if (c2) SSL_free(c2);
            if (c2_dup) SSL_free(c2_dup);
            if (s2) SSL_free(s2);
            SSL_SESSION_free(sess);
            SSL_CTX_free(rcctx);
            fprintf(stderr, "CCS_SELFTEST_FAIL sess_c2_alloc\n");
            goto cleanup;
        }
        if (SSL_set_session(c2, sess) != 1 || SSL_set_session(c2_dup, sess) != 0) {
            SSL_free(c2); SSL_free(c2_dup); SSL_free(s2);
            BIO_free(d1); BIO_free(d2); BIO_free(d3); BIO_free(d4);
            SSL_SESSION_free(sess); SSL_CTX_free(rcctx);
            fprintf(stderr, "CCS_SELFTEST_FAIL sess_single_use_transfer\n");
            goto cleanup;
        }
        SSL_SESSION_free(sess);
        ERR_clear_error();
        if (SSL_set_session(c2_dup, sess) != 0 || ERR_GET_REASON(ERR_get_error()) != SAFRSSL_ERR_R_HANDLE_STALE) {
            SSL_free(c2); SSL_free(c2_dup); SSL_free(s2);
            BIO_free(d1); BIO_free(d2); BIO_free(d3); BIO_free(d4);
            SSL_CTX_free(rcctx);
            fprintf(stderr, "CCS_SELFTEST_FAIL sess_stale_not_rejected\n");
            goto cleanup;
        }
        SSL_free(c2_dup);
        SSL_set_bio(c2, d4, d1); SSL_set_bio(s2, d2, d3);
        (void)SSL_set_tlsext_host_name(c2, "test");
        (void)SSL_connect(c2); (void)bio_forward_all(d1, d2);
        (void)SSL_accept(s2); (void)bio_forward_all(d3, d4);
        int c2_rc = SSL_connect(c2);
        (void)bio_forward_all(d1, d2);
        int s2_rc = SSL_accept(s2);
        int reused = SSL_session_reused(c2);
        X509 *rcert = SSL_get1_peer_certificate(c2);
        if (rcert) X509_free(rcert);
        SSL_free(c2); SSL_free(s2); SSL_CTX_free(rcctx);
        if (c2_rc != 1 || s2_rc != 1 || reused != 1 || rcert == NULL) {
            fprintf(stderr, "CCS_SELFTEST_FAIL sess_resume c2=%d s2=%d reused=%d cert=%d\n",
                    c2_rc, s2_rc, reused, rcert != NULL);
            goto cleanup;
        }
    }

    /* Check 9: Single SSL_accept consumes an initial ClientHello split across 80+ 16-byte TLS records */
    {
        SSL *fc = SSL_new(cctx);
        SSL *fs = SSL_new(sctx);
        BIO *f1 = BIO_new(BIO_s_mem());
        BIO *f2 = BIO_new(BIO_s_mem());
        BIO *f3 = BIO_new(BIO_s_mem());
        BIO *f4 = BIO_new(BIO_s_mem());
        if (!fc || !fs || !f1 || !f2 || !f3 || !f4) {
            if (f1) BIO_free(f1);
            if (f2) BIO_free(f2);
            if (f3) BIO_free(f3);
            if (f4) BIO_free(f4);
            if (fc) SSL_free(fc);
            if (fs) SSL_free(fs);
            fprintf(stderr, "CCS_SELFTEST_FAIL split_hs_80_alloc\n");
            goto cleanup;
        }
        SSL_set_bio(fc, f4, f1);
        SSL_set_bio(fs, f2, f3);
        (void)SSL_set_tlsext_host_name(fc, "test");
        int fc_init = SSL_connect(fc);
        if (fc_init == 1 || SSL_get_error(fc, fc_init) != SSL_ERROR_WANT_READ) {
            SSL_free(fc);
            SSL_free(fs);
            fprintf(stderr, "CCS_SELFTEST_FAIL split_hs_80_ch1_state rc=%d\n", fc_init);
            goto cleanup;
        }
        size_t ch1_len = bio_drain_all(f1, wire, 262144);
        if (ch1_len <= 80 || wire[0] != 22) {
            SSL_free(fc);
            SSL_free(fs);
            fprintf(stderr, "CCS_SELFTEST_FAIL split_hs_80_ch1_wire len=%zu type=%u\n",
                    ch1_len, ch1_len > 0 ? (unsigned)wire[0] : 0u);
            goto cleanup;
        }
        size_t pos = 0;
        int n_recs = 0;
        int frame_ok = 1;
        while (pos < ch1_len) {
            if (pos + 5 > ch1_len || wire[pos] != 22) {
                frame_ok = 0;
                break;
            }
            size_t rlen = ((size_t)wire[pos + 3] << 8) | (size_t)wire[pos + 4];
            if (rlen == 0 || pos + 5 + rlen > ch1_len) {
                frame_ok = 0;
                break;
            }
            size_t off = pos + 5;
            size_t end = off + rlen;
            while (off < end) {
                size_t chunk = end - off;
                if (chunk > 16) chunk = 16;
                unsigned char rec[21];
                rec[0] = 22;
                rec[1] = 3;
                rec[2] = 1;
                rec[3] = 0;
                rec[4] = (unsigned char)chunk;
                memcpy(rec + 5, wire + off, chunk);
                if (BIO_write(f2, rec, (int)(5 + chunk)) != (int)(5 + chunk)) {
                    frame_ok = 0;
                    break;
                }
                off += chunk;
                n_recs++;
            }
            if (!frame_ok) break;
            pos = end;
        }
        if (!frame_ok || n_recs < 80) {
            SSL_free(fc);
            SSL_free(fs);
            fprintf(stderr, "CCS_SELFTEST_FAIL split_hs_80_frame ok=%d n_recs=%d\n", frame_ok, n_recs);
            goto cleanup;
        }
        int fs_step = SSL_accept(fs);
        size_t srv_pending = (size_t)BIO_ctrl_pending(f3);
        if (srv_pending == 0) {
            SSL_free(fc);
            SSL_free(fs);
            fprintf(stderr, "CCS_SELFTEST_FAIL split_hs_80 fs_step=%d pending=%zu n_recs=%d\n",
                    fs_step, srv_pending, n_recs);
            goto cleanup;
        }
        (void)bio_forward_all(f3, f4);
        int fc_rc = SSL_connect(fc);
        (void)bio_forward_all(f1, f2);
        int fs_rc = SSL_accept(fs);
        SSL_free(fc);
        SSL_free(fs);
        if (fc_rc != 1 || fs_rc != 1) {
            fprintf(stderr, "CCS_SELFTEST_FAIL split_hs_80_complete fc=%d fs=%d n_recs=%d\n",
                    fc_rc, fs_rc, n_recs);
            goto cleanup;
        }
    }

    printf("CCS_SELFTEST_PASS 9/9\n");
    rc = 0;

cleanup:
    free(wire);
    if (sctx) SSL_CTX_free(sctx);
    if (cctx) SSL_CTX_free(cctx);
    if (cctx_untrusted) SSL_CTX_free(cctx_untrusted);
    if (qsctx) SSL_CTX_free(qsctx);
    if (qcctx) SSL_CTX_free(qcctx);
    return rc;
}

static int is_unimplemented_flag(const char *arg) {
    static const char *const unimpl_bool[] = {
        "-dtls", "-quic", "-async", "-partial-write", "-use-custom-verify-callback",
        "-enable-early-data", "-on-resume-enable-early-data", "-accept-early-data",
        "-send-channel-id", "-enable-channel-id", "-enable-ech-grease",
        "-ech-server-config", "-delegated-credential", "-renegotiate-once",
        "-renegotiate-freely", "-renegotiate-ignore", "-renegotiate-explicit",
        "-enable-ocsp-stapling", "-enable-signed-cert-timestamps",
        "-expect-ticket-supports-early-data", "-expect-accept-early-data",
        "-expect-reject-early-data", "-expect-no-offer-early-data",
        "-enable-jdk11-workaround", "-peek-then-read", "-read-with-unfinished-write",
        "-write-different-record-sizes", "-send-alert", "-tls-unique",
        "-export-traffic-secrets", "-fallback-scsv", "-false-start",
        "-implicit-handshake", "-handoff", "-handshaker-resume",
        "-enable-grease", "-permute-extensions", "-allow-false-start-without-alpn",
        "-use-exporter-between-reads", "-use-ticket-callback", "-use-old-client-cert-callback",
        "-check-close-notify", "-no-ticket", "-reject-alpn", "-decline-alpn",
        "-select-empty-alpn", "-expect-extended-master-secret",
        "-expect-secure-renegotiation", "-expect-no-secure-renegotiation",
        "-expect-verify-result", "-use-client-ca-list", "-pake-client", "-pake-server",
        "-enable-ed25519", "-set-ocsp-in-callback", "-fail-cert-callback",
        "-fail-ddos-callback", "-fail-early-callback", "-select-next-proto",
        "-use-alps", "-alps-use-new-codepoint", "-expect-ticket-renewal",
        "-no-tls13", "-no-tls12", "-no-tls11", "-no-tls1",
        /* Unimplemented assertion/behavior flags (B4: never silently ignore or fake via cert type) */
        "-expect-no-session", "-expect-session-miss", "-expect-hrr",
        "-allow-unknown-alpn-protos", "-expect-no-session-id", "-enable-all-curves",
        NULL
    };
    for (int i = 0; unimpl_bool[i] != NULL; i++) {
        if (strcmp(arg, unimpl_bool[i]) == 0) return 1;
    }
    return 0;
}

int main(int argc, char **argv) {
    (void)atexit(print_done_delimiter);
    (void)signal(SIGPIPE, SIG_IGN);

    ShimConfig cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.shim_id = 0;
    cfg.repeat_shim_initial_write = 1;

    for (int i = 1; i < argc; i++) {
        const char *a = argv[i];
        if (strcmp(a, "-is-handshaker-supported") == 0) {
            cfg.is_handshaker_supported = 1;
        } else if (strcmp(a, "-safrssl-ccs-selftest") == 0) {
            cfg.ccs_selftest = 1;
        } else if (strcmp(a, "-server") == 0) {
            cfg.is_server = 1;
        } else if (strcmp(a, "-ipv6") == 0) {
            cfg.ipv6 = 1;
        } else if (strcmp(a, "-port") == 0 && i + 1 < argc) {
            if (!parse_int_arg(argv[++i], &cfg.port)) return 2;
        } else if (strcmp(a, "-shim-id") == 0 && i + 1 < argc) {
            if (!parse_u64_arg(argv[++i], &cfg.shim_id)) return 2;
        } else if (strcmp(a, "-resume-count") == 0 && i + 1 < argc) {
            if (!parse_int_arg(argv[++i], &cfg.resume_count)) return 2;
        } else if (strcmp(a, "-min-version") == 0 && i + 1 < argc) {
            if (!parse_int_arg(argv[++i], &cfg.min_version)) return 2;
        } else if (strcmp(a, "-max-version") == 0 && i + 1 < argc) {
            if (!parse_int_arg(argv[++i], &cfg.max_version)) return 2;
        } else if (strcmp(a, "-expect-version") == 0 && i + 1 < argc) {
            if (!parse_int_arg(argv[++i], &cfg.expect_version)) return 2;
        } else if (strcmp(a, "-expect-curve-id") == 0 && i + 1 < argc) {
            if (!parse_int_arg(argv[++i], &cfg.expect_curve_id)) return 2;
        } else if (strcmp(a, "-expect-cipher") == 0 && i + 1 < argc) {
            if (!parse_int_arg(argv[++i], &cfg.expect_cipher)) return 2;
        } else if (strcmp(a, "-expect-peer-signature-algorithm") == 0 && i + 1 < argc) {
            if (!parse_int_arg(argv[++i], &cfg.expect_peer_sigalg)) return 2;
        } else if (strcmp(a, "-read-size") == 0 && i + 1 < argc) {
            if (!parse_int_arg(argv[++i], &cfg.read_size)) return 2;
        } else if (strcmp(a, "-curves") == 0 && i + 1 < argc) {
            if (!parse_int_list_append(argv[++i], cfg.curves, &cfg.curves_len, 32)) return 2;
        } else if (strcmp(a, "-verify-prefs") == 0 && i + 1 < argc) {
            if (!parse_int_list_append(argv[++i], cfg.verify_prefs, &cfg.verify_prefs_len, 16)) return 2;
        } else if (strcmp(a, "-signing-prefs") == 0 && i + 1 < argc) {
            if (!parse_int_list_append(argv[++i], cfg.signing_prefs, &cfg.signing_prefs_len, 16)) return 2;
        } else if (strcmp(a, "-tls13-ciphers") == 0 && i + 1 < argc) {
            if (!parse_int_list_append(argv[++i], cfg.tls13_ciphers, &cfg.tls13_ciphers_len, 16)) return 2;
        } else if (strcmp(a, "-cert-file") == 0 && i + 1 < argc) {
            cfg.cert_file = argv[++i];
        } else if (strcmp(a, "-key-file") == 0 && i + 1 < argc) {
            cfg.key_file = argv[++i];
        } else if (strcmp(a, "-trust-cert") == 0 && i + 1 < argc) {
            cfg.trust_cert = argv[++i];
        } else if (strcmp(a, "-host-name") == 0 && i + 1 < argc) {
            cfg.host_name = argv[++i];
        } else if (strcmp(a, "-expect-server-name") == 0 && i + 1 < argc) {
            cfg.expect_server_name = argv[++i];
        } else if (strcmp(a, "-expect-no-server-name") == 0) {
            cfg.expect_no_server_name = 1;
        } else if (strcmp(a, "-cipher") == 0 && i + 1 < argc) {
            cfg.cipher = argv[++i];
        } else if (strcmp(a, "-advertise-alpn") == 0 && i + 1 < argc) {
            cfg.advertise_alpn = argv[++i];
        } else if (strcmp(a, "-select-alpn") == 0 && i + 1 < argc) {
            cfg.select_alpn = argv[++i];
        } else if (strcmp(a, "-expect-alpn") == 0 && i + 1 < argc) {
            cfg.expect_alpn = argv[++i];
        } else if (strcmp(a, "-require-any-client-certificate") == 0) {
            cfg.require_any_client_cert = 1;
        } else if (strcmp(a, "-verify-peer") == 0) {
            cfg.verify_peer = 1;
        } else if (strcmp(a, "-verify-fail") == 0) {
            cfg.verify_fail = 1;
        } else if (strcmp(a, "-shim-shuts-down") == 0) {
            cfg.shim_shuts_down = 1;
        } else if (strcmp(a, "-key-update") == 0) {
            cfg.key_update = 1;
        } else if (strcmp(a, "-key-update-before-read") == 0) {
            cfg.key_update_before_read = 1;
        } else if (strcmp(a, "-export-keying-material") == 0 && i + 1 < argc) {
            if (!parse_int_arg(argv[++i], &cfg.export_keying_material)) return 2;
        } else if (strcmp(a, "-export-label") == 0 && i + 1 < argc) {
            cfg.export_label = argv[++i];
        } else if (strcmp(a, "-export-context") == 0 && i + 1 < argc) {
            cfg.export_context = argv[++i];
        } else if (strcmp(a, "-use-export-context") == 0) {
            cfg.use_export_context = 1;
        } else if (strcmp(a, "-expect-no-peer-cert") == 0) {
            cfg.expect_no_peer_cert = 1;
        } else if (strcmp(a, "-shim-writes-first") == 0) {
            cfg.shim_writes_first = 1;
        } else if (strcmp(a, "-repeat-shim-initial-write") == 0 && i + 1 < argc) {
            if (!parse_int_arg(argv[++i], &cfg.repeat_shim_initial_write)) return 2;
        } else if (strcmp(a, "-safrssl-allow-aes128") == 0) {
            cfg.allow_aes128_opt_in = 1;
        } else if (strcmp(a, "-no-legacy-server-connect") == 0) {
            /* Safe TLS 1.3-only default in SafrSSL */
        } else if (is_unimplemented_flag(a)) {
            fprintf(stderr, "UNIMPLEMENTED flag=%s\n", a);
            return BOGO_EXIT_UNIMPLEMENTED;
        } else {
            fprintf(stderr, "UNIMPLEMENTED unknown_flag=%s\n", a);
            return BOGO_EXIT_UNIMPLEMENTED;
        }
    }

    if (cfg.is_handshaker_supported) {
        printf("No\n");
        fflush(stdout);
        return 0;
    }

    if (cfg.ccs_selftest) {
        return run_ccs_selftest(&cfg);
    }

    if (cfg.port <= 0) {
        fprintf(stderr, "FATAL: missing or invalid -port\n");
        return 2;
    }
    if (cfg.verify_fail || cfg.select_alpn != NULL) {
        fprintf(stderr, "UNIMPLEMENTED verify_fail_or_select_alpn\n");
        return BOGO_EXIT_UNIMPLEMENTED;
    }

    SSL_CTX *ctx = setup_ctx(&cfg);
    if (!ctx) return 1;

    int rc = 0;
    SSL_SESSION *saved_sess = NULL;
    for (int i = 0; i < cfg.resume_count + 1; i++) {
        rc = run_one_connection(ctx, &cfg, &saved_sess);
        if (rc != 0) break;
    }
    if (saved_sess != NULL) SSL_SESSION_free(saved_sess);

    SSL_CTX_free(ctx);
    return rc;
}
