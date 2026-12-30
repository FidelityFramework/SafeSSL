/*
 * SafrSSL curated OpenSSL 3.5+ C ABI header: TLS 1.3 & RFC 9001 QUIC (ssl.h)
 * License: Apache-2.0 (SAFRSSL-ADL-02, SAFRSSL-ADL-03, SAFRSSL-ADL-04, SAFRSSL-ADL-08, SAFRSSL-ADL-10)
 *
 * Strictly TLS 1.3 (0x0304) with post-quantum key exchange (X25519MLKEM768,
 * MLKEM1024, MLKEM768) and post-quantum authentication (ML-DSA, SLH-DSA).
 * TLS <= 1.2, SSLv3, DTLS, classical key exchange, and classical cipher suites
 * are omitted or fail closed with ERR_R_UNSUPPORTED.
 */
#ifndef SAFRSSL_OPENSSL_SSL_H
#define SAFRSSL_OPENSSL_SSL_H

#include <stddef.h>
#include <stdint.h>
#include <openssl/types.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/bio.h>
#include <openssl/evp.h>
#include <openssl/x509.h>
#include <openssl/safrssl.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Protocol version constants (exact OpenSSL 3.5+ wire values) */
#define SSL3_VERSION             0x0300
#define TLS1_VERSION             0x0301
#define TLS1_1_VERSION           0x0302
#define TLS1_2_VERSION           0x0303
#define TLS1_3_VERSION           0x0304

/* SSL_get_error() return codes (exact OpenSSL 3.5+ values) */
#define SSL_ERROR_NONE                  0
#define SSL_ERROR_SSL                   1
#define SSL_ERROR_WANT_READ             2
#define SSL_ERROR_WANT_WRITE            3
#define SSL_ERROR_WANT_X509_LOOKUP      4
#define SSL_ERROR_SYSCALL               5
#define SSL_ERROR_ZERO_RETURN           6
#define SSL_ERROR_WANT_CONNECT          7
#define SSL_ERROR_WANT_ACCEPT           8

/* Verification modes (exact OpenSSL 3.5+ bit flags) */
#define SSL_VERIFY_NONE                 0x00
#define SSL_VERIFY_PEER                 0x01
#define SSL_VERIFY_FAIL_IF_NO_PEER_CERT 0x02
#define SSL_VERIFY_CLIENT_ONCE          0x04

/* Certificate & private key file encodings */
#define SSL_FILETYPE_PEM                1
#define SSL_FILETYPE_ASN1               2

/* Shutdown state bitmask */
#define SSL_SENT_SHUTDOWN               1
#define SSL_RECEIVED_SHUTDOWN           2

/* TLS 1.3 KeyUpdate request modes (RFC 8446 §4.6.3) */
#define SSL_KEY_UPDATE_NONE             (-1)
#define SSL_KEY_UPDATE_NOT_REQUESTED    0
#define SSL_KEY_UPDATE_REQUESTED        1

/* SSL_CTX_set_options() protocol-disable bitmask (exact OpenSSL 3.5+ bits) */
#define SSL_OP_BIT(n)            ((uint64_t)1 << (uint64_t)(n))
#ifndef SSL_OP_NO_TICKET
#define SSL_OP_NO_TICKET         0x00004000U
#endif
#define SSL_SESS_CACHE_OFF       0x0000
#define SSL_SESS_CACHE_CLIENT    0x0001
#define SSL_SESS_CACHE_SERVER    0x0002
#define SSL_SESS_CACHE_BOTH      (SSL_SESS_CACHE_CLIENT | SSL_SESS_CACHE_SERVER)
#define SSL_OP_NO_SSLv3          SSL_OP_BIT(25)
#define SSL_OP_NO_TLSv1          SSL_OP_BIT(26)
#define SSL_OP_NO_TLSv1_2        SSL_OP_BIT(27)
#define SSL_OP_NO_TLSv1_1        SSL_OP_BIT(28)
#define SSL_OP_NO_TLSv1_3        SSL_OP_BIT(29)

/* SSL_ctrl / SSL_CTX_ctrl command codes (exact OpenSSL 3.5+ values) */
#define SSL_CTRL_SET_SESS_CACHE_MODE      44
#define SSL_CTRL_GET_SESS_CACHE_MODE      45
#define SSL_CTRL_SET_TLSEXT_HOSTNAME      55
#define SSL_CTRL_SET_GROUPS_LIST          92
#define SSL_CTRL_SET_CURVES_LIST          SSL_CTRL_SET_GROUPS_LIST
#define SSL_CTRL_SET_SIGALGS_LIST         98
#define SSL_CTRL_SET_MIN_PROTO_VERSION    123
#define SSL_CTRL_SET_MAX_PROTO_VERSION    124
#define SSL_CTRL_GET_MIN_PROTO_VERSION    130
#define SSL_CTRL_GET_MAX_PROTO_VERSION    131
#define SSL_CTRL_GET_NEGOTIATED_GROUP     134

#define TLSEXT_NAMETYPE_host_name         0

/* RFC 9001 QUIC encryption levels (SafrSSL pure-buffer QUIC interface) */
#define SAFRSSL_QUIC_LEVEL_INITIAL        0
#define SAFRSSL_QUIC_LEVEL_HANDSHAKE      1
#define SAFRSSL_QUIC_LEVEL_APPLICATION    2

/* OpenSSL 3.5+ verify callback typedef (non-NULL callbacks fail closed in Layer 2) */
typedef int (*SSL_verify_cb)(int preverify_ok, X509_STORE_CTX *x509_ctx);

/* TLS 1.3 protocol methods */
const SSL_METHOD *TLS_method(void);
const SSL_METHOD *TLS_client_method(void);
const SSL_METHOD *TLS_server_method(void);

/* SSL_CTX lifecycle, policy & credential configuration */
SSL_CTX *SSL_CTX_new(const SSL_METHOD *meth);
SSL_CTX *SSL_CTX_new_ex(OSSL_LIB_CTX *libctx, const char *propq, const SSL_METHOD *meth);
void SSL_CTX_free(SSL_CTX *ctx);
long SSL_CTX_ctrl(SSL_CTX *ctx, int cmd, long larg, void *parg);
int SSL_CTX_set_ciphersuites(SSL_CTX *ctx, const char *str);
int SSL_CTX_set_cipher_list(SSL_CTX *ctx, const char *str);
int SSL_CTX_set_alpn_protos(SSL_CTX *ctx, const unsigned char *protos, unsigned int protos_len);
int SSL_CTX_set_default_verify_paths(SSL_CTX *ctx);
int SSL_CTX_load_verify_locations(SSL_CTX *ctx, const char *CAfile, const char *CApath);
void SSL_CTX_set_verify(SSL_CTX *ctx, int mode, SSL_verify_cb callback);
int SSL_CTX_use_certificate_file(SSL_CTX *ctx, const char *file, int type);
int SSL_CTX_use_certificate_chain_file(SSL_CTX *ctx, const char *file);
int SSL_CTX_use_PrivateKey_file(SSL_CTX *ctx, const char *file, int type);
int SSL_CTX_use_certificate(SSL_CTX *ctx, X509 *x);
int SSL_CTX_use_PrivateKey(SSL_CTX *ctx, EVP_PKEY *pkey);
int SSL_CTX_check_private_key(const SSL_CTX *ctx);
uint64_t SSL_CTX_set_options(SSL_CTX *ctx, uint64_t op);
uint64_t SSL_CTX_get_options(const SSL_CTX *ctx);

/* SSL connection lifecycle, transport binding & per-connection overrides */
SSL *SSL_new(SSL_CTX *ctx);
void SSL_free(SSL *ssl);
long SSL_ctrl(SSL *ssl, int cmd, long larg, void *parg);
SSL_CTX *SSL_get_SSL_CTX(const SSL *ssl);
int SSL_set_fd(SSL *s, int fd);
int SSL_get_fd(const SSL *s);
void SSL_set_bio(SSL *s, BIO *rbio, BIO *wbio);
BIO *SSL_get_rbio(const SSL *s);
BIO *SSL_get_wbio(const SSL *s);
void SSL_set_connect_state(SSL *s);
void SSL_set_accept_state(SSL *s);
void SSL_set_verify(SSL *s, int mode, SSL_verify_cb callback);
int SSL_set_alpn_protos(SSL *ssl, const unsigned char *protos, unsigned int protos_len);
int SSL_set_ciphersuites(SSL *s, const char *str);
int SSL_set_cipher_list(SSL *s, const char *str);

/* TLS 1.3 handshake, record I/O, KeyUpdate, shutdown & RFC 8446 §7.5 exporter */
int SSL_connect(SSL *ssl);
int SSL_accept(SSL *ssl);
int SSL_do_handshake(SSL *s);
int SSL_read(SSL *ssl, void *buf, int num);
int SSL_write(SSL *ssl, const void *buf, int num);
int SSL_read_ex(SSL *ssl, void *buf, size_t num, size_t *readbytes);
int SSL_write_ex(SSL *s, const void *buf, size_t num, size_t *written);
int SSL_shutdown(SSL *s);
int SSL_get_shutdown(const SSL *ssl);
int SSL_get_error(const SSL *s, int ret_code);
int SSL_pending(const SSL *s);
int SSL_key_update(SSL *s, int updatetype);
int SSL_export_keying_material(SSL *s, unsigned char *out, size_t olen,
    const char *label, size_t llen,
    const unsigned char *context, size_t contextlen, int use_context);

/* Connection state inspection & peer authentication results */
int SSL_version(const SSL *ssl);
const char *SSL_get_version(const SSL *s);
int SSL_is_init_finished(const SSL *s);
int SSL_in_init(const SSL *s);
int SSL_is_quic(const SSL *ssl);
const SSL_CIPHER *SSL_get_current_cipher(const SSL *s);
const char *SSL_CIPHER_get_name(const SSL_CIPHER *c);
void SSL_get0_alpn_selected(const SSL *ssl, const unsigned char **data, unsigned int *len);
const char *SSL_get_servername(const SSL *s, const int type);
long SSL_get_verify_result(const SSL *ssl);
X509 *SSL_get1_peer_certificate(const SSL *s);
SSL_SESSION *SSL_get1_session(SSL *ssl);
int SSL_set_session(SSL *to, SSL_SESSION *session);
void SSL_SESSION_free(SSL_SESSION *ses);
int SSL_session_reused(const SSL *s);

/* OpenSSL 3.5+ ctrl convenience macros (identical wire commands to stock ssl.h / tls1.h) */
#define SSL_CTX_set_session_cache_mode(ctx, m) \
    SSL_CTX_ctrl((ctx), SSL_CTRL_SET_SESS_CACHE_MODE, (m), NULL)
#define SSL_CTX_get_session_cache_mode(ctx) \
    SSL_CTX_ctrl((ctx), SSL_CTRL_GET_SESS_CACHE_MODE, 0, NULL)
#define SSL_CTX_set_min_proto_version(ctx, version) \
    SSL_CTX_ctrl((ctx), SSL_CTRL_SET_MIN_PROTO_VERSION, (version), NULL)
#define SSL_CTX_set_max_proto_version(ctx, version) \
    SSL_CTX_ctrl((ctx), SSL_CTRL_SET_MAX_PROTO_VERSION, (version), NULL)
#define SSL_CTX_get_min_proto_version(ctx) \
    SSL_CTX_ctrl((ctx), SSL_CTRL_GET_MIN_PROTO_VERSION, 0, NULL)
#define SSL_CTX_get_max_proto_version(ctx) \
    SSL_CTX_ctrl((ctx), SSL_CTRL_GET_MAX_PROTO_VERSION, 0, NULL)
#define SSL_set_min_proto_version(s, version) \
    SSL_ctrl((s), SSL_CTRL_SET_MIN_PROTO_VERSION, (version), NULL)
#define SSL_set_max_proto_version(s, version) \
    SSL_ctrl((s), SSL_CTRL_SET_MAX_PROTO_VERSION, (version), NULL)
#define SSL_get_min_proto_version(s) \
    SSL_ctrl((s), SSL_CTRL_GET_MIN_PROTO_VERSION, 0, NULL)
#define SSL_get_max_proto_version(s) \
    SSL_ctrl((s), SSL_CTRL_GET_MAX_PROTO_VERSION, 0, NULL)
#define SSL_CTX_set1_groups_list(ctx, s) \
    SSL_CTX_ctrl((ctx), SSL_CTRL_SET_GROUPS_LIST, 0, (char *)(s))
#define SSL_set1_groups_list(s, str) \
    SSL_ctrl((s), SSL_CTRL_SET_GROUPS_LIST, 0, (char *)(str))
#define SSL_CTX_set1_sigalgs_list(ctx, s) \
    SSL_CTX_ctrl((ctx), SSL_CTRL_SET_SIGALGS_LIST, 0, (char *)(s))
#define SSL_set1_sigalgs_list(s, str) \
    SSL_ctrl((s), SSL_CTRL_SET_SIGALGS_LIST, 0, (char *)(str))
#define SSL_set_tlsext_host_name(s, name) \
    SSL_ctrl((s), SSL_CTRL_SET_TLSEXT_HOSTNAME, TLSEXT_NAMETYPE_host_name, (void *)(name))
#define SSL_get_negotiated_group(s) \
    SSL_ctrl((s), SSL_CTRL_GET_NEGOTIATED_GROUP, 0, NULL)
#define SSL_get_cipher(s) \
    SSL_CIPHER_get_name(SSL_get_current_cipher(s))

/* OpenSSL 3.5+ & SafrSSL stateless AEAD session ticket (STEKS) controls (SafrSSL#62) */
#define SSL_CTRL_GET_TLSEXT_TICKET_KEYS 58
#define SSL_CTRL_SET_TLSEXT_TICKET_KEYS 59
#define SSL_CTX_set_tlsext_ticket_keys(ctx, keys, keylen) \
    SSL_CTX_ctrl((ctx), SSL_CTRL_SET_TLSEXT_TICKET_KEYS, (long)(keylen), (void *)(keys))
#define SAFRSSL_STEK_AEAD_AES256_GCM 1
#define SAFRSSL_STEK_AEAD_AES256_GCM_SIV 2
#define SAFRSSL_CTRL_STEK_INSTALL_KEY 0x53410001
#define SAFRSSL_CTRL_STEK_RETIRE_KEY 0x53410002
#define SAFRSSL_CTRL_STEK_RETIRE_ALL 0x53410003
#define SAFRSSL_CTRL_STEK_KEY_COUNT 0x53410004
#define SAFRSSL_CTRL_STEK_SET_KEY_WINDOW 0x53410005

/* OpenSSL 3.5+ & SafrSSL SNI hot-reload, OCSP stapling, CRL & revocation cache controls (SafrSSL#63) */
#define TLSEXT_STATUSTYPE_ocsp                      1
#define SSL_CTRL_SET_TLSEXT_STATUS_REQ_TYPE         65
#define SSL_CTRL_GET_TLSEXT_STATUS_REQ_OCSP_RESP    70
#define SSL_CTRL_SET_TLSEXT_STATUS_REQ_OCSP_RESP    71
#define SSL_set_tlsext_status_type(ssl, type) \
    SSL_ctrl((ssl), SSL_CTRL_SET_TLSEXT_STATUS_REQ_TYPE, (long)(type), NULL)
#define SSL_CTX_set_tlsext_status_type(ctx, type) \
    SSL_CTX_ctrl((ctx), SSL_CTRL_SET_TLSEXT_STATUS_REQ_TYPE, (long)(type), NULL)
#define SSL_CTX_set_tlsext_status_ocsp_resp(ctx, resp, len) \
    SSL_CTX_ctrl((ctx), SSL_CTRL_SET_TLSEXT_STATUS_REQ_OCSP_RESP, (long)(len), (void *)(resp))
#define SSL_set_tlsext_status_ocsp_resp(ssl, resp, len) \
    SSL_ctrl((ssl), SSL_CTRL_SET_TLSEXT_STATUS_REQ_OCSP_RESP, (long)(len), (void *)(resp))
#define SAFRSSL_CTRL_SNI_BIND_CTX                   0x53410011
#define SAFRSSL_CTRL_SNI_UNBIND                     0x53410012
#define SAFRSSL_CTRL_SNI_GET_GENERATION             0x53410013
#define SAFRSSL_CTRL_SNI_SET_STRICT                 0x53410014
#define SAFRSSL_CTRL_OCSP_REQUIRE                   0x53410015
#define SAFRSSL_CTRL_OCSP_SET_CACHE_ON              0x53410016
#define SAFRSSL_CTRL_OCSP_CACHE_STATS               0x53410017
#define SAFRSSL_CTRL_ADD_CRL_DER                    0x53410018
#define SAFRSSL_CTRL_OCSP_PEER_STAPLE_LEN           0x53410019

/* OpenSSL 3.5+ & SafrSSL RFC 8446 §4.6.2 Post-Handshake Authentication controls (SafrSSL#64) */
#define SAFRSSL_CTRL_SET_POST_HANDSHAKE_AUTH        0x53410021
#define SAFRSSL_CTRL_VERIFY_CLIENT_POST_HANDSHAKE    0x53410022
#define SAFRSSL_CTRL_GET_PHA_STATE                  0x53410023
#define SSL_CTX_set_post_handshake_auth(ctx, val) \
    ((void)SSL_CTX_ctrl((ctx), SAFRSSL_CTRL_SET_POST_HANDSHAKE_AUTH, (long)(val), NULL))
#define SSL_set_post_handshake_auth(ssl, val) \
    ((void)SSL_ctrl((ssl), SAFRSSL_CTRL_SET_POST_HANDSHAKE_AUTH, (long)(val), NULL))
#define SSL_verify_client_post_handshake(ssl) \
    ((int)SSL_ctrl((ssl), SAFRSSL_CTRL_VERIFY_CLIENT_POST_HANDSHAKE, 0, NULL))

/* SafrSSL explicit policy & Tier Amber extensions on SSL_CTX / SSL */
int SAFRSSL_SSL_CTX_set_security_profile(SSL_CTX *ctx, int profile);
int SAFRSSL_SSL_CTX_set_amber_opt_in(SSL_CTX *ctx, unsigned int mask);
int SAFRSSL_SSL_CTX_get_last_warning(const SSL_CTX *ctx);
int SAFRSSL_SSL_get_last_warning(const SSL *ssl);

/* SafrSSL RFC 9001 QUIC pure-buffer flight & traffic-secret C-ABI hooks (zero C callbacks) */
int SAFRSSL_SSL_CTX_set_quic_mode(SSL_CTX *ctx, int enable);
int SAFRSSL_SSL_set_quic_transport_params(SSL *ssl, const unsigned char *params, size_t len);
int SAFRSSL_SSL_get_peer_quic_transport_params(const SSL *ssl, unsigned char *out, size_t out_cap, size_t *out_len);
int SAFRSSL_SSL_provide_quic_flight(SSL *ssl, int level, const unsigned char *in_flight, size_t in_len);
int SAFRSSL_SSL_pop_quic_flight(SSL *ssl, int *out_level, unsigned char *out_flight, size_t out_cap, size_t *out_len);
int SAFRSSL_SSL_export_quic_traffic_secret(const SSL *ssl, int level, int is_server, unsigned char *out_secret, size_t out_cap, size_t *out_len);
int SAFRSSL_SSL_quic_key_update(SSL *ssl, int is_write);
int SAFRSSL_SSL_quic_read_level(const SSL *ssl);
int SAFRSSL_SSL_quic_write_level(const SSL *ssl);
/* Returns RFC 9001 §4.8 CRYPTO_ERROR (0x0100 | tls_alert_desc) preserved across retirement, 0 if none, -1 on invalid handle */
int SAFRSSL_SSL_get_quic_alert(const SSL *ssl);

#ifdef __cplusplus
}
#endif

#endif /* SAFRSSL_OPENSSL_SSL_H */
