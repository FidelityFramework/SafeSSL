/*
 * SafeSSL curated OpenSSL 3.5+ C ABI header: x509.h
 * License: Apache-2.0 (SAFESSL-ADL-03)
 * Strict zero-classical PQ X.509v3 verification (SAFESSL-ADL-01).
 */
#ifndef SAFESSL_OPENSSL_X509_H
#define SAFESSL_OPENSSL_X509_H

#include <openssl/types.h>

#ifdef __cplusplus
extern "C" {
#endif

#define X509_V_OK                              0
#define X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT   2
#define X509_V_ERR_CERT_SIGNATURE_FAILURE      7
#define X509_V_ERR_CERT_NOT_YET_VALID          9
#define X509_V_ERR_CERT_HAS_EXPIRED            10
#define X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT 18
#define X509_V_ERR_SELF_SIGNED_CERT_IN_CHAIN   19
#define X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY 20
#define X509_V_ERR_CERT_CHAIN_TOO_LONG         22
#define X509_V_ERR_CERT_REVOKED                23
#define X509_V_ERR_HOSTNAME_MISMATCH           62
#define X509_V_ERR_INVALID_CA                  79
#define X509_V_ERR_PATH_LENGTH_EXCEEDED        25
#define X509_V_ERR_INVALID_PURPOSE             26
#define X509_V_ERR_UNSUPPORTED_EXTENSION_FEATURE 45
#define X509_V_ERR_UNSPECIFIED                 1
#define X509_V_ERR_LEGACY_CLASSICAL_KEY_RETIRED 1000

X509 *d2i_X509(X509 **px, const unsigned char **in, long len);
int i2d_X509(const X509 *x, unsigned char **out);
X509 *PEM_read_bio_X509(BIO *bp, X509 **x, pem_password_cb *cb, void *u);
void X509_free(X509 *a);
int X509_verify(X509 *a, EVP_PKEY *r);
EVP_PKEY *X509_get_pubkey(X509 *x);

X509_STORE *X509_STORE_new(void);
void X509_STORE_free(X509_STORE *v);
int X509_STORE_add_cert(X509_STORE *xs, X509 *x);
int X509_STORE_set_default_paths(X509_STORE *ctx);

STACK_OF(X509);

OPENSSL_STACK *OPENSSL_sk_new_null(void);
void OPENSSL_sk_free(OPENSSL_STACK *st);
int OPENSSL_sk_num(const OPENSSL_STACK *st);
void *OPENSSL_sk_value(const OPENSSL_STACK *st, int i);
int OPENSSL_sk_push(OPENSSL_STACK *st, const void *data);

#define sk_X509_new_null() ((STACK_OF(X509) *)OPENSSL_sk_new_null())
#define sk_X509_free(sk) OPENSSL_sk_free((OPENSSL_STACK *)(sk))
#define sk_X509_num(sk) OPENSSL_sk_num((const OPENSSL_STACK *)(sk))
#define sk_X509_value(sk, i) ((X509 *)OPENSSL_sk_value((const OPENSSL_STACK *)(sk), (i)))
#define sk_X509_push(sk, x) OPENSSL_sk_push((OPENSSL_STACK *)(sk), (const void *)(x))

X509_STORE_CTX *X509_STORE_CTX_new(void);
void X509_STORE_CTX_free(X509_STORE_CTX *ctx);
int X509_STORE_CTX_init(X509_STORE_CTX *ctx, X509_STORE *trust_store, X509 *target, STACK_OF(X509) *untrusted);
int X509_verify_cert(X509_STORE_CTX *ctx);
int X509_STORE_CTX_get_error(const X509_STORE_CTX *ctx);

#ifdef __cplusplus
}
#endif

#endif /* SAFESSL_OPENSSL_X509_H */
