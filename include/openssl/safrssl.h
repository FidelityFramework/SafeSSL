/*
 * SafrSSL policy, Tier Amber opt-in, and ergonomic PQ/KDF C-ABI extensions: safrssl.h
 * License: Apache-2.0 (SAFRSSL-ADL-03, SAFRSSL-ADL-10)
 */
#ifndef SAFRSSL_OPENSSL_SAFRSSL_H
#define SAFRSSL_OPENSSL_SAFRSSL_H

#include <openssl/types.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/rand.h>
#include <openssl/bio.h>
#include <openssl/evp.h>
#include <openssl/x509.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Security Profiles (SafrSSL.Policy.SecurityProfile) */
#define SAFRSSL_PROFILE_DEFAULT_PQ           0
#define SAFRSSL_PROFILE_CNSA_2_0             1
#define SAFRSSL_PROFILE_PURE_PQ              2
#define SAFRSSL_PROFILE_PQ_STRICT            3
#define SAFRSSL_PROFILE_NIST_GENERAL_INTEROP 4

/* Tier Amber Explicit Opt-In Bitmask (SAFRSSL-ADL-10) */
#define SAFRSSL_OPT_ALLOW_AES_128_GCM          0x01U
#define SAFRSSL_OPT_ALLOW_UNAUTH_MODES         0x02U
#define SAFRSSL_OPT_ALLOW_CBC_DECRYPT          0x04U
#define SAFRSSL_OPT_ALLOW_NON_SIG_CHECKSUM     0x08U

/* Structured Tier Amber Warnings (SAFRSSL_WARN_*) */
#define SAFRSSL_WARN_NONE                      0
#define SAFRSSL_WARN_GROVER_128_MARGIN         1
#define SAFRSSL_WARN_UNAUTHENTICATED_MODE      2
#define SAFRSSL_WARN_CBC_PADDING_RISK          3
#define SAFRSSL_WARN_LEGACY_CHECKSUM_ONLY      4

int SAFRSSL_CTX_set_security_profile(OSSL_LIB_CTX *ctx, int profile);
int SAFRSSL_CTX_set_amber_opt_in(OSSL_LIB_CTX *ctx, unsigned int mask);
int SAFRSSL_CTX_get_last_warning(OSSL_LIB_CTX *ctx);
void SAFRSSL_CTX_clear_warnings(OSSL_LIB_CTX *ctx);

/* Ergonomic MAC/KDF/X509 helpers over opaque handles */
int SAFRSSL_MAC_init_ex(EVP_MAC_CTX *ctx, const char *subalg, const unsigned char *key, size_t keylen, const unsigned char *custom, size_t customlen, size_t outlen);
int SAFRSSL_KDF_hkdf(const EVP_MD *md, const unsigned char *salt, size_t saltlen, const unsigned char *ikm, size_t ikmlen, const unsigned char *info, size_t infolen, unsigned char *out, size_t outlen);
int SAFRSSL_KDF_blake3(const char *context, size_t contextlen, const unsigned char *ikm, size_t ikmlen, unsigned char *out, size_t outlen);
int SAFRSSL_KDF_argon2id(const unsigned char *pass, size_t passlen, const unsigned char *salt, size_t saltlen, uint32_t t_cost, uint32_t m_cost_kib, uint32_t lanes, unsigned char *out, size_t outlen);
int SAFRSSL_X509_STORE_CTX_add_untrusted(X509_STORE_CTX *ctx, X509 *cert);
int SAFRSSL_X509_STORE_CTX_set_time(X509_STORE_CTX *ctx, int64_t epoch_sec);
int SAFRSSL_ERR_push(int lib, int reason);
int SAFRSSL_ERR_load_ssl_strings(void);
int SAFRSSL_LIB_CTX_check(const OSSL_LIB_CTX *ctx);
int SAFRSSL_BIO_check(const BIO *bio);
int SAFRSSL_X509_check(const X509 *x);
int SAFRSSL_EVP_PKEY_check(const EVP_PKEY *pkey);

#ifdef __cplusplus
}
#endif

#endif /* SAFRSSL_OPENSSL_SAFRSSL_H */
