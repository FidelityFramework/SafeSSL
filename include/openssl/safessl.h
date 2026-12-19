/*
 * SafeSSL policy, Tier Amber opt-in, and ergonomic PQ/KDF C-ABI extensions: safessl.h
 * License: Apache-2.0 (SAFESSL-ADL-03, SAFESSL-ADL-10)
 */
#ifndef SAFESSL_OPENSSL_SAFESSL_H
#define SAFESSL_OPENSSL_SAFESSL_H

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

/* Security Profiles (SafeSSL.Policy.SecurityProfile) */
#define SAFESSL_PROFILE_DEFAULT_PQ           0
#define SAFESSL_PROFILE_CNSA_2_0             1
#define SAFESSL_PROFILE_PURE_PQ              2
#define SAFESSL_PROFILE_PQ_STRICT            3
#define SAFESSL_PROFILE_NIST_GENERAL_INTEROP 4

/* Tier Amber Explicit Opt-In Bitmask (SAFESSL-ADL-10) */
#define SAFESSL_OPT_ALLOW_AES_128_GCM          0x01U
#define SAFESSL_OPT_ALLOW_UNAUTH_MODES         0x02U
#define SAFESSL_OPT_ALLOW_CBC_DECRYPT          0x04U
#define SAFESSL_OPT_ALLOW_NON_SIG_CHECKSUM     0x08U

/* Structured Tier Amber Warnings (SAFESSL_WARN_*) */
#define SAFESSL_WARN_NONE                      0
#define SAFESSL_WARN_GROVER_128_MARGIN         1
#define SAFESSL_WARN_UNAUTHENTICATED_MODE      2
#define SAFESSL_WARN_CBC_PADDING_RISK          3
#define SAFESSL_WARN_LEGACY_CHECKSUM_ONLY      4

int SAFESSL_CTX_set_security_profile(OSSL_LIB_CTX *ctx, int profile);
int SAFESSL_CTX_set_amber_opt_in(OSSL_LIB_CTX *ctx, unsigned int mask);
int SAFESSL_CTX_get_last_warning(OSSL_LIB_CTX *ctx);
void SAFESSL_CTX_clear_warnings(OSSL_LIB_CTX *ctx);

/* Ergonomic MAC/KDF/X509 helpers over opaque handles */
int SAFESSL_MAC_init_ex(EVP_MAC_CTX *ctx, const char *subalg, const unsigned char *key, size_t keylen, const unsigned char *custom, size_t customlen, size_t outlen);
int SAFESSL_KDF_hkdf(const EVP_MD *md, const unsigned char *salt, size_t saltlen, const unsigned char *ikm, size_t ikmlen, const unsigned char *info, size_t infolen, unsigned char *out, size_t outlen);
int SAFESSL_KDF_blake3(const char *context, size_t contextlen, const unsigned char *ikm, size_t ikmlen, unsigned char *out, size_t outlen);
int SAFESSL_KDF_argon2id(const unsigned char *pass, size_t passlen, const unsigned char *salt, size_t saltlen, uint32_t t_cost, uint32_t m_cost_kib, uint32_t lanes, unsigned char *out, size_t outlen);
int SAFESSL_X509_STORE_CTX_add_untrusted(X509_STORE_CTX *ctx, X509 *cert);
int SAFESSL_X509_STORE_CTX_set_time(X509_STORE_CTX *ctx, int64_t epoch_sec);
int SAFESSL_ERR_push(int lib, int reason);
int SAFESSL_ERR_load_ssl_strings(void);
int SAFESSL_LIB_CTX_check(const OSSL_LIB_CTX *ctx);
int SAFESSL_BIO_check(const BIO *bio);
int SAFESSL_X509_check(const X509 *x);
int SAFESSL_EVP_PKEY_check(const EVP_PKEY *pkey);

#ifdef __cplusplus
}
#endif

#endif /* SAFESSL_OPENSSL_SAFESSL_H */
