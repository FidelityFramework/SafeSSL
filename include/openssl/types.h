/*
 * SafeSSL curated OpenSSL 3.5+ C ABI header: types & opaque handles
 * License: Apache-2.0 (SAFESSL-ADL-03)
 * Zero-classical PQ core (SAFESSL-ADL-01, SAFESSL-ADL-02, SAFESSL-ADL-08).
 */
#ifndef SAFESSL_OPENSSL_TYPES_H
#define SAFESSL_OPENSSL_TYPES_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct ossl_lib_ctx_st OSSL_LIB_CTX;
typedef struct ossl_param_st OSSL_PARAM;
typedef struct engine_st ENGINE;

#define OSSL_PARAM_INTEGER          1
#define OSSL_PARAM_UNSIGNED_INTEGER 2
#define OSSL_PARAM_REAL             3
#define OSSL_PARAM_UTF8_STRING      4
#define OSSL_PARAM_OCTET_STRING     5
#define OSSL_PARAM_UTF8_PTR         6
#define OSSL_PARAM_OCTET_PTR        7

struct ossl_param_st {
    const char *key;
    unsigned int data_type;
    void *data;
    size_t data_size;
    size_t return_size;
};

#define OSSL_PARAM_END { NULL, 0, NULL, 0, 0 }
#define OSSL_PARAM_utf8_string(key, addr, sz) { (key), OSSL_PARAM_UTF8_STRING, (addr), (sz), (size_t)-1 }
#define OSSL_PARAM_octet_string(key, addr, sz) { (key), OSSL_PARAM_OCTET_STRING, (addr), (sz), (size_t)-1 }
#define OSSL_PARAM_uint32(key, addr) { (key), OSSL_PARAM_UNSIGNED_INTEGER, (addr), sizeof(uint32_t), (size_t)-1 }
#define OSSL_PARAM_uint64(key, addr) { (key), OSSL_PARAM_UNSIGNED_INTEGER, (addr), sizeof(uint64_t), (size_t)-1 }
#define OSSL_PARAM_int(key, addr) { (key), OSSL_PARAM_INTEGER, (addr), sizeof(int), (size_t)-1 }

typedef struct evp_md_st EVP_MD;
typedef struct evp_md_ctx_st EVP_MD_CTX;
typedef struct evp_cipher_st EVP_CIPHER;
typedef struct evp_cipher_ctx_st EVP_CIPHER_CTX;
typedef struct evp_mac_st EVP_MAC;
typedef struct evp_mac_ctx_st EVP_MAC_CTX;
typedef struct evp_kdf_st EVP_KDF;
typedef struct evp_kdf_ctx_st EVP_KDF_CTX;
typedef struct evp_pkey_st EVP_PKEY;
typedef struct evp_pkey_ctx_st EVP_PKEY_CTX;

typedef struct bio_method_st BIO_METHOD;
typedef struct bio_st BIO;

typedef struct x509_st X509;
typedef struct x509_store_st X509_STORE;
typedef struct x509_store_ctx_st X509_STORE_CTX;
typedef struct stack_st OPENSSL_STACK;
typedef struct ssl_method_st SSL_METHOD;
typedef struct ssl_ctx_st SSL_CTX;
typedef struct ssl_st SSL;
typedef struct ssl_cipher_st SSL_CIPHER;
typedef struct ssl_session_st SSL_SESSION;
typedef int pem_password_cb(char *buf, int size, int rwflag, void *userdata);

#define STACK_OF(type) struct stack_st_##type

#ifdef __cplusplus
}
#endif

#endif /* SAFESSL_OPENSSL_TYPES_H */
