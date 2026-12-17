/*
 * SafeSSL curated OpenSSL 3.5+ C ABI header: crypto.h
 * License: Apache-2.0 (SAFESSL-ADL-03)
 */
#ifndef SAFESSL_OPENSSL_CRYPTO_H
#define SAFESSL_OPENSSL_CRYPTO_H

#include <openssl/types.h>

#ifdef __cplusplus
extern "C" {
#endif

#define OPENSSL_VERSION_MAJOR 3
#define OPENSSL_VERSION_MINOR 5
#define OPENSSL_VERSION_PATCH 0
#define OPENSSL_VERSION_NUMBER 0x30500000L

#define OPENSSL_VERSION             0
#define OPENSSL_CFLAGS              1
#define OPENSSL_BUILT_ON            2
#define OPENSSL_PLATFORM            3
#define OPENSSL_DIR                 4
#define OPENSSL_ENGINES_DIR         5
#define OPENSSL_VERSION_STRING      6
#define OPENSSL_FULL_VERSION_STRING 7
#define OPENSSL_MODULES_DIR         8

OSSL_LIB_CTX *OSSL_LIB_CTX_new(void);
void OSSL_LIB_CTX_free(OSSL_LIB_CTX *ctx);

unsigned long OpenSSL_version_num(void);
const char *OpenSSL_version(int type);

void OPENSSL_cleanse(void *ptr, size_t len);
int CRYPTO_memcmp(const void *in_a, const void *in_b, size_t len);

/* Standard OpenSSL 3.5 heap allocators (used by i2d_* allocation-on-NULL & OPENSSL_free) */
void *CRYPTO_malloc(size_t num, const char *file, int line);
void *CRYPTO_zalloc(size_t num, const char *file, int line);
void CRYPTO_free(void *ptr, const char *file, int line);
void CRYPTO_clear_free(void *ptr, size_t num, const char *file, int line);

#define OPENSSL_malloc(num) CRYPTO_malloc((num), __FILE__, __LINE__)
#define OPENSSL_zalloc(num) CRYPTO_zalloc((num), __FILE__, __LINE__)
#define OPENSSL_free(addr) CRYPTO_free((addr), __FILE__, __LINE__)
#define OPENSSL_clear_free(addr, num) CRYPTO_clear_free((addr), (num), __FILE__, __LINE__)

/* Secure memory arena (90-test_secmem) */
int CRYPTO_secure_malloc_init(size_t sz, size_t minsize);
int CRYPTO_secure_malloc_done(void);
int CRYPTO_secure_malloc_initialized(void);
void *CRYPTO_secure_malloc(size_t num, const char *file, int line);
void *CRYPTO_secure_zalloc(size_t num, const char *file, int line);
void CRYPTO_secure_free(void *ptr, const char *file, int line);
void CRYPTO_secure_clear_free(void *ptr, size_t num, const char *file, int line);
int CRYPTO_secure_allocated(const void *ptr);
size_t CRYPTO_secure_used(void);
size_t CRYPTO_secure_actual_size(void *ptr);

#define OPENSSL_secure_malloc(num) CRYPTO_secure_malloc((num), __FILE__, __LINE__)
#define OPENSSL_secure_zalloc(num) CRYPTO_secure_zalloc((num), __FILE__, __LINE__)
#define OPENSSL_secure_free(addr) CRYPTO_secure_free((addr), __FILE__, __LINE__)
#define OPENSSL_secure_clear_free(addr, num) CRYPTO_secure_clear_free((addr), (num), __FILE__, __LINE__)
#define OPENSSL_secure_actual_size(ptr) CRYPTO_secure_actual_size((ptr))

#ifdef __cplusplus
}
#endif

#endif /* SAFESSL_OPENSSL_CRYPTO_H */
