/*
 * SafeSSL curated OpenSSL 3.5+ C ABI header: rand.h
 * License: Apache-2.0 (SAFESSL-ADL-03)
 */
#ifndef SAFESSL_OPENSSL_RAND_H
#define SAFESSL_OPENSSL_RAND_H

#include <openssl/types.h>

#ifdef __cplusplus
extern "C" {
#endif

int RAND_bytes(unsigned char *buf, int num);
int RAND_priv_bytes(unsigned char *buf, int num);
int RAND_status(void);
int RAND_bytes_ex(OSSL_LIB_CTX *ctx, unsigned char *buf, size_t num, unsigned int strength);

#ifdef __cplusplus
}
#endif

#endif /* SAFESSL_OPENSSL_RAND_H */
