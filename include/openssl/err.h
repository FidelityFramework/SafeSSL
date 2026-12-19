/*
 * SafeSSL curated OpenSSL 3.5+ C ABI header: err.h (02-test_errstr)
 * License: Apache-2.0 (SAFESSL-ADL-03)
 */
#ifndef SAFESSL_OPENSSL_ERR_H
#define SAFESSL_OPENSSL_ERR_H

#include <openssl/types.h>

#ifdef __cplusplus
extern "C" {
#endif

#define ERR_LIB_NONE   1
#define ERR_LIB_SYS    2
#define ERR_LIB_EVP    6
#define ERR_LIB_X509   11
#define ERR_LIB_CRYPTO 15
#define ERR_LIB_SSL    20
#define ERR_LIB_BIO    32
#define ERR_LIB_RAND   36
#define ERR_LIB_CMS    46

#define ERR_SYSTEM_FLAG ((unsigned long)0x80000000UL)
#define ERR_LIB_OFFSET    23L
#define ERR_LIB_MASK      0xFF
#define ERR_RFLAGS_OFFSET 18L
#define ERR_RFLAGS_MASK   0x1F
#define ERR_REASON_MASK   0x7FFFFFL

#define ERR_RFLAG_FATAL  (0x1 << ERR_RFLAGS_OFFSET)
#define ERR_RFLAG_COMMON (0x2 << ERR_RFLAGS_OFFSET)

/* Upstream OpenSSL 3.5+ numeric reason codes (verified against /usr/include/openssl/err.h) */
#define ERR_R_FATAL                       (ERR_RFLAG_FATAL | ERR_RFLAG_COMMON)
#define ERR_R_MALLOC_FAILURE              (256 | ERR_R_FATAL)
#define ERR_R_SHOULD_NOT_HAVE_BEEN_CALLED (257 | ERR_R_FATAL)
#define ERR_R_PASSED_NULL_PARAMETER       (258 | ERR_R_FATAL)
#define ERR_R_INTERNAL_ERROR              (259 | ERR_R_FATAL)
#define ERR_R_DISABLED                    (260 | ERR_R_FATAL)
#define ERR_R_INIT_FAIL                   (261 | ERR_R_FATAL)
#define ERR_R_PASSED_INVALID_ARGUMENT     (262 | ERR_RFLAG_COMMON)
#define ERR_R_OPERATION_FAIL              (263 | ERR_R_FATAL)
#define ERR_R_INVALID_PROVIDER_FUNCTIONS  (264 | ERR_R_FATAL)
#define ERR_R_INTERRUPTED_OR_CANCELLED    (265 | ERR_RFLAG_COMMON)
#define ERR_R_NESTED_ASN1_ERROR           (266 | ERR_RFLAG_COMMON)
#define ERR_R_MISSING_ASN1_EOS            (267 | ERR_RFLAG_COMMON)
#define ERR_R_UNSUPPORTED                 (268 | ERR_RFLAG_COMMON)
#define EVP_R_NO_DIGEST_SET               139

/* SafeSSL structured policy & handle reason codes (non-colliding 0x1000+ range) */
#define SAFESSL_ERR_R_TIER_RED_EXCLUDED      4096
#define SAFESSL_ERR_R_AMBER_OPT_IN_REQUIRED  4097
#define SAFESSL_ERR_R_BLOCKED_BY_PROFILE     4098
#define SAFESSL_ERR_R_LEGACY_KEY_RETIRED     4099
#define SAFESSL_ERR_R_HANDLE_INVALID         4100
#define SAFESSL_ERR_R_HANDLE_STALE           4101
#define SAFESSL_ERR_R_HANDLE_TYPE_MISMATCH   4102
#define SAFESSL_ERR_R_HANDLE_RETIRED         4103
#define SAFESSL_ERR_R_AUTH_TAG_FAILED        4104

static inline int ERR_GET_LIB(unsigned long l) {
    return (l & ERR_SYSTEM_FLAG) ? ERR_LIB_SYS : (int)((l >> ERR_LIB_OFFSET) & ERR_LIB_MASK);
}

static inline int ERR_GET_REASON(unsigned long l) {
    return (l & ERR_SYSTEM_FLAG) ? (int)(l & ~ERR_SYSTEM_FLAG) : (int)(l & ERR_REASON_MASK);
}

unsigned long ERR_get_error(void);
unsigned long ERR_peek_error(void);
unsigned long ERR_peek_last_error(void);
void ERR_clear_error(void);
const char *ERR_lib_error_string(unsigned long e);
const char *ERR_reason_error_string(unsigned long e);
void ERR_error_string_n(unsigned long e, char *buf, size_t len);

#ifdef __cplusplus
}
#endif

#endif /* SAFESSL_OPENSSL_ERR_H */
