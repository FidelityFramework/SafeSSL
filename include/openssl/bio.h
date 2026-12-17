/*
 * SafeSSL curated OpenSSL 3.5+ C ABI header: bio.h (90-test_bio_*)
 * License: Apache-2.0 (SAFESSL-ADL-03)
 */
#ifndef SAFESSL_OPENSSL_BIO_H
#define SAFESSL_OPENSSL_BIO_H

#include <openssl/types.h>

#ifdef __cplusplus
extern "C" {
#endif

#define BIO_CTRL_RESET                  1
#define BIO_CTRL_EOF                    2
#define BIO_CTRL_PENDING                10
#define BIO_CTRL_FLUSH                  11
#define BIO_CTRL_WPENDING               13
#define BIO_C_SET_BUF_MEM_EOF_RETURN    130

#define BIO_FLAGS_BASE64_NO_NL          0x100

const BIO_METHOD *BIO_s_mem(void);
const BIO_METHOD *BIO_f_base64(void);

BIO *BIO_new(const BIO_METHOD *type);
BIO *BIO_new_mem_buf(const void *buf, int len);
int BIO_free(BIO *a);
void BIO_free_all(BIO *a);

int BIO_read(BIO *b, void *data, int dlen);
int BIO_write(BIO *b, const void *data, int dlen);
int BIO_puts(BIO *b, const char *buf);
long BIO_ctrl(BIO *bp, int cmd, long larg, void *parg);
size_t BIO_ctrl_pending(BIO *b);

BIO *BIO_push(BIO *b, BIO *next);
BIO *BIO_pop(BIO *b);
void BIO_set_flags(BIO *b, int flags);
void BIO_clear_flags(BIO *b, int flags);
int BIO_test_flags(const BIO *b, int flags);

#define BIO_reset(b)    (int)BIO_ctrl((b), BIO_CTRL_RESET, 0, NULL)
#define BIO_eof(b)      (int)BIO_ctrl((b), BIO_CTRL_EOF, 0, NULL)
#define BIO_flush(b)    (int)BIO_ctrl((b), BIO_CTRL_FLUSH, 0, NULL)
#define BIO_pending(b)  (int)BIO_ctrl((b), BIO_CTRL_PENDING, 0, NULL)

#ifdef __cplusplus
}
#endif

#endif /* SAFESSL_OPENSSL_BIO_H */
