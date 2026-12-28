/*
 * Real ISO C11 consumer test harness for SafeSSL libcrypto C-ABI drop-in facade (SafeSSL#11).
 * Compiled against SafeSSL's curated include/openssl/ headers and linked both dynamically
 * (-lcrypto -> build/libcrypto.so.3) and statically (build/libcrypto.a).
 * Covers: 01-test_symbol_presence (runtime Tier Red refusals), 02-test_errstr, 30-test_evp*,
 *         90-test_bio_base64, 90-test_bio_memleak, 90-test_secmem, 90-test_threads (8 pthreads),
 *         active caller-buffer snapshotting under concurrent mutation, and opaque-handle safety.
 */
#define _POSIX_C_SOURCE 200809L
#include <openssl/safessl.h>
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

static int g_pass = 0;
static int g_fail = 0;

static void check(int cond, const char *name) {
    if (cond) {
        g_pass++;
    } else {
        g_fail++;
        fprintf(stderr, "  [FAIL] %s\n", name);
    }
}

static void check_socket_bio(void) {
    /* Keep the reader open so a fallback to write(2) would succeed. */
    int pfd[2];
    if (pipe(pfd) != 0) {
        check(0, "BIO_s_socket pipe setup");
        return;
    }
    BIO *pipe_bio = BIO_new_socket(pfd[1], BIO_CLOSE);
    errno = 0;
    int refused = pipe_bio && BIO_write(pipe_bio, "x", 1) == -1 && errno == ENOTSOCK;
    check(refused, "BIO_s_socket pipe write returns -1/ENOTSOCK without write fallback");
    if (pipe_bio) BIO_free(pipe_bio);
    else close(pfd[1]);
    close(pfd[0]);

    int sv[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) {
        check(0, "BIO_s_socket socketpair setup");
        return;
    }
    BIO *writer = BIO_new_socket(sv[0], BIO_CLOSE);
    BIO *reader = BIO_new_socket(sv[1], BIO_NOCLOSE);
    char buf[3];
    check(writer && reader && BIO_write(writer, "BIO", 3) == 3 &&
          BIO_read(reader, buf, 3) == 3 && memcmp(buf, "BIO", 3) == 0,
          "BIO_s_socket socketpair write/read round-trip");
    if (reader) BIO_free(reader);

    /* Isolate SIG_DFL so a regression becomes a controlled consumer failure. */
    int survived = 0;
    if (close(sv[1]) == 0 && writer) {
        pid_t pid = fork();
        if (pid == 0) {
            sigset_t mask;
            if (signal(SIGPIPE, SIG_DFL) == SIG_ERR || sigemptyset(&mask) ||
                sigaddset(&mask, SIGPIPE) || sigprocmask(SIG_UNBLOCK, &mask, NULL))
                _exit(2);
            errno = 0;
            _exit(BIO_write(writer, "x", 1) == -1 && errno == EPIPE ? 0 : 1);
        }
        int status;
        pid_t waited = -1;
        if (pid > 0) {
            do { waited = waitpid(pid, &status, 0); } while (waited < 0 && errno == EINTR);
        }
        if (waited > 0) {
            survived = WIFEXITED(status) && WEXITSTATUS(status) == 0;
            if (WIFSIGNALED(status))
                fprintf(stderr, "BIO_s_socket peer-closed write killed by signal %d\n", WTERMSIG(status));
        }
    }
    check(survived, "61-test_bio_socketsigpipe: MSG_NOSIGNAL returns -1/EPIPE under SIG_DFL");
    if (writer) BIO_free(writer);
    else close(sv[0]);
    if (survived)
        puts("[PASS] 61-test_bio_socketsigpipe: MSG_NOSIGNAL returns -1/EPIPE under SIG_DFL");
}

static void to_hex(const unsigned char *in, size_t len, char *out) {
    static const char hx[] = "0123456789abcdef";
    for (size_t i = 0; i < len; i++) {
        out[i * 2]     = hx[(in[i] >> 4) & 0xF];
        out[i * 2 + 1] = hx[in[i] & 0xF];
    }
    out[len * 2] = '\0';
}

static int from_hex(const char *hex, unsigned char *out, size_t max_out) {
    size_t n = strlen(hex);
    if ((n & 1) != 0 || n / 2 > max_out) return -1;
    for (size_t i = 0; i < n / 2; i++) {
        unsigned int v = 0;
        if (sscanf(hex + i * 2, "%2x", &v) != 1) return -1;
        out[i] = (unsigned char)v;
    }
    return (int)(n / 2);
}

static unsigned char *read_file(const char *path, size_t *out_len) {
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (sz < 0) { fclose(f); return NULL; }
    unsigned char *buf = (unsigned char *)malloc((size_t)sz + 1);
    if (!buf) { fclose(f); return NULL; }
    size_t rd = fread(buf, 1, (size_t)sz, f);
    fclose(f);
    buf[rd] = 0;
    *out_len = rd;
    return buf;
}

static int write_file(const char *path, const unsigned char *data, size_t len) {
    FILE *f = fopen(path, "wb");
    if (!f) return 0;
    size_t wr = fwrite(data, 1, len, f);
    fclose(f);
    return wr == len;
}

/* ---------------- 90-test_threads worker ---------------- */
#define THREAD_COUNT 8
#define THREAD_ITERS 400

static atomic_int g_thread_errs = 0;

static void *thread_worker(void *arg) {
    int tid = *(int *)arg;
    unsigned char key[32];
    unsigned char iv[12];
    memset(key, (unsigned char)(0x10 + tid), sizeof(key));
    memset(iv,  (unsigned char)(0x80 + tid), sizeof(iv));

    for (int it = 0; it < THREAD_ITERS; it++) {
        /* 1. Concurrent EVP_MD_CTX digest */
        unsigned char msg[16];
        for (int j = 0; j < 16; j++) msg[j] = (unsigned char)((tid * 31 + it + j) & 0xFF);
        EVP_MD_CTX *mctx = EVP_MD_CTX_new();
        if (!mctx) { atomic_fetch_add(&g_thread_errs, 1); break; }
        unsigned char d1[32], d2[32];
        unsigned int dl1 = 0, dl2 = 0;
        if (EVP_DigestInit_ex2(mctx, EVP_sha256(), NULL) != 1 ||
            EVP_DigestUpdate(mctx, msg, 7) != 1 ||
            EVP_DigestUpdate(mctx, msg + 7, 9) != 1 ||
            EVP_DigestFinal_ex(mctx, d1, &dl1) != 1 ||
            dl1 != 32) {
            atomic_fetch_add(&g_thread_errs, 1);
        }
        EVP_MD_CTX_free(mctx);

        if (EVP_Digest(msg, 16, d2, &dl2, EVP_sha256(), NULL) != 1 ||
            dl2 != 32 || CRYPTO_memcmp(d1, d2, 32) != 0) {
            atomic_fetch_add(&g_thread_errs, 1);
        }

        /* 2. Concurrent AES-256-GCM seal + open */
        EVP_CIPHER_CTX *ec = EVP_CIPHER_CTX_new();
        EVP_CIPHER_CTX *dc = EVP_CIPHER_CTX_new();
        if (!ec || !dc) { atomic_fetch_add(&g_thread_errs, 1); break; }
        iv[0] = (unsigned char)(it & 0xFF);
        iv[1] = (unsigned char)((it >> 8) & 0xFF);
        unsigned char ct[32], pt[32], tag[16];
        int outl = 0, finl = 0, doutl = 0, dfinl = 0;
        if (EVP_EncryptInit_ex2(ec, EVP_aes_256_gcm(), key, iv, NULL) != 1 ||
            EVP_EncryptUpdate(ec, ct, &outl, msg, 16) != 1 ||
            EVP_EncryptFinal_ex(ec, ct + outl, &finl) != 1 ||
            EVP_CIPHER_CTX_ctrl(ec, EVP_CTRL_AEAD_GET_TAG, 16, tag) != 1 ||
            (outl + finl) != 16) {
            atomic_fetch_add(&g_thread_errs, 1);
        }
        if (EVP_DecryptInit_ex2(dc, EVP_aes_256_gcm(), key, iv, NULL) != 1 ||
            EVP_CIPHER_CTX_ctrl(dc, EVP_CTRL_AEAD_SET_TAG, 16, tag) != 1 ||
            EVP_DecryptUpdate(dc, pt, &doutl, ct, 16) != 1 ||
            EVP_DecryptFinal_ex(dc, pt + doutl, &dfinl) != 1 ||
            (doutl + dfinl) != 16 ||
            CRYPTO_memcmp(pt, msg, 16) != 0) {
            atomic_fetch_add(&g_thread_errs, 1);
        }
        EVP_CIPHER_CTX_free(ec);
        EVP_CIPHER_CTX_free(dc);

        /* 3. Concurrent BIO_s_mem + RAND_bytes */
        if ((it & 7) == 0) {
            unsigned char rnd[16];
            if (RAND_bytes(rnd, 16) != 1) atomic_fetch_add(&g_thread_errs, 1);
            BIO *b = BIO_new(BIO_s_mem());
            if (!b) { atomic_fetch_add(&g_thread_errs, 1); break; }
            unsigned char rbuf[16];
            if (BIO_write(b, rnd, 16) != 16 || BIO_read(b, rbuf, 16) != 16 ||
                CRYPTO_memcmp(rnd, rbuf, 16) != 0) {
                atomic_fetch_add(&g_thread_errs, 1);
            }
            BIO_free(b);
        }
    }
    return NULL;
}

/* ---------------- Per-thread ERR_* isolation worker (02-test_errstr & 90-test_threads) ---------------- */
typedef struct {
    pthread_mutex_t mu;
    pthread_cond_t cv;
    int stage;
    int peer_saw_empty;
    int peer_own_err_ok;
} err_iso_sync_t;

static void *err_isolation_peer(void *arg) {
    err_iso_sync_t *s = (err_iso_sync_t *)arg;
    pthread_mutex_lock(&s->mu);
    while (s->stage < 1) pthread_cond_wait(&s->cv, &s->mu);
    pthread_mutex_unlock(&s->mu);

    /* Main thread holds ERR_R_UNSUPPORTED; peer thread MUST observe an empty queue! */
    unsigned long e0 = ERR_get_error();
    s->peer_saw_empty = (e0 == 0) ? 1 : 0;
    /* Raise a different error on peer thread, then clear ONLY peer thread's queue */
    (void)RAND_bytes(NULL, 16);
    unsigned long ep = ERR_get_error();
    s->peer_own_err_ok = (ERR_GET_REASON(ep) == ERR_R_PASSED_NULL_PARAMETER) ? 1 : 0;
    ERR_clear_error();

    pthread_mutex_lock(&s->mu);
    s->stage = 2;
    pthread_cond_signal(&s->cv);
    pthread_mutex_unlock(&s->mu);
    return NULL;
}

static void *err_leak_lifecycle_worker(void *arg) {
    int *ok_out = (int *)arg;
    /* Push error and exit WITHOUT calling ERR_get_error/ERR_clear_error:
       pthread_key_create destructor MUST automatically reclaim the slot! */
    (void)EVP_des_cbc();
    unsigned long peek = ERR_peek_error();
    *ok_out = (ERR_GET_REASON(peek) == ERR_R_UNSUPPORTED) ? 1 : 0;
    return NULL;
}

/* ---------------- C11 §5.1.2.4 Synchronized Cross-Thread Eager-Snapshot Handoff (Codex B6) ---------------- */
typedef struct {
    pthread_mutex_t mu;
    pthread_cond_t cv;
    unsigned char *handoff_buf;
    size_t handoff_len;
    int cmd;      /* 0 = idle, 1 = clobber & free buffer, 2 = done */
    int ack;
} snap_handoff_t;

static void *snapshot_clobber_thread(void *arg) {
    snap_handoff_t *h = (snap_handoff_t *)arg;
    pthread_mutex_lock(&h->mu);
    for (;;) {
        while (h->cmd == 0) pthread_cond_wait(&h->cv, &h->mu);
        if (h->cmd == 2) break;
        /* Synchronized ownership transfer: overwrite every byte and free caller buffer
           BEFORE the worker calls Final/read, proving SafeSSL eagerly snapshotted inside Update/write! */
        memset(h->handoff_buf, 0xFF, h->handoff_len);
        free(h->handoff_buf);
        h->handoff_buf = NULL;
        h->handoff_len = 0;
        h->cmd = 0;
        h->ack++;
        pthread_cond_signal(&h->cv);
    }
    pthread_mutex_unlock(&h->mu);
    return NULL;
}

static void handoff_clobber_and_free(snap_handoff_t *h, unsigned char *buf, size_t len) {
    pthread_mutex_lock(&h->mu);
    int prev_ack = h->ack;
    h->handoff_buf = buf;
    h->handoff_len = len;
    h->cmd = 1;
    pthread_cond_signal(&h->cv);
    while (h->ack == prev_ack) pthread_cond_wait(&h->cv, &h->mu);
    pthread_mutex_unlock(&h->mu);
}

/* Pinned FIPS 206 IPD FN-DSA-512 KAT (pornin/c-fn-dsa api_vectors.txt line 1) */
static const unsigned char FNDSA512_IPD_PK[897] = {
    9, 192, 8, 36, 122, 55, 20, 71, 135, 220, 230, 42, 93, 21, 78, 74,
    107, 84, 48, 5, 77, 166, 215, 74, 196, 133, 79, 73, 49, 35, 7, 206,
    148, 4, 198, 142, 151, 164, 190, 87, 47, 181, 94, 237, 214, 128, 69, 154,
    160, 49, 105, 40, 98, 87, 237, 40, 191, 195, 30, 134, 40, 149, 40, 67,
    70, 228, 72, 116, 106, 194, 16, 220, 145, 91, 91, 144, 102, 188, 241, 141,
    171, 240, 162, 86, 132, 150, 216, 253, 120, 11, 9, 118, 31, 12, 216, 117,
    210, 12, 56, 40, 84, 187, 160, 162, 238, 162, 17, 102, 47, 5, 48, 138,
    150, 247, 9, 197, 26, 184, 158, 39, 64, 164, 71, 251, 228, 188, 88, 98,
    203, 115, 230, 78, 144, 149, 215, 202, 38, 83, 3, 12, 118, 153, 30, 176,
    147, 24, 185, 34, 231, 221, 66, 82, 0, 177, 24, 73, 78, 57, 154, 254,
    45, 117, 253, 98, 15, 48, 255, 142, 37, 76, 104, 226, 132, 93, 136, 50,
    145, 129, 174, 99, 220, 181, 72, 123, 96, 81, 241, 241, 41, 60, 189, 64,
    225, 7, 203, 96, 153, 155, 15, 38, 35, 83, 102, 91, 139, 89, 42, 81,
    211, 180, 135, 45, 133, 3, 210, 71, 81, 5, 163, 137, 201, 80, 27, 80,
    80, 86, 147, 195, 178, 62, 94, 24, 114, 109, 57, 145, 199, 188, 96, 217,
    78, 253, 7, 47, 28, 96, 194, 98, 31, 138, 13, 174, 65, 81, 45, 198,
    227, 166, 166, 83, 185, 129, 234, 224, 24, 20, 146, 126, 43, 51, 106, 227,
    218, 42, 219, 84, 17, 10, 148, 73, 144, 127, 37, 89, 217, 72, 225, 96,
    42, 154, 162, 103, 165, 254, 83, 196, 160, 28, 57, 242, 128, 122, 94, 70,
    54, 81, 47, 133, 60, 96, 10, 72, 112, 62, 232, 63, 237, 148, 93, 135,
    89, 76, 168, 156, 96, 18, 200, 193, 17, 138, 160, 223, 3, 84, 211, 140,
    98, 40, 71, 60, 217, 206, 184, 100, 133, 82, 112, 11, 23, 106, 103, 117,
    215, 57, 154, 99, 92, 152, 220, 32, 85, 20, 173, 60, 143, 121, 154, 5,
    147, 238, 162, 171, 185, 67, 249, 181, 98, 42, 74, 125, 165, 37, 217, 169,
    193, 57, 181, 136, 106, 180, 64, 72, 181, 27, 137, 184, 193, 246, 210, 140,
    105, 13, 246, 195, 61, 248, 171, 56, 128, 180, 96, 63, 62, 15, 188, 9,
    87, 8, 96, 85, 43, 123, 201, 144, 164, 248, 24, 81, 99, 145, 146, 16,
    49, 48, 113, 208, 153, 146, 96, 88, 118, 177, 207, 10, 238, 107, 94, 46,
    69, 248, 67, 117, 147, 136, 220, 44, 226, 3, 209, 178, 188, 224, 178, 233,
    26, 142, 176, 13, 165, 128, 243, 96, 46, 217, 39, 29, 66, 139, 155, 201,
    105, 5, 105, 68, 1, 172, 72, 217, 48, 78, 83, 90, 25, 127, 34, 93,
    129, 73, 153, 149, 186, 229, 166, 136, 35, 217, 6, 197, 53, 64, 248, 67,
    192, 128, 232, 22, 254, 161, 2, 26, 74, 176, 56, 70, 228, 18, 135, 160,
    116, 213, 64, 196, 148, 148, 141, 85, 6, 207, 150, 117, 164, 94, 136, 148,
    242, 6, 110, 61, 140, 177, 152, 142, 245, 175, 46, 213, 73, 32, 23, 148,
    60, 89, 98, 58, 247, 8, 50, 8, 158, 141, 255, 100, 78, 38, 8, 226,
    19, 63, 217, 126, 92, 149, 76, 148, 253, 23, 31, 60, 19, 19, 2, 203,
    114, 189, 217, 79, 104, 128, 152, 138, 145, 190, 11, 108, 99, 122, 53, 127,
    66, 105, 144, 17, 52, 0, 118, 32, 170, 45, 29, 178, 6, 207, 96, 172,
    252, 1, 81, 64, 128, 149, 134, 120, 108, 55, 1, 2, 114, 177, 95, 2,
    110, 168, 220, 69, 128, 62, 31, 218, 139, 182, 237, 95, 80, 31, 37, 171,
    33, 82, 131, 193, 168, 17, 41, 222, 94, 105, 221, 16, 240, 165, 66, 130,
    63, 191, 146, 135, 119, 98, 98, 136, 49, 226, 145, 88, 207, 42, 188, 56,
    96, 14, 90, 116, 68, 55, 87, 13, 79, 210, 207, 138, 19, 195, 109, 16,
    123, 45, 122, 90, 250, 34, 128, 245, 17, 94, 89, 243, 201, 56, 5, 222,
    253, 18, 15, 94, 236, 132, 192, 5, 158, 181, 79, 241, 230, 11, 161, 184,
    170, 219, 130, 17, 17, 222, 147, 52, 66, 84, 4, 189, 170, 104, 227, 80,
    77, 192, 102, 96, 50, 95, 92, 116, 227, 94, 193, 68, 47, 30, 94, 152,
    43, 214, 143, 129, 159, 171, 151, 26, 148, 97, 112, 75, 152, 165, 160, 200,
    87, 248, 111, 240, 134, 235, 221, 152, 222, 154, 53, 171, 184, 240, 30, 167,
    169, 24, 225, 206, 124, 8, 238, 95, 14, 106, 243, 2, 93, 62, 204, 188,
    106, 34, 225, 45, 22, 196, 233, 171, 81, 42, 34, 10, 91, 181, 3, 137,
    230, 141, 88, 136, 70, 129, 139, 93, 81, 18, 22, 244, 16, 244, 205, 173,
    253, 172, 162, 50, 196, 112, 34, 80, 102, 180, 39, 34, 129, 91, 26, 175,
    100, 90, 20, 205, 30, 212, 204, 69, 203, 92, 80, 153, 73, 211, 203, 139,
    133, 85, 64, 38, 31, 108, 210, 240, 206, 61, 109, 39, 100, 130, 134, 108,
    71,
};

static const unsigned char FNDSA512_IPD_MSG[33] = {
    70, 73, 80, 83, 32, 50, 48, 54, 32, 70, 78, 45, 68, 83, 65, 32,
    75, 110, 111, 119, 110, 32, 65, 110, 115, 119, 101, 114, 32, 84, 101, 115,
    116,
};

static const unsigned char FNDSA512_IPD_SIG[666] = {
    57, 137, 36, 248, 247, 134, 102, 190, 11, 71, 56, 95, 42, 113, 212, 104,
    160, 42, 1, 34, 191, 111, 245, 222, 176, 131, 237, 35, 45, 203, 242, 167,
    45, 198, 39, 140, 99, 156, 175, 171, 180, 216, 1, 56, 214, 218, 54, 212,
    217, 88, 114, 80, 156, 196, 196, 73, 96, 86, 165, 4, 68, 172, 113, 70,
    146, 42, 201, 58, 68, 237, 36, 87, 46, 187, 148, 75, 169, 172, 154, 115,
    69, 141, 232, 230, 187, 32, 14, 229, 83, 196, 77, 245, 42, 89, 187, 224,
    145, 185, 196, 223, 231, 0, 187, 142, 223, 216, 83, 81, 151, 75, 93, 234,
    246, 49, 47, 126, 51, 203, 204, 151, 57, 109, 68, 212, 43, 53, 228, 231,
    103, 241, 19, 240, 55, 232, 194, 114, 83, 210, 159, 43, 187, 78, 156, 191,
    237, 66, 104, 149, 54, 136, 34, 46, 153, 219, 175, 235, 85, 147, 85, 210,
    215, 214, 131, 113, 28, 29, 203, 215, 69, 239, 141, 112, 67, 80, 27, 150,
    9, 152, 140, 64, 138, 229, 182, 103, 129, 194, 237, 22, 116, 126, 193, 185,
    105, 214, 146, 33, 158, 59, 42, 126, 21, 190, 214, 209, 124, 191, 198, 127,
    237, 233, 234, 17, 77, 196, 85, 218, 246, 22, 154, 100, 209, 255, 37, 171,
    16, 139, 8, 165, 42, 102, 237, 27, 168, 122, 21, 134, 180, 237, 33, 15,
    25, 133, 45, 219, 46, 135, 67, 246, 120, 118, 239, 250, 145, 112, 53, 233,
    94, 0, 157, 19, 185, 164, 101, 167, 80, 137, 226, 224, 155, 254, 99, 222,
    254, 245, 103, 213, 30, 94, 168, 187, 175, 232, 131, 137, 195, 126, 206, 8,
    80, 154, 101, 59, 59, 233, 60, 41, 17, 85, 89, 188, 149, 168, 161, 27,
    73, 20, 54, 119, 55, 241, 132, 245, 69, 56, 3, 88, 145, 112, 87, 106,
    73, 99, 94, 144, 203, 127, 77, 146, 181, 208, 151, 139, 191, 250, 30, 47,
    185, 102, 142, 22, 54, 90, 181, 125, 238, 208, 251, 107, 247, 152, 50, 156,
    24, 11, 35, 215, 19, 84, 38, 201, 68, 215, 150, 203, 93, 114, 152, 127,
    3, 125, 40, 63, 73, 54, 3, 239, 28, 141, 95, 46, 182, 73, 33, 18,
    57, 31, 80, 131, 131, 241, 231, 132, 50, 67, 234, 118, 242, 41, 165, 221,
    95, 246, 109, 43, 229, 148, 212, 10, 177, 181, 130, 22, 229, 237, 245, 195,
    94, 49, 116, 120, 250, 225, 149, 92, 61, 52, 74, 241, 171, 192, 170, 107,
    227, 6, 72, 104, 68, 12, 142, 23, 145, 124, 239, 201, 36, 48, 161, 95,
    137, 87, 13, 246, 73, 70, 115, 231, 150, 142, 88, 107, 158, 170, 11, 70,
    190, 243, 88, 184, 14, 14, 37, 200, 215, 65, 37, 229, 100, 177, 100, 72,
    183, 166, 103, 236, 82, 35, 147, 111, 105, 202, 73, 102, 20, 213, 70, 49,
    35, 118, 9, 183, 71, 249, 22, 132, 160, 167, 100, 12, 146, 215, 30, 154,
    232, 200, 126, 245, 178, 80, 104, 80, 159, 187, 246, 219, 147, 82, 66, 241,
    56, 179, 149, 34, 118, 252, 165, 254, 244, 170, 140, 178, 237, 205, 132, 78,
    24, 250, 248, 20, 90, 208, 73, 144, 6, 28, 42, 124, 242, 223, 51, 87,
    195, 40, 122, 41, 179, 69, 221, 210, 253, 171, 48, 51, 214, 216, 233, 107,
    203, 78, 255, 182, 219, 28, 111, 4, 217, 125, 32, 3, 123, 181, 250, 178,
    200, 200, 245, 226, 95, 29, 45, 228, 187, 90, 155, 220, 16, 78, 183, 130,
    102, 22, 226, 81, 39, 126, 123, 34, 24, 182, 170, 247, 47, 146, 183, 79,
    240, 114, 121, 55, 253, 139, 122, 197, 191, 3, 210, 189, 62, 194, 112, 102,
    248, 145, 169, 137, 235, 195, 154, 42, 66, 254, 133, 137, 2, 9, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
};

typedef struct {
    X509_STORE *store;
    X509 *cert;
    X509 *leaf;
    int iters;
    int ok_adds;
    int ok_verifies;
} x509_store_race_t;

static void *x509_store_race_worker(void *arg) {
    x509_store_race_t *a = (x509_store_race_t *)arg;
    for (int i = 0; i < a->iters; i++) {
        if (X509_STORE_add_cert(a->store, a->cert) == 1) a->ok_adds++;
        X509_STORE_CTX *sctx = X509_STORE_CTX_new();
        if (sctx != NULL) {
            if (X509_STORE_CTX_init(sctx, a->store, a->leaf, NULL) == 1 &&
                X509_verify_cert(sctx) == 1) {
                a->ok_verifies++;
            }
            X509_STORE_CTX_free(sctx);
        }
    }
    return NULL;
}

int main(int argc, char **argv) {
    const char *work_dir = (argc >= 2) ? argv[1] : NULL;

    check_socket_bio();
    if (g_fail) return 1;

    /* ========== 1. Version, CRYPTO_memcmp, OPENSSL_cleanse ========== */
    check(OpenSSL_version_num() == 0x30500000UL, "OpenSSL_version_num == 0x30500000");
    const char *vstr = OpenSSL_version(OPENSSL_VERSION);
    check(vstr != NULL && strstr(vstr, "SafeSSL") != NULL, "OpenSSL_version contains SafeSSL");
    check(OpenSSL_version(OPENSSL_VERSION_STRING) != NULL &&
          strcmp(OpenSSL_version(OPENSSL_VERSION_STRING), "3.5.0") == 0, "OpenSSL_version_string == 3.5.0");

    unsigned char ca[16] = {1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16};
    unsigned char cb[16] = {1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16};
    check(CRYPTO_memcmp(ca, cb, 16) == 0, "CRYPTO_memcmp equal");
    cb[15] ^= 1;
    check(CRYPTO_memcmp(ca, cb, 16) != 0, "CRYPTO_memcmp unequal");
    OPENSSL_cleanse(ca, 16);
    int all_zero = 1;
    for (int i = 0; i < 16; i++) if (ca[i] != 0) all_zero = 0;
    check(all_zero, "OPENSSL_cleanse zeros buffer");

    /* ========== 2. 02-test_errstr ========== */
    ERR_clear_error();
    check(ERR_get_error() == 0, "02-test_errstr: empty queue returns 0");
    check(EVP_des_cbc() == NULL, "Tier Red EVP_des_cbc returns NULL");
    unsigned long e1 = ERR_peek_error();
    check(e1 != 0 && ERR_GET_LIB(e1) == ERR_LIB_EVP && ERR_GET_REASON(e1) == ERR_R_UNSUPPORTED,
          "02-test_errstr: ERR_peek_error returns ERR_LIB_EVP/ERR_R_UNSUPPORTED");
    const char *lstr = ERR_lib_error_string(e1);
    const char *rstr = ERR_reason_error_string(e1);
    check(lstr != NULL && strlen(lstr) > 0 && rstr != NULL && strcmp(rstr, "unsupported") == 0,
          "02-test_errstr: ERR_lib_error_string & ERR_reason_error_string exact");
    char ebuf[128];
    ERR_error_string_n(e1, ebuf, sizeof(ebuf));
    check(strncmp(ebuf, "error:", 6) == 0 && strstr(ebuf, "unsupported") != NULL,
          "02-test_errstr: ERR_error_string_n OpenSSL 3.x format");
    check(ERR_get_error() == e1 && ERR_get_error() == 0, "02-test_errstr: pop empties queue");

    /* ========== 3. RAND_* ========== */
    check(RAND_status() == 1, "RAND_status == 1");
    unsigned char r1[32], r2[32];
    check(RAND_bytes(r1, 32) == 1 && RAND_priv_bytes(r2, 32) == 1, "RAND_bytes & RAND_priv_bytes succeed");
    check(CRYPTO_memcmp(r1, r2, 32) != 0, "RAND_bytes produces distinct outputs");
    check(RAND_bytes(r1, -1) == 0 && ERR_GET_REASON(ERR_get_error()) == ERR_R_PASSED_INVALID_ARGUMENT,
          "Negative: RAND_bytes(-1) rejected");
    check(RAND_bytes(NULL, 16) == 0 && ERR_GET_REASON(ERR_get_error()) == ERR_R_PASSED_NULL_PARAMETER,
          "Negative: RAND_bytes(NULL, 16) rejected");
    ERR_clear_error();
    check(RAND_bytes_ex(NULL, r1, 16, 512) == 0 && ERR_GET_REASON(ERR_get_error()) == ERR_R_UNSUPPORTED,
          "Negative: RAND_bytes_ex strength > 256 refused");
    check(RAND_bytes_ex(NULL, r1, 16, 256) == 1, "RAND_bytes_ex strength == 256 succeeds");

    /* ========== 4. 30-test_evp digests & XOFs + Tier Amber/Red ========== */
    const unsigned char *abc = (const unsigned char *)"abc";
    unsigned char dig[64];
    unsigned int dlen = 0;
    char hex[129];

    check(EVP_Digest(abc, 3, dig, &dlen, EVP_sha256(), NULL) == 1 && dlen == 32, "EVP_Digest SHA-256");
    to_hex(dig, dlen, hex);
    check(strcmp(hex, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") == 0, "SHA-256('abc') KAT exact");

    check(EVP_Digest(abc, 3, dig, &dlen, EVP_sha384(), NULL) == 1 && dlen == 48, "EVP_Digest SHA-384");
    to_hex(dig, dlen, hex);
    check(strcmp(hex, "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7") == 0, "SHA-384('abc') KAT exact");

    check(EVP_Digest(abc, 3, dig, &dlen, EVP_sha512(), NULL) == 1 && dlen == 64, "EVP_Digest SHA-512");
    to_hex(dig, dlen, hex);
    check(strcmp(hex, "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f") == 0, "SHA-512('abc') KAT exact");

    check(EVP_Digest(abc, 3, dig, &dlen, EVP_sha3_256(), NULL) == 1 && dlen == 32, "EVP_Digest SHA3-256");
    to_hex(dig, dlen, hex);
    check(strcmp(hex, "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532") == 0, "SHA3-256('abc') KAT exact");

    check(EVP_Digest(abc, 3, dig, &dlen, EVP_blake2b512(), NULL) == 1 && dlen == 64, "EVP_Digest BLAKE2b-512");
    to_hex(dig, dlen, hex);
    check(strcmp(hex, "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d17d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923") == 0, "BLAKE2b-512('abc') KAT exact");

    check(EVP_Digest(abc, 3, dig, &dlen, EVP_blake2s256(), NULL) == 1 && dlen == 32, "EVP_Digest BLAKE2s-256");
    to_hex(dig, dlen, hex);
    check(strcmp(hex, "508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982") == 0, "BLAKE2s-256('abc') KAT exact");

    size_t qlen = 0;
    check(EVP_Q_digest(NULL, "BLAKE3", NULL, abc, 3, dig, &qlen) == 1 && qlen == 32, "EVP_Q_digest BLAKE3");
    to_hex(dig, qlen, hex);
    check(strcmp(hex, "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85") == 0, "BLAKE3('abc') KAT exact");

    /* XOF (SHAKE256 64B) + EVP_MD_CTX_copy_ex */
    EVP_MD_CTX *xctx = EVP_MD_CTX_new();
    EVP_MD_CTX *xdup = EVP_MD_CTX_new();
    unsigned char xof1[64], xof2[64];
    check(EVP_DigestInit_ex2(xctx, EVP_shake256(), NULL) == 1 &&
          EVP_DigestUpdate(xctx, abc, 3) == 1 &&
          EVP_MD_CTX_copy_ex(xdup, xctx) == 1 &&
          EVP_DigestFinalXOF(xctx, xof1, 64) == 1 &&
          EVP_DigestFinalXOF(xdup, xof2, 64) == 1 &&
          CRYPTO_memcmp(xof1, xof2, 64) == 0, "SHAKE256 64B XOF + EVP_MD_CTX_copy_ex");
    to_hex(xof1, 32, hex);
    check(strcmp(hex, "483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739") == 0, "SHAKE256('abc') first 32B KAT exact");
    EVP_MD_CTX_free(xctx);
    EVP_MD_CTX_free(xdup);

    /* OpenSSL 3.5 EVP_DigestInit_ex / EVP_DigestInit_ex2 NULL-md algorithm reuse + fresh/reset negatives (Codex B2) */
    {
        EVP_MD_CTX *rctx = EVP_MD_CTX_new();
        unsigned char rdig1[64], rdig2[64];
        unsigned int rlen1 = 0, rlen2 = 0;
        char rhex[130];
        /* Fresh context rejects NULL md with OpenSSL EVP_R_NO_DIGEST_SET (139, "no digest set") */
        ERR_clear_error();
        {
            int r_fresh = (rctx != NULL) ? EVP_DigestInit_ex(rctx, NULL, NULL) : -1;
            unsigned long e_fresh = ERR_get_error();
            const char *s_fresh = ERR_reason_error_string(e_fresh);
            check(rctx != NULL && r_fresh == 0 && ERR_GET_REASON(e_fresh) == EVP_R_NO_DIGEST_SET &&
                  s_fresh != NULL && strcmp(s_fresh, "no digest set") == 0,
                  "Negative: EVP_DigestInit_ex(fresh_ctx, NULL, NULL) rejected with EVP_R_NO_DIGEST_SET");
        }
        /* Establish SHA-256, then re-initialize with NULL md via EVP_DigestInit_ex and EVP_DigestInit_ex2 */
        int re1_ok = (EVP_DigestInit_ex(rctx, EVP_sha256(), NULL) == 1 &&
                      EVP_DigestUpdate(rctx, "discard", 7) == 1 &&
                      EVP_DigestInit_ex(rctx, NULL, NULL) == 1 &&
                      EVP_DigestUpdate(rctx, abc, 3) == 1 &&
                      EVP_DigestFinal_ex(rctx, rdig1, &rlen1) == 1 && rlen1 == 32);
        to_hex(rdig1, 32, rhex);
        check(re1_ok && strcmp(rhex, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") == 0,
              "EVP_DigestInit_ex(ctx, NULL, NULL) reuses established SHA-256 and resets accumulator");
        int re2_ok = (EVP_DigestInit_ex2(rctx, NULL, NULL) == 1 &&
                      EVP_DigestUpdate(rctx, abc, 3) == 1 &&
                      EVP_DigestFinal_ex(rctx, rdig2, &rlen2) == 1 && rlen2 == 32);
        to_hex(rdig2, 32, rhex);
        check(re2_ok && strcmp(rhex, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") == 0,
              "EVP_DigestInit_ex2(ctx, NULL, NULL) reuses established SHA-256");
        /* Reset context clears established algorithm so NULL md is rejected again with EVP_R_NO_DIGEST_SET */
        ERR_clear_error();
        {
            int r_rst = EVP_MD_CTX_reset(rctx);
            int r_init = EVP_DigestInit_ex2(rctx, NULL, NULL);
            unsigned long e_rst = ERR_get_error();
            const char *s_rst = ERR_reason_error_string(e_rst);
            check(r_rst == 1 && r_init == 0 && ERR_GET_REASON(e_rst) == EVP_R_NO_DIGEST_SET &&
                  s_rst != NULL && strcmp(s_rst, "no digest set") == 0,
                  "Negative: EVP_DigestInit_ex2(reset_ctx, NULL, NULL) rejected with EVP_R_NO_DIGEST_SET");
        }
        EVP_MD_CTX_free(rctx);
    }

    /* Non-NULL ENGINE* rejected (both one-shot EVP_Digest and streaming EVP_DigestInit_ex) */
    ERR_clear_error();
    check(EVP_Digest(abc, 3, dig, &dlen, EVP_sha256(), (ENGINE *)(uintptr_t)0x1234) == 0 &&
          ERR_GET_REASON(ERR_get_error()) == ERR_R_UNSUPPORTED, "Negative: non-NULL ENGINE* refused");
    {
        EVP_MD_CTX *ectx = EVP_MD_CTX_new();
        ERR_clear_error();
        check(ectx != NULL &&
              EVP_DigestInit_ex(ectx, EVP_sha256(), (ENGINE *)(uintptr_t)0x1234) == 0 &&
              ERR_GET_REASON(ERR_get_error()) == ERR_R_UNSUPPORTED,
              "Negative: EVP_DigestInit_ex non-NULL ENGINE* refused by generated shim");
        EVP_MD_CTX_free(ectx);
    }

    /* Out-of-bounds / negative length rejected fail-closed at active snapshot boundary */
    ERR_clear_error();
    check(EVP_Digest(abc, (size_t)-1, dig, &dlen, EVP_sha256(), NULL) == 0 &&
          ERR_GET_REASON(ERR_get_error()) == ERR_R_PASSED_INVALID_ARGUMENT,
          "Negative: EVP_Digest((size_t)-1) out-of-bounds length refused");
    ERR_clear_error();
    check(EVP_Digest(abc, (size_t)20000000, dig, &dlen, EVP_sha256(), NULL) == 0 &&
          ERR_GET_REASON(ERR_get_error()) == ERR_R_PASSED_INVALID_ARGUMENT,
          "Negative: EVP_Digest(20MB > cap) out-of-bounds length refused");

    /* MD5 Tier Amber policy enforcement + property lock */
    OSSL_LIB_CTX *actx = OSSL_LIB_CTX_new();
    check(actx != NULL, "OSSL_LIB_CTX_new succeeds");
    ERR_clear_error();
    check(EVP_MD_fetch(actx, "MD5", NULL) == NULL &&
          ERR_GET_REASON(ERR_get_error()) == SAFESSL_ERR_R_AMBER_OPT_IN_REQUIRED,
          "Negative: MD5 refused without Tier Amber opt-in");
    check(SAFESSL_CTX_set_amber_opt_in(actx, SAFESSL_OPT_ALLOW_NON_SIG_CHECKSUM) == 1, "Enable MD5 non-sig checksum opt-in");
    ERR_clear_error();
    check(EVP_MD_fetch(actx, "MD5", "signing") == NULL &&
          ERR_GET_REASON(ERR_get_error()) == ERR_R_UNSUPPORTED,
          "Negative: MD5 with signing property refused even with opt-in");
    EVP_MD *md5 = EVP_MD_fetch(actx, "MD5", NULL);
    check(md5 != NULL && SAFESSL_CTX_get_last_warning(actx) == SAFESSL_WARN_LEGACY_CHECKSUM_ONLY,
          "MD5 admitted with opt-in + SAFESSL_WARN_LEGACY_CHECKSUM_ONLY");
    check(EVP_Digest(abc, 3, dig, &dlen, md5, NULL) == 1 && dlen == 16, "MD5('abc') digest succeeds");
    to_hex(dig, 16, hex);
    check(strcmp(hex, "900150983cd24fb0d6963f7d28e17f72") == 0, "MD5('abc') KAT exact");
    EVP_MD_free(md5);
    /* Blocked under CNSA-2.0 even with opt-in */
    check(SAFESSL_CTX_set_security_profile(actx, SAFESSL_PROFILE_CNSA_2_0) == 1, "Set CNSA-2.0 profile");
    ERR_clear_error();
    check(EVP_MD_fetch(actx, "MD5", NULL) == NULL &&
          ERR_GET_REASON(ERR_get_error()) == SAFESSL_ERR_R_BLOCKED_BY_PROFILE,
          "Negative: MD5 blocked under CNSA-2.0 even with opt-in");
    OSSL_LIB_CTX_free(actx);

    /* Tier Red digest refused */
    ERR_clear_error();
    check(EVP_MD_fetch(NULL, "RIPEMD160", NULL) == NULL && ERR_GET_REASON(ERR_get_error()) == ERR_R_UNSUPPORTED,
          "Negative: Tier Red RIPEMD160 refused");

    /* ========== 5. 30-test_evp symmetric ciphers (Green + Amber + Red) ========== */
    unsigned char k32[32], iv12[12];
    const unsigned char aad[9] = "safessl!";
    const unsigned char pt[25] = "Post-Quantum SafeSSL!!01";
    unsigned char ct[64], dec[64], tag[16];
    for (int i = 0; i < 32; i++) k32[i] = (unsigned char)(i + 1);
    for (int i = 0; i < 12; i++) iv12[i] = (unsigned char)(0xA0 + i);

    const char *aead_names[4] = { "AES-256-GCM", "AES-256-GCM-SIV", "AES-256-CCM", "ChaCha20-Poly1305" };
    for (int ci = 0; ci < 4; ci++) {
        EVP_CIPHER *c = EVP_CIPHER_fetch(NULL, aead_names[ci], NULL);
        EVP_CIPHER_CTX *ec = EVP_CIPHER_CTX_new();
        EVP_CIPHER_CTX *dc = EVP_CIPHER_CTX_new();
        int l1 = 0, l2 = 0, l3 = 0, d1 = 0, d2 = 0, d3 = 0;
        int is_ccm = (ci == 2);
        check(c != NULL && ec != NULL && dc != NULL, aead_names[ci]);
        int enc_ok = 1;
        if (is_ccm) {
            enc_ok = EVP_EncryptInit_ex2(ec, c, NULL, NULL, NULL) == 1 &&
                     EVP_CIPHER_CTX_ctrl(ec, EVP_CTRL_AEAD_SET_IVLEN, 12, NULL) == 1 &&
                     EVP_CIPHER_CTX_ctrl(ec, EVP_CTRL_AEAD_SET_TAG, 16, NULL) == 1 &&
                     EVP_EncryptInit_ex2(ec, NULL, k32, iv12, NULL) == 1 &&
                     EVP_EncryptUpdate(ec, NULL, &l1, NULL, 24) == 1;
        } else {
            enc_ok = EVP_EncryptInit_ex2(ec, c, k32, iv12, NULL) == 1;
        }
        enc_ok = enc_ok &&
                 EVP_EncryptUpdate(ec, NULL, &l1, aad, 8) == 1 &&
                 EVP_EncryptUpdate(ec, ct, &l2, pt, 24) == 1 &&
                 EVP_EncryptFinal_ex(ec, ct + l2, &l3) == 1 &&
                 (l2 + l3) == 24 &&
                 EVP_CIPHER_CTX_ctrl(ec, EVP_CTRL_AEAD_GET_TAG, 16, tag) == 1;
        check(enc_ok, "AEAD encrypt");
        int dec_ok = 1;
        if (is_ccm) {
            dec_ok = EVP_DecryptInit_ex2(dc, c, NULL, NULL, NULL) == 1 &&
                     EVP_CIPHER_CTX_ctrl(dc, EVP_CTRL_AEAD_SET_IVLEN, 12, NULL) == 1 &&
                     EVP_CIPHER_CTX_ctrl(dc, EVP_CTRL_AEAD_SET_TAG, 16, tag) == 1 &&
                     EVP_DecryptInit_ex2(dc, NULL, k32, iv12, NULL) == 1 &&
                     EVP_DecryptUpdate(dc, NULL, &d1, NULL, 24) == 1;
        } else {
            dec_ok = EVP_DecryptInit_ex2(dc, c, k32, iv12, NULL) == 1 &&
                     EVP_CIPHER_CTX_ctrl(dc, EVP_CTRL_AEAD_SET_TAG, 16, tag) == 1;
        }
        dec_ok = dec_ok &&
                 EVP_DecryptUpdate(dc, NULL, &d1, aad, 8) == 1 &&
                 EVP_DecryptUpdate(dc, dec, &d2, ct, 24) == 1 &&
                 EVP_DecryptFinal_ex(dc, dec + d2, &d3) == 1 &&
                 (d2 + d3) == 24 &&
                 CRYPTO_memcmp(dec, pt, 24) == 0;
        check(dec_ok, "AEAD decrypt round-trip");
        /* Tampered tag MUST fail closed (CCM fails directly in DecryptUpdate per OpenSSL 3.5!) */
        EVP_CIPHER_CTX_reset(dc);
        tag[0] ^= 0x80;
        memset(dec, 0xCC, 24);
        ERR_clear_error();
        int bad_ok = 0;
        if (is_ccm) {
            bad_ok = EVP_DecryptInit_ex2(dc, c, NULL, NULL, NULL) == 1 &&
                     EVP_CIPHER_CTX_ctrl(dc, EVP_CTRL_AEAD_SET_IVLEN, 12, NULL) == 1 &&
                     EVP_CIPHER_CTX_ctrl(dc, EVP_CTRL_AEAD_SET_TAG, 16, tag) == 1 &&
                     EVP_DecryptInit_ex2(dc, NULL, k32, iv12, NULL) == 1 &&
                     EVP_DecryptUpdate(dc, NULL, &d1, NULL, 24) == 1 &&
                     EVP_DecryptUpdate(dc, NULL, &d1, aad, 8) == 1 &&
                     EVP_DecryptUpdate(dc, dec, &d2, ct, 24) == 0;
        } else {
            bad_ok = EVP_DecryptInit_ex2(dc, c, k32, iv12, NULL) == 1 &&
                     EVP_CIPHER_CTX_ctrl(dc, EVP_CTRL_AEAD_SET_TAG, 16, tag) == 1 &&
                     EVP_DecryptUpdate(dc, NULL, &d1, aad, 8) == 1 &&
                     EVP_DecryptUpdate(dc, dec, &d2, ct, 24) == 1 &&
                     EVP_DecryptFinal_ex(dc, dec + d2, &d3) == 0;
        }
        check(bad_ok && ERR_GET_REASON(ERR_get_error()) == SAFESSL_ERR_R_AUTH_TAG_FAILED, "AEAD tampered tag rejected");
        EVP_CIPHER_CTX_free(ec);
        EVP_CIPHER_CTX_free(dc);
        EVP_CIPHER_free(c);
    }

    /* Upstream CCM default IV=7, Tag=12 round-trip + Single-shot repeated-Update overflow refusal + zero-len Update preservation + context reuse */
    {
        /* CCM upstream defaults (7-byte IV, 12-byte tag) */
        EVP_CIPHER *ccm = EVP_CIPHER_fetch(NULL, "AES-256-CCM", NULL);
        EVP_CIPHER_CTX *ec = EVP_CIPHER_CTX_new();
        EVP_CIPHER_CTX *dc = EVP_CIPHER_CTX_new();
        unsigned char ccm_ct[24], ccm_pt[24], ccm_tag[12];
        int cl1 = 0, cl2 = 0, dl1 = 0, dl2 = 0;
        check(EVP_EncryptInit_ex2(ec, ccm, k32, iv12, NULL) == 1 &&
              EVP_EncryptUpdate(ec, ccm_ct, &cl1, pt, 24) == 1 && cl1 == 24 &&
              EVP_EncryptFinal_ex(ec, ccm_ct + cl1, &cl2) == 1 && cl2 == 0 &&
              EVP_CIPHER_CTX_ctrl(ec, EVP_CTRL_AEAD_GET_TAG, 12, ccm_tag) == 1 &&
              EVP_DecryptInit_ex2(dc, ccm, k32, iv12, NULL) == 1 &&
              EVP_CIPHER_CTX_ctrl(dc, EVP_CTRL_AEAD_SET_TAG, 12, ccm_tag) == 1 &&
              EVP_DecryptUpdate(dc, ccm_pt, &dl1, ccm_ct, 24) == 1 && dl1 == 24 &&
              EVP_DecryptFinal_ex(dc, ccm_pt + dl1, &dl2) == 1 && dl2 == 0 &&
              CRYPTO_memcmp(ccm_pt, pt, 24) == 0,
              "AES-256-CCM upstream defaults (7B IV, 12B tag) round-trip");
        EVP_CIPHER_CTX_free(ec);
        EVP_CIPHER_CTX_free(dc);
        EVP_CIPHER_free(ccm);

        /* Single-shot repeated-Update guard: GCM-SIV second Update MUST fail closed without overflowing an 8-byte buffer! */
        EVP_CIPHER *siv = EVP_CIPHER_fetch(NULL, "AES-256-GCM-SIV", NULL);
        EVP_CIPHER_CTX *se = EVP_CIPHER_CTX_new();
        EVP_CIPHER_CTX *sd = EVP_CIPHER_CTX_new();
        unsigned char s_ct[24], s_tag[16];
        int sl1 = 0, sl2 = 0;
        EVP_EncryptInit_ex2(se, siv, k32, iv12, NULL);
        EVP_EncryptUpdate(se, s_ct, &sl1, pt, 24);
        EVP_EncryptFinal_ex(se, s_ct + sl1, &sl2);
        EVP_CIPHER_CTX_ctrl(se, EVP_CTRL_AEAD_GET_TAG, 16, s_tag);
        struct { unsigned char lo[16]; unsigned char small_out[8]; unsigned char hi[16]; } sguard;
        memset(sguard.lo, 0xA5, 16);
        memset(sguard.small_out, 0x5A, 8);
        memset(sguard.hi, 0xA5, 16);
        int sdl1 = 0, sdl2 = 0;
        ERR_clear_error();
        check(EVP_DecryptInit_ex2(sd, siv, k32, iv12, NULL) == 1 &&
              EVP_CIPHER_CTX_ctrl(sd, EVP_CTRL_AEAD_SET_TAG, 16, s_tag) == 1 &&
              EVP_DecryptUpdate(sd, sguard.small_out, &sdl1, s_ct, 16) == 1 && sdl1 == 0 &&
              EVP_DecryptUpdate(sd, sguard.small_out, &sdl2, s_ct + 16, 8) == 0 &&
              ERR_GET_REASON(ERR_get_error()) == ERR_R_OPERATION_FAIL,
              "Negative: single-shot GCM-SIV repeated DecryptUpdate refused fail-closed (no caller-buffer overflow)");
        int sg_ok = 1;
        for (int g = 0; g < 16; g++) if (sguard.lo[g] != 0xA5 || sguard.hi[g] != 0xA5) sg_ok = 0;
        check(sg_ok, "Single-shot GCM-SIV repeated Update guard canaries untouched");
        EVP_CIPHER_CTX_free(se);
        EVP_CIPHER_CTX_free(sd);
        EVP_CIPHER_free(siv);

        /* Zero-length Update preserves accumulated state + context reuse with NULL cipher */
        EVP_CIPHER_CTX *zc = EVP_CIPHER_CTX_new();
        unsigned char zct1[24], zct2[24], ztag1[16], ztag2[16];
        int za = 0, zb = 0, zc0 = 0, zf = 0;
        check(EVP_EncryptInit_ex2(zc, EVP_aes_256_gcm(), k32, iv12, NULL) == 1 &&
              EVP_EncryptUpdate(zc, zct1, &za, pt, 10) == 1 && za == 10 &&
              EVP_EncryptUpdate(zc, zct1 + 10, &zc0, pt, 0) == 1 && zc0 == 0 &&
              EVP_EncryptUpdate(zc, zct1 + 10, &zb, pt + 10, 14) == 1 && zb == 14 &&
              EVP_EncryptFinal_ex(zc, zct1 + 24, &zf) == 1 && zf == 0 &&
              EVP_CIPHER_CTX_ctrl(zc, EVP_CTRL_AEAD_GET_TAG, 16, ztag1) == 1 &&
              /* Context reuse with cipher == NULL */
              EVP_EncryptInit_ex2(zc, NULL, k32, iv12, NULL) == 1 &&
              EVP_EncryptUpdate(zc, zct2, &za, pt, 24) == 1 && za == 24 &&
              EVP_EncryptFinal_ex(zc, zct2 + 24, &zf) == 1 && zf == 0 &&
              EVP_CIPHER_CTX_ctrl(zc, EVP_CTRL_AEAD_GET_TAG, 16, ztag2) == 1 &&
              CRYPTO_memcmp(zct1, zct2, 24) == 0 && CRYPTO_memcmp(ztag1, ztag2, 16) == 0,
              "Zero-length EncryptUpdate preserves accumulated state & NULL-cipher re-init reuses context");
        EVP_CIPHER_CTX_free(zc);
    }

    /* Multi-chunk streaming AEAD finalizing into 32-byte stack buffer with guard canaries (no Final_ex overflow!) */
    {
        unsigned char *big_pt = (unsigned char *)malloc(8315);
        unsigned char *big_ct = (unsigned char *)malloc(8315);
        unsigned char *big_dec = (unsigned char *)malloc(8315);
        for (size_t i = 0; i < 8315; i++) big_pt[i] = (unsigned char)((i * 37 + 11) & 0xFF);

        const char *stream_aeads[2] = { "AES-256-GCM", "ChaCha20-Poly1305" };
        for (int si = 0; si < 2; si++) {
            EVP_CIPHER *sc = EVP_CIPHER_fetch(NULL, stream_aeads[si], NULL);
            EVP_CIPHER_CTX *ec = EVP_CIPHER_CTX_new();
            EVP_CIPHER_CTX *dc = EVP_CIPHER_CTX_new();
            struct { unsigned char lo[32]; unsigned char fin[32]; unsigned char hi[32]; } guard;
            memset(guard.lo, 0xA5, 32);
            memset(guard.fin, 0x5A, 32);
            memset(guard.hi, 0xA5, 32);
            int l1 = 0, l2 = 0, l3 = 0, lf = -1, la = 0;
            unsigned char stag[16];
            check(EVP_EncryptInit_ex2(ec, sc, k32, iv12, NULL) == 1 &&
                  EVP_EncryptUpdate(ec, NULL, &la, aad, 8) == 1 &&
                  EVP_EncryptUpdate(ec, big_ct, &l1, big_pt, 4096) == 1 && l1 == 4096 &&
                  EVP_EncryptUpdate(ec, big_ct + l1, &l2, big_pt + 4096, 4096) == 1 && l2 == 4096 &&
                  EVP_EncryptUpdate(ec, big_ct + l1 + l2, &l3, big_pt + 8192, 123) == 1 && l3 == 123 &&
                  EVP_EncryptFinal_ex(ec, guard.fin, &lf) == 1 && lf == 0 &&
                  EVP_CIPHER_CTX_ctrl(ec, EVP_CTRL_AEAD_GET_TAG, 16, stag) == 1,
                  "Multi-chunk streaming AEAD encrypt emits per chunk & Final_ex writes 0 bytes");
            int guard_ok = 1;
            for (int g = 0; g < 32; g++) if (guard.lo[g] != 0xA5 || guard.hi[g] != 0xA5) guard_ok = 0;
            check(guard_ok, "Multi-chunk AEAD encrypt Final_ex guard canaries untouched");

            int d1 = 0, d2 = 0, d3 = 0, df = -1, da = 0;
            check(EVP_DecryptInit_ex2(dc, sc, k32, iv12, NULL) == 1 &&
                  EVP_DecryptUpdate(dc, NULL, &da, aad, 8) == 1 &&
                  EVP_DecryptUpdate(dc, big_dec, &d1, big_ct, 4096) == 1 && d1 == 4096 &&
                  EVP_DecryptUpdate(dc, big_dec + d1, &d2, big_ct + 4096, 4096) == 1 && d2 == 4096 &&
                  EVP_DecryptUpdate(dc, big_dec + d1 + d2, &d3, big_ct + 8192, 123) == 1 && d3 == 123 &&
                  EVP_CIPHER_CTX_ctrl(dc, EVP_CTRL_AEAD_SET_TAG, 16, stag) == 1 &&
                  EVP_DecryptFinal_ex(dc, guard.fin, &df) == 1 && df == 0 &&
                  CRYPTO_memcmp(big_dec, big_pt, 8315) == 0,
                  "Multi-chunk streaming AEAD decrypt round-trip & Final_ex writes 0 bytes");
            for (int g = 0; g < 32; g++) if (guard.lo[g] != 0xA5 || guard.hi[g] != 0xA5) guard_ok = 0;
            check(guard_ok, "Multi-chunk AEAD decrypt Final_ex guard canaries untouched");
            EVP_CIPHER_CTX_free(ec);
            EVP_CIPHER_CTX_free(dc);
            EVP_CIPHER_free(sc);
        }
        free(big_pt);
        free(big_ct);
        free(big_dec);
    }

    /* Tier Green AES-256-WRAP */
    {
        EVP_CIPHER_CTX *ec = EVP_CIPHER_CTX_new();
        EVP_CIPHER_CTX *dc = EVP_CIPHER_CTX_new();
        int l1 = 0, l2 = 0, d1 = 0, d2 = 0;
        check(EVP_EncryptInit_ex2(ec, EVP_aes_256_wrap(), k32, NULL, NULL) == 1 &&
              EVP_EncryptUpdate(ec, ct, &l1, pt, 24) == 1 &&
              EVP_EncryptFinal_ex(ec, ct + l1, &l2) == 1 && (l1 + l2) == 32, "AES-256-WRAP encrypt 24->32B");
        check(EVP_DecryptInit_ex2(dc, EVP_aes_256_wrap(), k32, NULL, NULL) == 1 &&
              EVP_DecryptUpdate(dc, dec, &d1, ct, 32) == 1 &&
              EVP_DecryptFinal_ex(dc, dec + d1, &d2) == 1 && (d1 + d2) == 24 &&
              CRYPTO_memcmp(dec, pt, 24) == 0, "AES-256-WRAP decrypt round-trip");
        EVP_CIPHER_CTX_free(ec);
        EVP_CIPHER_CTX_free(dc);
    }

    /* Tier Green XChaCha20-Poly1305 (24-byte IV) round-trip + tampered tag refusal (Claude Major #1) */
    {
        unsigned char iv24[24];
        for (int i = 0; i < 24; i++) iv24[i] = (unsigned char)(0xC0 + i);
        EVP_CIPHER *xc = EVP_CIPHER_fetch(NULL, "XChaCha20-Poly1305", NULL);
        EVP_CIPHER_CTX *ec = EVP_CIPHER_CTX_new();
        EVP_CIPHER_CTX *dc = EVP_CIPHER_CTX_new();
        int l1 = 0, l2 = 0, l3 = 0, d1 = 0, d2 = 0, d3 = 0;
        check(xc != NULL && EVP_CIPHER_get_iv_length(xc) == 24 &&
              EVP_EncryptInit_ex2(ec, xc, k32, iv24, NULL) == 1 &&
              EVP_EncryptUpdate(ec, NULL, &l1, aad, 8) == 1 &&
              EVP_EncryptUpdate(ec, ct, &l2, pt, 24) == 1 &&
              EVP_EncryptFinal_ex(ec, ct + l2, &l3) == 1 && (l2 + l3) == 24 &&
              EVP_CIPHER_CTX_ctrl(ec, EVP_CTRL_AEAD_GET_TAG, 16, tag) == 1 &&
              EVP_DecryptInit_ex2(dc, xc, k32, iv24, NULL) == 1 &&
              EVP_CIPHER_CTX_ctrl(dc, EVP_CTRL_AEAD_SET_TAG, 16, tag) == 1 &&
              EVP_DecryptUpdate(dc, NULL, &d1, aad, 8) == 1 &&
              EVP_DecryptUpdate(dc, dec, &d2, ct, 24) == 1 &&
              EVP_DecryptFinal_ex(dc, dec + d2, &d3) == 1 && (d2 + d3) == 24 &&
              CRYPTO_memcmp(dec, pt, 24) == 0,
              "XChaCha20-Poly1305 (24B IV) encrypt/decrypt round-trip");
        tag[0] ^= 0x40;
        EVP_CIPHER_CTX_reset(dc);
        ERR_clear_error();
        check(EVP_DecryptInit_ex2(dc, xc, k32, iv24, NULL) == 1 &&
              EVP_CIPHER_CTX_ctrl(dc, EVP_CTRL_AEAD_SET_TAG, 16, tag) == 1 &&
              EVP_DecryptUpdate(dc, NULL, &d1, aad, 8) == 1 &&
              EVP_DecryptUpdate(dc, dec, &d2, ct, 24) == 1 &&
              EVP_DecryptFinal_ex(dc, dec + d2, &d3) == 0 &&
              ERR_GET_REASON(ERR_get_error()) == SAFESSL_ERR_R_AUTH_TAG_FAILED,
              "XChaCha20-Poly1305 tampered tag rejected");
        EVP_CIPHER_CTX_free(ec);
        EVP_CIPHER_CTX_free(dc);
        EVP_CIPHER_free(xc);
    }

    /* Complete Tier Amber Policy Matrix (DEFAULT, PQ-STRICT, CNSA-2.0) across AES-128-GCM, AES-256-XTS, AES-256-CTR, AES-256-CBC, MD5, SHA1, HMAC-SHA1 */
    {
        OSSL_LIB_CTX *cctx = OSSL_LIB_CTX_new();
        ERR_clear_error();
        check(EVP_CIPHER_fetch(cctx, "AES-128-GCM", NULL) == NULL &&
              ERR_GET_REASON(ERR_get_error()) == SAFESSL_ERR_R_AMBER_OPT_IN_REQUIRED,
              "Negative: AES-128-GCM refused without opt-in");
        ERR_clear_error();
        check(EVP_CIPHER_fetch(cctx, "AES-256-XTS", NULL) == NULL &&
              ERR_GET_REASON(ERR_get_error()) == SAFESSL_ERR_R_AMBER_OPT_IN_REQUIRED,
              "Negative: AES-256-XTS refused without opt-in");
        ERR_clear_error();
        check(EVP_CIPHER_fetch(cctx, "AES-256-CTR", NULL) == NULL &&
              ERR_GET_REASON(ERR_get_error()) == SAFESSL_ERR_R_AMBER_OPT_IN_REQUIRED,
              "Negative: AES-256-CTR refused without opt-in");
        ERR_clear_error();
        check(EVP_MD_fetch(cctx, "SHA1", NULL) == NULL &&
              ERR_GET_REASON(ERR_get_error()) == SAFESSL_ERR_R_AMBER_OPT_IN_REQUIRED,
              "Negative: SHA1 refused without opt-in");

        check(SAFESSL_CTX_set_amber_opt_in(cctx,
              SAFESSL_OPT_ALLOW_AES_128_GCM | SAFESSL_OPT_ALLOW_CBC_DECRYPT |
              SAFESSL_OPT_ALLOW_UNAUTH_MODES | SAFESSL_OPT_ALLOW_NON_SIG_CHECKSUM) == 1,
              "Enable all Tier Amber opt-ins");
        EVP_CIPHER *a128 = EVP_CIPHER_fetch(cctx, "AES-128-GCM", NULL);
        check(a128 != NULL && SAFESSL_CTX_get_last_warning(cctx) == SAFESSL_WARN_GROVER_128_MARGIN,
              "AES-128-GCM admitted with opt-in + SAFESSL_WARN_GROVER_128_MARGIN");
        EVP_CIPHER_free(a128);

        EVP_CIPHER *xts = EVP_CIPHER_fetch(cctx, "AES-256-XTS", NULL);
        check(xts != NULL && SAFESSL_CTX_get_last_warning(cctx) == SAFESSL_WARN_UNAUTHENTICATED_MODE,
              "AES-256-XTS admitted with opt-in + SAFESSL_WARN_UNAUTHENTICATED_MODE");
        EVP_CIPHER_free(xts);

        /* Reset warning via a Tier Green fetch so CTR warning is independently discriminated! */
        EVP_CIPHER *g256 = EVP_CIPHER_fetch(cctx, "AES-256-GCM", NULL);
        check(g256 != NULL && SAFESSL_CTX_get_last_warning(cctx) == SAFESSL_WARN_NONE,
              "Tier Green fetch resets last warning to SAFESSL_WARN_NONE");
        EVP_CIPHER_free(g256);

        EVP_CIPHER *ctr = EVP_CIPHER_fetch(cctx, "AES-256-CTR", NULL);
        check(ctr != NULL && SAFESSL_CTX_get_last_warning(cctx) == SAFESSL_WARN_UNAUTHENTICATED_MODE,
              "AES-256-CTR independently emits SAFESSL_WARN_UNAUTHENTICATED_MODE");
        /* AES-256-CTR round-trip */
        {
            unsigned char iv16[16] = {1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16};
            unsigned char ctr_ct[24], ctr_pt[24];
            int cl1 = 0, cl2 = 0, dl1 = 0, dl2 = 0;
            EVP_CIPHER_CTX *ec = EVP_CIPHER_CTX_new();
            EVP_CIPHER_CTX *dc = EVP_CIPHER_CTX_new();
            check(EVP_EncryptInit_ex2(ec, ctr, k32, iv16, NULL) == 1 &&
                  EVP_EncryptUpdate(ec, ctr_ct, &cl1, pt, 24) == 1 &&
                  EVP_EncryptFinal_ex(ec, ctr_ct + cl1, &cl2) == 1 && (cl1 + cl2) == 24 &&
                  EVP_DecryptInit_ex2(dc, ctr, k32, iv16, NULL) == 1 &&
                  EVP_DecryptUpdate(dc, ctr_pt, &dl1, ctr_ct, 24) == 1 &&
                  EVP_DecryptFinal_ex(dc, ctr_pt + dl1, &dl2) == 1 && (dl1 + dl2) == 24 &&
                  CRYPTO_memcmp(ctr_pt, pt, 24) == 0,
                  "Tier Amber AES-256-CTR encrypt/decrypt round-trip");
            EVP_CIPHER_CTX_free(ec);
            EVP_CIPHER_CTX_free(dc);
        }
        EVP_CIPHER_free(ctr);

        /* CBC encryption unconditionally refused even with opt-in (both 16-byte IV and short 12-byte IV must not over-read stack) */
        unsigned char cbc_iv16[16] = {1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16};
        EVP_CIPHER *cbc = EVP_CIPHER_fetch(cctx, "AES-256-CBC", NULL);
        EVP_CIPHER_CTX *ec = EVP_CIPHER_CTX_new();
        ERR_clear_error();
        check(cbc != NULL && EVP_EncryptInit_ex2(ec, cbc, k32, cbc_iv16, NULL) == 0 &&
              ERR_GET_REASON(ERR_get_error()) == ERR_R_UNSUPPORTED,
              "Negative: AES-256-CBC encryption unconditionally refused");
        ERR_clear_error();
        check(cbc != NULL && EVP_EncryptInit_ex2(ec, cbc, k32, iv12, NULL) == 0 &&
              ERR_GET_REASON(ERR_get_error()) == ERR_R_UNSUPPORTED,
              "Negative: AES-256-CBC refused encryption with short 12-byte IV does not over-read caller stack");
        EVP_CIPHER_CTX_free(ec);
        EVP_CIPHER_free(cbc);

        /* SHA1 signing property lock refused even with opt-in */
        ERR_clear_error();
        check(EVP_MD_fetch(cctx, "SHA1", "signing") == NULL &&
              ERR_GET_REASON(ERR_get_error()) == ERR_R_UNSUPPORTED,
              "Negative: SHA1 with signing property refused even with opt-in");

        /* PQ-STRICT profile blocks ALL Tier Amber primitives (AES-128-GCM, XTS, CTR, CBC, MD5, SHA1) even with opt-in */
        check(SAFESSL_CTX_set_security_profile(cctx, SAFESSL_PROFILE_PQ_STRICT) == 1, "Set PQ-STRICT profile");
        ERR_clear_error();
        check(EVP_CIPHER_fetch(cctx, "AES-128-GCM", NULL) == NULL &&
              ERR_GET_REASON(ERR_get_error()) == SAFESSL_ERR_R_BLOCKED_BY_PROFILE,
              "Negative: AES-128-GCM blocked under PQ-STRICT");
        ERR_clear_error();
        check(EVP_CIPHER_fetch(cctx, "AES-256-XTS", NULL) == NULL &&
              ERR_GET_REASON(ERR_get_error()) == SAFESSL_ERR_R_BLOCKED_BY_PROFILE,
              "Negative: AES-256-XTS blocked under PQ-STRICT");
        ERR_clear_error();
        check(EVP_CIPHER_fetch(cctx, "AES-256-CTR", NULL) == NULL &&
              ERR_GET_REASON(ERR_get_error()) == SAFESSL_ERR_R_BLOCKED_BY_PROFILE,
              "Negative: AES-256-CTR blocked under PQ-STRICT");
        ERR_clear_error();
        check(EVP_CIPHER_fetch(cctx, "AES-256-CBC", NULL) == NULL &&
              ERR_GET_REASON(ERR_get_error()) == SAFESSL_ERR_R_BLOCKED_BY_PROFILE,
              "Negative: AES-256-CBC blocked under PQ-STRICT");
        ERR_clear_error();
        check(EVP_MD_fetch(cctx, "MD5", NULL) == NULL &&
              ERR_GET_REASON(ERR_get_error()) == SAFESSL_ERR_R_BLOCKED_BY_PROFILE,
              "Negative: MD5 blocked under PQ-STRICT");
        ERR_clear_error();
        check(EVP_MD_fetch(cctx, "SHA1", NULL) == NULL &&
              ERR_GET_REASON(ERR_get_error()) == SAFESSL_ERR_R_BLOCKED_BY_PROFILE,
              "Negative: SHA1 blocked under PQ-STRICT");

        /* CNSA-2.0 profile blocks ALL Tier Amber primitives */
        check(SAFESSL_CTX_set_security_profile(cctx, SAFESSL_PROFILE_CNSA_2_0) == 1, "Set CNSA-2.0 profile on cipher ctx");
        ERR_clear_error();
        check(EVP_CIPHER_fetch(cctx, "AES-128-GCM", NULL) == NULL &&
              ERR_GET_REASON(ERR_get_error()) == SAFESSL_ERR_R_BLOCKED_BY_PROFILE,
              "Negative: AES-128-GCM blocked under CNSA-2.0");
        ERR_clear_error();
        check(EVP_CIPHER_fetch(cctx, "AES-256-XTS", NULL) == NULL &&
              ERR_GET_REASON(ERR_get_error()) == SAFESSL_ERR_R_BLOCKED_BY_PROFILE,
              "Negative: AES-256-XTS blocked under CNSA-2.0");
        ERR_clear_error();
        check(EVP_CIPHER_fetch(cctx, "AES-256-CTR", NULL) == NULL &&
              ERR_GET_REASON(ERR_get_error()) == SAFESSL_ERR_R_BLOCKED_BY_PROFILE,
              "Negative: AES-256-CTR blocked under CNSA-2.0");
        ERR_clear_error();
        check(EVP_CIPHER_fetch(cctx, "AES-256-CBC", NULL) == NULL &&
              ERR_GET_REASON(ERR_get_error()) == SAFESSL_ERR_R_BLOCKED_BY_PROFILE,
              "Negative: AES-256-CBC blocked under CNSA-2.0");
        ERR_clear_error();
        check(EVP_MD_fetch(cctx, "SHA1", NULL) == NULL &&
              ERR_GET_REASON(ERR_get_error()) == SAFESSL_ERR_R_BLOCKED_BY_PROFILE,
              "Negative: SHA1 blocked under CNSA-2.0");

        /* Tier Red explicit refusal shims (each asserts NULL + exact ERR_R_UNSUPPORTED) */
        ERR_clear_error();
        int r_3des = (EVP_des_ede3_cbc() == NULL && ERR_GET_REASON(ERR_get_error()) == ERR_R_UNSUPPORTED);
        ERR_clear_error();
        int r_rc4 = (EVP_rc4() == NULL && ERR_GET_REASON(ERR_get_error()) == ERR_R_UNSUPPORTED);
        ERR_clear_error();
        int r_ecb128 = (EVP_aes_128_ecb() == NULL && ERR_GET_REASON(ERR_get_error()) == ERR_R_UNSUPPORTED);
        ERR_clear_error();
        int r_ecb256 = (EVP_aes_256_ecb() == NULL && ERR_GET_REASON(ERR_get_error()) == ERR_R_UNSUPPORTED);
        check(r_3des && r_rc4 && r_ecb128 && r_ecb256,
              "Negative: Tier Red 3DES/RC4/AES-128-ECB/AES-256-ECB refused with exact ERR_R_UNSUPPORTED");
        OSSL_LIB_CTX_free(cctx);
    }

    /* ========== 6. EVP_MAC & EVP_KDF (including upstream EVP_Q_mac ptr & EVP_KDF_derive) ========== */
    {
        unsigned char mac[64];
        size_t macl = 0;
        const unsigned char key_m[17] = "0123456789abcdef";
        check(EVP_Q_mac(NULL, "HMAC", NULL, "SHA256", NULL, key_m, 16, abc, 3, mac, 64, &macl) == mac && macl == 32,
              "EVP_Q_mac HMAC-SHA256 returns out ptr");
        check(EVP_Q_mac(NULL, "KMAC256", NULL, NULL, NULL, key_m, 16, abc, 3, mac, 64, &macl) == mac && macl == 64,
              "EVP_Q_mac KMAC256 returns out ptr");
        check(EVP_Q_mac(NULL, "BLAKE3", NULL, NULL, NULL, k32, 32, abc, 3, mac, 64, &macl) == mac && macl == 32,
              "EVP_Q_mac BLAKE3-MAC returns out ptr");
        check(EVP_Q_mac(NULL, "CMAC", NULL, "AES-256-CBC", NULL, k32, 32, abc, 3, mac, 64, &macl) == mac && macl == 16,
              "EVP_Q_mac AES-256-CMAC returns out ptr");
        ERR_clear_error();
        macl = 999;
        check(EVP_Q_mac(NULL, "NO_SUCH_MAC", NULL, NULL, NULL, k32, 32, abc, 3, mac, 64, &macl) == NULL &&
              macl == 0 && ERR_GET_REASON(ERR_get_error()) == ERR_R_UNSUPPORTED,
              "Negative: EVP_Q_mac unknown algorithm returns NULL and sets *outlen = 0");

        /* EVP_MAC_init with OSSL_PARAM ("digest" = "SHA512") + fail-closed on unknown param */
        {
            EVP_MAC *hm = EVP_MAC_fetch(NULL, "HMAC", NULL);
            EVP_MAC_CTX *hmc = EVP_MAC_CTX_new(hm);
            char d512[7] = "SHA512";
            OSSL_PARAM mp_ok[2] = { OSSL_PARAM_utf8_string("digest", d512, 6), OSSL_PARAM_END };
            OSSL_PARAM mp_bad[2] = { OSSL_PARAM_utf8_string("bogus_param", d512, 6), OSSL_PARAM_END };
            size_t m512l = 0;
            check(hm != NULL && hmc != NULL &&
                  EVP_MAC_init(hmc, key_m, 16, mp_ok) == 1 &&
                  EVP_MAC_update(hmc, abc, 3) == 1 &&
                  EVP_MAC_final(hmc, mac, &m512l, 64) == 1 && m512l == 64,
                  "EVP_MAC_init honors OSSL_PARAM digest=SHA512");
            ERR_clear_error();
            check(EVP_MAC_init(hmc, key_m, 16, mp_bad) == 0 &&
                  ERR_GET_REASON(ERR_get_error()) == ERR_R_UNSUPPORTED,
                  "Negative: EVP_MAC_init rejects unrecognized OSSL_PARAM fail-closed");
            EVP_MAC_CTX_free(hmc);
            EVP_MAC_free(hm);
        }

        unsigned char dk1[32], dk2[32], dk3[32], dk4[32], dk_kdf[42];
        const unsigned char salt16[17] = "0123456789ABCDEF";
        check(PKCS5_PBKDF2_HMAC("password", 8, salt16, 16, 1000, EVP_sha256(), 32, dk1) == 1, "PKCS5_PBKDF2_HMAC SHA-256");
        /* Short salt (<16B) floor rejected */
        check(PKCS5_PBKDF2_HMAC("password", 8, salt16, 8, 1000, EVP_sha256(), 32, dk1) == 0, "Negative: PBKDF2 short salt (<16B) rejected");
        check(EVP_PBE_scrypt("password", 8, salt16, 16, 2048, 8, 1, 0, dk2, 32) == 1, "EVP_PBE_scrypt");
        check(EVP_PBE_scrypt("password", 8, salt16, 16, 1024, 8, 1, 0, dk2, 32) == 0, "Negative: EVP_PBE_scrypt below SAFESSL-ADL-14 floor (N*r*p < 16384) rejected");
        check(SAFESSL_KDF_hkdf(EVP_sha256(), salt16, 16, k32, 32, abc, 3, dk3, 32) == 1, "SAFESSL_KDF_hkdf SHA-256");
        check(SAFESSL_KDF_blake3("SafeSSL-KDF-Test", 16, k32, 32, dk4, 32) == 1, "SAFESSL_KDF_blake3");
        check(SAFESSL_KDF_argon2id((const unsigned char *)"password", 8, salt16, 16, 2, 1024, 1, dk4, 32) == 1, "SAFESSL_KDF_argon2id");

        /* Standard OpenSSL 3.5 EVP_KDF_derive with OSSL_PARAM[] (RFC 5869 HKDF-SHA256 TV1 + BLAKE3-KDF + PBKDF2 + Argon2id) */
        {
            unsigned char rfc_ikm[22]; memset(rfc_ikm, 0x0b, 22);
            unsigned char rfc_salt[13] = {0,1,2,3,4,5,6,7,8,9,10,11,12};
            unsigned char rfc_info[10] = {0xf0,0xf1,0xf2,0xf3,0xf4,0xf5,0xf6,0xf7,0xf8,0xf9};
            char dname[7] = "SHA256";
            OSSL_PARAM hkdf_p[5] = {
                OSSL_PARAM_utf8_string("digest", dname, 6),
                OSSL_PARAM_octet_string("key", rfc_ikm, 22),
                OSSL_PARAM_octet_string("salt", rfc_salt, 13),
                OSSL_PARAM_octet_string("info", rfc_info, 10),
                OSSL_PARAM_END
            };
            EVP_KDF *hkdf = EVP_KDF_fetch(NULL, "HKDF", NULL);
            EVP_KDF_CTX *hctx = EVP_KDF_CTX_new(hkdf);
            check(hkdf != NULL && hctx != NULL && EVP_KDF_derive(hctx, dk_kdf, 42, hkdf_p) == 1,
                  "EVP_KDF_derive HKDF-SHA256 succeeds");
            to_hex(dk_kdf, 42, hex);
            check(strcmp(hex, "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865") == 0,
                  "EVP_KDF_derive HKDF-SHA256 RFC 5869 TV1 exact KAT");
            EVP_KDF_CTX_free(hctx);
            EVP_KDF_free(hkdf);

            /* EVP_KDF_derive BLAKE3-KDF matches SAFESSL_KDF_blake3 */
            unsigned char b3_out[32];
            char b3_ctx[17] = "SafeSSL-KDF-Test";
            OSSL_PARAM b3_p[3] = {
                OSSL_PARAM_octet_string("context", b3_ctx, 16),
                OSSL_PARAM_octet_string("key", k32, 32),
                OSSL_PARAM_END
            };
            EVP_KDF *bkdf = EVP_KDF_fetch(NULL, "BLAKE3-KDF", NULL);
            EVP_KDF_CTX *bctx = EVP_KDF_CTX_new(bkdf);
            unsigned char b3_ref[32];
            SAFESSL_KDF_blake3("SafeSSL-KDF-Test", 16, k32, 32, b3_ref, 32);
            check(bkdf != NULL && bctx != NULL && EVP_KDF_derive(bctx, b3_out, 32, b3_p) == 1 &&
                  CRYPTO_memcmp(b3_out, b3_ref, 32) == 0,
                  "EVP_KDF_derive BLAKE3-KDF matches reference");
            EVP_KDF_CTX_free(bctx);
            EVP_KDF_free(bkdf);

            /* EVP_KDF_derive PBKDF2 matches PKCS5_PBKDF2_HMAC */
            unsigned char pb_out[32];
            uint32_t pb_iter = 1000;
            char pw[9] = "password";
            unsigned char s16[16]; memcpy(s16, salt16, 16);
            OSSL_PARAM pb_p[5] = {
                OSSL_PARAM_utf8_string("digest", dname, 6),
                OSSL_PARAM_octet_string("pass", pw, 8),
                OSSL_PARAM_octet_string("salt", s16, 16),
                OSSL_PARAM_uint32("iter", &pb_iter),
                OSSL_PARAM_END
            };
            EVP_KDF *pkdf = EVP_KDF_fetch(NULL, "PBKDF2", NULL);
            EVP_KDF_CTX *pctx = EVP_KDF_CTX_new(pkdf);
            check(pkdf != NULL && pctx != NULL && EVP_KDF_derive(pctx, pb_out, 32, pb_p) == 1 &&
                  CRYPTO_memcmp(pb_out, dk1, 32) == 0,
                  "EVP_KDF_derive PBKDF2 matches PKCS5_PBKDF2_HMAC");
            EVP_KDF_CTX_free(pctx);
            EVP_KDF_free(pkdf);

            /* Negative: EVP_KDF_derive MUST reject unrecognized OSSL_PARAM key & bad data_type & Argon2 threads > lanes fail-closed! */
            EVP_KDF *hk2 = EVP_KDF_fetch(NULL, "HKDF", NULL);
            EVP_KDF_CTX *hc2 = EVP_KDF_CTX_new(hk2);
            OSSL_PARAM bad_key_p[2] = { OSSL_PARAM_utf8_string("unknown_kdf_param", dname, 6), OSSL_PARAM_END };
            ERR_clear_error();
            check(EVP_KDF_derive(hc2, dk_kdf, 32, bad_key_p) == 0 &&
                  ERR_GET_REASON(ERR_get_error()) == ERR_R_UNSUPPORTED,
                  "Negative: EVP_KDF_derive rejects unrecognized OSSL_PARAM key fail-closed");
            uint32_t bad_dt = 42;
            OSSL_PARAM bad_type_p[2] = { OSSL_PARAM_uint32("digest", &bad_dt), OSSL_PARAM_END };
            ERR_clear_error();
            check(EVP_KDF_derive(hc2, dk_kdf, 32, bad_type_p) == 0 &&
                  ERR_GET_REASON(ERR_get_error()) == ERR_R_PASSED_INVALID_ARGUMENT,
                  "Negative: EVP_KDF_derive rejects mismatched OSSL_PARAM data_type fail-closed");
            EVP_KDF_CTX_free(hc2);
            EVP_KDF_free(hk2);

            EVP_KDF *ak = EVP_KDF_fetch(NULL, "ARGON2ID", NULL);
            EVP_KDF_CTX *ac = EVP_KDF_CTX_new(ak);
            uint32_t a_lanes = 1, a_threads = 4, a_iter = 1, a_mem = 64;
            OSSL_PARAM bad_thr_p[7] = {
                OSSL_PARAM_octet_string("pass", pw, 8),
                OSSL_PARAM_octet_string("salt", s16, 16),
                OSSL_PARAM_uint32("iter", &a_iter),
                OSSL_PARAM_uint32("memcost", &a_mem),
                OSSL_PARAM_uint32("lanes", &a_lanes),
                OSSL_PARAM_uint32("threads", &a_threads),
                OSSL_PARAM_END
            };
            ERR_clear_error();
            check(EVP_KDF_derive(ac, dk_kdf, 32, bad_thr_p) == 0 &&
                  ERR_GET_REASON(ERR_get_error()) == ERR_R_PASSED_INVALID_ARGUMENT,
                  "Negative: Argon2id rejects threads > lanes fail-closed");
            EVP_KDF_CTX_free(ac);
            EVP_KDF_free(ak);
        }
    }

    /* ========== 7. EVP_PKEY Post-Quantum (ML-KEM, X25519MLKEM768, ML-DSA, SLH-DSA) + Tier Red Refusal ========== */
    {
        /* Tier Red classical keygen refused */
        ERR_clear_error();
        check(EVP_PKEY_CTX_new_from_name(NULL, "RSA", NULL) == NULL && ERR_GET_REASON(ERR_get_error()) == ERR_R_UNSUPPORTED,
              "Negative: RSA keygen refused");
        ERR_clear_error();
        check(EVP_PKEY_CTX_new_from_name(NULL, "P-256", NULL) == NULL && ERR_GET_REASON(ERR_get_error()) == ERR_R_UNSUPPORTED,
              "Negative: P-256 keygen refused");
        ERR_clear_error();
        check(EVP_PKEY_CTX_new_from_name(NULL, "ECDSA", NULL) == NULL && ERR_GET_REASON(ERR_get_error()) == ERR_R_UNSUPPORTED,
              "Negative: ECDSA keygen refused");
        ERR_clear_error();
        check(EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL) == NULL && ERR_GET_REASON(ERR_get_error()) == ERR_R_UNSUPPORTED,
              "Negative: EC keygen refused");
        ERR_clear_error();
        check(EVP_PKEY_CTX_new_from_name(NULL, "ED25519", NULL) == NULL && ERR_GET_REASON(ERR_get_error()) == ERR_R_UNSUPPORTED,
              "Negative: ED25519 keygen refused");
        /* Tier Red cipher fetch by name + non-NULL ENGINE* on EVP_EncryptInit_ex */
        ERR_clear_error();
        check(EVP_CIPHER_fetch(NULL, "DES-CBC", NULL) == NULL && ERR_GET_REASON(ERR_get_error()) == ERR_R_UNSUPPORTED,
              "Negative: EVP_CIPHER_fetch(DES-CBC) refused");
        ERR_clear_error();
        check(EVP_CIPHER_fetch(NULL, "RC4", NULL) == NULL && ERR_GET_REASON(ERR_get_error()) == ERR_R_UNSUPPORTED,
              "Negative: EVP_CIPHER_fetch(RC4) refused");
        {
            EVP_CIPHER_CTX *ec = EVP_CIPHER_CTX_new();
            unsigned char zkey[32] = {0}, ziv[12] = {0};
            ERR_clear_error();
            check(ec != NULL && EVP_EncryptInit_ex(ec, EVP_aes_256_gcm(), (ENGINE *)(uintptr_t)0x1234, zkey, ziv) == 0 &&
                  ERR_GET_REASON(ERR_get_error()) == ERR_R_UNSUPPORTED,
                  "Negative: EVP_EncryptInit_ex non-NULL ENGINE* refused by Layer-2 guard");
            EVP_CIPHER_CTX_free(ec);
        }
        /* OpenSSL 3.5 EVP_PKEY_keygen existing-handle reuse, stale-handle, and type-confusion controls (Codex B1) */
        {
            EVP_PKEY_CTX *rctx = EVP_PKEY_CTX_new_from_name(NULL, "ML-KEM-768", NULL);
            EVP_PKEY *rk = NULL;
            unsigned char pk1[1184], pk2[1184];
            size_t pk1l = sizeof(pk1), pk2l = sizeof(pk2);
            check(rctx != NULL && EVP_PKEY_keygen_init(rctx) == 1 && EVP_PKEY_keygen(rctx, &rk) == 1 && rk != NULL,
                  "EVP_PKEY_keygen reuse control: initial ML-KEM-768 key generated");
            check(EVP_PKEY_get_raw_public_key(rk, pk1, &pk1l) == 1 && pk1l == 1184,
                  "EVP_PKEY_keygen reuse control: first public key exported");
            EVP_PKEY *rk_first = rk;
            check(EVP_PKEY_keygen(rctx, &rk) == 1 && rk == rk_first,
                  "EVP_PKEY_keygen reuse control: second call reuses existing handle in-place without slot leak");
            check(EVP_PKEY_get_raw_public_key(rk, pk2, &pk2l) == 1 && pk2l == 1184 && CRYPTO_memcmp(pk1, pk2, 1184) != 0,
                  "EVP_PKEY_keygen reuse control: reused handle holds freshly generated distinct key material");
            EVP_PKEY_free(rk);
            /* Freed/stale *ppkey rejected by Layer-2 indirect handle guard BEFORE Zone-A op-init check (Codex B3) */
            EVP_PKEY_CTX *uninit_kctx = EVP_PKEY_CTX_new_from_name(NULL, "ML-KEM-768", NULL);
            EVP_PKEY *stale_k = rk_first;
            ERR_clear_error();
            check(uninit_kctx != NULL && EVP_PKEY_keygen(uninit_kctx, &stale_k) == 0 &&
                  stale_k == rk_first &&
                  ERR_GET_REASON(ERR_get_error()) == SAFESSL_ERR_R_HANDLE_STALE,
                  "Negative: EVP_PKEY_keygen rejects freed/stale *ppkey in Layer 2 before Zone A (exact SAFESSL_ERR_R_HANDLE_STALE, handle unchanged)");
            /* Type-confused BIO handle passed as *ppkey rejected by Layer-2 indirect handle guard BEFORE Zone-A op-init check */
            BIO *wrong_bio = BIO_new(BIO_s_mem());
            EVP_PKEY *confused_k = (EVP_PKEY *)wrong_bio;
            ERR_clear_error();
            check(wrong_bio != NULL && EVP_PKEY_keygen(uninit_kctx, &confused_k) == 0 &&
                  confused_k == (EVP_PKEY *)wrong_bio &&
                  ERR_GET_REASON(ERR_get_error()) == SAFESSL_ERR_R_HANDLE_TYPE_MISMATCH,
                  "Negative: EVP_PKEY_keygen rejects type-confused BIO* in Layer 2 before Zone A (exact SAFESSL_ERR_R_HANDLE_TYPE_MISMATCH, handle unchanged)");
            BIO_free(wrong_bio);
            EVP_PKEY_CTX_free(uninit_kctx);
            EVP_PKEY_CTX_free(rctx);
        }
        /* OpenSSL 3.5 EVP_PKEY_encapsulate independent size queries & mixed-output matrix (Codex B1) */
        {
            EVP_PKEY_CTX *qkctx = EVP_PKEY_CTX_new_from_name(NULL, "ML-KEM-768", NULL);
            EVP_PKEY *qkp = NULL;
            check(qkctx != NULL && EVP_PKEY_keygen_init(qkctx) == 1 && EVP_PKEY_keygen(qkctx, &qkp) == 1 && qkp != NULL,
                  "Encapsulate query matrix: ML-KEM-768 keygen");
            EVP_PKEY_CTX *qectx = EVP_PKEY_CTX_new_from_pkey(NULL, qkp, NULL);
            check(qectx != NULL && EVP_PKEY_encapsulate_init(qectx, NULL) == 1,
                  "Encapsulate query matrix: encapsulate_init");
            size_t qctl = 0, qssl = 0;
            unsigned char qct[1088], qss[32], qct_ref[1088], qss_ref[32];
            memset(qct, 0xAA, sizeof(qct)); memset(qct_ref, 0xAA, sizeof(qct_ref));
            memset(qss, 0xBB, sizeof(qss)); memset(qss_ref, 0xBB, sizeof(qss_ref));
            /* 1. Ciphertext length alone */
            check(EVP_PKEY_encapsulate(qectx, NULL, &qctl, NULL, NULL) == 1 && qctl == 1088,
                  "Encapsulate query: ciphertext length alone (1088)");
            /* 2. Shared-secret length alone */
            check(EVP_PKEY_encapsulate(qectx, NULL, NULL, NULL, &qssl) == 1 && qssl == 32,
                  "Encapsulate query: shared-secret length alone (32)");
            /* 3. Both lengths together */
            qctl = 0; qssl = 0;
            check(EVP_PKEY_encapsulate(qectx, NULL, &qctl, NULL, &qssl) == 1 && qctl == 1088 && qssl == 32,
                  "Encapsulate query: both lengths together (1088, 32)");
            /* 4. All-NULL refused */
            ERR_clear_error();
            check(EVP_PKEY_encapsulate(qectx, NULL, NULL, NULL, NULL) == 0 &&
                  ERR_GET_REASON(ERR_get_error()) == ERR_R_PASSED_NULL_PARAMETER,
                  "Negative: encapsulate all-NULL rejected with ERR_R_PASSED_NULL_PARAMETER");
            /* 5. Ciphertext buffer supplied, secret buffer absent -> refused, ct untouched */
            qctl = sizeof(qct); qssl = sizeof(qss);
            ERR_clear_error();
            check(EVP_PKEY_encapsulate(qectx, qct, &qctl, NULL, &qssl) == 0 &&
                  ERR_GET_REASON(ERR_get_error()) == ERR_R_PASSED_NULL_PARAMETER &&
                  memcmp(qct, qct_ref, sizeof(qct)) == 0,
                  "Negative: encapsulate(ct, &ctl, NULL, &ssl) rejected and leaves ct untouched");
            /* 6. Ciphertext absent, secret buffer supplied -> query semantics succeed, ss untouched */
            qctl = 0; qssl = sizeof(qss);
            check(EVP_PKEY_encapsulate(qectx, NULL, &qctl, qss, &qssl) == 1 &&
                  qctl == 1088 && qssl == 32 &&
                  memcmp(qss, qss_ref, sizeof(qss)) == 0,
                  "Encapsulate query: (NULL, &ctl, ss, &ssl) returns lengths and suppresses ss byte writeback");
            /* 7 & 8. Output buffers supplied with missing length cell -> refused, buffers untouched */
            qctl = sizeof(qct); qssl = sizeof(qss);
            ERR_clear_error();
            check(EVP_PKEY_encapsulate(qectx, qct, NULL, qss, &qssl) == 0 &&
                  ERR_GET_REASON(ERR_get_error()) == ERR_R_PASSED_NULL_PARAMETER &&
                  memcmp(qct, qct_ref, sizeof(qct)) == 0 && memcmp(qss, qss_ref, sizeof(qss)) == 0,
                  "Negative: encapsulate(ct, NULL, ss, &ssl) rejected and leaves buffers untouched");
            qctl = sizeof(qct); qssl = sizeof(qss);
            ERR_clear_error();
            check(EVP_PKEY_encapsulate(qectx, qct, &qctl, qss, NULL) == 0 &&
                  ERR_GET_REASON(ERR_get_error()) == ERR_R_PASSED_NULL_PARAMETER &&
                  memcmp(qct, qct_ref, sizeof(qct)) == 0 && memcmp(qss, qss_ref, sizeof(qss)) == 0,
                  "Negative: encapsulate(ct, &ctl, ss, NULL) rejected and leaves buffers untouched");
            /* 9. Short output buffer -> refused, buffers untouched */
            qctl = 16; qssl = sizeof(qss);
            ERR_clear_error();
            check(EVP_PKEY_encapsulate(qectx, qct, &qctl, qss, &qssl) == 0 &&
                  ERR_GET_REASON(ERR_get_error()) == ERR_R_PASSED_INVALID_ARGUMENT &&
                  memcmp(qct, qct_ref, sizeof(qct)) == 0 && memcmp(qss, qss_ref, sizeof(qss)) == 0,
                  "Negative: encapsulate short ct buffer rejected and leaves buffers untouched");
            EVP_PKEY_CTX_free(qectx);
            EVP_PKEY_free(qkp);
            EVP_PKEY_CTX_free(qkctx);
        }

        /* ML-KEM-768 + ML-KEM-1024 + X25519MLKEM768 keygen/encap/decap */
        const char *kems[3] = { "ML-KEM-768", "ML-KEM-1024", "X25519MLKEM768" };
        for (int ki = 0; ki < 3; ki++) {
            EVP_PKEY_CTX *kctx = EVP_PKEY_CTX_new_from_name(NULL, kems[ki], NULL);
            EVP_PKEY *kp = NULL;
            check(kctx != NULL && EVP_PKEY_keygen_init(kctx) == 1 && EVP_PKEY_keygen(kctx, &kp) == 1 && kp != NULL, kems[ki]);
            EVP_PKEY_CTX *ectx = EVP_PKEY_CTX_new_from_pkey(NULL, kp, NULL);
            EVP_PKEY_CTX *dctx = EVP_PKEY_CTX_new_from_pkey(NULL, kp, NULL);
            unsigned char kct[2048], ss1[64], ss2[64];
            size_t kctl = sizeof(kct), ss1l = sizeof(ss1), ss2l = sizeof(ss2);
            check(EVP_PKEY_encapsulate_init(ectx, NULL) == 1 &&
                  EVP_PKEY_encapsulate(ectx, kct, &kctl, ss1, &ss1l) == 1 &&
                  EVP_PKEY_decapsulate_init(dctx, NULL) == 1 &&
                  EVP_PKEY_decapsulate(dctx, ss2, &ss2l, kct, kctl) == 1 &&
                  ss1l == ss2l && CRYPTO_memcmp(ss1, ss2, ss1l) == 0, "KEM encap/decap shared secret match");
            /* Tampered ciphertext yields distinct implicit-rejection secret */
            kct[0] ^= 0xFF;
            size_t ss3l = sizeof(ss2);
            unsigned char ss3[64];
            check(EVP_PKEY_decapsulate(dctx, ss3, &ss3l, kct, kctl) == 1 &&
                  CRYPTO_memcmp(ss1, ss3, ss1l) != 0, "KEM tampered ciphertext implicit rejection");
            EVP_PKEY_CTX_free(ectx);
            EVP_PKEY_CTX_free(dctx);
            EVP_PKEY_CTX_free(kctx);
            EVP_PKEY_free(kp);
        }

        /* ML-DSA-65 + SLH-DSA-SHA2-128f keygen/sign/verify + PEM round-trip */
        const char *sigs[2] = { "ML-DSA-65", "SLH-DSA-SHA2-128f" };
        for (int si = 0; si < 2; si++) {
            EVP_PKEY_CTX *kctx = EVP_PKEY_CTX_new_from_name(NULL, sigs[si], NULL);
            EVP_PKEY *kp = NULL;
            check(kctx != NULL && EVP_PKEY_keygen_init(kctx) == 1 && EVP_PKEY_keygen(kctx, &kp) == 1 && kp != NULL, sigs[si]);
            EVP_MD_CTX *sctx = EVP_MD_CTX_new();
            EVP_MD_CTX *vctx = EVP_MD_CTX_new();
            /* Non-NULL mdname ("MD5"/"SHA1") refused on PQ sign */
            ERR_clear_error();
            check(EVP_DigestSignInit_ex(sctx, NULL, "MD5", NULL, NULL, kp, NULL) == 0 &&
                  ERR_GET_REASON(ERR_get_error()) == ERR_R_UNSUPPORTED, "Negative: MD5 refused on PQ DigestSignInit_ex");
            size_t sigl = 0;
            check(EVP_DigestSignInit_ex(sctx, NULL, NULL, NULL, NULL, kp, NULL) == 1 &&
                  EVP_DigestSign(sctx, NULL, &sigl, abc, 3) == 1 && sigl > 0, "PQ DigestSign size query");
            unsigned char *sigb = (unsigned char *)malloc(sigl);
            check(EVP_DigestSign(sctx, sigb, &sigl, abc, 3) == 1, "PQ DigestSign");
            check(EVP_DigestVerifyInit_ex(vctx, NULL, NULL, NULL, NULL, kp, NULL) == 1 &&
                  EVP_DigestVerify(vctx, sigb, sigl, abc, 3) == 1, "PQ DigestVerify valid");
            sigb[sigl - 5] ^= 0x01;
            check(EVP_DigestVerify(vctx, sigb, sigl, abc, 3) == 0, "PQ DigestVerify tampered fails");
            /* PEM write + read round-trip */
            BIO *pbio = BIO_new(BIO_s_mem());
            BIO *sbio = BIO_new(BIO_s_mem());
            check(PEM_write_bio_PUBKEY(pbio, kp) == 1 && PEM_write_bio_PrivateKey(sbio, kp, NULL, NULL, 0, NULL, NULL) == 1,
                  "PEM write PQ pubkey & privkey");
            if (si == 0 && work_dir != NULL) {
                /* Export ML-DSA-65 pubkey & valid signature for live OpenSSL 4.1.1 cross-verification! */
                sigb[sigl - 5] ^= 0x01;
                char ppath[512], spath[512];
                snprintf(ppath, sizeof(ppath), "%s/safessl_mldsa65_pub.pem", work_dir);
                snprintf(spath, sizeof(spath), "%s/safessl_mldsa65.sig", work_dir);
                size_t plen = BIO_ctrl_pending(pbio);
                unsigned char *pbuf = (unsigned char *)malloc(plen + 1);
                BIO *pbio2 = BIO_new(BIO_s_mem());
                PEM_write_bio_PUBKEY(pbio2, kp);
                int rlen = BIO_read(pbio2, pbuf, (int)plen);
                check(rlen == (int)plen && write_file(ppath, pbuf, plen) && write_file(spath, sigb, sigl),
                      "Export ML-DSA-65 PEM & sig for live OpenSSL 4.1.1 verification");
                free(pbuf);
                BIO_free(pbio2);
            }
            EVP_PKEY *rePub = PEM_read_bio_PUBKEY(pbio, NULL, NULL, NULL);
            EVP_PKEY *rePriv = PEM_read_bio_PrivateKey(sbio, NULL, NULL, NULL);
            check(rePub != NULL && rePriv != NULL &&
                  strcmp(EVP_PKEY_get0_type_name(rePub), sigs[si]) == 0, "PEM read PQ pubkey & privkey round-trip");
            EVP_PKEY_free(rePub);
            EVP_PKEY_free(rePriv);
            BIO_free(pbio);
            BIO_free(sbio);
            free(sigb);
            EVP_MD_CTX_free(sctx);
            EVP_MD_CTX_free(vctx);
            EVP_PKEY_CTX_free(kctx);
            EVP_PKEY_free(kp);
        }

        /* FN-DSA-512 verify-only C-ABI surface (positive FIPS 206 IPD KAT + 1-bit tampered negative + keygen refused) */
        {
            EVP_PKEY *fnp = EVP_PKEY_new_raw_public_key_ex(NULL, "FN-DSA-512", NULL, FNDSA512_IPD_PK, sizeof(FNDSA512_IPD_PK));
            EVP_MD_CTX *fvc = EVP_MD_CTX_new();
            check(fnp != NULL && strcmp(EVP_PKEY_get0_type_name(fnp), "FN-DSA-512") == 0 &&
                  EVP_DigestVerifyInit_ex(fvc, NULL, NULL, NULL, NULL, fnp, NULL) == 1 &&
                  EVP_DigestVerify(fvc, FNDSA512_IPD_SIG, sizeof(FNDSA512_IPD_SIG), FNDSA512_IPD_MSG, sizeof(FNDSA512_IPD_MSG)) == 1,
                  "FN-DSA-512 raw pubkey import & positive FIPS 206 IPD KAT EVP_DigestVerify == 1");
            unsigned char fn_bad_sig[666];
            memcpy(fn_bad_sig, FNDSA512_IPD_SIG, sizeof(fn_bad_sig));
            fn_bad_sig[50] ^= 0x01;
            check(EVP_DigestVerifyInit_ex(fvc, NULL, NULL, NULL, NULL, fnp, NULL) == 1 &&
                  EVP_DigestVerify(fvc, fn_bad_sig, sizeof(fn_bad_sig), FNDSA512_IPD_MSG, sizeof(FNDSA512_IPD_MSG)) == 0,
                  "Negative: FN-DSA-512 EVP_DigestVerify rejects 1-bit tampered KAT signature cleanly");
            EVP_PKEY_CTX *fkg = EVP_PKEY_CTX_new_from_name(NULL, "FN-DSA-512", NULL);
            ERR_clear_error();
            check(fkg != NULL && EVP_PKEY_keygen_init(fkg) == 0 &&
                  ERR_GET_REASON(ERR_get_error()) == ERR_R_UNSUPPORTED,
                  "Negative: FN-DSA-512 keygen refused (verify-only in M4; signing tracked in SafeSSL#42)");
            EVP_PKEY_CTX_free(fkg);
            EVP_MD_CTX_free(fvc);
            EVP_PKEY_free(fnp);
        }
    }

    /* ========== 8. 90-test_bio_base64 & 90-test_bio_memleak ========== */
    {
        BIO *b64 = BIO_new(BIO_f_base64());
        BIO *mem = BIO_new(BIO_s_mem());
        BIO_set_flags(b64, BIO_FLAGS_BASE64_NO_NL);
        BIO_push(b64, mem);
        const char *msg = "SafeSSL-BIO-Base64-Test!";
        check(BIO_write(b64, msg, (int)strlen(msg)) == (int)strlen(msg) && BIO_flush(b64) == 1, "90-test_bio_base64 encode");
        char enc_out[128] = {0};
        int elen = BIO_read(mem, enc_out, sizeof(enc_out) - 1);
        check(elen == 32 && strcmp(enc_out, "U2FmZVNTTC1CSU8tQmFzZTY0LVRlc3Qh") == 0, "90-test_bio_base64 output exact");
        BIO_free_all(b64);

        /* Decode back */
        BIO *in_mem = BIO_new_mem_buf(enc_out, elen);
        BIO *d64 = BIO_new(BIO_f_base64());
        BIO_set_flags(d64, BIO_FLAGS_BASE64_NO_NL);
        BIO_push(d64, in_mem);
        char dec_out[128] = {0};
        int dlen_b = BIO_read(d64, dec_out, sizeof(dec_out) - 1);
        check(dlen_b == (int)strlen(msg) && strcmp(dec_out, msg) == 0, "90-test_bio_base64 decode round-trip");
        BIO_free_all(d64);

        /* 90-test_bio_memleak: 300 allocations exceed table cap 256 if leaking! */
        int leak_ok = 1;
        for (int i = 0; i < 300; i++) {
            BIO *b = BIO_new(BIO_s_mem());
            if (!b || BIO_puts(b, "leak-check") != 10 || BIO_free(b) != 1) { leak_ok = 0; break; }
        }
        check(leak_ok, "90-test_bio_memleak: 300 create/write/free cycles with zero slot leak");

        /* BIO_push 3-BIO tail append (Codex B6): pushing b3 onto b1->b2 MUST append at tail (b1->b2->b3) */
        BIO *b1 = BIO_new(BIO_s_mem());
        BIO *b2 = BIO_new(BIO_s_mem());
        BIO *b3 = BIO_new(BIO_s_mem());
        check(BIO_push(b1, b2) == b1 && BIO_push(b1, b3) == b1 &&
              BIO_pop(b1) == b2 && BIO_pop(b2) == b3 && BIO_pop(b3) == NULL,
              "BIO_push appends to chain tail (b1->b2->b3 preserves b2)");
        ERR_clear_error();
        check(BIO_push(b1, b1) == NULL && ERR_GET_REASON(ERR_get_error()) == ERR_R_PASSED_INVALID_ARGUMENT,
              "Negative: BIO_push rejects self-cycle fail-closed");
        BIO_free(b1);
        BIO_free(b2);
        BIO_free(b3);
    }

    /* ========== 9. 90-test_secmem ========== */
    {
        check(CRYPTO_secure_malloc_initialized() == 0, "90-test_secmem: initially uninitialized");
        check(CRYPTO_secure_malloc_init(65536, 16) == 1 && CRYPTO_secure_malloc_initialized() == 1,
              "90-test_secmem: init(65536, 16)");
        unsigned char *p1 = (unsigned char *)OPENSSL_secure_zalloc(48);
        unsigned char *p2 = (unsigned char *)OPENSSL_secure_malloc(100);
        check(p1 != NULL && p2 != NULL && CRYPTO_secure_allocated(p1) == 1 && CRYPTO_secure_allocated(p2) == 1,
              "90-test_secmem: secure allocations tracked");
        int zok = 1;
        for (int i = 0; i < 48; i++) if (p1[i] != 0) zok = 0;
        check(zok, "90-test_secmem: zalloc zero-filled");
        check(OPENSSL_secure_actual_size(p1) == 64 && OPENSSL_secure_actual_size(p2) == 128 &&
              CRYPTO_secure_used() == 192, "90-test_secmem: power-of-2 sizes & used accounting");
        /* Refuse teardown while allocations live */
        check(CRYPTO_secure_malloc_done() == 0, "90-test_secmem: done refused while live allocations exist");
        memset(p1, 0xA5, 48);
        OPENSSL_secure_clear_free(p1, 48);
        check(CRYPTO_secure_allocated(p1) == 0 && CRYPTO_secure_used() == 128, "90-test_secmem: clear_free releases slot");
        /* Re-allocate the same 64B slot via non-zeroing CRYPTO_secure_malloc to prove clear_free erased it with explicit_bzero! */
        unsigned char *p1_re = (unsigned char *)OPENSSL_secure_malloc(48);
        int erased_ok = (p1_re == p1);
        if (p1_re != NULL) {
            for (int i = 0; i < 64; i++) if (p1_re[i] != 0) erased_ok = 0;
        }
        check(erased_ok, "90-test_secmem: clear_free volatile erasure observed on non-zeroing slot reuse");
        OPENSSL_secure_free(p1_re);
        OPENSSL_secure_free(p2);
        check(CRYPTO_secure_used() == 0 && CRYPTO_secure_malloc_done() == 1 && CRYPTO_secure_malloc_initialized() == 0,
              "90-test_secmem: clean teardown after all frees");
    }

    /* ========== 10. Opaque Handle Safety Negative Controls ========== */
    {
        EVP_MD_CTX *h = EVP_MD_CTX_new();
        check(h != NULL, "Opaque handle alloc");
        EVP_MD_CTX_free(h);
        /* Stale/freed handle use */
        ERR_clear_error();
        check(EVP_DigestInit_ex2(h, EVP_sha256(), NULL) == 0 &&
              ERR_GET_REASON(ERR_get_error()) == SAFESSL_ERR_R_HANDLE_STALE,
              "Negative: stale/freed EVP_MD_CTX handle rejected cleanly");
        /* Double-free */
        ERR_clear_error();
        EVP_MD_CTX_free(h);
        check(ERR_GET_REASON(ERR_get_error()) == SAFESSL_ERR_R_HANDLE_STALE,
              "Negative: double-free EVP_MD_CTX detected with SAFESSL_ERR_R_HANDLE_STALE");
        /* Type-confused handle (pass BIO* as EVP_MD_CTX*): exact single diagnostic reason */
        BIO *bh = BIO_new(BIO_s_mem());
        ERR_clear_error();
        int tc_rc = EVP_DigestInit_ex2((EVP_MD_CTX *)bh, EVP_sha256(), NULL);
        unsigned long tc_err = ERR_get_error();
        check(tc_rc == 0 && ERR_GET_REASON(tc_err) == SAFESSL_ERR_R_HANDLE_TYPE_MISMATCH,
              "Negative: type-confused BIO* passed as EVP_MD_CTX* rejected with exact SAFESSL_ERR_R_HANDLE_TYPE_MISMATCH");
        BIO_free(bh);
        /* Forged raw heap pointer passed as EVP_MD_CTX* (NEVER dereferenced!) */
        void *forged = malloc(128);
        memset(forged, 0x41, 128);
        ERR_clear_error();
        check(EVP_DigestInit_ex2((EVP_MD_CTX *)forged, EVP_sha256(), NULL) == 0 &&
              ERR_GET_REASON(ERR_get_error()) == SAFESSL_ERR_R_HANDLE_INVALID,
              "Negative: forged raw heap pointer rejected cleanly without dereference");
        free(forged);
    }

    /* ========== 11. 90-test_threads (8 C pthreads racing on libcrypto.so.3) ========== */
    {
        pthread_t threads[THREAD_COUNT];
        int tids[THREAD_COUNT];
        atomic_store(&g_thread_errs, 0);
        for (int i = 0; i < THREAD_COUNT; i++) {
            tids[i] = i;
            check(pthread_create(&threads[i], NULL, thread_worker, &tids[i]) == 0, "pthread_create worker");
        }
        for (int i = 0; i < THREAD_COUNT; i++) {
            pthread_join(threads[i], NULL);
        }
        check(atomic_load(&g_thread_errs) == 0, "90-test_threads: 8 threads x 400 concurrent EVP/BIO/RAND ops zero errors");
    }

    /* ========== 12. Per-Thread ERR_* Isolation & Defined-Behavior Active Snapshotting + Aliasing ========== */
    {
        /* 12a. 2-pthread per-thread ERR_* isolation */
        err_iso_sync_t sync = { PTHREAD_MUTEX_INITIALIZER, PTHREAD_COND_INITIALIZER, 0, 0, 0 };
        pthread_t peer;
        ERR_clear_error();
        check(pthread_create(&peer, NULL, err_isolation_peer, &sync) == 0, "pthread_create ERR isolation peer");
        (void)EVP_des_cbc(); /* pushes ERR_R_UNSUPPORTED onto main thread queue */
        pthread_mutex_lock(&sync.mu);
        sync.stage = 1;
        pthread_cond_signal(&sync.cv);
        while (sync.stage < 2) pthread_cond_wait(&sync.cv, &sync.mu);
        pthread_mutex_unlock(&sync.mu);
        pthread_join(peer, NULL);
        unsigned long main_err = ERR_get_error();
        check(sync.peer_saw_empty == 1 && sync.peer_own_err_ok == 1 &&
              ERR_GET_REASON(main_err) == ERR_R_UNSUPPORTED,
              "Per-thread ERR_* isolation: peer sees empty queue & peer clear does not erase main thread error");

        /* 12a-bis. Per-thread ERR_* lifecycle cleanup across 200 sequential exiting pthreads (> 128 slot cap!) */
        int life_ok = 1;
        for (int ti = 0; ti < 200; ti++) {
            pthread_t lt;
            int tok = 0;
            if (pthread_create(&lt, NULL, err_leak_lifecycle_worker, &tok) != 0) { life_ok = 0; break; }
            pthread_join(lt, NULL);
            if (!tok) { life_ok = 0; break; }
        }
        check(life_ok, "Per-thread ERR_* lifecycle: 200 sequential exiting pthreads reclaim slots via pthread_key destructor");

        /* 12b. Post-Update caller-buffer mutation invariance (proves active snapshotting during Update!) */
        unsigned char mut_in[64];
        memcpy(mut_in, "abc", 3);
        EVP_MD_CTX *mctx = EVP_MD_CTX_new();
        unsigned char mdig[32];
        unsigned int mlen = 0;
        check(EVP_DigestInit_ex2(mctx, EVP_sha256(), NULL) == 1 &&
              EVP_DigestUpdate(mctx, mut_in, 3) == 1, "Snapshot MD Update");
        memset(mut_in, 0xFF, 3); /* overwrite caller buffer immediately after Update, BEFORE Final! */
        check(EVP_DigestFinal_ex(mctx, mdig, &mlen) == 1 && mlen == 32, "Snapshot MD Final");
        to_hex(mdig, 32, hex);
        check(strcmp(hex, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") == 0,
              "Post-Update caller-buffer overwrite invariance preserves exact SHA-256('abc') KAT");
        EVP_MD_CTX_free(mctx);

        /* 12b-bis. C11 §5.1.2.4 synchronized cross-thread buffer clobber-and-free handoff (Codex B6) */
        {
            snap_handoff_t sh = { PTHREAD_MUTEX_INITIALIZER, PTHREAD_COND_INITIALIZER, NULL, 0, 0, 0 };
            pthread_t clob_thr;
            pthread_create(&clob_thr, NULL, snapshot_clobber_thread, &sh);
            int handoff_ok = 1;
            for (int r = 0; r < 64 && handoff_ok; r++) {
                /* 1. EVP_DigestUpdate: peer thread clobbers & frees heap buffer before DigestFinal_ex */
                unsigned char *h_msg = (unsigned char *)malloc(3);
                memcpy(h_msg, "abc", 3);
                EVP_MD_CTX *mc = EVP_MD_CTX_new();
                unsigned char h_dig[32];
                unsigned int h_dlen = 0;
                if (EVP_DigestInit_ex2(mc, EVP_sha256(), NULL) != 1 || EVP_DigestUpdate(mc, h_msg, 3) != 1) handoff_ok = 0;
                handoff_clobber_and_free(&sh, h_msg, 3);
                if (EVP_DigestFinal_ex(mc, h_dig, &h_dlen) != 1 || h_dlen != 32) handoff_ok = 0;
                to_hex(h_dig, 32, hex);
                if (strcmp(hex, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") != 0) handoff_ok = 0;
                EVP_MD_CTX_free(mc);

                /* 2. EVP_MAC_update: peer thread clobbers & frees heap key+data before MAC_final */
                unsigned char *h_key = (unsigned char *)malloc(16);
                unsigned char *h_dat = (unsigned char *)malloc(3);
                memcpy(h_key, "0123456789abcdef", 16);
                memcpy(h_dat, "abc", 3);
                EVP_MAC *hm = EVP_MAC_fetch(NULL, "HMAC", NULL);
                EVP_MAC_CTX *hmc = EVP_MAC_CTX_new(hm);
                unsigned char m1[32], m2[32];
                size_t m1l = 0, m2l = 0;
                if (EVP_MAC_init(hmc, h_key, 16, NULL) != 1) handoff_ok = 0;
                handoff_clobber_and_free(&sh, h_key, 16);
                if (EVP_MAC_update(hmc, h_dat, 3) != 1) handoff_ok = 0;
                handoff_clobber_and_free(&sh, h_dat, 3);
                if (EVP_MAC_final(hmc, m1, &m1l, 32) != 1 || m1l != 32) handoff_ok = 0;
                EVP_Q_mac(NULL, "HMAC", NULL, "SHA256", NULL, "0123456789abcdef", 16, abc, 3, m2, 32, &m2l);
                if (m2l != 32 || CRYPTO_memcmp(m1, m2, 32) != 0) handoff_ok = 0;
                EVP_MAC_CTX_free(hmc);
                EVP_MAC_free(hm);

                /* 3. BIO_write: peer thread clobbers & frees heap buffer before BIO_read */
                unsigned char *h_bio = (unsigned char *)malloc(24);
                memcpy(h_bio, pt, 24);
                BIO *b = BIO_new(BIO_s_mem());
                unsigned char b_out[24];
                if (BIO_write(b, h_bio, 24) != 24) handoff_ok = 0;
                handoff_clobber_and_free(&sh, h_bio, 24);
                if (BIO_read(b, b_out, 24) != 24 || CRYPTO_memcmp(b_out, pt, 24) != 0) handoff_ok = 0;
                BIO_free(b);
            }
            pthread_mutex_lock(&sh.mu);
            sh.cmd = 2;
            pthread_cond_signal(&sh.cv);
            pthread_mutex_unlock(&sh.mu);
            pthread_join(clob_thr, NULL);
            check(handoff_ok,
                  "Active snapshotting (C11 synchronized cross-thread clobber+free handoff): 64 rounds Digest/MAC/BIO exact");
        }

        /* 12c. In-place aliasing (`out == in`) for AES-256-GCM encrypt & decrypt matches exact reference */
        unsigned char alias_buf[24], ref_ct[24], ref_tag[16], alias_tag[16];
        int rl1 = 0, rl2 = 0, al1 = 0, al2 = 0;
        EVP_CIPHER_CTX *ec_ref = EVP_CIPHER_CTX_new();
        EVP_CIPHER_CTX *ec_ali = EVP_CIPHER_CTX_new();
        EVP_CIPHER_CTX *dc_ali = EVP_CIPHER_CTX_new();
        memcpy(alias_buf, pt, 24);
        check(EVP_EncryptInit_ex2(ec_ref, EVP_aes_256_gcm(), k32, iv12, NULL) == 1 &&
              EVP_EncryptUpdate(ec_ref, ref_ct, &rl1, pt, 24) == 1 &&
              EVP_EncryptFinal_ex(ec_ref, ref_ct + rl1, &rl2) == 1 &&
              EVP_CIPHER_CTX_ctrl(ec_ref, EVP_CTRL_AEAD_GET_TAG, 16, ref_tag) == 1 &&
              EVP_EncryptInit_ex2(ec_ali, EVP_aes_256_gcm(), k32, iv12, NULL) == 1 &&
              EVP_EncryptUpdate(ec_ali, alias_buf, &al1, alias_buf, 24) == 1 &&
              EVP_EncryptFinal_ex(ec_ali, alias_buf + al1, &al2) == 1 &&
              EVP_CIPHER_CTX_ctrl(ec_ali, EVP_CTRL_AEAD_GET_TAG, 16, alias_tag) == 1 &&
              CRYPTO_memcmp(alias_buf, ref_ct, 24) == 0 &&
              CRYPTO_memcmp(alias_tag, ref_tag, 16) == 0 &&
              EVP_DecryptInit_ex2(dc_ali, EVP_aes_256_gcm(), k32, iv12, NULL) == 1 &&
              EVP_CIPHER_CTX_ctrl(dc_ali, EVP_CTRL_AEAD_SET_TAG, 16, alias_tag) == 1 &&
              EVP_DecryptUpdate(dc_ali, alias_buf, &al1, alias_buf, 24) == 1 &&
              EVP_DecryptFinal_ex(dc_ali, alias_buf + al1, &al2) == 1 &&
              CRYPTO_memcmp(alias_buf, pt, 24) == 0,
              "Active snapshotting: in-place aliasing (out == in) AES-256-GCM encrypt & decrypt matches exact reference");
        EVP_CIPHER_CTX_free(ec_ref);
        EVP_CIPHER_CTX_free(ec_ali);
        EVP_CIPHER_CTX_free(dc_ali);
    }

    /* ========== 13. Live OpenSSL 4.1.1 Cross-Verification (when work_dir supplied) ========== */
    if (work_dir != NULL) {
        char path[512];
        size_t flen = 0;

        /* 13a. Load OpenSSL 4.1.1 ML-DSA-65 root + leaf certs, verify chain, reject untrusted & classical P-256 */
        snprintf(path, sizeof(path), "%s/mldsa65_root.pem", work_dir);
        unsigned char *root_pem = read_file(path, &flen);
        BIO *rbio = root_pem ? BIO_new_mem_buf(root_pem, (int)flen) : NULL;
        X509 *root_x = rbio ? PEM_read_bio_X509(rbio, NULL, NULL, NULL) : NULL;
        check(root_x != NULL, "Oracle X.509: load OpenSSL 4.1.1 ML-DSA-65 root PEM");
        BIO_free(rbio);
        free(root_pem);

        snprintf(path, sizeof(path), "%s/mldsa65_leaf.pem", work_dir);
        unsigned char *leaf_pem = read_file(path, &flen);
        BIO *lbio = leaf_pem ? BIO_new_mem_buf(leaf_pem, (int)flen) : NULL;
        X509 *leaf_x = lbio ? PEM_read_bio_X509(lbio, NULL, NULL, NULL) : NULL;
        check(leaf_x != NULL, "Oracle X.509: load OpenSSL 4.1.1 ML-DSA-65 leaf PEM");
        BIO_free(lbio);
        free(leaf_pem);

        if (root_x && leaf_x) {
            /* i2d_X509 -> d2i_X509 round-trip (caller buffer + allocation-on-NULL + exact trailing-byte advance) */
            int der_len = i2d_X509(leaf_x, NULL);
            unsigned char *der_buf = (unsigned char *)malloc((size_t)der_len + 8);
            unsigned char *p = der_buf;
            int wlen = i2d_X509(leaf_x, &p);
            memset(der_buf + der_len, 0xEE, 8); /* trailing bytes after DER cert */
            const unsigned char *cp = der_buf;
            X509 *leaf_rt = d2i_X509(NULL, &cp, wlen + 8);
            check(der_len > 0 && wlen == der_len && p == der_buf + der_len && leaf_rt != NULL,
                  "Oracle X.509: i2d_X509 / d2i_X509 round-trip");
            check(cp == der_buf + der_len,
                  "Oracle X.509: d2i_X509 advances cursor by exact DER TLV length ignoring trailing bytes");
            X509_free(leaf_rt);

            /* i2d_X509 allocation-on-NULL (OpenSSL contract: *out == NULL allocates & returns buffer start, freed via OPENSSL_free!) */
            unsigned char *alloc_der = NULL;
            int alen = i2d_X509(leaf_x, &alloc_der);
            check(alen == der_len && alloc_der != NULL && memcmp(alloc_der, der_buf, (size_t)der_len) == 0,
                  "Oracle X.509: i2d_X509 allocation-on-NULL allocates exact DER copy");
            OPENSSL_free(alloc_der);

            /* d2i_X509 reuse (*px != NULL frees old X509 handle cleanly without leaking table slots) */
            X509 *reused = NULL;
            int reuse_ok = 1;
            for (int r = 0; r < 40; r++) {
                const unsigned char *rcp = der_buf;
                X509 *nx = d2i_X509(&reused, &rcp, wlen);
                if (nx == NULL || reused != nx) { reuse_ok = 0; break; }
            }
            X509_free(reused);
            check(reuse_ok, "Oracle X.509: d2i_X509(*px != NULL) frees prior handle without leaking handle table slots");
            free(der_buf);

            /* X509_get_pubkey + X509_verify */
            EVP_PKEY *rpk = X509_get_pubkey(root_x);
            check(rpk != NULL && X509_verify(leaf_x, rpk) == 1 && X509_verify(root_x, rpk) == 1,
                  "Oracle X.509: X509_verify(leaf, root_pubkey) == 1");
            EVP_PKEY_free(rpk);

            /* X509_STORE + X509_verify_cert valid chain */
            X509_STORE *store = X509_STORE_new();
            X509_STORE_CTX *sctx = X509_STORE_CTX_new();
            check(X509_STORE_add_cert(store, root_x) == 1 &&
                  X509_STORE_CTX_init(sctx, store, leaf_x, NULL) == 1 &&
                  X509_verify_cert(sctx) == 1 &&
                  X509_STORE_CTX_get_error(sctx) == X509_V_OK,
                  "Oracle X.509: X509_verify_cert accepts OpenSSL 4.1.1 ML-DSA-65 chain");

            /* 3-cert chain (root -> inter -> leaf2) passing STACK_OF(X509)* via X509_STORE_CTX_init (Codex B4) */
            snprintf(path, sizeof(path), "%s/mldsa65_inter.pem", work_dir);
            unsigned char *inter_pem = read_file(path, &flen);
            BIO *ibio = inter_pem ? BIO_new_mem_buf(inter_pem, (int)flen) : NULL;
            X509 *inter_x = ibio ? PEM_read_bio_X509(ibio, NULL, NULL, NULL) : NULL;
            BIO_free(ibio); free(inter_pem);
            snprintf(path, sizeof(path), "%s/mldsa65_leaf2.pem", work_dir);
            unsigned char *leaf2_pem = read_file(path, &flen);
            BIO *l2bio = leaf2_pem ? BIO_new_mem_buf(leaf2_pem, (int)flen) : NULL;
            X509 *leaf2_x = l2bio ? PEM_read_bio_X509(l2bio, NULL, NULL, NULL) : NULL;
            BIO_free(l2bio); free(leaf2_pem);
            check(inter_x != NULL && leaf2_x != NULL &&
                  X509_STORE_CTX_init(sctx, store, leaf2_x, NULL) == 1 &&
                  X509_verify_cert(sctx) == 0 &&
                  X509_STORE_CTX_get_error(sctx) == X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY,
                  "Oracle X.509 Negative: 3-cert leaf2 fails without intermediate cert");
            STACK_OF(X509) *chain = sk_X509_new_null();
            check(chain != NULL && sk_X509_push(chain, inter_x) == 1 &&
                  sk_X509_num(chain) == 1 && sk_X509_value(chain, 0) == inter_x &&
                  X509_STORE_CTX_init(sctx, store, leaf2_x, chain) == 1 &&
                  X509_verify_cert(sctx) == 1 &&
                  X509_STORE_CTX_get_error(sctx) == X509_V_OK,
                  "Oracle X.509: X509_STORE_CTX_init with STACK_OF(X509)* untrusted chain verifies 3-cert chain");
            /* Negative: passing raw X509* instead of STACK_OF(X509)* MUST fail with SAFESSL_ERR_R_HANDLE_TYPE_MISMATCH */
            ERR_clear_error();
            check(X509_STORE_CTX_init(sctx, store, leaf2_x, (STACK_OF(X509) *)inter_x) == 0 &&
                  ERR_GET_REASON(ERR_get_error()) == SAFESSL_ERR_R_HANDLE_TYPE_MISMATCH,
                  "Negative: X509_STORE_CTX_init rejects raw X509* passed where STACK_OF(X509)* is required");
            /* Negative: pushing forged raw pointer onto STACK_OF(X509) rejected at Farscape boundary */
            int dummy_obj = 42;
            ERR_clear_error();
            check(OPENSSL_sk_push((OPENSSL_STACK *)chain, &dummy_obj) == 0 &&
                  ERR_GET_REASON(ERR_get_error()) == SAFESSL_ERR_R_HANDLE_INVALID,
                  "Negative: OPENSSL_sk_push rejects non-handle raw C pointer at Farscape boundary");
            sk_X509_free(chain);
            X509_free(inter_x);
            X509_free(leaf2_x);

            /* Concurrent X509_STORE_add_cert + X509_verify_cert across 4 threads (Claude Blocker #2 regression) */
            {
                X509_STORE *race_store = X509_STORE_new();
                X509_STORE_add_cert(race_store, root_x);
                pthread_t rth[4];
                x509_store_race_t rargs[4];
                for (int t = 0; t < 4; t++) {
                    rargs[t].store = race_store;
                    rargs[t].cert = root_x;
                    rargs[t].leaf = leaf_x;
                    rargs[t].iters = 4;
                    rargs[t].ok_adds = 0;
                    rargs[t].ok_verifies = 0;
                    pthread_create(&rth[t], NULL, x509_store_race_worker, &rargs[t]);
                }
                int tot_adds = 0, tot_ver = 0;
                for (int t = 0; t < 4; t++) {
                    pthread_join(rth[t], NULL);
                    tot_adds += rargs[t].ok_adds;
                    tot_ver += rargs[t].ok_verifies;
                }
                check(tot_adds == 16 && tot_ver == 16,
                      "90-test_threads: concurrent X509_STORE_add_cert + X509_verify_cert race-free across 4 threads");
                X509_STORE_free(race_store);
            }

            /* Empty store MUST reject leaf as untrusted */
            X509_STORE *empty_store = X509_STORE_new();
            X509_STORE_CTX_init(sctx, empty_store, leaf_x, NULL);
            check(X509_verify_cert(sctx) == 0 &&
                  X509_STORE_CTX_get_error(sctx) == X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY,
                  "Oracle X.509 Negative: empty store rejects leaf");
            X509_STORE_CTX_free(sctx);
            X509_STORE_free(store);
            X509_STORE_free(empty_store);
        }
        X509_free(root_x);
        X509_free(leaf_x);

        /* 13b. OpenSSL 4.1.1 classical P-256 certificate MUST be rejected with SAFESSL_ERR_R_LEGACY_KEY_RETIRED */
        snprintf(path, sizeof(path), "%s/p256_cert.pem", work_dir);
        unsigned char *p256_pem = read_file(path, &flen);
        BIO *pb = p256_pem ? BIO_new_mem_buf(p256_pem, (int)flen) : NULL;
        ERR_clear_error();
        X509 *p256_x = pb ? PEM_read_bio_X509(pb, NULL, NULL, NULL) : NULL;
        check(p256_x == NULL && ERR_GET_REASON(ERR_get_error()) == SAFESSL_ERR_R_LEGACY_KEY_RETIRED,
              "Oracle X.509 Negative: OpenSSL 4.1.1 P-256 cert rejected (SAFESSL_ERR_R_LEGACY_KEY_RETIRED)");
        BIO_free(pb);
        free(p256_pem);

        /* 13c. OpenSSL 4.1.1 AES-256-CBC ciphertext decrypted via Tier Amber opt-in migration */
        snprintf(path, sizeof(path), "%s/ossl_cbc.bin", work_dir);
        unsigned char *cbc_ct = read_file(path, &flen);
        if (cbc_ct) {
            unsigned char cbc_k[32], cbc_iv[16], cbc_pt[128];
            from_hex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f", cbc_k, 32);
            from_hex("a0a1a2a3a4a5a6a7a8a9aaabacadaeaf", cbc_iv, 16);
            OSSL_LIB_CTX *mctx = OSSL_LIB_CTX_new();
            SAFESSL_CTX_set_amber_opt_in(mctx, SAFESSL_OPT_ALLOW_CBC_DECRYPT);
            EVP_CIPHER *cbc_c = EVP_CIPHER_fetch(mctx, "AES-256-CBC", NULL);
            EVP_CIPHER_CTX *dc = EVP_CIPHER_CTX_new();
            int dl1 = 0, dl2 = 0;
            check(cbc_c != NULL &&
                  EVP_DecryptInit_ex2(dc, cbc_c, cbc_k, cbc_iv, NULL) == 1 &&
                  EVP_DecryptUpdate(dc, cbc_pt, &dl1, cbc_ct, (int)flen) == 1 &&
                  EVP_DecryptFinal_ex(dc, cbc_pt + dl1, &dl2) == 1 &&
                  (dl1 + dl2) == 26 &&
                  memcmp(cbc_pt, "OpenSSL-4.1.1-CBC-Migrate!", 26) == 0 &&
                  SAFESSL_CTX_get_last_warning(mctx) == SAFESSL_WARN_CBC_PADDING_RISK,
                  "Oracle CBC Amber: decrypt OpenSSL 4.1.1 AES-256-CBC + SAFESSL_WARN_CBC_PADDING_RISK");
            EVP_CIPHER_CTX_free(dc);
            EVP_CIPHER_free(cbc_c);
            OSSL_LIB_CTX_free(mctx);
            free(cbc_ct);
        }

        /* 13d. OpenSSL 4.1.1 HMAC-SHA256 / PBKDF2 / HKDF cross-check hex files */
        snprintf(path, sizeof(path), "%s/ossl_hmac_sha256.hex", work_dir);
        unsigned char *exp_hmac = read_file(path, &flen);
        if (exp_hmac) {
            while (flen > 0 && (exp_hmac[flen - 1] == '\n' || exp_hmac[flen - 1] == '\r')) exp_hmac[--flen] = 0;
            unsigned char mac[32];
            size_t macl = 0;
            EVP_Q_mac(NULL, "HMAC", NULL, "SHA256", NULL, "0123456789abcdef", 16, abc, 3, mac, 32, &macl);
            to_hex(mac, macl, hex);
            check(strcmp(hex, (const char *)exp_hmac) == 0, "Oracle MAC: HMAC-SHA256 matches OpenSSL 4.1.1 byte-for-byte");
            free(exp_hmac);
        }
    }

    /* ========== 14. Farscape M13 Generated Active-Marshaling Boundary Controls ========== */
    {
        /* 14a. Oversized / unterminated C string (>128B) rejected fail-closed by generated fsMarshalCheckCStr */
        char long_name[200];
        memset(long_name, 'A', sizeof(long_name) - 1);
        long_name[sizeof(long_name) - 1] = '\0';
        ERR_clear_error();
        check(EVP_MD_fetch(NULL, long_name, NULL) == NULL &&
              ERR_GET_REASON(ERR_get_error()) == ERR_R_PASSED_INVALID_ARGUMENT,
              "Farscape M13 guard: >128B C string rejected fail-closed (ERR_R_PASSED_INVALID_ARGUMENT)");

        /* 14b. EVP_Q_mac shim-level NULL name failure deterministically zeroes *outlen */
        unsigned char qbuf[32];
        size_t qlen = 999;
        ERR_clear_error();
        check(EVP_Q_mac(NULL, NULL, NULL, "SHA256", NULL, "k", 1, abc, 3, qbuf, sizeof(qbuf), &qlen) == NULL &&
              qlen == 0 && ERR_GET_REASON(ERR_get_error()) == ERR_R_PASSED_NULL_PARAMETER,
              "Farscape M13 guard: EVP_Q_mac NULL name zeroes *outlen and records ERR_R_PASSED_NULL_PARAMETER");

        /* 14c. Non-NULL ENGINE *impl rejected by Farscape require_eq_const = 0 guard */
        EVP_MD_CTX *ectx = EVP_MD_CTX_new();
        ERR_clear_error();
        check(EVP_DigestInit_ex(ectx, EVP_sha256(), (ENGINE *)(uintptr_t)1) == 0 &&
              ERR_GET_REASON(ERR_get_error()) == ERR_R_UNSUPPORTED,
              "Farscape M13 guard: non-NULL ENGINE* rejected by generated require_eq_const = 0");
        EVP_MD_CTX_free(ectx);

        /* 14d. EVP_DigestVerify NULL signature rejected with OpenSSL error_return = -1 */
        EVP_MD_CTX *vctx = EVP_MD_CTX_new();
        ERR_clear_error();
        check(EVP_DigestVerify(vctx, NULL, 16, abc, 3) == -1 &&
              ERR_GET_REASON(ERR_get_error()) == ERR_R_PASSED_NULL_PARAMETER,
              "Farscape M13 guard: EVP_DigestVerify NULL sig returns -1 (error_return = -1)");
        EVP_MD_CTX_free(vctx);

        /* 14e. Fail-closed non-empty OSSL_PARAM checks on ex2 & KEM init (Codex B5) */
        {
            char dummy_val[4] = "foo";
            OSSL_PARAM nonempty_p[2] = { OSSL_PARAM_utf8_string("unsupported_opt", dummy_val, 3), OSSL_PARAM_END };
            OSSL_PARAM empty_p[1] = { OSSL_PARAM_END };

            EVP_MD_CTX *dm = EVP_MD_CTX_new();
            ERR_clear_error();
            check(EVP_DigestInit_ex2(dm, EVP_sha256(), nonempty_p) == 0 &&
                  ERR_GET_REASON(ERR_get_error()) == ERR_R_UNSUPPORTED,
                  "Negative: EVP_DigestInit_ex2 rejects non-empty OSSL_PARAM fail-closed");
            check(EVP_DigestInit_ex2(dm, EVP_sha256(), empty_p) == 1,
                  "EVP_DigestInit_ex2 accepts empty terminated OSSL_PARAM");
            EVP_MD_CTX_free(dm);

            EVP_CIPHER_CTX *dc = EVP_CIPHER_CTX_new();
            ERR_clear_error();
            check(EVP_EncryptInit_ex2(dc, EVP_aes_256_gcm(), k32, iv12, nonempty_p) == 0 &&
                  ERR_GET_REASON(ERR_get_error()) == ERR_R_UNSUPPORTED,
                  "Negative: EVP_EncryptInit_ex2 rejects non-empty OSSL_PARAM fail-closed");
            ERR_clear_error();
            check(EVP_DecryptInit_ex2(dc, EVP_aes_256_gcm(), k32, iv12, nonempty_p) == 0 &&
                  ERR_GET_REASON(ERR_get_error()) == ERR_R_UNSUPPORTED,
                  "Negative: EVP_DecryptInit_ex2 rejects non-empty OSSL_PARAM fail-closed");
            EVP_CIPHER_CTX_free(dc);

            EVP_PKEY_CTX *kg = EVP_PKEY_CTX_new_from_name(NULL, "ML-KEM-768", NULL);
            EVP_PKEY *kp = NULL;
            EVP_PKEY_keygen_init(kg);
            EVP_PKEY_keygen(kg, &kp);
            EVP_PKEY_CTX *kpc = EVP_PKEY_CTX_new_from_pkey(NULL, kp, NULL);
            ERR_clear_error();
            check(EVP_PKEY_encapsulate_init(kpc, nonempty_p) == 0 &&
                  ERR_GET_REASON(ERR_get_error()) == ERR_R_UNSUPPORTED,
                  "Negative: EVP_PKEY_encapsulate_init rejects non-empty OSSL_PARAM fail-closed");
            ERR_clear_error();
            check(EVP_PKEY_decapsulate_init(kpc, nonempty_p) == 0 &&
                  ERR_GET_REASON(ERR_get_error()) == ERR_R_UNSUPPORTED,
                  "Negative: EVP_PKEY_decapsulate_init rejects non-empty OSSL_PARAM fail-closed");
            EVP_PKEY_CTX_free(kpc);
            EVP_PKEY_CTX_free(kg);
            EVP_PKEY_free(kp);
        }

        /* 14f. Cycle 7 controls: OPENSSL_malloc/zalloc/clear_free, AAD-after-data refusal, non-CCM len-decl refusal */
        {
            unsigned char *m1 = (unsigned char *)OPENSSL_malloc(64);
            unsigned char *m2 = (unsigned char *)OPENSSL_zalloc(64);
            int m2_zero = (m2 != NULL);
            if (m2 != NULL) { for (int i = 0; i < 64; i++) if (m2[i] != 0) m2_zero = 0; }
            check(m1 != NULL && m2_zero, "OPENSSL_malloc & OPENSSL_zalloc allocate usable zeroed buffers");
            if (m1 != NULL) memset(m1, 0x5A, 64);
            OPENSSL_clear_free(m1, 64);
            OPENSSL_free(m2);

            /* AAD after data MUST fail closed (Claude Major #2) */
            EVP_CIPHER_CTX *ac = EVP_CIPHER_CTX_new();
            unsigned char pt[16] = {1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16};
            unsigned char ct[32];
            const unsigned char aad[4] = {'A','A','D','!'};
            int ol = 0;
            check(EVP_EncryptInit_ex(ac, EVP_aes_256_gcm(), NULL, k32, iv12) == 1 &&
                  EVP_EncryptUpdate(ac, ct, &ol, pt, 16) == 1 && ol == 16,
                  "AES-256-GCM encrypts plaintext before AAD-after-data negative control");
            ERR_clear_error();
            check(EVP_EncryptUpdate(ac, NULL, &ol, aad, 4) == 0 &&
                  ERR_GET_REASON(ERR_get_error()) == ERR_R_OPERATION_FAIL,
                  "Negative: AAD supplied after ciphertext rejected fail-closed (ERR_R_OPERATION_FAIL)");
            EVP_CIPHER_CTX_free(ac);

            /* CCM total-length declaration (out == NULL, in == NULL) MUST fail closed on non-CCM cipher */
            EVP_CIPHER_CTX *nc = EVP_CIPHER_CTX_new();
            check(EVP_EncryptInit_ex(nc, EVP_aes_256_gcm(), NULL, k32, iv12) == 1,
                  "AES-256-GCM init for non-CCM length-declaration negative control");
            ERR_clear_error();
            check(EVP_EncryptUpdate(nc, NULL, &ol, NULL, 16) == 0 &&
                  ERR_GET_REASON(ERR_get_error()) == ERR_R_OPERATION_FAIL,
                  "Negative: CCM length-declaration (NULL, NULL) rejected on non-CCM cipher");
            /* Oversized AEAD tag ctrl exceeds overlay max_bytes=16 */
            unsigned char tag17[17];
            memset(tag17, 0xAA, 17);
            ERR_clear_error();
            check(EVP_CIPHER_CTX_ctrl(nc, EVP_CTRL_AEAD_SET_TAG, 17, tag17) == 0 &&
                  ERR_GET_REASON(ERR_get_error()) == ERR_R_PASSED_INVALID_ARGUMENT,
                  "Negative: EVP_CIPHER_CTX_ctrl SET_TAG > max_bytes=16 rejected fail-closed");
            EVP_CIPHER_CTX_free(nc);

            /* Structured codec_in max_bytes budget enforcement on KDF params (> 4096 bytes rejected) */
            EVP_KDF *hk = EVP_KDF_fetch(NULL, "HKDF", NULL);
            EVP_KDF_CTX *hkc = EVP_KDF_CTX_new(hk);
            unsigned char big_info[4096];
            unsigned char dk[32];
            memset(big_info, 0x42, sizeof(big_info));
            char sha256_name[] = "SHA256";
            OSSL_PARAM over_p[4] = {
                OSSL_PARAM_utf8_string("digest", sha256_name, 6),
                OSSL_PARAM_octet_string("key", (void *)k32, 32),
                OSSL_PARAM_octet_string("info", big_info, 4096),
                OSSL_PARAM_END
            };
            ERR_clear_error();
            check(EVP_KDF_derive(hkc, dk, 32, over_p) == 0 &&
                  ERR_GET_REASON(ERR_get_error()) == ERR_R_PASSED_INVALID_ARGUMENT,
                  "Negative: EVP_KDF_derive rejects OSSL_PARAM payload exceeding codec_in max_bytes=4096");
            ERR_clear_error();
            check(EVP_KDF_derive(hkc, dk, 32, NULL) == 0 &&
                  ERR_GET_REASON(ERR_get_error()) == ERR_R_PASSED_NULL_PARAMETER,
                  "Negative: EVP_KDF_derive rejects NULL params per non-nullable codec_in .fbare contract");
            EVP_KDF_CTX_free(hkc);
            EVP_KDF_free(hk);

            /* Layer-2 handle NULL & generation-validation ordering controls (Codex B1/B2, Claude B1):
             * 1. Non-nullable handle rejects NULL with ERR_R_PASSED_NULL_PARAMETER at Layer 2.
             * 2. Stale handle + invalid NULL/nonzero buffer rejects with SAFESSL_ERR_R_HANDLE_STALE
             *    BEFORE buffer check / Zone-A entry. */
            ERR_clear_error();
            check(EVP_DigestUpdate(NULL, abc, 3) == 0 &&
                  ERR_GET_REASON(ERR_get_error()) == ERR_R_PASSED_NULL_PARAMETER,
                  "Negative: non-nullable handle EVP_DigestUpdate(NULL, ...) rejected at Layer 2 with FS_ERR_NULL");
            EVP_MD_CTX *stale_ord = EVP_MD_CTX_new();
            EVP_MD_CTX_free(stale_ord);
            ERR_clear_error();
            check(EVP_DigestUpdate(stale_ord, NULL, 16) == 0 &&
                  ERR_GET_REASON(ERR_get_error()) == SAFESSL_ERR_R_HANDLE_STALE,
                  "Layer-2 ordering: stale EVP_MD_CTX fails generation check BEFORE buffer check / Zone A");

            /* Layer-2 indirect handle-cell validation (d2i_X509 **px with stale X509* rejected BEFORE Zone A): */
            {
                unsigned char der_dummy[4] = {0x30, 0x02, 0x05, 0x00};
                const unsigned char *dp = der_dummy;
                /* Load a real cert from fixture, free it to create a stale X509 handle, then pass &stale_x to d2i_X509 */
                char rpath[512];
                snprintf(rpath, sizeof(rpath), "%s/mldsa65_root.pem", work_dir);
                FILE *rf = fopen(rpath, "rb");
                X509 *stale_x = NULL;
                if (rf != NULL) {
                    unsigned char rpem[8192];
                    size_t rn = fread(rpem, 1, sizeof(rpem), rf);
                    fclose(rf);
                    BIO *rb = BIO_new_mem_buf(rpem, (int)rn);
                    stale_x = PEM_read_bio_X509(rb, NULL, NULL, NULL);
                    BIO_free(rb);
                    X509_free(stale_x);
                }
                ERR_clear_error();
                X509 *out_x = d2i_X509(&stale_x, &dp, 4);
                check(out_x == NULL &&
                      ERR_GET_REASON(ERR_get_error()) == SAFESSL_ERR_R_HANDLE_STALE,
                      "Layer-2 indirect handle cell: d2i_X509 rejects stale *px BEFORE Zone A (SAFESSL_ERR_R_HANDLE_STALE)");
            }

            /* SafeSSL#54: Library-qualified reason 139 formatting + 64x ASan/LSan zero-leak verification on fallback reason(N) */
            {
                char ebuf[160];
                unsigned long e_evp = (((unsigned long)ERR_LIB_EVP & (unsigned long)ERR_LIB_MASK) << ERR_LIB_OFFSET) | 139UL;
                unsigned long e_x509 = (((unsigned long)ERR_LIB_X509 & (unsigned long)ERR_LIB_MASK) << ERR_LIB_OFFSET) | 139UL;
                unsigned long e_bio = (((unsigned long)ERR_LIB_BIO & (unsigned long)ERR_LIB_MASK) << ERR_LIB_OFFSET) | 139UL;
                unsigned long e_crypto = (((unsigned long)ERR_LIB_CRYPTO & (unsigned long)ERR_LIB_MASK) << ERR_LIB_OFFSET) | 139UL;
                const char *s_evp = ERR_reason_error_string(e_evp);
                const char *s_x509 = ERR_reason_error_string(e_x509);
                const char *s_bio = ERR_reason_error_string(e_bio);
                const char *s_crypto = ERR_reason_error_string(e_crypto);
                check(s_evp != NULL && strcmp(s_evp, "no digest set") == 0,
                      "SafeSSL#54: ERR_reason_error_string qualifies EVP reason 139 -> no digest set");
                check(s_x509 != NULL && strcmp(s_x509, "certificate verification failed") == 0 &&
                      s_bio != NULL && strcmp(s_bio, "unable to reuseaddr") == 0,
                      "SafeSSL#54: ERR_reason_error_string qualifies X509/BIO reason 139 distinctly");
                check(s_crypto == NULL,
                      "SafeSSL#54: ERR_reason_error_string(ERR_LIB_CRYPTO, 139) returns NULL");
                int crypto_fmt_ok = 1;
                for (int fi = 0; fi < 64; fi++) {
                    memset(ebuf, 0, sizeof(ebuf));
                    ERR_error_string_n(e_crypto, ebuf, sizeof(ebuf));
                    if (strcmp(ebuf, "error:0780008B:common libcrypto routines::reason(139)") != 0)
                        crypto_fmt_ok = 0;
                }
                check(crypto_fmt_ok == 1,
                      "SafeSSL#54: 64x ERR_error_string_n(ERR_LIB_CRYPTO, 139) formats reason(139) with 0 leaked bytes under ASan+LSan");
                char short32_evp[32], short32_crypto[32];
                ERR_error_string_n(e_evp, short32_evp, sizeof(short32_evp));
                ERR_error_string_n(e_crypto, short32_crypto, sizeof(short32_crypto));
                check(strcmp(short32_evp, "err:300008b:6:0:8b") == 0 &&
                      strcmp(short32_crypto, "err:780008b:f:0:8b") == 0,
                      "SafeSSL#54: short-buffer (32B) ERR_error_string_n matches OpenSSL compact format err:lx:x:0:x");
                char fit56_evp[56], fit57_evp[57], fit54_crypto[54], fit55_crypto[55];
                ERR_error_string_n(e_evp, fit56_evp, sizeof(fit56_evp));
                ERR_error_string_n(e_evp, fit57_evp, sizeof(fit57_evp));
                ERR_error_string_n(e_crypto, fit54_crypto, sizeof(fit54_crypto));
                ERR_error_string_n(e_crypto, fit55_crypto, sizeof(fit55_crypto));
                check(strcmp(fit56_evp, "err:300008b:6:0:8b") == 0 &&
                      strcmp(fit57_evp, "error:0300008B:digital envelope routines::no digest set") == 0 &&
                      strcmp(fit54_crypto, "err:780008b:f:0:8b") == 0 &&
                      strcmp(fit55_crypto, "error:0780008B:common libcrypto routines::reason(139)") == 0,
                      "SafeSSL#54: exact-fit OpenSSL 3.5 boundary (56/57B EVP, 54/55B CRYPTO) matches byte-exact");
                unsigned long e_rand = (((unsigned long)ERR_LIB_RAND & (unsigned long)ERR_LIB_MASK) << ERR_LIB_OFFSET) | 139UL;
                unsigned long e_cms = (((unsigned long)ERR_LIB_CMS & (unsigned long)ERR_LIB_MASK) << ERR_LIB_OFFSET) | 139UL;
                const char *s_rand = ERR_reason_error_string(e_rand);
                const char *s_cms = ERR_reason_error_string(e_cms);
                char rand67[67], cms45[45];
                ERR_error_string_n(e_rand, rand67, sizeof(rand67));
                ERR_error_string_n(e_cms, cms45, sizeof(cms45));
                check(s_rand != NULL && strcmp(s_rand, "insufficient drbg strength") == 0 &&
                      s_cms != NULL && strcmp(s_cms, "signfinal error") == 0 &&
                      strcmp(rand67, "err:1200008b:24:0:8b") == 0 &&
                      strcmp(cms45, "err:1700008b:2e:0:8b") == 0,
                      "SafeSSL#54: RAND/CMS reason 139 qualification and exact-fit 67B/45B boundaries match OpenSSL 3.5");
                unsigned long e_cflag = e_crypto | (unsigned long)ERR_RFLAG_FATAL;
                char cf54[54], cf55[55];
                ERR_error_string_n(e_cflag, cf54, sizeof(cf54));
                ERR_error_string_n(e_cflag, cf55, sizeof(cf55));
                check(strcmp(cf54, "err:784008b:f:0:4008b") == 0 &&
                      strcmp(cf55, "error:0784008B:common libcrypto routines::reason(139)") == 0,
                      "SafeSSL#54: flagged CRYPTO 0x0784008B strips ERR_RFLAGS in decimal reason(139) while keeping 4008b in compact hex");

                /* SafeSSL#55: OpenSSL 3.5 errstr table parity (ERR_LIB_NONE, ERR_LIB_SYS, common 264/265, unknown lib(N), pre-init SSL 139) */
                unsigned long e_none = (((unsigned long)ERR_LIB_NONE & (unsigned long)ERR_LIB_MASK) << ERR_LIB_OFFSET) | 139UL;
                unsigned long e_none_f = e_none | (unsigned long)ERR_RFLAG_FATAL;
                char n44[44], n45[45], nf44[44], nf45[45];
                ERR_error_string_n(e_none, n44, sizeof(n44));
                ERR_error_string_n(e_none, n45, sizeof(n45));
                ERR_error_string_n(e_none_f, nf44, sizeof(nf44));
                ERR_error_string_n(e_none_f, nf45, sizeof(nf45));
                check(ERR_lib_error_string(e_none) != NULL &&
                      strcmp(ERR_lib_error_string(e_none), "unknown library") == 0 &&
                      ERR_reason_error_string(e_none) == NULL &&
                      strcmp(n44, "err:80008b:1:0:8b") == 0 &&
                      strcmp(n45, "error:0080008B:unknown library::reason(139)") == 0 &&
                      strcmp(nf44, "err:84008b:1:0:4008b") == 0 &&
                      strcmp(nf45, "error:0084008B:unknown library::reason(139)") == 0,
                      "SafeSSL#55: ERR_LIB_NONE -> unknown library with exact-fit 44B/45B parity (0x0080008B & 0x0084008B)");

                unsigned long e_sys = (((unsigned long)ERR_LIB_SYS & (unsigned long)ERR_LIB_MASK) << ERR_LIB_OFFSET) | 139UL;
                unsigned long e_sys_flag264 = ERR_SYSTEM_FLAG | (unsigned long)ERR_R_INVALID_PROVIDER_FUNCTIONS;
                char sy43[43], sy44[44], syf[160];
                ERR_error_string_n(e_sys, sy43, sizeof(sy43));
                ERR_error_string_n(e_sys, sy44, sizeof(sy44));
                ERR_error_string_n(e_sys_flag264, syf, sizeof(syf));
                check(ERR_lib_error_string(e_sys) != NULL &&
                      strcmp(ERR_lib_error_string(e_sys), "system library") == 0 &&
                      ERR_reason_error_string(e_sys) == NULL &&
                      strcmp(sy43, "err:100008b:2:0:8b") == 0 &&
                      strcmp(sy44, "error:0100008B:system library::reason(139)") == 0 &&
                      ERR_reason_error_string(e_sys_flag264) == NULL &&
                      strcmp(syf, "error:800C0108:system library::reason(264)") == 0,
                      "SafeSSL#55: ERR_LIB_SYS exact-fit 43B/44B & ERR_SYSTEM_FLAG suppresses common-reason lookup");

                unsigned long e_c264 = (((unsigned long)ERR_LIB_CRYPTO & (unsigned long)ERR_LIB_MASK) << ERR_LIB_OFFSET) | (unsigned long)ERR_R_INVALID_PROVIDER_FUNCTIONS;
                unsigned long e_c265 = (((unsigned long)ERR_LIB_CRYPTO & (unsigned long)ERR_LIB_MASK) << ERR_LIB_OFFSET) | (unsigned long)ERR_R_INTERRUPTED_OR_CANCELLED;
                unsigned long e_u99_264 = (99UL << ERR_LIB_OFFSET) | (unsigned long)ERR_R_INVALID_PROVIDER_FUNCTIONS;
                char b69[69], b70[70], b67[67], b68[68], u51[51], u52[52];
                ERR_error_string_n(e_c264, b69, sizeof(b69));
                ERR_error_string_n(e_c264, b70, sizeof(b70));
                ERR_error_string_n(e_c265, b67, sizeof(b67));
                ERR_error_string_n(e_c265, b68, sizeof(b68));
                ERR_error_string_n(e_u99_264, u51, sizeof(u51));
                ERR_error_string_n(e_u99_264, u52, sizeof(u52));
                check(ERR_reason_error_string(e_c264) != NULL &&
                      strcmp(ERR_reason_error_string(e_c264), "invalid provider functions") == 0 &&
                      ERR_reason_error_string(e_c265) != NULL &&
                      strcmp(ERR_reason_error_string(e_c265), "interrupted or cancelled") == 0 &&
                      strcmp(b69, "err:78c0108:f:0:c0108") == 0 &&
                      strcmp(b70, "error:078C0108:common libcrypto routines::invalid provider functions") == 0 &&
                      strcmp(b67, "err:7880109:f:0:80109") == 0 &&
                      strcmp(b68, "error:07880109:common libcrypto routines::interrupted or cancelled") == 0 &&
                      strcmp(u51, "err:318c0108:63:0:c0108") == 0 &&
                      strcmp(u52, "error:318C0108:lib(99)::invalid provider functions") == 0,
                      "SafeSSL#55: common reasons 264 & 265 match OpenSSL 3.5 strings and exact-fit boundaries");

                unsigned long e_264_bad1 = (((unsigned long)ERR_LIB_CRYPTO & (unsigned long)ERR_LIB_MASK) << ERR_LIB_OFFSET) | (264UL | (unsigned long)ERR_RFLAG_COMMON);
                unsigned long e_265_bad1 = (((unsigned long)ERR_LIB_CRYPTO & (unsigned long)ERR_LIB_MASK) << ERR_LIB_OFFSET) | (265UL | (unsigned long)ERR_R_FATAL);
                char m264[128], m265[128];
                ERR_error_string_n(e_264_bad1, m264, sizeof(m264));
                ERR_error_string_n(e_265_bad1, m265, sizeof(m265));
                check(ERR_reason_error_string(e_264_bad1) == NULL &&
                      ERR_reason_error_string(e_265_bad1) == NULL &&
                      strcmp(m264, "error:07880108:common libcrypto routines::reason(264)") == 0 &&
                      strcmp(m265, "error:078C0109:common libcrypto routines::reason(265)") == 0,
                      "SafeSSL#55: mismatched ERR_RFLAGS on 264/265 return NULL and reason(N)");

                unsigned long e_u99 = (99UL << ERR_LIB_OFFSET) | 139UL;
                unsigned long e_u200 = (200UL << ERR_LIB_OFFSET) | 139UL;
                unsigned long e_u0 = 139UL;
                int unk_loop_ok = 1;
                for (int ui = 0; ui < 64; ui++) {
                    memset(ebuf, 0, sizeof(ebuf));
                    ERR_error_string_n(e_u99, ebuf, sizeof(ebuf));
                    if (strcmp(ebuf, "error:3180008B:lib(99)::reason(139)") != 0) unk_loop_ok = 0;
                }
                char u99_36[36], u99_37[37], u200_37[37], u200_38[38], u0_35[35], u0_36[36];
                ERR_error_string_n(e_u99, u99_36, sizeof(u99_36));
                ERR_error_string_n(e_u99, u99_37, sizeof(u99_37));
                ERR_error_string_n(e_u200, u200_37, sizeof(u200_37));
                ERR_error_string_n(e_u200, u200_38, sizeof(u200_38));
                ERR_error_string_n(e_u0, u0_35, sizeof(u0_35));
                ERR_error_string_n(e_u0, u0_36, sizeof(u0_36));
                check(unk_loop_ok == 1 &&
                      ERR_lib_error_string(e_u99) == NULL &&
                      ERR_lib_error_string(e_u0) == NULL &&
                      strcmp(u99_36, "err:3180008b:63:0:8b") == 0 &&
                      strcmp(u99_37, "error:3180008B:lib(99)::reason(139)") == 0 &&
                      strcmp(u200_37, "err:6400008b:c8:0:8b") == 0 &&
                      strcmp(u200_38, "error:6400008B:lib(200)::reason(139)") == 0 &&
                      strcmp(u0_35, "err:8b:0:0:8b") == 0 &&
                      strcmp(u0_36, "error:0000008B:lib(0)::reason(139)") == 0,
                      "SafeSSL#55: unknown lib(0/99/200) formatting matches OpenSSL 3.5 exact-fit with 0 leaked bytes (64x ASan+LSan)");

                unsigned long e_ssl_pre = (((unsigned long)ERR_LIB_SSL & (unsigned long)ERR_LIB_MASK) << ERR_LIB_OFFSET) | 139UL;
                char sp41[41], sp42[42];
                ERR_error_string_n(e_ssl_pre, sp41, sizeof(sp41));
                ERR_error_string_n(e_ssl_pre, sp42, sizeof(sp42));
                check(ERR_lib_error_string(e_ssl_pre) != NULL &&
                      strcmp(ERR_lib_error_string(e_ssl_pre), "SSL routines") == 0 &&
                      ERR_reason_error_string(e_ssl_pre) == NULL &&
                      strcmp(sp41, "err:a00008b:14:0:8b") == 0 &&
                      strcmp(sp42, "error:0A00008B:SSL routines::reason(139)") == 0,
                      "SafeSSL#55: pre-libssl ERR_LIB_SSL reason 139 returns NULL and reason(139) (41B/42B exact-fit)");

                unsigned long e_eacces = ERR_SYSTEM_FLAG | 13UL; /* EACCES */
                unsigned long e_enoent = ERR_SYSTEM_FLAG | 2UL;  /* ENOENT */
                char ea49[49], ea50[50], en57[57], en58[58];
                int sys_loop_ok = 1;
                for (int si = 0; si < 64; si++) {
                    memset(ea50, 0, sizeof(ea50));
                    ERR_error_string_n(e_eacces, ea50, sizeof(ea50));
                    if (strcmp(ea50, "error:8000000D:system library::Permission denied") != 0) sys_loop_ok = 0;
                }
                ERR_error_string_n(e_eacces, ea49, sizeof(ea49));
                ERR_error_string_n(e_enoent, en57, sizeof(en57));
                ERR_error_string_n(e_enoent, en58, sizeof(en58));
                check(sys_loop_ok == 1 &&
                      ERR_reason_error_string(e_eacces) == NULL &&
                      strcmp(ea49, "err:8000000d:2:0:d") == 0 &&
                      strcmp(en57, "err:80000002:2:0:2") == 0 &&
                      strcmp(en58, "error:80000002:system library::No such file or directory") == 0,
                      "SafeSSL#55: ERR_SYSTEM_FLAG real errno (EACCES 49B/50B, ENOENT 57B/58B) uses strerror_r with 0 leaked bytes (64x ASan+LSan)");

                unsigned long e_hi = ERR_SYSTEM_FLAG | 0x01000001UL;
                unsigned long e_hi_f = ERR_SYSTEM_FLAG | 0x01040001UL;
                unsigned long e_sys_ef = ERR_SYSTEM_FLAG | (13UL | (unsigned long)ERR_RFLAG_FATAL);
                unsigned long e_sys_max = 0xFFFFFFFFUL;
                char hi48[48], hi49[49], hif48[48], hif49[49], sef[128], smax[128];
                ERR_error_string_n(e_hi, hi48, sizeof(hi48));
                ERR_error_string_n(e_hi, hi49, sizeof(hi49));
                ERR_error_string_n(e_hi_f, hif48, sizeof(hif48));
                ERR_error_string_n(e_hi_f, hif49, sizeof(hif49));
                ERR_error_string_n(e_sys_ef, sef, sizeof(sef));
                ERR_error_string_n(e_sys_max, smax, sizeof(smax));
                check(strcmp(hi48, "err:81000001:2:0:1000001") == 0 &&
                      strcmp(hi49, "error:81000001:system library::reason(16777217)") == 0 &&
                      strcmp(hif48, "err:81040001:2:0:1040001") == 0 &&
                      strcmp(hif49, "error:81040001:system library::reason(16777217)") == 0 &&
                      strcmp(sef, "error:8004000D:system library::reason(13)") == 0 &&
                      strcmp(smax, "error:FFFFFFFF:system library::reason(2139357183)") == 0,
                      "SafeSSL#55: ERR_SYSTEM_FLAG preserves high bits >22 while clearing only ERR_RFLAGS [22:18]");
            }
        }
    }

    printf("cabi_libcrypto_consumer: passed=%d, failed=%d\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
