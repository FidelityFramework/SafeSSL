/*
 * SafeSSL#54: Live forked C11 probe for CRYPTO_secure_malloc_init mprotect(PROT_NONE)
 * leading/trailing guard pages (separate read-only and write-only SIGSEGV checks +
 * /proc/self/maps VMA permissions & full-span munmap teardown verification) and
 * OpenSSL RLIMIT_MEMLOCK=0 return-code 2 parity.
 * Compiled strictly with -std=c11 -Wall -Wextra -Werror against BOTH libcrypto.so.3
 * and sealed static libcrypto.a.
 */
#define _POSIX_C_SOURCE 200809L
#include <errno.h>
#include <inttypes.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>

#include <openssl/crypto.h>

static int g_pass = 0;
static int g_fail = 0;

static void check(int cond, const char *desc) {
    if (cond) {
        g_pass++;
        printf("  [PASS] %s\n", desc);
    } else {
        g_fail++;
        fprintf(stderr, "  [FAIL] %s\n", desc);
    }
}

static void *g_expected_fault_addr = NULL;

static void guard_sigsegv_handler(int sig, siginfo_t *info, void *ucontext) {
    (void)ucontext;
    if (sig == SIGSEGV && info != NULL &&
        info->si_code == SEGV_ACCERR &&
        info->si_addr == g_expected_fault_addr) {
        _exit(77);
    }
    _exit(78);
}

static void install_guard_sigsegv_handler(void *expected_addr) {
    g_expected_fault_addr = expected_addr;
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = guard_sigsegv_handler;
    sa.sa_flags = SA_SIGINFO;
    sigemptyset(&sa.sa_mask);
    if (sigaction(SIGSEGV, &sa, NULL) != 0) {
        _exit(79);
    }
}

/* Separate READ-only fault probe: a PROT_READ page will NOT fault here (only PROT_NONE faults).
 * Uses SA_SIGINFO handler verifying exact si_addr & SEGV_ACCERR -> _exit(77) with zero core dumps. */
static int probe_read_fault(unsigned char *base, ptrdiff_t offset) {
    fflush(stdout);
    fflush(stderr);
    pid_t pid = fork();
    if (pid < 0) return -1;
    if (pid == 0) {
        volatile const unsigned char *p = (volatile const unsigned char *)(base + offset);
        install_guard_sigsegv_handler((void *)(base + offset));
        unsigned char v = *p;
        _exit((int)(v & 0x3FU));
    }
    int st = 0;
    if (waitpid(pid, &st, 0) < 0) return -1;
    return (WIFEXITED(st) && WEXITSTATUS(st) == 77) ? 1 : 0;
}

/* Separate WRITE-only fault probe with exact si_addr & SEGV_ACCERR verification (zero core dumps). */
static int probe_write_fault(unsigned char *base, ptrdiff_t offset) {
    fflush(stdout);
    fflush(stderr);
    pid_t pid = fork();
    if (pid < 0) return -1;
    if (pid == 0) {
        volatile unsigned char *p = (volatile unsigned char *)(base + offset);
        install_guard_sigsegv_handler((void *)(base + offset));
        *p = 0x5AU;
        _exit(0);
    }
    int st = 0;
    if (waitpid(pid, &st, 0) < 0) return -1;
    return (WIFEXITED(st) && WEXITSTATUS(st) == 77) ? 1 : 0;
}

/* Check exact /proc/self/maps protection string covering [addr, addr + len) (e.g., "---p" or "rw-p"). */
static int maps_has_exact_perm(uintptr_t addr, size_t len, const char *want_perm) {
    FILE *f = fopen("/proc/self/maps", "r");
    if (!f) return -1;
    char line[512];
    int found = 0;
    uintptr_t end = addr + len;
    while (fgets(line, sizeof(line), f)) {
        unsigned long long lo = 0, hi = 0;
        char perms[8] = {0};
        if (sscanf(line, "%llx-%llx %7s", &lo, &hi, perms) == 3) {
            if ((uintptr_t)lo <= addr && (uintptr_t)hi >= end && strcmp(perms, want_perm) == 0) {
                found = 1;
                break;
            }
        }
    }
    fclose(f);
    return found;
}

/* Return 1 iff /proc/self/smaps VmFlags for the VMA covering [addr, addr + len) contains exact token `flag` (e.g. "dd", "wf"). */
static int smaps_has_vmflag(uintptr_t addr, size_t len, const char *flag) {
    FILE *f = fopen("/proc/self/smaps", "r");
    if (!f) return -1;
    char line[512];
    int in_vma = 0;
    int found = 0;
    uintptr_t end = addr + len;
    size_t flen = strlen(flag);
    while (fgets(line, sizeof(line), f)) {
        unsigned long long lo = 0, hi = 0;
        char perms[8] = {0};
        if (sscanf(line, "%llx-%llx %7s", &lo, &hi, perms) == 3 && strlen(perms) == 4 && strchr(line, '-') != NULL) {
            in_vma = ((uintptr_t)lo <= addr && (uintptr_t)hi >= end) ? 1 : 0;
        } else if (in_vma && strncmp(line, "VmFlags:", 8) == 0) {
            const char *p = line + 8;
            while (*p) {
                while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r') p++;
                if (!*p) break;
                const char *tok = p;
                while (*p && *p != ' ' && *p != '\t' && *p != '\n' && *p != '\r') p++;
                if ((size_t)(p - tok) == flen && memcmp(tok, flag, flen) == 0) {
                    found = 1;
                    break;
                }
            }
            break;
        }
    }
    fclose(f);
    return found;
}

/* Live fork() test of MADV_WIPEONFORK: parent fills secret pattern, child must see all zeroes while parent retains pattern. */
static int probe_wipeonfork(unsigned char *base, size_t n) {
    for (size_t i = 0; i < n; i++) base[i] = (unsigned char)(0xA5U ^ (i * 17U));
    fflush(stdout);
    fflush(stderr);
    pid_t pid = fork();
    if (pid < 0) return -1;
    if (pid == 0) {
        for (size_t i = 0; i < n; i++) {
            if (base[i] != 0) _exit(1);
        }
        _exit(0);
    }
    int st = 0;
    if (waitpid(pid, &st, 0) < 0) return -1;
    if (!(WIFEXITED(st) && WEXITSTATUS(st) == 0)) return 0;
    for (size_t i = 0; i < n; i++) {
        if (base[i] != (unsigned char)(0xA5U ^ (i * 17U))) return 0;
    }
    return 1;
}

/* Return 1 iff ZERO VMA in /proc/self/maps overlaps [start, end). */
static int maps_span_unmapped(uintptr_t start, uintptr_t end) {
    FILE *f = fopen("/proc/self/maps", "r");
    if (!f) return -1;
    char line[512];
    int overlap = 0;
    while (fgets(line, sizeof(line), f)) {
        unsigned long long lo = 0, hi = 0;
        if (sscanf(line, "%llx-%llx", &lo, &hi) == 2) {
            if ((uintptr_t)lo < end && (uintptr_t)hi > start) {
                overlap = 1;
                break;
            }
        }
    }
    fclose(f);
    return overlap ? 0 : 1;
}

static int host_can_mlock_bytes(size_t need) {
    struct rlimit rl;
    if (getrlimit(RLIMIT_MEMLOCK, &rl) != 0) return 0;
    if (rl.rlim_cur == RLIM_INFINITY) return 1;
    return rl.rlim_cur >= (rlim_t)need;
}

static int probe_mlock_fallback_rc2(long page_sz) {
    fflush(stdout);
    fflush(stderr);
    pid_t pid = fork();
    if (pid < 0) return -1;
    if (pid == 0) {
        struct rlimit rl;
        rl.rlim_cur = 0;
        rl.rlim_max = 0;
        if (setrlimit(RLIMIT_MEMLOCK, &rl) != 0) {
            fprintf(stderr, "  [child-rc2] setrlimit failed errno=%d\n", errno);
            _exit(10);
        }
        int rc = CRYPTO_secure_malloc_init(65536, 16);
        if (rc != 2) {
            fprintf(stderr, "  [child-rc2] expected rc=2 under RLIMIT_MEMLOCK=0, got rc=%d\n", rc);
            _exit(20 + (rc & 0xF));
        }
        if (CRYPTO_secure_malloc_initialized() != 1) {
            fprintf(stderr, "  [child-rc2] CRYPTO_secure_malloc_initialized() != 1\n");
            _exit(30);
        }
        unsigned char *q = (unsigned char *)CRYPTO_secure_zalloc(64, __FILE__, __LINE__);
        if (q == NULL || CRYPTO_secure_allocated(q) != 1) {
            fprintf(stderr, "  [child-rc2] CRYPTO_secure_zalloc failed\n");
            _exit(31);
        }
        for (size_t i = 0; i < 64; i++) {
            if (q[i] != 0) {
                fprintf(stderr, "  [child-rc2] non-zero byte at %zu\n", i);
                _exit(32);
            }
            q[i] = (unsigned char)(0xA5U ^ i);
        }
        uintptr_t base_addr = (uintptr_t)q;
        uintptr_t map_lo = base_addr - (uintptr_t)page_sz;
        uintptr_t map_hi = base_addr + 65536U + (uintptr_t)page_sz;
        if (probe_read_fault(q, -1) != 1 || probe_write_fault(q, -1) != 1) {
            fprintf(stderr, "  [child-rc2] leading guard failed read/write SIGSEGV\n");
            _exit(33);
        }
        if (probe_read_fault(q, 65536) != 1 || probe_write_fault(q, 65536) != 1) {
            fprintf(stderr, "  [child-rc2] trailing guard failed read/write SIGSEGV\n");
            _exit(37);
        }
        if (smaps_has_vmflag(base_addr, 65536U, "dd") != 1 || smaps_has_vmflag(base_addr, 65536U, "wf") != 1) {
            fprintf(stderr, "  [child-rc2] smaps missing dd or wf under RLIMIT_MEMLOCK=0\n");
            _exit(39);
        }
        CRYPTO_secure_clear_free(q, 64, __FILE__, __LINE__);
        if (CRYPTO_secure_used() != 0) {
            fprintf(stderr, "  [child-rc2] CRYPTO_secure_used() != 0\n");
            _exit(34);
        }
        if (CRYPTO_secure_malloc_done() != 1 || CRYPTO_secure_malloc_initialized() != 0) {
            fprintf(stderr, "  [child-rc2] CRYPTO_secure_malloc_done() failed\n");
            _exit(35);
        }
        if (maps_span_unmapped(map_lo, map_hi) != 1) {
            fprintf(stderr, "  [child-rc2] /proc/self/maps still shows residual VMA after done\n");
            _exit(38);
        }
        _exit(0);
    }
    int st = 0;
    if (waitpid(pid, &st, 0) < 0) return -1;
    return (WIFEXITED(st) && WEXITSTATUS(st) == 0) ? 1 : 0;
}

int main(void) {
    long page_sz = sysconf(_SC_PAGESIZE);
    check(page_sz >= 4096 && (page_sz & (page_sz - 1)) == 0,
          "secmem guard probe: sysconf(_SC_PAGESIZE) is valid power-of-two >= 4096");

    int can_lock_64k = host_can_mlock_bytes(65536);
    int rc = CRYPTO_secure_malloc_init(65536, 16);
    int init_ok = can_lock_64k ? (rc == 1) : (rc == 1 || rc == 2);
    check(init_ok && CRYPTO_secure_malloc_initialized() == 1,
          "secmem guard probe: normal init returns expected mlock status (1 when host RLIMIT_MEMLOCK>=64K, else 1|2)");

    unsigned char *first = (unsigned char *)CRYPTO_secure_malloc(16, __FILE__, __LINE__);
    check(first != NULL && CRYPTO_secure_allocated(first) == 1,
          "secmem guard probe: first block allocated at arena offset 0");

    uintptr_t map_lo = 0, map_hi = 0;
    if (first != NULL) {
        uintptr_t base_addr = (uintptr_t)first;
        map_lo = base_addr - (uintptr_t)page_sz;
        map_hi = base_addr + 65536U + (uintptr_t)page_sz;

        first[0] = 0x5AU;
        first[15] = 0xA5U;
        check(first[0] == 0x5AU && first[15] == 0xA5U,
              "secmem guard probe: usable arena bytes readable/writable");

        /* /proc/self/maps confirms exact PROT_NONE (---p) leading & trailing guards bracketing rw-p arena */
        check(maps_has_exact_perm(map_lo, (size_t)page_sz, "---p") == 1 &&
              maps_has_exact_perm(base_addr, 65536U, "rw-p") == 1 &&
              maps_has_exact_perm(base_addr + 65536U, (size_t)page_sz, "---p") == 1,
              "secmem guard probe: /proc/self/maps confirms exact [---p | rw-p | ---p] layout");

        /* SafeSSL#55: /proc/self/smaps confirms BOTH dd (MADV_DONTDUMP) and wf (MADV_WIPEONFORK) on arena VMA */
        check(smaps_has_vmflag(base_addr, 65536U, "dd") == 1 &&
              smaps_has_vmflag(base_addr, 65536U, "wf") == 1,
              "secmem guard probe: /proc/self/smaps confirms VmFlags dd (MADV_DONTDUMP) and wf (MADV_WIPEONFORK)");

        /* SafeSSL#55: Live fork() confirms kernel wipes secret arena bytes in child (MADV_WIPEONFORK) */
        check(probe_wipeonfork(first, 16) == 1,
              "secmem guard probe: live fork() verifies MADV_WIPEONFORK zeroes child arena while preserving parent bytes");

        /* Separate READ-only and WRITE-only fault checks (a PROT_READ page cannot pass read fault!) */
        check(probe_read_fault(first, -1) == 1 && probe_write_fault(first, -1) == 1,
              "secmem guard probe: leading PROT_NONE guard page (base - 1) faults on BOTH read-only and write-only access");
        check(probe_read_fault(first, 65536) == 1 && probe_write_fault(first, 65536) == 1,
              "secmem guard probe: trailing PROT_NONE guard page (base + arenaSz) faults on BOTH read-only and write-only access");

        CRYPTO_secure_clear_free(first, 16, __FILE__, __LINE__);
    }

    int done_rc = CRYPTO_secure_malloc_done();
    int span_gone = (map_lo != 0) ? maps_span_unmapped(map_lo, map_hi) : 0;
    check(done_rc == 1 && CRYPTO_secure_malloc_initialized() == 0 && span_gone == 1,
          "secmem guard probe: clean full-span munmap teardown verified in /proc/self/maps (0 residual guard/arena VMAs)");

    /* Child with RLIMIT_MEMLOCK=0 must get OpenSSL fallback return code 2 + read/write guard faults + full unmap */
    check(probe_mlock_fallback_rc2(page_sz) == 1,
          "secmem guard probe: RLIMIT_MEMLOCK=0 returns 2 with active read/write leading+trailing PROT_NONE guards and full teardown");

    /* Small sub-page arena (1024 < pageSz): rounds arenaMapSz to pageSz, read/write guard faults + full /proc/self/maps unmap */
    int can_lock_pg = host_can_mlock_bytes((size_t)page_sz);
    int rc_small = CRYPTO_secure_malloc_init(1024, 16);
    int small_rc_ok = can_lock_pg ? (rc_small == 1) : (rc_small == 1 || rc_small == 2);
    unsigned char *small_p = (rc_small == 1 || rc_small == 2) ? (unsigned char *)CRYPTO_secure_malloc(16, __FILE__, __LINE__) : NULL;
    uintptr_t sm_lo = 0, sm_hi = 0;
    int small_ok = 0;
    if (small_p != NULL && page_sz >= 4096) {
        sm_lo = (uintptr_t)small_p - (uintptr_t)page_sz;
        sm_hi = (uintptr_t)small_p + (uintptr_t)page_sz + (uintptr_t)page_sz;
        small_ok = (small_rc_ok &&
                    smaps_has_vmflag((uintptr_t)small_p, (size_t)page_sz, "dd") == 1 &&
                    smaps_has_vmflag((uintptr_t)small_p, (size_t)page_sz, "wf") == 1 &&
                    probe_read_fault(small_p, -1) == 1 && probe_write_fault(small_p, -1) == 1 &&
                    probe_read_fault(small_p, (ptrdiff_t)page_sz) == 1 && probe_write_fault(small_p, (ptrdiff_t)page_sz) == 1);
        CRYPTO_secure_clear_free(small_p, 16, __FILE__, __LINE__);
    }
    int small_done = CRYPTO_secure_malloc_done();
    int sm_gone = (sm_lo != 0) ? maps_span_unmapped(sm_lo, sm_hi) : 0;
    check(small_ok && small_done == 1 && CRYPTO_secure_malloc_initialized() == 0 && sm_gone == 1,
          "secmem guard probe: sub-page arena (1024B) rounds to pageSz with read/write SIGSEGV guards and full /proc/self/maps teardown");

    printf("cabi_secmem_guard_probe: passed=%d, failed=%d\n", g_pass, g_fail);
    return (g_fail == 0 && g_pass == 12) ? 0 : 1;
}
