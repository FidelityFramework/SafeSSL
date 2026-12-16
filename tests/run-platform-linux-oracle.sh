#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
BIN="$REPO_ROOT/tests/build/SafeSSL.PlatformTests"
OPENSSL_BIN="${OPENSSL_BIN:-$(command -v openssl)}"
CC_BIN="${CC_BIN:-$(command -v cc)}"
WORKDIR="$REPO_ROOT/tests/build/platform-oracle-work"
rm -rf "$WORKDIR"
mkdir -p "$WORKDIR"
trap 'rm -rf "$WORKDIR"' EXIT

if [[ ! -x "$BIN" ]]; then
    echo "FATAL: missing $BIN (build tests/PlatformTests.fidproj first)" >&2
    exit 1
fi

PASS=0
EXPECTED=49

assert_exact_line() {
    local name="$1"
    local file="$2"
    local want="$3"
    local got
    got="$(tr -d '\r' < "$file" | tail -n 1)"
    if [[ "$got" != "$want" ]]; then
        echo "FAIL [$name]: expected='$want' got='$got'" >&2
        exit 1
    fi
    PASS=$((PASS + 1))
    echo "PASS [$name]"
}

sym_of_suffix() {
    local suf="$1"
    nm "$BIN" | awk -v s="_${suf}$" '$3 ~ s {if (r == "") r = $3} END {print r}'
}

echo "OPENSSL_BIN=$OPENSSL_BIN"
"$OPENSSL_BIN" version

# 1. CLI unknown command fails closed
set +e
"$BIN" --unknown-cmd > "$WORKDIR/cli_unknown.out" 2>&1
rc=$?
set -e
if [[ "$rc" -ne 1 ]]; then
    echo "FAIL [cli_unknown]: expected rc=1 got rc=$rc" >&2
    exit 1
fi
assert_exact_line "cli_unknown" "$WORKDIR/cli_unknown.out" "CLI_USAGE_ERR"

# 2. Strict libc.so.6-ONLY linkage check (readelf -d DT_NEEDED must contain strictly [libc.so.6])
readelf -d "$BIN" | grep "(NEEDED)" > "$WORKDIR/needed.txt"
NEEDED_COUNT="$(wc -l < "$WORKDIR/needed.txt")"
if [[ "$NEEDED_COUNT" -ne 1 ]] || ! grep -Fq "Shared library: [libc.so.6]" "$WORKDIR/needed.txt"; then
    echo "FAIL [elf_no_host_tls_link]: expected strictly 1 DT_NEEDED [libc.so.6], got:" >&2
    cat "$WORKDIR/needed.txt" >&2
    exit 1
fi
PASS=$((PASS + 1))
echo "PASS [elf_no_host_tls_link]"

# 3. Zero-copy getrandom wrapper checks (split into independent single-assertion gates):
#    3a: getrandom@plt present; 3b: zero malloc/free/calloc/realloc heap allocations.
llvm-objdump -d --disassemble-symbols="clef_c_getrandom_words" "$BIN" > "$WORKDIR/getrandom_disasm.txt"
if ! grep -Eq "callq?[[:space:]].*<getrandom@plt>" "$WORKDIR/getrandom_disasm.txt"; then
    echo "FAIL [elf_getrandom_plt]: getrandom@plt call absent in clef_c_getrandom_words" >&2
    cat "$WORKDIR/getrandom_disasm.txt" >&2
    exit 1
fi
PASS=$((PASS + 1))
echo "PASS [elf_getrandom_plt]"

if grep -Eq "callq?[[:space:]].*<(malloc|free|calloc|realloc)@plt>" "$WORKDIR/getrandom_disasm.txt"; then
    echo "FAIL [elf_getrandom_zero_heap]: heap allocation found in clef_c_getrandom_words (secret leak risk!)" >&2
    cat "$WORKDIR/getrandom_disasm.txt" >&2
    exit 1
fi
PASS=$((PASS + 1))
echo "PASS [elf_getrandom_zero_heap]"

# 4. LLVM volatile zeroization barrier & 8-byte word extent ELF disassembly checks (SAFESSL-ADL-08)
ZERO_SYM="$(sym_of_suffix zeroizeArrayVolatile)"
llvm-objdump -d --disassemble-symbols="$ZERO_SYM" "$BIN" > "$WORKDIR/zero_disasm.txt"
if ! grep -Eq 'shlq[[:space:]]+\$0x3' "$WORKDIR/zero_disasm.txt" || ! grep -Eq "callq?[[:space:]].*(explicitBzeroWordsChecked|clef_c_explicit_bzero_words)" "$WORKDIR/zero_disasm.txt"; then
    echo "FAIL [elf_volatile_bzero_extent]: missing n*8 shift or explicitBzeroWordsChecked call in $ZERO_SYM" >&2
    cat "$WORKDIR/zero_disasm.txt" >&2
    exit 1
fi
PASS=$((PASS + 1))
echo "PASS [elf_volatile_bzero_extent]"

llvm-objdump -d --disassemble-symbols="clef_c_explicit_bzero_words" "$BIN" > "$WORKDIR/bzero_plt.txt"
if ! grep -Eq "callq?[[:space:]].*<explicit_bzero@plt>" "$WORKDIR/bzero_plt.txt" || grep -Eq "callq?[[:space:]].*<(malloc|free|calloc|realloc)@plt>" "$WORKDIR/bzero_plt.txt"; then
    echo "FAIL [elf_explicit_bzero_plt]: missing direct explicit_bzero@plt or unexpected heap call" >&2
    cat "$WORKDIR/bzero_plt.txt" >&2
    exit 1
fi
PASS=$((PASS + 1))
echo "PASS [elf_explicit_bzero_plt]"

# Separate single-site ELF caller-retention checks (no loop shadowing)
ENT_SYM="$(sym_of_suffix readOsEntropyInto)"
llvm-objdump -d --disassemble-symbols="$ENT_SYM" "$BIN" > "$WORKDIR/ent_disasm.txt"
if ! grep -Eq "callq?[[:space:]].*zeroizeArrayVolatile" "$WORKDIR/ent_disasm.txt"; then
    echo "FAIL [elf_readOsEntropyInto_zeroize_call]: zeroizeArrayVolatile call absent in $ENT_SYM" >&2
    exit 1
fi
PASS=$((PASS + 1))
echo "PASS [elf_readOsEntropyInto_zeroize_call]"

INST_SYM="$(sym_of_suffix instantiateLinuxDrbg)"
llvm-objdump -d --disassemble-symbols="$INST_SYM" "$BIN" > "$WORKDIR/inst_disasm.txt"
if ! grep -Eq "callq?[[:space:]].*zeroizeArrayVolatile" "$WORKDIR/inst_disasm.txt"; then
    echo "FAIL [elf_instantiateLinuxDrbg_zeroize_call]: zeroizeArrayVolatile call absent in $INST_SYM" >&2
    exit 1
fi
PASS=$((PASS + 1))
echo "PASS [elf_instantiateLinuxDrbg_zeroize_call]"

RESEED_SYM="$(sym_of_suffix reseedLinuxDrbg)"
llvm-objdump -d --disassemble-symbols="$RESEED_SYM" "$BIN" > "$WORKDIR/reseed_disasm.txt"
if ! grep -Eq "callq?[[:space:]].*zeroizeArrayVolatile" "$WORKDIR/reseed_disasm.txt"; then
    echo "FAIL [elf_reseedLinuxDrbg_zeroize_call]: zeroizeArrayVolatile call absent in $RESEED_SYM" >&2
    exit 1
fi
PASS=$((PASS + 1))
echo "PASS [elf_reseedLinuxDrbg_zeroize_call]"

LOADF_SYM="$(sym_of_suffix loadTrustAnchorsFromFile)"
llvm-objdump -d --disassemble-symbols="$LOADF_SYM" "$BIN" > "$WORKDIR/loadf_disasm.txt"
if ! grep -Eq "callq?[[:space:]].*zeroizeArrayVolatile" "$WORKDIR/loadf_disasm.txt"; then
    echo "FAIL [elf_loadTrustAnchorsFromFile_zeroize_call]: zeroizeArrayVolatile call absent in $LOADF_SYM" >&2
    exit 1
fi
PASS=$((PASS + 1))
echo "PASS [elf_loadTrustAnchorsFromFile_zeroize_call]"

SEND_SYM="$(sym_of_suffix tcpSendInto)"
llvm-objdump -d --disassemble-symbols="$SEND_SYM" "$BIN" > "$WORKDIR/send_disasm.txt"
if ! grep -Eq "callq?[[:space:]].*zeroizeArrayVolatile" "$WORKDIR/send_disasm.txt"; then
    echo "FAIL [elf_tcpSendInto_zeroize]: missing zeroizeArrayVolatile in $SEND_SYM" >&2
    exit 1
fi
PASS=$((PASS + 1))
echo "PASS [elf_tcpSendInto_zeroize]"

if ! grep -Eq "callq?[[:space:]].*(sendWordsChecked|clef_c_send_words)" "$WORKDIR/send_disasm.txt"; then
    echo "FAIL [elf_tcpSendInto_send]: missing sendWordsChecked/clef_c_send_words in $SEND_SYM" >&2
    exit 1
fi
PASS=$((PASS + 1))
echo "PASS [elf_tcpSendInto_send]"

llvm-objdump -d --disassemble-symbols="clef_c_send_words" "$BIN" > "$WORKDIR/send_words_disasm.txt"
if ! grep -Eq "callq?[[:space:]].*<send@plt>" "$WORKDIR/send_words_disasm.txt"; then
    echo "FAIL [elf_send_plt]: send@plt call absent in clef_c_send_words" >&2
    cat "$WORKDIR/send_words_disasm.txt" >&2
    exit 1
fi
PASS=$((PASS + 1))
echo "PASS [elf_send_plt]"

if grep -Eq "callq?[[:space:]].*<(malloc|free|calloc|realloc)@plt>" "$WORKDIR/send_words_disasm.txt"; then
    echo "FAIL [elf_send_zero_heap]: heap allocation found in clef_c_send_words (secret leak risk!)" >&2
    cat "$WORKDIR/send_words_disasm.txt" >&2
    exit 1
fi
PASS=$((PASS + 1))
echo "PASS [elf_send_zero_heap]"

RECV_SYM="$(sym_of_suffix tcpRecvInto)"
llvm-objdump -d --disassemble-symbols="$RECV_SYM" "$BIN" > "$WORKDIR/recv_disasm.txt"
if ! grep -Eq "callq?[[:space:]].*zeroizeArrayVolatile" "$WORKDIR/recv_disasm.txt"; then
    echo "FAIL [elf_tcpRecvInto_zeroize_call]: zeroizeArrayVolatile call absent in $RECV_SYM" >&2
    exit 1
fi
PASS=$((PASS + 1))
echo "PASS [elf_tcpRecvInto_zeroize_call]"

llvm-objdump -d --disassemble-symbols="clef_c_read_words" "$BIN" > "$WORKDIR/read_words_disasm.txt"
if ! grep -Eq "callq?[[:space:]].*<read@plt>" "$WORKDIR/read_words_disasm.txt"; then
    echo "FAIL [elf_read_plt]: read@plt call absent in clef_c_read_words" >&2
    cat "$WORKDIR/read_words_disasm.txt" >&2
    exit 1
fi
PASS=$((PASS + 1))
echo "PASS [elf_read_plt]"

if grep -Eq "callq?[[:space:]].*<(malloc|free|calloc|realloc)@plt>" "$WORKDIR/read_words_disasm.txt"; then
    echo "FAIL [elf_read_zero_heap]: heap allocation found in clef_c_read_words (secret leak risk!)" >&2
    cat "$WORKDIR/read_words_disasm.txt" >&2
    exit 1
fi
PASS=$((PASS + 1))
echo "PASS [elf_read_zero_heap]"

ACC_SYM="$(sym_of_suffix tcpAccept)"
llvm-objdump -d --disassemble-symbols="$ACC_SYM" "$BIN" > "$WORKDIR/acc_disasm.txt"
if ! grep -Eq "callq?[[:space:]].*clef_c_accept4" "$WORKDIR/acc_disasm.txt"; then
    echo "FAIL [elf_tcpAccept_accept4]: clef_c_accept4 call absent in $ACC_SYM" >&2
    exit 1
fi
PASS=$((PASS + 1))
echo "PASS [elf_tcpAccept_accept4]"

# 5. Build test-only LD_PRELOAD shim (unmodified production ELF binary!) for strict flags=0 check + real syscall fault injection
cat > "$WORKDIR/fault_shim.c" <<'EOF'
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <time.h>
#include <unistd.h>

static int gr_calls = 0;
static int ent_avail_opens = 0;
static int gr_eintr_count = 0;
static int read_eintr_count = 0;

ssize_t getrandom(void *buf, size_t buflen, unsigned int flags) {
    const char *strict_flags = getenv("SAFESSL_STRICT_GETRANDOM_FLAGS");
    if (strict_flags && strict_flags[0] == '1' && flags != 0U) {
        errno = EINVAL;
        return -1;
    }
    const char *mode = getenv("SAFESSL_FAULT_GETRANDOM");
    gr_calls++;
    if (mode && mode[0] == '1') {
        errno = ENOSYS;
        return -1;
    }
    if (mode && mode[0] == '2' && gr_calls > 4) {
        /* First 4 calls (4 x 256B = 1024B) succeed for startup; 5th call fails during reseed! */
        errno = EIO;
        return -1;
    }
    if (mode && strcmp(mode, "eintr") == 0 && gr_eintr_count < 17) {
        /* Strictly 17 EINTRs (> MAX_GETRANDOM_EINTR_RETRIES=16), then succeed so enlarged-cap mutant fails cleanly without hanging. */
        gr_eintr_count++;
        errno = EINTR;
        return -1;
    }
    ssize_t (*real_gr)(void *, size_t, unsigned int) = dlsym(RTLD_NEXT, "getrandom");
    return real_gr(buf, buflen, flags);
}

ssize_t read(int fd, void *buf, size_t count) {
    const char *mode = getenv("SAFESSL_FAULT_READ_EINTR");
    if (mode && mode[0] == '1' && fd > 2 && read_eintr_count < 33) {
        /* Strictly 33 EINTRs (> MAX_FILE_EINTR_RETRIES=32), then succeed so enlarged-cap mutant fails cleanly without hanging. */
        read_eintr_count++;
        errno = EINTR;
        return -1;
    }
    ssize_t (*real_read)(int, void *, size_t) = dlsym(RTLD_NEXT, "read");
    return real_read(fd, buf, count);
}

FILE *fopen(const char *path, const char *mode) {
    const char *fault = getenv("SAFESSL_FAULT_ENTROPY_AVAIL");
    if (fault && path && strcmp(path, "/proc/sys/kernel/random/entropy_avail") == 0) {
        ent_avail_opens++;
        if (strcmp(fault, "missing") == 0) {
            errno = ENOENT;
            return NULL;
        }
        if (strcmp(fault, "malformed") == 0) {
            FILE *tf = tmpfile();
            if (!tf) { errno = ENOMEM; return NULL; }
            if (fwrite("abc\n", 1, 4, tf) != 4 || fflush(tf) != 0 || lseek(fileno(tf), 0, SEEK_SET) < 0) {
                fclose(tf); errno = EIO; return NULL;
            }
            return tf;
        }
        if (strcmp(fault, "low") == 0 || (strcmp(fault, "reseed_low") == 0 && ent_avail_opens >= 2)) {
            FILE *tf = tmpfile();
            if (!tf) {
                errno = ENOMEM;
                return NULL;
            }
            if (fwrite("128\n", 1, 4, tf) != 4 || fflush(tf) != 0 || lseek(fileno(tf), 0, SEEK_SET) < 0) {
                fclose(tf);
                errno = EIO;
                return NULL;
            }
            return tf;
        }
    }
    FILE *(*real_fopen)(const char *, const char *) = dlsym(RTLD_NEXT, "fopen");
    return real_fopen(path, mode);
}

int clock_gettime(clockid_t clk_id, struct timespec *tp) {
    const char *mode = getenv("SAFESSL_FAULT_CLOCK");
    if (mode && mode[0] == '1' && clk_id == CLOCK_MONOTONIC) {
        errno = EFAULT;
        return -1;
    }
    if (mode && mode[0] == '2' && clk_id == CLOCK_REALTIME) {
        errno = EFAULT;
        return -1;
    }
    int (*real_cg)(clockid_t, struct timespec *) = dlsym(RTLD_NEXT, "clock_gettime");
    return real_cg(clk_id, tp);
}
EOF
"$CC_BIN" -shared -fPIC -O2 "$WORKDIR/fault_shim.c" -o "$WORKDIR/fault_shim.so" -ldl

# 5a. Live Linux getrandom(2) with strict flags==0 enforcement + clock_gettime(2) + DRBG smoke (measured reseed/counter counts)
set +e
LD_PRELOAD="$WORKDIR/fault_shim.so" SAFESSL_STRICT_GETRANDOM_FLAGS=1 "$BIN" --linux-drbg-smoke > "$WORKDIR/drbg_smoke.out" 2>&1
rc=$?
set -e
if [[ "$rc" -ne 0 ]]; then
    echo "FAIL [linux_drbg_smoke]: rc=$rc output='$(tr -d '\r' < "$WORKDIR/drbg_smoke.out" | tail -n 1)'" >&2
    exit 1
fi
assert_exact_line "linux_drbg_smoke" "$WORKDIR/drbg_smoke.out" "DRBG_SMOKE_OK 1 1 2 2"

"$BIN" --linux-clock-smoke > "$WORKDIR/clock_smoke.out"
assert_exact_line "linux_clock_smoke" "$WORKDIR/clock_smoke.out" "CLOCK_OK"

# 6a. Real getrandom(2) startup failure -> PLAT_ERR 501 ENTROPY_UNAVAILABLE
set +e
LD_PRELOAD="$WORKDIR/fault_shim.so" SAFESSL_FAULT_GETRANDOM=1 "$BIN" --linux-entropy-start-smoke > "$WORKDIR/os_gr_start_fail.out"
rc=$?
set -e
if [[ "$rc" -ne 1 ]]; then echo "FAIL [os_getrandom_startup_fail_501]: rc=$rc" >&2; exit 1; fi
assert_exact_line "os_getrandom_startup_fail_501" "$WORKDIR/os_gr_start_fail.out" "PLAT_ERR 501 ENTROPY_UNAVAILABLE"

# 6b. Real getrandom(2) reseed failure -> 501 AND latches DRBG fault -> subsequent generate returns 502 with zeroed buffer!
set +e
LD_PRELOAD="$WORKDIR/fault_shim.so" SAFESSL_FAULT_GETRANDOM=2 "$BIN" --linux-entropy-reseed-fault-check > "$WORKDIR/os_gr_reseed_fail.out"
rc=$?
set -e
assert_exact_line "os_getrandom_reseed_fail_latch" "$WORKDIR/os_gr_reseed_fail.out" "RESEED_FAULT_LATCH_OK 501 ENTROPY_UNAVAILABLE 502 ENTROPY_HEALTH_FAILED"
if [[ "$rc" -ne 0 ]]; then echo "FAIL [os_getrandom_reseed_fail_latch]: expected rc=0 got rc=$rc" >&2; exit 1; fi

# 6c. Live Linux kernel CRNG entropy_avail health-probe fault injection (low < 256, missing procfs, reseed degradation + latch)
set +e
LD_PRELOAD="$WORKDIR/fault_shim.so" SAFESSL_FAULT_ENTROPY_AVAIL=low "$BIN" --linux-entropy-start-smoke > "$WORKDIR/os_ent_avail_low.out"
rc=$?
set -e
if [[ "$rc" -ne 1 ]]; then echo "FAIL [os_entropy_avail_low_fail_502]: rc=$rc" >&2; exit 1; fi
assert_exact_line "os_entropy_avail_low_fail_502" "$WORKDIR/os_ent_avail_low.out" "PLAT_ERR 502 ENTROPY_HEALTH_FAILED"

set +e
LD_PRELOAD="$WORKDIR/fault_shim.so" SAFESSL_FAULT_ENTROPY_AVAIL=missing "$BIN" --linux-entropy-start-smoke > "$WORKDIR/os_ent_avail_missing.out"
rc=$?
set -e
if [[ "$rc" -ne 1 ]]; then echo "FAIL [os_entropy_avail_missing_fail_502]: rc=$rc" >&2; exit 1; fi
assert_exact_line "os_entropy_avail_missing_fail_502" "$WORKDIR/os_ent_avail_missing.out" "PLAT_ERR 502 ENTROPY_HEALTH_FAILED"

set +e
LD_PRELOAD="$WORKDIR/fault_shim.so" SAFESSL_FAULT_ENTROPY_AVAIL=reseed_low "$BIN" --linux-entropy-reseed-fault-check > "$WORKDIR/os_ent_avail_reseed_low.out"
rc=$?
set -e
assert_exact_line "os_entropy_avail_reseed_low_latch" "$WORKDIR/os_ent_avail_reseed_low.out" "RESEED_FAULT_LATCH_OK 502 ENTROPY_HEALTH_FAILED 502 ENTROPY_HEALTH_FAILED"
if [[ "$rc" -ne 0 ]]; then echo "FAIL [os_entropy_avail_reseed_low_latch]: expected rc=0 got rc=$rc" >&2; exit 1; fi

set +e
LD_PRELOAD="$WORKDIR/fault_shim.so" SAFESSL_FAULT_ENTROPY_AVAIL=malformed "$BIN" --linux-entropy-start-smoke > "$WORKDIR/os_ent_avail_malformed.out"
rc=$?
set -e
if [[ "$rc" -ne 1 ]]; then echo "FAIL [os_entropy_avail_malformed_fail_502]: rc=$rc" >&2; exit 1; fi
assert_exact_line "os_entropy_avail_malformed_fail_502" "$WORKDIR/os_ent_avail_malformed.out" "PLAT_ERR 502 ENTROPY_HEALTH_FAILED"

set +e
LD_PRELOAD="$WORKDIR/fault_shim.so" SAFESSL_FAULT_CLOCK=1 "$BIN" --linux-entropy-start-smoke > "$WORKDIR/os_crng_probe_clock_fail.out"
rc=$?
set -e
if [[ "$rc" -ne 1 ]]; then echo "FAIL [os_crng_probe_clock_fail_502]: rc=$rc" >&2; exit 1; fi
assert_exact_line "os_crng_probe_clock_fail_502" "$WORKDIR/os_crng_probe_clock_fail.out" "PLAT_ERR 502 ENTROPY_HEALTH_FAILED"

set +e
LD_PRELOAD="$WORKDIR/fault_shim.so" SAFESSL_FAULT_GETRANDOM=eintr "$BIN" --linux-entropy-start-smoke > "$WORKDIR/os_gr_eintr_exhaust.out"
rc=$?
set -e
if [[ "$rc" -ne 1 ]]; then echo "FAIL [os_getrandom_eintr_exhaust_501]: rc=$rc" >&2; exit 1; fi
assert_exact_line "os_getrandom_eintr_exhaust_501" "$WORKDIR/os_gr_eintr_exhaust.out" "PLAT_ERR 501 ENTROPY_UNAVAILABLE"

# 6d. Real clock_gettime(2) monotonic & realtime failures (unshadowed!) -> PLAT_ERR 506 CLOCK_UNAVAILABLE
set +e
LD_PRELOAD="$WORKDIR/fault_shim.so" SAFESSL_FAULT_CLOCK=1 "$BIN" --linux-clock-smoke > "$WORKDIR/os_clock_mono_fail.out"
rc=$?
set -e
if [[ "$rc" -ne 1 ]]; then echo "FAIL [os_clock_monotonic_fail_506]: rc=$rc" >&2; exit 1; fi
assert_exact_line "os_clock_monotonic_fail_506" "$WORKDIR/os_clock_mono_fail.out" "PLAT_ERR 506 CLOCK_UNAVAILABLE"

set +e
LD_PRELOAD="$WORKDIR/fault_shim.so" SAFESSL_FAULT_CLOCK=2 "$BIN" --linux-clock-smoke > "$WORKDIR/os_clock_real_fail.out"
rc=$?
set -e
if [[ "$rc" -ne 1 ]]; then echo "FAIL [os_clock_realtime_fail_506]: rc=$rc" >&2; exit 1; fi
assert_exact_line "os_clock_realtime_fail_506" "$WORKDIR/os_clock_real_fail.out" "PLAT_ERR 506 CLOCK_UNAVAILABLE"

# 7. Generate live OpenSSL 4.1.1 PQ Root + Leaf certificates (ML-DSA-87, SLH-DSA-SHA2-128f) and RSA-2048 root
cat > "$WORKDIR/leaf_mldsa.ext" <<'EOF'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectAltName=DNS:mldsa.oracle.test
EOF

cat > "$WORKDIR/leaf_slh.ext" <<'EOF'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectAltName=DNS:slh.oracle.test
EOF

"$OPENSSL_BIN" genpkey -algorithm ML-DSA-87 -out "$WORKDIR/root87.key" 2>/dev/null
"$OPENSSL_BIN" req -new -x509 -key "$WORKDIR/root87.key" -subj "/CN=OpenSSL ML-DSA-87 Root" -days 365 -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign" -out "$WORKDIR/root87.pem" 2>/dev/null
"$OPENSSL_BIN" genpkey -algorithm ML-DSA-87 -out "$WORKDIR/leaf87.key" 2>/dev/null
"$OPENSSL_BIN" req -new -key "$WORKDIR/leaf87.key" -subj "/CN=mldsa.oracle.test" -out "$WORKDIR/leaf87.csr" 2>/dev/null
"$OPENSSL_BIN" x509 -req -in "$WORKDIR/leaf87.csr" -CA "$WORKDIR/root87.pem" -CAkey "$WORKDIR/root87.key" -CAcreateserial -days 365 -extfile "$WORKDIR/leaf_mldsa.ext" -outform DER -out "$WORKDIR/leaf87.der" 2>/dev/null
LEAF87_HEX="$(od -An -tx1 -v "$WORKDIR/leaf87.der" | tr -d ' \n')"

"$OPENSSL_BIN" genpkey -algorithm SLH-DSA-SHA2-128f -out "$WORKDIR/root_slh.key" 2>/dev/null
"$OPENSSL_BIN" req -new -x509 -key "$WORKDIR/root_slh.key" -subj "/CN=OpenSSL SLH-DSA-128f Root" -days 365 -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign" -out "$WORKDIR/root_slh.pem" 2>/dev/null
"$OPENSSL_BIN" genpkey -algorithm SLH-DSA-SHA2-128f -out "$WORKDIR/leaf_slh.key" 2>/dev/null
"$OPENSSL_BIN" req -new -key "$WORKDIR/leaf_slh.key" -subj "/CN=slh.oracle.test" -out "$WORKDIR/leaf_slh.csr" 2>/dev/null
"$OPENSSL_BIN" x509 -req -in "$WORKDIR/leaf_slh.csr" -CA "$WORKDIR/root_slh.pem" -CAkey "$WORKDIR/root_slh.key" -CAcreateserial -days 365 -extfile "$WORKDIR/leaf_slh.ext" -outform DER -out "$WORKDIR/leaf_slh.der" 2>/dev/null
LEAF_SLH_HEX="$(od -An -tx1 -v "$WORKDIR/leaf_slh.der" | tr -d ' \n')"

"$OPENSSL_BIN" genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$WORKDIR/root_rsa.key" 2>/dev/null
"$OPENSSL_BIN" req -new -x509 -key "$WORKDIR/root_rsa.key" -subj "/CN=OpenSSL RSA Root" -days 365 -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign" -out "$WORKDIR/root_rsa.pem" 2>/dev/null

{
    echo "# OpenSSL 4.1.1 ML-DSA-87 Root"
    cat "$WORKDIR/root87.pem"
    echo ""
    echo "# OpenSSL 4.1.1 SLH-DSA-SHA2-128f Root"
    cat "$WORKDIR/root_slh.pem"
} > "$WORKDIR/pq_bundle.pem"

# 8. SSL_CERT_FILE: verify both OpenSSL 4.1.1 ML-DSA-87 and SLH-DSA-128f chains via SafeSSL.Pkix
env -u SSL_CERT_DIR SSL_CERT_FILE="$WORKDIR/pq_bundle.pem" "$BIN" --verify-system-trust default "$LEAF87_HEX" "mldsa.oracle.test" > "$WORKDIR/file_mldsa.out"
assert_exact_line "ssl_cert_file_mldsa87_chain" "$WORKDIR/file_mldsa.out" "CHAIN_OK 2 2 0"

# 8a. Bounded EINTR retry cap on read(2) during trust-file load (33 EINTRs > MAX_FILE_EINTR_RETRIES=32 -> 511 TRUST_NOT_FOUND)
set +e
LD_PRELOAD="$WORKDIR/fault_shim.so" SAFESSL_FAULT_READ_EINTR=1 env -u SSL_CERT_DIR SSL_CERT_FILE="$WORKDIR/root87.pem" "$BIN" --load-system-trust default > "$WORKDIR/os_file_read_eintr.out"
rc=$?
set -e
if [[ "$rc" -ne 1 ]]; then echo "FAIL [os_file_read_eintr_exhaust_511]: rc=$rc" >&2; exit 1; fi
assert_exact_line "os_file_read_eintr_exhaust_511" "$WORKDIR/os_file_read_eintr.out" "PLAT_ERR 511 TRUST_NOT_FOUND"

env -u SSL_CERT_DIR SSL_CERT_FILE="$WORKDIR/pq_bundle.pem" "$BIN" --verify-system-trust default "$LEAF_SLH_HEX" "slh.oracle.test" > "$WORKDIR/file_slh.out"
assert_exact_line "ssl_cert_file_slhdsa_chain" "$WORKDIR/file_slh.out" "CHAIN_OK 2 2 1"

# 9. SSL_CERT_FILE with CNSA-2.0
env -u SSL_CERT_DIR SSL_CERT_FILE="$WORKDIR/root87.pem" "$BIN" --verify-system-trust cnsa20 "$LEAF87_HEX" "mldsa.oracle.test" > "$WORKDIR/file_cnsa_ok.out"
assert_exact_line "ssl_cert_file_cnsa20_ok" "$WORKDIR/file_cnsa_ok.out" "CHAIN_OK 1 2 0"

set +e
env -u SSL_CERT_DIR SSL_CERT_FILE="$WORKDIR/pq_bundle.pem" "$BIN" --load-system-trust cnsa20 > "$WORKDIR/file_cnsa_refuse.out"
rc=$?
set -e
if [[ "$rc" -ne 1 ]]; then echo "FAIL [ssl_cert_file_cnsa20_blocks_slh]: rc=$rc" >&2; exit 1; fi
assert_exact_line "ssl_cert_file_cnsa20_blocks_slh" "$WORKDIR/file_cnsa_refuse.out" "PLAT_ERR 101 PKIX_POLICY_BLOCKED_BY_PROFILE"

# 10. SSL_CERT_DIR: deterministic multi-file enumeration + subdirectory/dotfile skip
mkdir -p "$WORKDIR/certdir/nested_subdir"
cp "$WORKDIR/root87.pem" "$WORKDIR/certdir/01-mldsa87.pem"
cp "$WORKDIR/root_slh.pem" "$WORKDIR/certdir/02-slhdsa.crt"
echo "not a cert" > "$WORKDIR/certdir/.hidden_ignore"

env -u SSL_CERT_FILE SSL_CERT_DIR="$WORKDIR/certdir" "$BIN" --verify-system-trust default "$LEAF87_HEX" "mldsa.oracle.test" > "$WORKDIR/dir_mldsa.out"
assert_exact_line "ssl_cert_dir_mldsa87_chain" "$WORKDIR/dir_mldsa.out" "CHAIN_OK 2 2 0"

env -u SSL_CERT_FILE SSL_CERT_DIR="$WORKDIR/certdir" "$BIN" --verify-system-trust default "$LEAF_SLH_HEX" "slh.oracle.test" > "$WORKDIR/dir_slh.out"
assert_exact_line "ssl_cert_dir_slhdsa_chain" "$WORKDIR/dir_slh.out" "CHAIN_OK 2 2 1"

# 11. Zero-fallback precedence: missing, set-but-empty, overlong, or directory-as-file env vars MUST halt closed!
set +e
SSL_CERT_FILE="$WORKDIR/does_not_exist.pem" SSL_CERT_DIR="$WORKDIR/certdir" "$BIN" --load-system-trust default > "$WORKDIR/precedence_no_fallback.out"
rc=$?
set -e
if [[ "$rc" -ne 1 ]]; then echo "FAIL [precedence_no_fallback]: rc=$rc" >&2; exit 1; fi
assert_exact_line "precedence_no_fallback" "$WORKDIR/precedence_no_fallback.out" "PLAT_ERR 511 TRUST_NOT_FOUND"

set +e
SSL_CERT_FILE="" SSL_CERT_DIR="$WORKDIR/certdir" "$BIN" --load-system-trust default > "$WORKDIR/empty_env_file_no_fallback.out"
rc=$?
set -e
if [[ "$rc" -ne 1 ]]; then echo "FAIL [empty_env_file_no_fallback]: rc=$rc" >&2; exit 1; fi
assert_exact_line "empty_env_file_no_fallback" "$WORKDIR/empty_env_file_no_fallback.out" "PLAT_ERR 512 TRUST_EMPTY"

set +e
env -u SSL_CERT_FILE SSL_CERT_DIR="" "$BIN" --load-system-trust default > "$WORKDIR/empty_env_dir_no_fallback.out"
rc=$?
set -e
if [[ "$rc" -ne 1 ]]; then echo "FAIL [empty_env_dir_no_fallback]: rc=$rc" >&2; exit 1; fi
assert_exact_line "empty_env_dir_no_fallback" "$WORKDIR/empty_env_dir_no_fallback.out" "PLAT_ERR 512 TRUST_EMPTY"

OVERLONG_PATH="$(printf 'a%.0s' $(seq 1 4100))"
set +e
SSL_CERT_FILE="$OVERLONG_PATH" SSL_CERT_DIR="$WORKDIR/certdir" "$BIN" --load-system-trust default > "$WORKDIR/overlong_env_no_fallback.out"
rc=$?
set -e
if [[ "$rc" -ne 1 ]]; then echo "FAIL [overlong_env_no_fallback]: rc=$rc" >&2; exit 1; fi
assert_exact_line "overlong_env_no_fallback" "$WORKDIR/overlong_env_no_fallback.out" "PLAT_ERR 514 TRUST_CAPACITY_EXCEEDED"

set +e
env -u SSL_CERT_DIR SSL_CERT_FILE="$WORKDIR/certdir" "$BIN" --load-system-trust default > "$WORKDIR/eisdir_file_corrupt.out"
rc=$?
set -e
if [[ "$rc" -ne 1 ]]; then echo "FAIL [eisdir_file_corrupt]: rc=$rc" >&2; exit 1; fi
assert_exact_line "eisdir_file_corrupt" "$WORKDIR/eisdir_file_corrupt.out" "PLAT_ERR 513 TRUST_CORRUPT"

# 12. Negative controls: empty file, empty dir, corrupt file, corrupt file inside SSL_CERT_DIR, RSA root, wrong host
: > "$WORKDIR/empty.pem"
set +e
env -u SSL_CERT_DIR SSL_CERT_FILE="$WORKDIR/empty.pem" "$BIN" --load-system-trust default > "$WORKDIR/empty_file.out"
rc=$?
set -e
if [[ "$rc" -ne 1 ]]; then echo "FAIL [empty_file]: rc=$rc" >&2; exit 1; fi
assert_exact_line "empty_file_refused" "$WORKDIR/empty_file.out" "PLAT_ERR 512 TRUST_EMPTY"

mkdir -p "$WORKDIR/emptydir"
set +e
env -u SSL_CERT_FILE SSL_CERT_DIR="$WORKDIR/emptydir" "$BIN" --load-system-trust default > "$WORKDIR/empty_dir.out"
rc=$?
set -e
if [[ "$rc" -ne 1 ]]; then echo "FAIL [empty_dir]: rc=$rc" >&2; exit 1; fi
assert_exact_line "empty_dir_refused" "$WORKDIR/empty_dir.out" "PLAT_ERR 512 TRUST_EMPTY"

echo "CORRUPT JUNK NOT PEM" > "$WORKDIR/corrupt.pem"
set +e
env -u SSL_CERT_DIR SSL_CERT_FILE="$WORKDIR/corrupt.pem" "$BIN" --load-system-trust default > "$WORKDIR/corrupt_file.out"
rc=$?
set -e
if [[ "$rc" -ne 1 ]]; then echo "FAIL [corrupt_file]: rc=$rc" >&2; exit 1; fi
assert_exact_line "corrupt_file_refused" "$WORKDIR/corrupt_file.out" "PLAT_ERR 513 TRUST_CORRUPT"

mkdir -p "$WORKDIR/corruptdir"
cp "$WORKDIR/root87.pem" "$WORKDIR/corruptdir/01-good.pem"
echo "BROKEN" > "$WORKDIR/corruptdir/02-bad.pem"
set +e
env -u SSL_CERT_FILE SSL_CERT_DIR="$WORKDIR/corruptdir" "$BIN" --load-system-trust default > "$WORKDIR/corrupt_dir.out"
rc=$?
set -e
if [[ "$rc" -ne 1 ]]; then echo "FAIL [corrupt_dir]: rc=$rc" >&2; exit 1; fi
assert_exact_line "corrupt_dir_halts_closed" "$WORKDIR/corrupt_dir.out" "PLAT_ERR 513 TRUST_CORRUPT"

set +e
env -u SSL_CERT_DIR SSL_CERT_FILE="$WORKDIR/root_rsa.pem" "$BIN" --load-system-trust default > "$WORKDIR/rsa_root.out"
rc=$?
set -e
if [[ "$rc" -ne 1 ]]; then echo "FAIL [rsa_root]: rc=$rc" >&2; exit 1; fi
assert_exact_line "rsa_root_retired_102" "$WORKDIR/rsa_root.out" "PLAT_ERR 102 PKIX_CLASSICAL_KEY_RETIRED"

set +e
env -u SSL_CERT_DIR SSL_CERT_FILE="$WORKDIR/pq_bundle.pem" "$BIN" --verify-system-trust default "$LEAF87_HEX" "evil.oracle.test" > "$WORKDIR/wrong_host.out"
rc=$?
set -e
if [[ "$rc" -ne 1 ]]; then echo "FAIL [wrong_host]: rc=$rc" >&2; exit 1; fi
assert_exact_line "wrong_host_refused_216" "$WORKDIR/wrong_host.out" "PLAT_ERR 216 PKIX_HOSTNAME_MISMATCH"

# 13. Live host /etc/ssl/certs/ca-certificates.crt default path check (unset SSL_CERT_FILE & SSL_CERT_DIR)
if [[ -r /etc/ssl/certs/ca-certificates.crt ]]; then
    set +e
    env -u SSL_CERT_FILE -u SSL_CERT_DIR "$BIN" --load-system-trust default > "$WORKDIR/host_bundle.out"
    rc=$?
    set -e
    if [[ "$rc" -ne 1 ]]; then echo "FAIL [host_system_ca_bundle_adl01]: rc=$rc" >&2; exit 1; fi
    assert_exact_line "host_system_ca_bundle_adl01" "$WORKDIR/host_bundle.out" "PLAT_ERR 102 PKIX_CLASSICAL_KEY_RETIRED"
else
    echo "FAIL [host_system_ca_bundle_adl01]: /etc/ssl/certs/ca-certificates.crt unreadable" >&2
    exit 1
fi

if [[ "$PASS" -ne "$EXPECTED" ]]; then
    echo "FAIL: passed=$PASS expected=$EXPECTED" >&2
    exit 1
fi
echo "PLATFORM_LINUX_ORACLE_OK passed=$PASS expected=$EXPECTED"
