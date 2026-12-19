#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
BIN="$REPO_ROOT/tests/build/SafeSSL.PlatformTests"
CLEF_BIN="${CLEF_BIN:-/home/hhh/.local/bin/clef}"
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
EXPECTED=76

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
echo "PLATFORM_BIN=$BIN"
echo "PLATFORM_BIN_SHA256=$(sha256sum "$BIN" | awk '{print $1}')"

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
RECV_ZERO_CNT="$(grep -Ec "callq?[[:space:]].*zeroizeArrayVolatile" "$WORKDIR/recv_disasm.txt" || true)"
if [[ "$RECV_ZERO_CNT" -lt 3 ]]; then
    echo "FAIL [elf_tcpRecvInto_zeroize_call]: expected >=3 zeroizeArrayVolatile calls (nr>0, nr=0, nr<0 exits) in $RECV_SYM, got $RECV_ZERO_CNT" >&2
    exit 1
fi
PASS=$((PASS + 1))
echo "PASS [elf_tcpRecvInto_zeroize_call]"

CLOSE_SYM="$(sym_of_suffix tcpCloseSocket)"
llvm-objdump -d --disassemble-symbols="$CLOSE_SYM" "$BIN" > "$WORKDIR/close_disasm.txt"
CLOSE_ZERO_CNT="$(grep -Ec "callq?[[:space:]].*zeroizeArrayVolatile" "$WORKDIR/close_disasm.txt" || true)"
if [[ "$CLOSE_ZERO_CNT" -lt 2 ]]; then
    echo "FAIL [elf_tcpCloseSocket_zeroize_tx_rx]: expected >=2 zeroizeArrayVolatile calls (TxWords+RxWords) in $CLOSE_SYM, got $CLOSE_ZERO_CNT" >&2
    exit 1
fi
PASS=$((PASS + 1))
echo "PASS [elf_tcpCloseSocket_zeroize_tx_rx]"

# Mechanical LinuxHost sealing hygiene gate (SafeSSL#33 Item 6, SAFESSL-ADL-15 §4):
# Exempt EXACTLY src/Platform/Linux/Generated/LinuxHost.clef and src/Platform/Linux/LinuxAdapter.clef;
# any sibling file inside src/Platform/Linux/ or anywhere else in src/ or tests/ MUST fail closed!
check_linux_host_boundary() {
    local root="$1"
    grep -rnE 'LinuxHost|c_getrandom_words|c_explicit_bzero_words|c_read_words|c_send_words|c_open_nonblock' \
        "$root/src" "$root/tests" --include='*.clef' 2>/dev/null \
        | grep -Ev "^${root}/src/Platform/Linux/(Generated/LinuxHost\.clef|LinuxAdapter\.clef):" || true
}

LEAKED_HOST_REFS="$(check_linux_host_boundary "$REPO_ROOT")"
if [[ -n "$LEAKED_HOST_REFS" ]]; then
    echo "FAIL [hygiene_linux_host_sealed_usage]: unexpected external LinuxHost reference:" >&2
    echo "$LEAKED_HOST_REFS" >&2
    exit 1
fi
PASS=$((PASS + 1))
echo "PASS [hygiene_linux_host_sealed_usage]"

# Negative control: a forbidden sibling file inside src/Platform/Linux/ referencing LinuxHost MUST be caught!
mkdir -p "$WORKDIR/mock_repo/src/Platform/Linux" "$WORKDIR/mock_repo/tests"
echo "open SafeSSL.Platform.Linux.LinuxHost" > "$WORKDIR/mock_repo/src/Platform/Linux/SiblingBypass.clef"
MOCK_LEAK="$(check_linux_host_boundary "$WORKDIR/mock_repo")"
if [[ -z "$MOCK_LEAK" ]] || ! printf '%s\n' "$MOCK_LEAK" | grep -Fq "SiblingBypass.clef"; then
    echo "FAIL [hygiene_linux_host_rejects_sibling]: gate failed to catch forbidden sibling caller inside src/Platform/Linux/" >&2
    exit 1
fi
PASS=$((PASS + 1))
echo "PASS [hygiene_linux_host_rejects_sibling]"

# Mechanical LinuxDrbg sealing hygiene gates (SAFESSL-ADL-15 §1):
# (a) Zero public PID-setter (setAttestedPid) anywhere in src/ or tests/.
PID_SETTER_HITS="$(grep -rnE 'setAttestedPid' "$REPO_ROOT/src" "$REPO_ROOT/tests" --include='*.clef' || true)"
if [[ -n "$PID_SETTER_HITS" ]]; then
    echo "FAIL [hygiene_linux_drbg_no_public_pid_setter]: unexpected setAttestedPid reference:" >&2
    echo "$PID_SETTER_HITS" >&2
    exit 1
fi
PASS=$((PASS + 1))
echo "PASS [hygiene_linux_drbg_no_public_pid_setter]"

# (b) Compile-time sealed-type positive + 3 exact-diagnostic CCS8461 negative controls:
#     Using the exact same Probe.fidproj: valid LinuxDrbg call MUST pass (rc=0, check: OK),
#     while raw SafeSslDrbg bypass, AttestedPid mutation, and Inner escape MUST each fail
#     with rc=1 and exact error[CCS8461] [AbstractTypeOpacity] (0 lex, 0 parse, 1 check/proof error(s)).
mkdir -p "$WORKDIR/seal_probe"
cat > "$WORKDIR/seal_probe/Probe.fidproj" <<EOF
[package]
name = "SafeSSL.LinuxDrbgSealProbe"
version = "0.1.0"

[compilation]
kind = "library"

[build]
sources = ["Probe.clef"]

[dependencies]
SafeSSL.Policy = { path = "$REPO_ROOT/src/Policy" }
SafeSSL.Platform = { path = "$REPO_ROOT/src/Platform" }
SafeSSL.Platform.Linux = { path = "$REPO_ROOT/src/Platform/Linux" }
EOF

cat > "$WORKDIR/seal_probe/Probe.clef" <<'EOF'
module SafeSSL.LinuxDrbgSealProbe
open SafeSSL.Platform.Linux.LinuxAdapter
let validUse (d: LinuxDrbg) (addIn: ReadOnlyView<int>) (outBuf: View<int>) =
    LinuxAdapter.generateLinuxDrbgInto d addIn outBuf
EOF
set +e
"$CLEF_BIN" compile "$WORKDIR/seal_probe/Probe.fidproj" --check-only --no-cache > "$WORKDIR/seal_probe/pos.out" 2>&1
rc_pos=$?
set -e
if [[ -n "${SEAL_PROBE_LOG_DIR:-}" ]]; then
    mkdir -p "$SEAL_PROBE_LOG_DIR"
    cp "$WORKDIR/seal_probe/pos.out" "$SEAL_PROBE_LOG_DIR/seal-probe-pos.log"
fi
if [[ "$rc_pos" -ne 0 ]] || ! grep -Fq "check: OK" "$WORKDIR/seal_probe/pos.out"; then
    echo "FAIL [hygiene_linux_drbg_seal_probe_positive]: rc_pos=$rc_pos" >&2
    cat "$WORKDIR/seal_probe/pos.out" >&2
    exit 1
fi
PASS=$((PASS + 1))
echo "PASS [hygiene_linux_drbg_seal_probe_positive] (rc=0, check: OK)"

cat > "$WORKDIR/seal_probe/Probe.clef" <<'EOF'
module SafeSSL.LinuxDrbgSealProbe
open SafeSSL.Platform.DrbgAdapter
open SafeSSL.Platform.Linux.LinuxAdapter
let tryBypass (raw: SafeSslDrbg) (addIn: ReadOnlyView<int>) (outBuf: View<int>) =
    LinuxAdapter.generateLinuxDrbgInto raw addIn outBuf
EOF
set +e
"$CLEF_BIN" compile "$WORKDIR/seal_probe/Probe.fidproj" --check-only --no-cache > "$WORKDIR/seal_probe/raw.out" 2>&1
rc_raw=$?
set -e
if [[ -n "${SEAL_PROBE_LOG_DIR:-}" ]]; then
    cp "$WORKDIR/seal_probe/raw.out" "$SEAL_PROBE_LOG_DIR/seal-probe-raw.log"
fi
if [[ "$rc_raw" -ne 1 ]] \
   || ! grep -Fq "error[CCS8461] [AbstractTypeOpacity]: Abstract type opacity violation outside defining module ('raw')" "$WORKDIR/seal_probe/raw.out" \
   || ! grep -Fq "0 lex, 0 parse, 1 check/proof error(s)" "$WORKDIR/seal_probe/raw.out"; then
    echo "FAIL [hygiene_linux_drbg_sealed_type_blocks_raw_bypass]: rc_raw=$rc_raw" >&2
    cat "$WORKDIR/seal_probe/raw.out" >&2
    exit 1
fi
PASS=$((PASS + 1))
echo "PASS [hygiene_linux_drbg_sealed_type_blocks_raw_bypass] (rc=1, CCS8461 AbstractTypeOpacity 'raw')"

cat > "$WORKDIR/seal_probe/Probe.clef" <<'EOF'
module SafeSSL.LinuxDrbgSealProbe
open SafeSSL.Platform.Linux.LinuxAdapter
let tryRebind (d: LinuxDrbg) : unit =
    d.AttestedPid <- 1234
EOF
set +e
"$CLEF_BIN" compile "$WORKDIR/seal_probe/Probe.fidproj" --check-only --no-cache > "$WORKDIR/seal_probe/mut.out" 2>&1
rc_mut=$?
set -e
if [[ -n "${SEAL_PROBE_LOG_DIR:-}" ]]; then
    cp "$WORKDIR/seal_probe/mut.out" "$SEAL_PROBE_LOG_DIR/seal-probe-mut.log"
fi
if [[ "$rc_mut" -ne 1 ]] \
   || ! grep -Fq "error[CCS8461] [AbstractTypeOpacity]: Abstract type opacity violation outside defining module ('AttestedPid')" "$WORKDIR/seal_probe/mut.out" \
   || ! grep -Fq "0 lex, 0 parse, 1 check/proof error(s)" "$WORKDIR/seal_probe/mut.out"; then
    echo "FAIL [hygiene_linux_drbg_sealed_type_blocks_pid_mutation]: rc_mut=$rc_mut" >&2
    cat "$WORKDIR/seal_probe/mut.out" >&2
    exit 1
fi
PASS=$((PASS + 1))
echo "PASS [hygiene_linux_drbg_sealed_type_blocks_pid_mutation] (rc=1, CCS8461 AbstractTypeOpacity 'AttestedPid')"

cat > "$WORKDIR/seal_probe/Probe.clef" <<'EOF'
module SafeSSL.LinuxDrbgSealProbe
open SafeSSL.Platform.Linux.LinuxAdapter
let tryEscape (d: LinuxDrbg) =
    d.Inner
EOF
set +e
"$CLEF_BIN" compile "$WORKDIR/seal_probe/Probe.fidproj" --check-only --no-cache > "$WORKDIR/seal_probe/esc.out" 2>&1
rc_esc=$?
set -e
if [[ -n "${SEAL_PROBE_LOG_DIR:-}" ]]; then
    cp "$WORKDIR/seal_probe/esc.out" "$SEAL_PROBE_LOG_DIR/seal-probe-esc.log"
fi
if [[ "$rc_esc" -ne 1 ]] \
   || ! grep -Fq "error[CCS8461] [AbstractTypeOpacity]: Abstract type opacity violation outside defining module ('Inner')" "$WORKDIR/seal_probe/esc.out" \
   || ! grep -Fq "0 lex, 0 parse, 1 check/proof error(s)" "$WORKDIR/seal_probe/esc.out"; then
    echo "FAIL [hygiene_linux_drbg_sealed_type_blocks_inner_escape]: rc_esc=$rc_esc" >&2
    cat "$WORKDIR/seal_probe/esc.out" >&2
    exit 1
fi
PASS=$((PASS + 1))
echo "PASS [hygiene_linux_drbg_sealed_type_blocks_inner_escape] (rc=1, CCS8461 AbstractTypeOpacity 'Inner')"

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
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static int gr_calls = 0;
static int ent_avail_opens = 0;
static int gr_eintr_count = 0;
static int read_eintr_count = 0;
static int tracked_sock_fd = -1;
static int tracked_sock_closed = 0;
static int poll_eintr_count = 0;
static int poll_budget_calls = 0;
static int poll_budget_bad = 0;
static int poll_budget_mono_ms = 0;
static int getpid_calls = 0;

__attribute__((destructor))
static void write_fd_check_report(void) {
    const char *path = getenv("SAFESSL_FD_CHECK_FILE");
    if (path && path[0] != '\0') {
        FILE *f = fopen(path, "w");
        if (f) {
            fprintf(f, "tracked_fd=%d closed=%d\n", tracked_sock_fd, tracked_sock_closed);
            fclose(f);
        }
    }
    const char *tpath = getenv("SAFESSL_POLL_TRACE_FILE");
    if (tpath && tpath[0] != '\0') {
        FILE *f = fopen(tpath, "w");
        if (f) {
            fprintf(f, "calls=%d bad=%d\n", poll_budget_calls, poll_budget_bad);
            fclose(f);
        }
    }
}

int socket(int domain, int type, int protocol) {
    int (*real_sock)(int, int, int) = dlsym(RTLD_NEXT, "socket");
    int fd = real_sock(domain, type, protocol);
    const char *track = getenv("SAFESSL_TRACK_LAST_SOCKET");
    if (track && track[0] == '1' && fd >= 0) {
        tracked_sock_fd = fd;
        tracked_sock_closed = 0;
    }
    return fd;
}

int close(int fd) {
    if (tracked_sock_fd >= 0 && fd == tracked_sock_fd) {
        tracked_sock_closed = 1;
    }
    int (*real_close)(int) = dlsym(RTLD_NEXT, "close");
    return real_close(fd);
}

int setsockopt(int sockfd, int level, int optname, const void *optval, socklen_t optlen) {
    const char *fault = getenv("SAFESSL_FAULT_SETSOCKOPT");
    if (fault && fault[0] == '1') {
        errno = ENOPROTOOPT;
        return -1;
    }
    int (*real_ss)(int, int, int, const void *, socklen_t) = dlsym(RTLD_NEXT, "setsockopt");
    return real_ss(sockfd, level, optname, optval, optlen);
}

int connect(int sockfd, const struct sockaddr *addr, socklen_t addrlen) {
    int (*real_conn)(int, const struct sockaddr *, socklen_t) = dlsym(RTLD_NEXT, "connect");
    const char *fault = getenv("SAFESSL_FAULT_CONNECT_EINPROGRESS");
    if (fault && fault[0] == '1') {
        /* Complete the real loopback connect first so if poll EINTR cap is weakened (M5),
           the 34th poll succeeds cleanly with SO_ERROR==0 and triggers FAIL [os_connect_poll_eintr_exhaust_508]! */
        (void)real_conn(sockfd, addr, addrlen);
        errno = EINPROGRESS;
        return -1;
    }
    return real_conn(sockfd, addr, addrlen);
}

int poll(struct pollfd *fds, nfds_t nfds, int timeout) {
    const char *eintr = getenv("SAFESSL_FAULT_POLL_EINTR");
    if (eintr && nfds >= 1) {
        int want = 0;
        if (strcmp(eintr, "pollout") == 0 && (fds[0].events & POLLOUT)) want = 1;
        else if (strcmp(eintr, "pollin") == 0 && (fds[0].events & POLLIN)) want = 1;
        if (want && poll_eintr_count < 33) {
            poll_eintr_count++;
            errno = EINTR;
            return -1;
        }
    }
    const char *budget = getenv("SAFESSL_FAULT_POLL_TIMEOUT_BUDGET");
    if (budget && budget[0] == '1' && nfds >= 1 && (fds[0].events & POLLIN)) {
        poll_budget_calls++;
        if (poll_budget_calls == 1) {
            if (timeout != 100) poll_budget_bad = 1;
            poll_budget_mono_ms += 60;
        } else if (poll_budget_calls == 2) {
            if (timeout <= 0 || timeout > 45) poll_budget_bad = 1;
            poll_budget_mono_ms += 60;
        } else {
            poll_budget_bad = 1;
        }
        errno = EINTR;
        return -1;
    }
    int (*real_poll)(struct pollfd *, nfds_t, int) = dlsym(RTLD_NEXT, "poll");
    return real_poll(fds, nfds, timeout);
}

void explicit_bzero(void *s, size_t n) {
    void (*real_eb)(void *, size_t) = dlsym(RTLD_NEXT, "explicit_bzero");
    real_eb(s, n);
    const char *clobber = getenv("SAFESSL_CLOBBER_ERRNO_IN_BZERO");
    if (clobber && clobber[0] == '1') {
        errno = ENOMEM;
    }
}

pid_t getpid(void) {
    pid_t (*real_gp)(void) = dlsym(RTLD_NEXT, "getpid");
    pid_t p = real_gp();
    const char *bump = getenv("SAFESSL_FAKE_PID_BUMP");
    if (bump && bump[0] == '1') {
        getpid_calls++;
        if (getpid_calls >= 3) {
            return p + 1;
        }
    }
    return p;
}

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

static int make_mem_fd_with_text(const char *txt, size_t len) {
    FILE *tf = tmpfile();
    if (!tf) { errno = ENOMEM; return -1; }
    if (fwrite(txt, 1, len, tf) != len || fflush(tf) != 0) {
        fclose(tf); errno = EIO; return -1;
    }
    int dupfd = dup(fileno(tf));
    fclose(tf);
    if (dupfd < 0) { errno = EIO; return -1; }
    if (lseek(dupfd, 0, SEEK_SET) < 0) {
        close(dupfd); errno = EIO; return -1;
    }
    return dupfd;
}

int __open_2(const char *path, int oflag) {
    int (*real_open2)(const char *, int) = dlsym(RTLD_NEXT, "__open_2");
    const char *strict_open = getenv("SAFESSL_STRICT_OPEN_NONBLOCK");
    if (strict_open && strict_open[0] == '1') {
        if ((oflag & O_NONBLOCK) == 0 || (oflag & O_CLOEXEC) == 0) {
            errno = EINVAL;
            return -1;
        }
    }
    const char *swap_fifo = getenv("SAFESSL_SWAP_TO_FIFO_ON_OPEN");
    if (swap_fifo && swap_fifo[0] != '\0' && path && strstr(path, "swap_target.pem") != NULL) {
        /* Simulates worst-case atomic race replacing a verified regular file with a live FIFO right at open! */
        return real_open2(swap_fifo, oflag);
    }
    const char *fault = getenv("SAFESSL_FAULT_ENTROPY_AVAIL");
    if (fault && path && strcmp(path, "/proc/sys/kernel/random/entropy_avail") == 0) {
        ent_avail_opens++;
        if (strcmp(fault, "missing") == 0) {
            errno = ENOENT;
            return -1;
        }
        if (strcmp(fault, "malformed") == 0) {
            return make_mem_fd_with_text("abc\n", 4);
        }
        if (strcmp(fault, "low") == 0 || (strcmp(fault, "reseed_low") == 0 && ent_avail_opens >= 2)) {
            return make_mem_fd_with_text("128\n", 4);
        }
        if (strcmp(fault, "pipe_4096") == 0) {
            int pfd[2];
            if (pipe(pfd) != 0) { errno = EMFILE; return -1; }
            if (write(pfd[1], "4096\n", 5) != 5) {
                close(pfd[0]); close(pfd[1]); errno = EIO; return -1;
            }
            close(pfd[1]);
            return pfd[0];
        }
        if (strcmp(fault, "fifo") == 0 && swap_fifo && swap_fifo[0] != '\0') {
            return real_open2(swap_fifo, oflag);
        }
    }
    return real_open2(path, oflag);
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
    int r = real_cg(clk_id, tp);
    if (r == 0 && clk_id == CLOCK_MONOTONIC && poll_budget_mono_ms > 0) {
        long add_ns = (long)poll_budget_mono_ms * 1000000L;
        tp->tv_nsec += add_ns;
        while (tp->tv_nsec >= 1000000000L) {
            tp->tv_nsec -= 1000000000L;
            tp->tv_sec += 1;
        }
    }
    return r;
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

# 6c. Real clock_gettime(2) monotonic & realtime failures (UNSHADOWED BEFORE CRNG probe, SafeSSL#33 Item 1 -> M31a hits os_clock_monotonic_fail_506!)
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

# 6d. Live Linux kernel CRNG entropy_avail health-probe fault injection (low < 256, missing procfs, reseed degradation + latch)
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
if [[ "$rc" -ne 1 ]]; then echo "FAIL [os_ent_avail_malformed_fail_502]: rc=$rc" >&2; exit 1; fi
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

# 6e. PID-epoch fork safety (SAFESSL-ADL-15 §1): getpid() change fails closed with 503 + zeroes output until reseedLinuxDrbg
set +e
LD_PRELOAD="$WORKDIR/fault_shim.so" SAFESSL_FAKE_PID_BUMP=1 "$BIN" --linux-drbg-fork-pid-check > "$WORKDIR/os_fork_pid.out"
rc=$?
set -e
if [[ "$rc" -ne 0 ]]; then echo "FAIL [os_drbg_fork_pid_epoch_refused]: rc=$rc out='$(cat "$WORKDIR/os_fork_pid.out")'" >&2; exit 1; fi
assert_exact_line "os_drbg_fork_pid_epoch_refused" "$WORKDIR/os_fork_pid.out" "FORK_PID_CHECK_OK 503 DRBG_RESEED_REQUIRED"

# Failed post-fork reseedLinuxDrbg MUST NOT rebind AttestedPid, MUST latch fault, and MUST fail closed with 502 + wiped output!
set +e
LD_PRELOAD="$WORKDIR/fault_shim.so" SAFESSL_FAKE_PID_BUMP=1 SAFESSL_FAULT_GETRANDOM=2 "$BIN" --linux-drbg-fork-reseed-fail-check > "$WORKDIR/os_fork_reseed_fail.out"
rc=$?
set -e
if [[ "$rc" -ne 0 ]]; then echo "FAIL [os_drbg_fork_reseed_fail_no_rebind]: rc=$rc out='$(cat "$WORKDIR/os_fork_reseed_fail.out")'" >&2; exit 1; fi
assert_exact_line "os_drbg_fork_reseed_fail_no_rebind" "$WORKDIR/os_fork_reseed_fail.out" "FORK_RESEED_FAIL_OK 503 501 502"

# 6f. Live socket fault-injection controls (SafeSSL#33 Items 2, 3, 4)
#     setsockopt failure MUST fail closed with 508 AND close the socket fd!
rm -f "$WORKDIR/fd_setsockopt.txt"
set +e
LD_PRELOAD="$WORKDIR/fault_shim.so" SAFESSL_TRACK_LAST_SOCKET=1 SAFESSL_FAULT_SETSOCKOPT=1 SAFESSL_FD_CHECK_FILE="$WORKDIR/fd_setsockopt.txt" "$BIN" --linux-listen-smoke > "$WORKDIR/os_setsockopt_fail.out"
rc=$?
set -e
if [[ "$rc" -ne 1 ]]; then echo "FAIL [os_setsockopt_fail_508]: rc=$rc" >&2; exit 1; fi
assert_exact_line "os_setsockopt_fail_508" "$WORKDIR/os_setsockopt_fail.out" "PLAT_ERR 508 SOCKET_IO_ERROR"
if ! grep -Eq 'tracked_fd=[0-9]+ closed=1' "$WORKDIR/fd_setsockopt.txt"; then
    echo "FAIL [os_setsockopt_fail_fd_closed]: socket fd leaked on setsockopt failure: $(cat "$WORKDIR/fd_setsockopt.txt" 2>/dev/null || true)" >&2
    exit 1
fi
PASS=$((PASS + 1))
echo "PASS [os_setsockopt_fail_fd_closed]"

#     connect(EINPROGRESS) + poll(33 EINTRs > MAX_POLL_EINTR_RETRIES=32) -> 508 + fd closed!
rm -f "$WORKDIR/fd_conn_eintr.txt"
set +e
LD_PRELOAD="$WORKDIR/fault_shim.so" SAFESSL_TRACK_LAST_SOCKET=1 SAFESSL_FAULT_CONNECT_EINPROGRESS=1 SAFESSL_FAULT_POLL_EINTR=pollout SAFESSL_FD_CHECK_FILE="$WORKDIR/fd_conn_eintr.txt" "$BIN" --linux-connect-poll-smoke > "$WORKDIR/os_conn_poll_eintr.out"
rc=$?
set -e
if [[ "$rc" -ne 1 ]]; then echo "FAIL [os_connect_poll_eintr_exhaust_508]: rc=$rc" >&2; exit 1; fi
assert_exact_line "os_connect_poll_eintr_exhaust_508" "$WORKDIR/os_conn_poll_eintr.out" "PLAT_ERR 508 SOCKET_IO_ERROR"
if ! grep -Eq 'tracked_fd=[0-9]+ closed=1' "$WORKDIR/fd_conn_eintr.txt"; then
    echo "FAIL [os_connect_poll_eintr_fd_closed]: socket fd leaked on connect poll EINTR exhaustion: $(cat "$WORKDIR/fd_conn_eintr.txt" 2>/dev/null || true)" >&2
    exit 1
fi
PASS=$((PASS + 1))
echo "PASS [os_connect_poll_eintr_fd_closed]"

#     tcpPollReadable poll(33 EINTRs > MAX_POLL_EINTR_RETRIES=32) -> 508!
set +e
LD_PRELOAD="$WORKDIR/fault_shim.so" SAFESSL_FAULT_POLL_EINTR=pollin "$BIN" --linux-readable-poll-smoke > "$WORKDIR/os_read_poll_eintr.out"
rc=$?
set -e
if [[ "$rc" -ne 1 ]]; then echo "FAIL [os_readable_poll_eintr_exhaust_508]: rc=$rc" >&2; exit 1; fi
assert_exact_line "os_readable_poll_eintr_exhaust_508" "$WORKDIR/os_read_poll_eintr.out" "PLAT_ERR 508 SOCKET_IO_ERROR"

#     Monotonic timeout budgeting across EINTR retries (100ms budget, +60ms per EINTR -> 2 calls, shrinking remMs <= 45, Ok false!)
rm -f "$WORKDIR/poll_budget.txt"
set +e
LD_PRELOAD="$WORKDIR/fault_shim.so" SAFESSL_FAULT_POLL_TIMEOUT_BUDGET=1 SAFESSL_POLL_TRACE_FILE="$WORKDIR/poll_budget.txt" "$BIN" --linux-readable-poll-smoke > "$WORKDIR/os_poll_budget.out"
rc=$?
set -e
if [[ "$rc" -ne 0 ]]; then echo "FAIL [os_poll_eintr_timeout_budget]: rc=$rc out='$(cat "$WORKDIR/os_poll_budget.out")'" >&2; exit 1; fi
assert_exact_line "os_poll_eintr_timeout_budget" "$WORKDIR/os_poll_budget.out" "POLL_OK false"
if ! grep -Fq "calls=2 bad=0" "$WORKDIR/poll_budget.txt"; then
    echo "FAIL [os_poll_eintr_timeout_budget_trace]: expected 'calls=2 bad=0', got '$(cat "$WORKDIR/poll_budget.txt" 2>/dev/null || true)'" >&2
    exit 1
fi
PASS=$((PASS + 1))
echo "PASS [os_poll_eintr_timeout_budget_trace]"

#     errno captured BEFORE explicit_bzero(3) in tcpRecvInto and tcpSendInto (clobbering errno=ENOMEM inside explicit_bzero!)
set +e
LD_PRELOAD="$WORKDIR/fault_shim.so" SAFESSL_CLOBBER_ERRNO_IN_BZERO=1 "$BIN" --linux-errno-clobber-check > "$WORKDIR/os_errno_clobber.out"
rc=$?
set -e
if [[ "$rc" -ne 0 ]]; then echo "FAIL [os_send_recv_errno_clobber_bzero]: rc=$rc out='$(cat "$WORKDIR/os_errno_clobber.out")'" >&2; exit 1; fi
assert_exact_line "os_send_recv_errno_clobber_bzero" "$WORKDIR/os_errno_clobber.out" "ERRNO_CLOBBER_OK 509 510"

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

# 8. Prepare certdir early so zero-fallback precedence runs UNSHADOWED BEFORE os_file_read_eintr_exhaust_511 (SafeSSL#33 Item 1 -> M26 hits precedence_no_fallback!)
mkdir -p "$WORKDIR/certdir/nested_subdir"
cp "$WORKDIR/root87.pem" "$WORKDIR/certdir/01-mldsa87.pem"
cp "$WORKDIR/root_slh.pem" "$WORKDIR/certdir/02-slhdsa.crt"
echo "not a cert" > "$WORKDIR/certdir/.hidden_ignore"

# 8a. Zero-fallback precedence (UNSHADOWED FIRST!): missing, set-but-empty, overlong, directory-as-file, FIFO MUST halt closed!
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

# Non-blocking FIFO refusal via atomic __open_2(O_RDONLY|O_NONBLOCK|O_CLOEXEC) + fstat(S_IFREG) (SAFESSL-ADL-15 §3):
# Both pre-existing FIFO AND controlled path-swap race (regular file swapped to FIFO at open) MUST NOT block!
mkfifo "$WORKDIR/evil.fifo"
set +e
timeout 3s env -u SSL_CERT_DIR LD_PRELOAD="$WORKDIR/fault_shim.so" SAFESSL_STRICT_OPEN_NONBLOCK=1 SSL_CERT_FILE="$WORKDIR/evil.fifo" "$BIN" --load-system-trust default > "$WORKDIR/fifo_refused.out"
rc=$?
set -e
if [[ "$rc" -ne 1 ]]; then echo "FAIL [os_trust_fifo_refused_nonblocking]: expected rc=1 (non-blocking) got rc=$rc" >&2; exit 1; fi
assert_exact_line "os_trust_fifo_refused_nonblocking" "$WORKDIR/fifo_refused.out" "PLAT_ERR 513 TRUST_CORRUPT"

cp "$WORKDIR/root87.pem" "$WORKDIR/swap_target.pem"
set +e
timeout 3s env -u SSL_CERT_DIR LD_PRELOAD="$WORKDIR/fault_shim.so" SAFESSL_STRICT_OPEN_NONBLOCK=1 SAFESSL_SWAP_TO_FIFO_ON_OPEN="$WORKDIR/evil.fifo" SSL_CERT_FILE="$WORKDIR/swap_target.pem" "$BIN" --load-system-trust default > "$WORKDIR/fifo_swap_refused.out"
rc=$?
set -e
if [[ "$rc" -ne 1 ]]; then echo "FAIL [os_trust_fifo_path_swap_nonblocking]: expected rc=1 (non-blocking swap) got rc=$rc" >&2; exit 1; fi
assert_exact_line "os_trust_fifo_path_swap_nonblocking" "$WORKDIR/fifo_swap_refused.out" "PLAT_ERR 513 TRUST_CORRUPT"

# Existing Unix domain socket -> ENXIO -> PLAT_ERR 513 TRUST_CORRUPT (SAFESSL-ADL-15 §3)
cat > "$WORKDIR/mk_unix_sock.c" <<'EOF'
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
int main(int argc, char **argv) {
    if (argc != 2) return 2;
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return 3;
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    strncpy(addr.sun_path, argv[1], sizeof(addr.sun_path) - 1);
    unlink(argv[1]);
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) { close(fd); return 4; }
    close(fd);
    return 0;
}
EOF
"$CC_BIN" -O2 "$WORKDIR/mk_unix_sock.c" -o "$WORKDIR/mk_unix_sock"
"$WORKDIR/mk_unix_sock" "$WORKDIR/evil.sock"
set +e
timeout 3s env -u SSL_CERT_DIR LD_PRELOAD="$WORKDIR/fault_shim.so" SAFESSL_STRICT_OPEN_NONBLOCK=1 SSL_CERT_FILE="$WORKDIR/evil.sock" "$BIN" --load-system-trust default > "$WORKDIR/sock_refused.out"
rc=$?
set -e
if [[ "$rc" -ne 1 ]]; then echo "FAIL [os_trust_unix_socket_513]: expected rc=1 got rc=$rc" >&2; exit 1; fi
assert_exact_line "os_trust_unix_socket_513" "$WORKDIR/sock_refused.out" "PLAT_ERR 513 TRUST_CORRUPT"

# Dedicated readSmallFileInto (probeLinuxKernelCrngHealth) non-blocking + S_IFREG controls (SAFESSL-ADL-15 §3):
set +e
LD_PRELOAD="$WORKDIR/fault_shim.so" SAFESSL_STRICT_OPEN_NONBLOCK=1 "$BIN" --linux-drbg-smoke > "$WORKDIR/crng_nonblock_ok.out" 2>&1
rc=$?
set -e
if [[ "$rc" -ne 0 ]]; then
    echo "FAIL [os_crng_probe_nonblock_required]: rc=$rc output='$(tr -d '\r' < "$WORKDIR/crng_nonblock_ok.out" | tail -n 1)'" >&2
    exit 1
fi
assert_exact_line "os_crng_probe_nonblock_required" "$WORKDIR/crng_nonblock_ok.out" "DRBG_SMOKE_OK 1 1 2 2"

set +e
LD_PRELOAD="$WORKDIR/fault_shim.so" SAFESSL_STRICT_OPEN_NONBLOCK=1 SAFESSL_FAULT_ENTROPY_AVAIL=pipe_4096 "$BIN" --linux-entropy-start-smoke > "$WORKDIR/crng_pipe_nonreg.out" 2>&1
rc=$?
set -e
if [[ "$rc" -ne 1 ]]; then echo "FAIL [os_crng_probe_pipe_nonregular_502]: expected rc=1 got rc=$rc output='$(tr -d '\r' < "$WORKDIR/crng_pipe_nonreg.out" | tail -n 1)'" >&2; exit 1; fi
assert_exact_line "os_crng_probe_pipe_nonregular_502" "$WORKDIR/crng_pipe_nonreg.out" "PLAT_ERR 502 ENTROPY_HEALTH_FAILED"

set +e
timeout 3s env LD_PRELOAD="$WORKDIR/fault_shim.so" SAFESSL_STRICT_OPEN_NONBLOCK=1 SAFESSL_FAULT_ENTROPY_AVAIL=fifo SAFESSL_SWAP_TO_FIFO_ON_OPEN="$WORKDIR/evil.fifo" "$BIN" --linux-entropy-start-smoke > "$WORKDIR/crng_fifo_nonblock.out" 2>&1
rc=$?
set -e
if [[ "$rc" -ne 1 ]]; then echo "FAIL [os_crng_probe_fifo_nonblocking]: expected rc=1 (non-blocking) got rc=$rc" >&2; exit 1; fi
assert_exact_line "os_crng_probe_fifo_nonblocking" "$WORKDIR/crng_fifo_nonblock.out" "PLAT_ERR 502 ENTROPY_HEALTH_FAILED"

# 8b. SSL_CERT_FILE: verify both OpenSSL 4.1.1 ML-DSA-87 and SLH-DSA-128f chains via SafeSSL.Pkix
env -u SSL_CERT_DIR SSL_CERT_FILE="$WORKDIR/pq_bundle.pem" "$BIN" --verify-system-trust default "$LEAF87_HEX" "mldsa.oracle.test" > "$WORKDIR/file_mldsa.out"
assert_exact_line "ssl_cert_file_mldsa87_chain" "$WORKDIR/file_mldsa.out" "CHAIN_OK 2 2 0"

# 8c. Bounded EINTR retry cap on read(2) during trust-file load (33 EINTRs > MAX_FILE_EINTR_RETRIES=32 -> 511 TRUST_NOT_FOUND)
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

# 10. SSL_CERT_DIR: deterministic multi-file enumeration + subdirectory/dotfile skip + colon-separated multi-dir + >64 c_rehash symlink dedup
env -u SSL_CERT_FILE SSL_CERT_DIR="$WORKDIR/certdir" "$BIN" --verify-system-trust default "$LEAF87_HEX" "mldsa.oracle.test" > "$WORKDIR/dir_mldsa.out"
assert_exact_line "ssl_cert_dir_mldsa87_chain" "$WORKDIR/dir_mldsa.out" "CHAIN_OK 2 2 0"

env -u SSL_CERT_FILE SSL_CERT_DIR="$WORKDIR/certdir" "$BIN" --verify-system-trust default "$LEAF_SLH_HEX" "slh.oracle.test" > "$WORKDIR/dir_slh.out"
assert_exact_line "ssl_cert_dir_slhdsa_chain" "$WORKDIR/dir_slh.out" "CHAIN_OK 2 2 1"

# 10a. Colon-separated multi-dir SSL_CERT_DIR (SAFESSL-ADL-15 §3)
mkdir -p "$WORKDIR/dirA" "$WORKDIR/dirB"
cp "$WORKDIR/root87.pem" "$WORKDIR/dirA/a-mldsa87.pem"
cp "$WORKDIR/root_slh.pem" "$WORKDIR/dirB/b-slhdsa.pem"
env -u SSL_CERT_FILE SSL_CERT_DIR="$WORKDIR/dirA:$WORKDIR/dirB" "$BIN" --verify-system-trust default "$LEAF_SLH_HEX" "slh.oracle.test" > "$WORKDIR/colon_multi.out"
assert_exact_line "ssl_cert_dir_colon_multi_chain" "$WORKDIR/colon_multi.out" "CHAIN_OK 2 2 1"

set +e
env -u SSL_CERT_FILE SSL_CERT_DIR="$WORKDIR/dirA::$WORKDIR/dirB" "$BIN" --load-system-trust default > "$WORKDIR/colon_empty_seg.out"
rc=$?
set -e
if [[ "$rc" -ne 1 ]]; then echo "FAIL [ssl_cert_dir_colon_empty_segment_512]: rc=$rc" >&2; exit 1; fi
assert_exact_line "ssl_cert_dir_colon_empty_segment_512" "$WORKDIR/colon_empty_seg.out" "PLAT_ERR 512 TRUST_EMPTY"

# 10b. > 64 entries with c_rehash symlinks (72 entries -> deduplicates cleanly to 2 unique PQ roots!)
mkdir -p "$WORKDIR/rehashdir"
cp "$WORKDIR/root87.pem" "$WORKDIR/rehashdir/root87.pem"
cp "$WORKDIR/root_slh.pem" "$WORKDIR/rehashdir/root_slh.pem"
for n in $(seq -w 1 70); do
    ln -s "root87.pem" "$WORKDIR/rehashdir/deadbeef.${n}"
done
env -u SSL_CERT_FILE SSL_CERT_DIR="$WORKDIR/rehashdir" "$BIN" --load-system-trust default > "$WORKDIR/rehash_gt64.out"
assert_exact_line "ssl_cert_dir_rehash_gt64_dedup" "$WORKDIR/rehash_gt64.out" "TRUST_OK 2"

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
