#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
BIN="$REPO_ROOT/tests/build/SafrSSL.Tls13HandshakeTests"
OPENSSL_BIN="${OPENSSL_BIN:-$(command -v openssl)}"
CC_BIN="${CC_BIN:-$(command -v cc)}"
FNDSA_KAT="$(realpath "$SCRIPT_DIR/../../Fidelity.Cryptography/artifacts/upstream-cache/fixed-point-fndsa-fxp-falcon-py/84002969906f4ec97964bc1eccc3f252e29b77d8/scripts/sign_KAT.py")"
WORKDIR="$REPO_ROOT/tests/build/tls13-handshake-oracle-work"
rm -rf "$WORKDIR"
mkdir -p "$WORKDIR"
trap 'rm -rf "$WORKDIR"' EXIT

if [[ ! -x "$BIN" ]]; then
    echo "FATAL: missing $BIN (build tests/Tls13HandshakeTests.fidproj first)" >&2
    exit 1
fi

PASS=0
EXPECTED=47

sym_of_suffix() {
    local suf="$1"
    nm "$BIN" | awk -v s="_${suf}$" '$3 ~ s {if (r == "") r = $3} END {print r}'
}

assert_exact() {
    local name="$1"
    local got="$2"
    local want="$3"
    if [[ "$got" != "$want" ]]; then
        echo "FAIL [$name]: expected='$want' got='$got'" >&2
        exit 1
    fi
    PASS=$((PASS + 1))
    echo "PASS [$name]"
}

assert_contains() {
    local name="$1"
    local got="$2"
    local sub="$3"
    if [[ "$got" != *"$sub"* ]]; then
        echo "FAIL [$name]: expected substring '$sub' in '$got'" >&2
        exit 1
    fi
    PASS=$((PASS + 1))
    echo "PASS [$name] ($got)"
}

echo "BIN_SHA256=$(sha256sum "$BIN" | awk '{print $1}')"
echo "OPENSSL_BIN=$OPENSSL_BIN"
echo "OPENSSL_BIN_SHA256=$(sha256sum "$OPENSSL_BIN" | awk '{print $1}')"
OSSL_VER="$("$OPENSSL_BIN" version)"
echo "$OSSL_VER"
if ! grep -Eq '^OpenSSL (3\.[5-9]|[4-9]\.)' <<< "$OSSL_VER"; then
    echo "FAIL [openssl_version_floor]: expected OpenSSL >= 3.5, got '$OSSL_VER'" >&2
    exit 1
fi

# =========================================================================
# 1. Strict Zone A / libc-only linkage & ELF erasure/allocation checks (7)
# =========================================================================
readelf -d "$BIN" | grep "(NEEDED)" > "$WORKDIR/needed.txt"
NEEDED_COUNT="$(wc -l < "$WORKDIR/needed.txt")"
if [[ "$NEEDED_COUNT" -ne 1 ]] || ! grep -Fq "Shared library: [libc.so.6]" "$WORKDIR/needed.txt"; then
    echo "FAIL [elf_no_host_tls_link]: expected strictly 1 DT_NEEDED [libc.so.6], got:" >&2
    cat "$WORKDIR/needed.txt" >&2
    exit 1
fi
PASS=$((PASS + 1))
echo "PASS [elf_no_host_tls_link]"

ZERO_FN="$(sym_of_suffix zeroize)"
llvm-objdump -d --disassemble-symbols="$ZERO_FN" "$BIN" > "$WORKDIR/zero_fn.txt"
if ! grep -Eq 'movq[[:space:]]+\$0x0,[[:space:]]*\(%[a-z0-9]+,%[a-z0-9]+,8\)' "$WORKDIR/zero_fn.txt"; then
    echo "FAIL [elf_octets_zeroize_indexed_store]: missing indexed movq \$0x0,(%r,%r,8) in $ZERO_FN" >&2
    exit 1
fi
PASS=$((PASS + 1))
echo "PASS [elf_octets_zeroize_indexed_store]"

RET_CONN_FN="$(sym_of_suffix retireConnection)"
HS_PFX="${RET_CONN_FN%_retireConnection}"
DEF_WIPE_FN="${HS_PFX}_defaultConnWipe"
RET_TICK_FN="${HS_PFX}_retirePskTicket"
RET_TICK_WITH_FN="${HS_PFX}_retirePskTicketWith"
RET_STORE_FN="${HS_PFX}_retireServerTicketStore"
ZERO_TRAN_FN="${HS_PFX}_zeroizeTransientSecrets"
CLI_START_FN="${HS_PFX}_clientStartHandshakeInto"
PROC_REC_FN="${HS_PFX}_processIncomingRecordInto"
PROV_QUIC_FN="${HS_PFX}_provideQuicFlightInto"
RET_REC_FN="$(sym_of_suffix retireRecordState)"
RET_KS_FN="$(sym_of_suffix retireKeySchedule)"
RET_TS_FN="$(sym_of_suffix retireTranscript)"
RET_KEX_FN="$(sym_of_suffix retireKeyShareSecret)"
SRV_INIT_KS_FN="${HS_PFX}_serverInitEarlyKeySchedule"

llvm-objdump -d --disassemble-symbols="$DEF_WIPE_FN" "$BIN" > "$WORKDIR/def_wipe.txt"
DW_ZERO="$(grep -Ec "callq?[[:space:]].*<${ZERO_FN}>" "$WORKDIR/def_wipe.txt" || true)"
assert_exact "elf_defaultConnWipe_calls_zeroize" "$DW_ZERO" "1"

llvm-objdump -d --disassemble-symbols="$RET_CONN_FN" "$BIN" > "$WORKDIR/ret_conn.txt"
RC_WIPE="$(grep -Ec "callq?[[:space:]].*<(__clef_apply_0|${ZERO_FN})>" "$WORKDIR/ret_conn.txt" || true)"
RC_TICK="$(grep -Ec "callq?[[:space:]].*<${RET_TICK_WITH_FN}>" "$WORKDIR/ret_conn.txt" || true)"
RC_REC="$(grep -Ec "callq?[[:space:]].*<${RET_REC_FN}>" "$WORKDIR/ret_conn.txt" || true)"
RC_KS="$(grep -Ec "callq?[[:space:]].*<${RET_KS_FN}>" "$WORKDIR/ret_conn.txt" || true)"
RC_TS="$(grep -Ec "callq?[[:space:]].*<${RET_TS_FN}>" "$WORKDIR/ret_conn.txt" || true)"
RC_KEX="$(grep -Ec "callq?[[:space:]].*<${RET_KEX_FN}>" "$WORKDIR/ret_conn.txt" || true)"
RC_TRAN="$(grep -Ec "callq?[[:space:]].*<${ZERO_TRAN_FN}>" "$WORKDIR/ret_conn.txt" || true)"
RC_MALLOC="$(grep -Ec "callq?[[:space:]].*<malloc@plt>" "$WORKDIR/ret_conn.txt" || true)"
assert_exact "elf_retireConnection_exact_erasure" \
    "w=$RC_WIPE tick=$RC_TICK rec=$RC_REC ks=$RC_KS ts=$RC_TS kex=$RC_KEX tran=$RC_TRAN m=$RC_MALLOC" \
    "w=15 tick=2 rec=8 ks=7 ts=8 kex=2 tran=1 m=0"

llvm-objdump -d --disassemble-symbols="$ZERO_TRAN_FN" "$BIN" > "$WORKDIR/zero_tran.txt"
ZT_WIPE="$(grep -Ec "callq?[[:space:]].*<(__clef_apply_0|${ZERO_FN})>" "$WORKDIR/zero_tran.txt" || true)"
assert_exact "elf_zeroizeTransientSecrets_exact" "$ZT_WIPE" "4"

llvm-objdump -d --disassemble-symbols="$RET_TICK_FN" "$BIN" > "$WORKDIR/ret_tick.txt"
RT_DEL="$(grep -Ec "callq?[[:space:]].*<${RET_TICK_WITH_FN}>" "$WORKDIR/ret_tick.txt" || true)"
llvm-objdump -d --disassemble-symbols="$RET_TICK_WITH_FN" "$BIN" > "$WORKDIR/ret_tick_w.txt"
RTW_WIPE="$(grep -Ec "callq?[[:space:]].*<(__clef_apply_0|${ZERO_FN})>" "$WORKDIR/ret_tick_w.txt" || true)"
llvm-objdump -d --disassemble-symbols="$RET_STORE_FN" "$BIN" > "$WORKDIR/ret_store.txt"
RS_WIPE="$(grep -Ec "callq?[[:space:]].*<(__clef_apply_0|${ZERO_FN})>" "$WORKDIR/ret_store.txt" || true)"
assert_exact "elf_retireTicketAndStore_exact" "t=$RT_DEL tw=$RTW_WIPE s=$RS_WIPE" "t=1 tw=4 s=5"

llvm-objdump -d --disassemble-symbols="$CLI_START_FN" "$BIN" > "$WORKDIR/cli_start.txt"
CS_ZERO="$(grep -Ec "callq?[[:space:]].*<${ZERO_FN}>" "$WORKDIR/cli_start.txt" || true)"
llvm-objdump -d --disassemble-symbols="$PROC_REC_FN" "$BIN" > "$WORKDIR/proc_rec.txt"
PR_ZERO="$(grep -Ec "callq?[[:space:]].*<${ZERO_FN}>" "$WORKDIR/proc_rec.txt" || true)"
llvm-objdump -d --disassemble-symbols="$PROV_QUIC_FN" "$BIN" > "$WORKDIR/prov_quic.txt"
PQ_ZERO="$(grep -Ec "callq?[[:space:]].*<${ZERO_FN}>" "$WORKDIR/prov_quic.txt" || true)"
assert_exact "elf_entrypoints_erase_entropy" "cs=$CS_ZERO pr=$PR_ZERO pq=$PQ_ZERO" "cs=1 pr=1 pq=1"

llvm-objdump -d --disassemble-symbols="$SRV_INIT_KS_FN" "$BIN" > "$WORKDIR/srv_init_ks.txt"
SIK_RET_KS="$(grep -Ec "callq?[[:space:]].*<${RET_KS_FN}>" "$WORKDIR/srv_init_ks.txt" || true)"
assert_exact "elf_serverInitEarlyKeySchedule_retire_exact" "$SIK_RET_KS" "5"

count_malloc_zero() {
    awk '
        /(xorl[[:space:]]+%edi,[[:space:]]*%edi|movl[[:space:]]+\$0x0,[[:space:]]*%edi|movq[[:space:]]+\$0x0,[[:space:]]*%rdi)/ { zero_arg = 1; next }
        zero_arg && /callq?[[:space:]].*<malloc@plt>/ { hits++; zero_arg = 0; next }
        zero_arg && /(%edi|%rdi)/ { zero_arg = 0 }
        END { print hits + 0 }
    ' "$1"
}
printf '  1000: xorl %%edi, %%edi\n  1002: callq 0x400 <malloc@plt>\n' > "$WORKDIR/pos_m0.txt"
POS_M0="$(count_malloc_zero "$WORKDIR/pos_m0.txt")"
if [[ "$POS_M0" -ne 1 ]]; then
    echo "FAIL [elf_malloc0_detector_positive_control]: expected 1, got $POS_M0" >&2
    exit 1
fi
HOT_M0=0
for fn in $(nm "$BIN" | awk -v p="^${HS_PFX}_" '$3 ~ p {print $3}'); do
    llvm-objdump -d --disassemble-symbols="$fn" "$BIN" > "$WORKDIR/fn_m0.txt"
    c="$(count_malloc_zero "$WORKDIR/fn_m0.txt")"
    if [[ "$c" -gt 0 ]]; then
        echo "FAIL [elf_handshake_zero_malloc0]: $fn has malloc(0)=$c" >&2
        HOT_M0=$((HOT_M0 + c))
    fi
done
assert_exact "elf_handshake_zero_malloc0" "$HOT_M0" "0"

# =========================================================================
# 2. SafrSSL Local 70-test_sslrecords.t Encrypted Controls (5)
# =========================================================================
assert_exact "sslrecords_test9_unrecognized_inner_and_outer" "$("$BIN" --sslrecords test9)" "SSLREC_TEST9_OK alert=10"
assert_exact "sslrecords_test12_finished_record_boundary" "$("$BIN" --sslrecords test12)" "SSLREC_TEST12_OK alert=10"
assert_exact "sslrecords_test13_keyupdate_record_boundary" "$("$BIN" --sslrecords test13)" "SSLREC_TEST13_OK alert=10"
assert_exact "sslrecords_test14_interleaved_appdata_in_keyupdate" "$("$BIN" --sslrecords test14)" "SSLREC_TEST14_OK alert=10"
assert_exact "sslrecords_test15_fragmented_keyupdate_succeeds" "$("$BIN" --sslrecords test15)" "SSLREC_TEST15_OK gen=1"

# =========================================================================
# 3. FN-DSA-512 Full TLS 1.3 Handshake Loopback (pinned sign_KAT512[1]) (1)
# =========================================================================
if [[ ! -f "$FNDSA_KAT" ]]; then
    echo "FAIL [fndsa512_kat_missing]: missing $FNDSA_KAT" >&2
    exit 1
fi
extract_kat_entry() {
    local sec_name="$1" target_idx="$2"
    SEC="$sec_name" IDX="$target_idx" perl -0777 -ne '
        my $sn = $ENV{SEC}; my $ti = $ENV{IDX};
        if (/$sn\s*=\s*\[(.*?)\n\]/s) {
            my $sec = $1;
            my $idx = 0;
            while ($sec =~ /\{([^}]+)\}/gs) {
                if ($idx == $ti) {
                    my $b = $1;
                    my %m;
                    for my $k (qw(f g F G)) {
                        if ($b =~ /"$k"\s*:\s*\[([^\]]+)\]/s) {
                            my @vals = grep { length } split /[\s,]+/, $1;
                            $m{$k} = join("", map { sprintf("%02x", ($_ + 256) & 255) } @vals);
                        }
                    }
                    print "$m{f} $m{g} $m{F} $m{G}\n";
                    last;
                }
                $idx++;
            }
        }
    ' "$FNDSA_KAT"
}
read -r FN_F FN_G FN_BIGF FN_BIGG < <(extract_kat_entry "sign_KAT512" 1)
assert_exact "fndsa512_full_tls13_handshake_loopback" \
    "$("$BIN" --fndsa-loopback "$FN_F" "$FN_G" "$FN_BIGF" "$FN_BIGG")" \
    "FNDSA512_TLS13_LOOPBACK_OK"

read -r FN1024_F FN1024_G FN1024_BIGF FN1024_BIGG < <(extract_kat_entry "sign_KAT1024" 4)
assert_exact "fndsa1024_full_tls13_handshake_loopback" \
    "$("$BIN" --fndsa-loopback-1024 "$FN1024_F" "$FN1024_G" "$FN1024_BIGF" "$FN1024_BIGG")" \
    "FNDSA1024_TLS13_LOOPBACK_OK"

# =========================================================================
# 4. Real OpenSSL 4.1.1 X.509v3 PQ PKI + Live SSL_connect/SSL_accept + MITM Proxy Harness
# =========================================================================
cat > "$WORKDIR/ca_ext.cnf" << 'EOF'
[v3_ca]
basicConstraints = critical, CA:TRUE
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
EOF

cat > "$WORKDIR/srv_pq_ext.cnf" << 'EOF'
[v3_srv]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = DNS:pq.safrssl.example
EOF

cat > "$WORKDIR/srv_m44_ext.cnf" << 'EOF'
[v3_srv]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = DNS:mldsa44.safrssl.example
EOF

cat > "$WORKDIR/srv_cnsa_ext.cnf" << 'EOF'
[v3_srv]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = DNS:cnsa.safrssl.example
EOF

cat > "$WORKDIR/srv_slh_ext.cnf" << 'EOF'
[v3_srv]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = DNS:slh.safrssl.example
EOF

cat > "$WORKDIR/cli_mtls_ext.cnf" << 'EOF'
[v3_cli]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = clientAuth
subjectAltName = DNS:client.safrssl.example
EOF

"$OPENSSL_BIN" genpkey -algorithm ML-DSA-87 -out "$WORKDIR/ca.key" >/dev/null 2>&1
"$OPENSSL_BIN" req -new -x509 -key "$WORKDIR/ca.key" -subj "/CN=SafrSSL Oracle Root CA" \
    -not_before 20260101000000Z -not_after 20301231235959Z -set_serial 1 -config "$WORKDIR/ca_ext.cnf" -extensions v3_ca \
    -out "$WORKDIR/ca.pem" >/dev/null 2>&1
"$OPENSSL_BIN" x509 -in "$WORKDIR/ca.pem" -outform DER -out "$WORKDIR/ca.der"

make_leaf_cert() {
    local alg="$1" name="$2" cn="$3" extfile="$4" extsec="$5" serial="$6"
    "$OPENSSL_BIN" genpkey -algorithm "$alg" -out "$WORKDIR/${name}.key" >/dev/null 2>&1
    "$OPENSSL_BIN" req -new -key "$WORKDIR/${name}.key" -subj "/CN=${cn}" \
        -out "$WORKDIR/${name}.csr" >/dev/null 2>&1
    "$OPENSSL_BIN" x509 -req -in "$WORKDIR/${name}.csr" -CA "$WORKDIR/ca.pem" -CAkey "$WORKDIR/ca.key" \
        -set_serial "$serial" -not_before 20260101000000Z -not_after 20301231235959Z -extfile "$extfile" -extensions "$extsec" \
        -out "$WORKDIR/${name}.pem" >/dev/null 2>&1
    "$OPENSSL_BIN" x509 -in "$WORKDIR/${name}.pem" -outform DER -out "$WORKDIR/${name}.der"
}

make_leaf_cert ML-DSA-65 srv65 pq.safrssl.example "$WORKDIR/srv_pq_ext.cnf" v3_srv 2
make_leaf_cert ML-DSA-44 srv44 mldsa44.safrssl.example "$WORKDIR/srv_m44_ext.cnf" v3_srv 3
make_leaf_cert ML-DSA-87 srv87 cnsa.safrssl.example "$WORKDIR/srv_cnsa_ext.cnf" v3_srv 4
make_leaf_cert SLH-DSA-SHA2-128f srvslh slh.safrssl.example "$WORKDIR/srv_slh_ext.cnf" v3_srv 5
make_leaf_cert ML-DSA-65 cli65 client.safrssl.example "$WORKDIR/cli_mtls_ext.cnf" v3_cli 6

cat > "$WORKDIR/ossl_tls13_interop.c" << 'EOF'
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <sys/wait.h>
#include <unistd.h>
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/kdf.h>
#include <openssl/core_names.h>
#include <openssl/x509v3.h>

static void die_ossl(const char *ctx) {
    fprintf(stderr, "OSSL_FAIL [%s]: ", ctx);
    ERR_print_errors_fp(stderr);
    exit(2);
}

static char *bytes_to_hex(const unsigned char *buf, size_t len) {
    static const char hx[] = "0123456789abcdef";
    char *out = (char *)malloc(len * 2 + 1);
    if (!out) exit(3);
    for (size_t i = 0; i < len; i++) {
        out[i * 2] = hx[(buf[i] >> 4) & 0xF];
        out[i * 2 + 1] = hx[buf[i] & 0xF];
    }
    out[len * 2] = '\0';
    return out;
}

static int hex_val(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static unsigned char *hex_to_bytes(const char *hex, size_t *out_len) {
    size_t n = strlen(hex);
    if ((n & 1) != 0) { fprintf(stderr, "odd hex len\n"); exit(3); }
    *out_len = n / 2;
    unsigned char *buf = (unsigned char *)malloc((*out_len > 0 ? *out_len : 1));
    if (!buf) exit(3);
    for (size_t i = 0; i < *out_len; i++) {
        int hi = hex_val(hex[i * 2]);
        int lo = hex_val(hex[i * 2 + 1]);
        if (hi < 0 || lo < 0) { fprintf(stderr, "bad hex char\n"); exit(3); }
        buf[i] = (unsigned char)((hi << 4) | lo);
    }
    return buf;
}

static char *drain_wbio_hex(BIO *wbio) {
    char *data = NULL;
    long n = BIO_get_mem_data(wbio, &data);
    if (n <= 0) return strdup("");
    char *hex = bytes_to_hex((const unsigned char *)data, (size_t)n);
    (void)BIO_reset(wbio);
    return hex;
}

static void feed_rbio_hex(BIO *rbio, const char *hex) {
    size_t len = 0;
    unsigned char *raw = hex_to_bytes(hex, &len);
    if (len > 0) {
        if (BIO_write(rbio, raw, (int)len) != (int)len) die_ossl("BIO_write");
    }
    free(raw);
}

typedef struct {
    int exit_code;
    char *flight;
    char *appdata;
    char *state;
    char *hs_err;
    char *alert;
} CmdOut;

static void free_cmd_out(CmdOut *o) {
    free(o->flight);
    free(o->appdata);
    free(o->state);
    free(o->hs_err);
    free(o->alert);
    memset(o, 0, sizeof(*o));
}

static CmdOut run_child(char *const argv[]) {
    int pfd[2];
    if (pipe(pfd) != 0) { perror("pipe"); exit(4); }
    pid_t pid = fork();
    if (pid < 0) { perror("fork"); exit(4); }
    if (pid == 0) {
        close(pfd[0]);
        dup2(pfd[1], STDOUT_FILENO);
        close(pfd[1]);
        execv(argv[0], argv);
        perror("execv");
        _exit(127);
    }
    close(pfd[1]);
    size_t cap = 131072, len = 0;
    char *buf = (char *)malloc(cap);
    if (!buf) exit(4);
    for (;;) {
        if (len + 4096 >= cap) {
            cap *= 2;
            buf = (char *)realloc(buf, cap);
            if (!buf) exit(4);
        }
        ssize_t r = read(pfd[0], buf + len, cap - len - 1);
        if (r <= 0) break;
        len += (size_t)r;
    }
    buf[len] = '\0';
    close(pfd[0]);
    int st = 0;
    waitpid(pid, &st, 0);

    CmdOut o;
    memset(&o, 0, sizeof(o));
    o.exit_code = WIFEXITED(st) ? WEXITSTATUS(st) : 255;
    char *saveptr = NULL;
    char *line = strtok_r(buf, "\r\n", &saveptr);
    while (line) {
        if (strncmp(line, "FLIGHT=", 7) == 0) { free(o.flight); o.flight = strdup(line + 7); }
        else if (strncmp(line, "APPDATA=", 8) == 0) { free(o.appdata); o.appdata = strdup(line + 8); }
        else if (strncmp(line, "STATE ", 6) == 0) { free(o.state); o.state = strdup(line + 6); }
        else if (strncmp(line, "HS_ERR ", 7) == 0) { free(o.hs_err); o.hs_err = strdup(line); }
        else if (strncmp(line, "ALERT=", 6) == 0) { free(o.alert); o.alert = strdup(line + 6); }
        line = strtok_r(NULL, "\r\n", &saveptr);
    }
    if (!o.flight) o.flight = strdup("");
    if (!o.appdata) o.appdata = strdup("");
    if (!o.state) o.state = strdup("");
    if (!o.hs_err) o.hs_err = strdup("");
    if (!o.alert) o.alert = strdup("");
    free(buf);
    return o;
}

static const char *g_alpn = NULL;
static int alpn_select_cb(SSL *ssl, const unsigned char **out, unsigned char *outlen,
                          const unsigned char *in, unsigned int inlen, void *arg) {
    (void)ssl; (void)arg;
    if (!g_alpn || strcmp(g_alpn, "NONE") == 0) return SSL_TLSEXT_ERR_NOACK;
    size_t want_len = strlen(g_alpn);
    unsigned int i = 0;
    while (i < inlen) {
        unsigned char l = in[i++];
        if (i + l > inlen) break;
        if (l == want_len && memcmp(in + i, g_alpn, want_len) == 0) {
            *out = in + i;
            *outlen = l;
            return SSL_TLSEXT_ERR_OK;
        }
        i += l;
    }
    return SSL_TLSEXT_ERR_NOACK;
}

static SSL_SESSION *g_saved_session = NULL;
static int new_session_cb(SSL *ssl, SSL_SESSION *sess) {
    (void)ssl;
    if (g_saved_session) SSL_SESSION_free(g_saved_session);
    g_saved_session = sess;
    return 1;
}

/* Keylog capture & peer alert observation for live OpenSSL 4.1.1 wire verification */
static unsigned char g_cli_hs_secret[64];
static size_t g_cli_hs_secret_len = 0;
static unsigned char g_srv_hs_secret[64];
static size_t g_srv_hs_secret_len = 0;
static unsigned char g_srv_ap_secret[64];
static size_t g_srv_ap_secret_len = 0;
static unsigned char g_cli_ap_secret[64];
static size_t g_cli_ap_secret_len = 0;

static int g_peer_alert_seen = 0;
static int g_peer_alert_level = 0;
static int g_peer_alert_desc = 0;

static void alert_info_cb(const SSL *ssl, int where, int ret) {
    (void)ssl;
    if (where & SSL_CB_READ_ALERT) {
        g_peer_alert_seen = 1;
        g_peer_alert_level = (ret >> 8) & 0xFF;
        g_peer_alert_desc = ret & 0xFF;
    }
}

static void keylog_cb(const SSL *ssl, const char *line) {
    (void)ssl;
    char label[64], crand[128], sec[256];
    if (sscanf(line, "%63s %127s %255s", label, crand, sec) != 3) return;
    if (strcmp(label, "CLIENT_HANDSHAKE_TRAFFIC_SECRET") == 0) {
        size_t l = 0;
        unsigned char *b = hex_to_bytes(sec, &l);
        if (l <= sizeof(g_cli_hs_secret)) { memcpy(g_cli_hs_secret, b, l); g_cli_hs_secret_len = l; }
        free(b);
    } else if (strcmp(label, "SERVER_HANDSHAKE_TRAFFIC_SECRET") == 0) {
        size_t l = 0;
        unsigned char *b = hex_to_bytes(sec, &l);
        if (l <= sizeof(g_srv_hs_secret)) { memcpy(g_srv_hs_secret, b, l); g_srv_hs_secret_len = l; }
        free(b);
    } else if (strcmp(label, "SERVER_TRAFFIC_SECRET_0") == 0) {
        size_t l = 0;
        unsigned char *b = hex_to_bytes(sec, &l);
        if (l <= sizeof(g_srv_ap_secret)) { memcpy(g_srv_ap_secret, b, l); g_srv_ap_secret_len = l; }
        free(b);
    } else if (strcmp(label, "CLIENT_TRAFFIC_SECRET_0") == 0) {
        size_t l = 0;
        unsigned char *b = hex_to_bytes(sec, &l);
        if (l <= sizeof(g_cli_ap_secret)) { memcpy(g_cli_ap_secret, b, l); g_cli_ap_secret_len = l; }
        free(b);
    }
}

/* RFC 8446 §7.1 HKDF-Expand-Label (SHA-384) via OpenSSL EVP_KDF */
static void hkdf_expand_label_sha384(const unsigned char *secret, size_t secret_len,
                                     const char *label, unsigned char *out, size_t out_len) {
    unsigned char info[64];
    size_t lbl_len = strlen(label);
    size_t full_lbl_len = 6 + lbl_len; /* "tls13 " + label */
    info[0] = (unsigned char)((out_len >> 8) & 0xFF);
    info[1] = (unsigned char)(out_len & 0xFF);
    info[2] = (unsigned char)full_lbl_len;
    memcpy(info + 3, "tls13 ", 6);
    memcpy(info + 9, label, lbl_len);
    info[9 + lbl_len] = 0; /* empty context */
    size_t info_len = 10 + lbl_len;

    EVP_KDF *kdf = EVP_KDF_fetch(NULL, "HKDF", NULL);
    EVP_KDF_CTX *kctx = EVP_KDF_CTX_new(kdf);
    int mode = EVP_KDF_HKDF_MODE_EXPAND_ONLY;
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_int(OSSL_KDF_PARAM_MODE, &mode),
        OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, "SHA384", 0),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY, (void *)secret, secret_len),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO, info, info_len),
        OSSL_PARAM_construct_end()
    };
    if (EVP_KDF_derive(kctx, out, out_len, params) != 1) die_ossl("EVP_KDF_derive");
    EVP_KDF_CTX_free(kctx);
    EVP_KDF_free(kdf);
}

static void xor_seq_nonce(const unsigned char iv12[12], uint64_t seq, unsigned char nonce12[12]) {
    memcpy(nonce12, iv12, 12);
    for (int i = 0; i < 8; i++) nonce12[11 - i] ^= (unsigned char)((seq >> (i * 8)) & 0xFF);
}

static unsigned char *aead_seal_tls13_record(const unsigned char key32[32], const unsigned char iv12[12],
                                             uint64_t seq, unsigned char inner_type,
                                             const unsigned char *payload, size_t pay_len,
                                             size_t *out_wire_len) {
    size_t inner_len = pay_len + 1;
    size_t rec_pay_len = inner_len + 16;
    *out_wire_len = 5 + rec_pay_len;
    unsigned char *wire = (unsigned char *)malloc(*out_wire_len);
    unsigned char *inner = (unsigned char *)malloc(inner_len);
    if (!wire || !inner) exit(3);
    if (pay_len > 0) memcpy(inner, payload, pay_len);
    inner[pay_len] = inner_type;

    wire[0] = 23; wire[1] = 3; wire[2] = 3;
    wire[3] = (unsigned char)((rec_pay_len >> 8) & 0xFF);
    wire[4] = (unsigned char)(rec_pay_len & 0xFF);

    unsigned char nonce[12];
    xor_seq_nonce(iv12, seq, nonce);
    EVP_CIPHER_CTX *cctx = EVP_CIPHER_CTX_new();
    int len = 0;
    if (EVP_EncryptInit_ex(cctx, EVP_aes_256_gcm(), NULL, NULL, NULL) != 1) die_ossl("gcm_init");
    if (EVP_CIPHER_CTX_ctrl(cctx, EVP_CTRL_GCM_SET_IVLEN, 12, NULL) != 1) die_ossl("gcm_ivlen");
    if (EVP_EncryptInit_ex(cctx, NULL, NULL, key32, nonce) != 1) die_ossl("gcm_key");
    if (EVP_EncryptUpdate(cctx, NULL, &len, wire, 5) != 1) die_ossl("gcm_aad");
    if (EVP_EncryptUpdate(cctx, wire + 5, &len, inner, (int)inner_len) != 1) die_ossl("gcm_enc");
    int flen = 0;
    if (EVP_EncryptFinal_ex(cctx, wire + 5 + len, &flen) != 1) die_ossl("gcm_fin");
    if (EVP_CIPHER_CTX_ctrl(cctx, EVP_CTRL_GCM_GET_TAG, 16, wire + 5 + inner_len) != 1) die_ossl("gcm_tag");
    EVP_CIPHER_CTX_free(cctx);
    free(inner);
    return wire;
}

static unsigned char *aead_open_tls13_record(const unsigned char key32[32], const unsigned char iv12[12],
                                             uint64_t seq, const unsigned char *rec, size_t rec_len,
                                             unsigned char *out_inner_type, size_t *out_pay_len) {
    if (rec_len < 5 + 17 || rec[0] != 23) { fprintf(stderr, "bad enc record\n"); exit(3); }
    size_t ct_len = rec_len - 5 - 16;
    unsigned char *pt = (unsigned char *)malloc(ct_len + 1);
    unsigned char nonce[12];
    xor_seq_nonce(iv12, seq, nonce);
    EVP_CIPHER_CTX *cctx = EVP_CIPHER_CTX_new();
    int len = 0, flen = 0;
    if (EVP_DecryptInit_ex(cctx, EVP_aes_256_gcm(), NULL, NULL, NULL) != 1) die_ossl("dec_init");
    if (EVP_CIPHER_CTX_ctrl(cctx, EVP_CTRL_GCM_SET_IVLEN, 12, NULL) != 1) die_ossl("dec_ivlen");
    if (EVP_DecryptInit_ex(cctx, NULL, NULL, key32, nonce) != 1) die_ossl("dec_key");
    if (EVP_DecryptUpdate(cctx, NULL, &len, rec, 5) != 1) die_ossl("dec_aad");
    if (EVP_DecryptUpdate(cctx, pt, &len, rec + 5, (int)ct_len) != 1) die_ossl("dec_ct");
    if (EVP_CIPHER_CTX_ctrl(cctx, EVP_CTRL_GCM_SET_TAG, 16, (void *)(rec + 5 + ct_len)) != 1) die_ossl("dec_settag");
    if (EVP_DecryptFinal_ex(cctx, pt + len, &flen) != 1) die_ossl("dec_fin");
    EVP_CIPHER_CTX_free(cctx);
    size_t total = (size_t)(len + flen);
    while (total > 0 && pt[total - 1] == 0) total--;
    if (total == 0) { fprintf(stderr, "empty inner plaintext\n"); exit(3); }
    *out_inner_type = pt[total - 1];
    *out_pay_len = total - 1;
    return pt;
}

static int cmd_extract_key(const char *pem_path) {
    FILE *fp = fopen(pem_path, "r");
    if (!fp) { perror("fopen"); return 2; }
    EVP_PKEY *pkey = PEM_read_PrivateKey(fp, NULL, NULL, NULL);
    fclose(fp);
    if (!pkey) die_ossl("PEM_read_PrivateKey");
    size_t len = 0;
    if (EVP_PKEY_get_raw_private_key(pkey, NULL, &len) == 1 && len > 0) {
        unsigned char *buf = (unsigned char *)malloc(len);
        if (EVP_PKEY_get_raw_private_key(pkey, buf, &len) != 1) die_ossl("EVP_PKEY_get_raw_private_key");
        char *hx = bytes_to_hex(buf, len);
        printf("%s\n", hx);
        free(hx); free(buf); EVP_PKEY_free(pkey);
        return 0;
    }
    if (EVP_PKEY_get_octet_string_param(pkey, OSSL_PKEY_PARAM_PRIV_KEY, NULL, 0, &len) == 1 && len > 0) {
        unsigned char *buf = (unsigned char *)malloc(len);
        if (EVP_PKEY_get_octet_string_param(pkey, OSSL_PKEY_PARAM_PRIV_KEY, buf, len, &len) != 1)
            die_ossl("OSSL_PKEY_PARAM_PRIV_KEY");
        char *hx = bytes_to_hex(buf, len);
        printf("%s\n", hx);
        free(hx); free(buf); EVP_PKEY_free(pkey);
        return 0;
    }
    die_ossl("extract_key_unsupported");
    return 2;
}

/* Mode 1: OpenSSL 4.1.1 SSL_accept <-> SafrSSL Client (with optional live 70-test_sslrecords.t wire filters: NONE|test8|test10|test11|test16) */
static int cmd_ossl_server(int argc, char **argv) {
    if (argc != 24) { fprintf(stderr, "usage: ossl-server (22 args)\n"); return 2; }
    const char *bin = argv[2];
    const char *cert_pem = argv[3];
    const char *key_pem = argv[4];
    const char *ca_pem = argv[5];
    const char *groups = argv[6];
    const char *ciphers = argv[7];
    const char *alpn = argv[8];
    int min_proto = atoi(argv[9]);
    int max_proto = atoi(argv[10]);
    int req_mtls = atoi(argv[11]);
    const char *profile = argv[12];
    const char *s_group = argv[13];
    const char *s_alpn = argv[14];
    const char *sni = argv[15];
    const char *ca_der_hex = argv[16];
    const char *cli_alg = argv[17];
    const char *cli_cert_hex = argv[18];
    const char *cli_sk_hex = argv[19];
    const char *hrr_flag = argv[20];
    const char *app_send = argv[21];
    int key_update = atoi(argv[22]);
    const char *rec_filter = argv[23];

    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    if (!ctx) die_ossl("SSL_CTX_new");
    g_peer_alert_seen = 0; g_peer_alert_level = 0; g_peer_alert_desc = 0;
    SSL_CTX_set_info_callback(ctx, alert_info_cb);
    SSL_CTX_set_min_proto_version(ctx, min_proto == 12 ? TLS1_2_VERSION : TLS1_3_VERSION);
    SSL_CTX_set_max_proto_version(ctx, max_proto == 12 ? TLS1_2_VERSION : TLS1_3_VERSION);
    if (SSL_CTX_use_certificate_file(ctx, cert_pem, SSL_FILETYPE_PEM) != 1) die_ossl("use_cert");
    if (SSL_CTX_use_PrivateKey_file(ctx, key_pem, SSL_FILETYPE_PEM) != 1) die_ossl("use_key");
    if (strcmp(groups, "DEFAULT") != 0 && SSL_CTX_set1_groups_list(ctx, groups) != 1) die_ossl("set1_groups");
    if (strcmp(ciphers, "DEFAULT") != 0 && SSL_CTX_set_ciphersuites(ctx, ciphers) != 1) die_ossl("set_ciphersuites");
    g_alpn = alpn;
    SSL_CTX_set_alpn_select_cb(ctx, alpn_select_cb, NULL);
    if (req_mtls) {
        if (SSL_CTX_load_verify_locations(ctx, ca_pem, NULL) != 1) die_ossl("load_ca");
        SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);
    }

    SSL *ssl = SSL_new(ctx);
    BIO *rbio = BIO_new(BIO_s_mem());
    BIO *wbio = BIO_new(BIO_s_mem());
    SSL_set_bio(ssl, rbio, wbio);
    SSL_set_accept_state(ssl);

    char *a1[] = { (char *)bin, "--ossl-client", (char *)profile, (char *)s_group, (char *)s_alpn,
                   (char *)sni, (char *)ca_der_hex, (char *)cli_alg, (char *)cli_cert_hex, (char *)cli_sk_hex,
                   (char *)hrr_flag, "EMPTY", "EMPTY", "EMPTY", "0", NULL };
    CmdOut c1 = run_child(a1);
    if (c1.exit_code != 0 || strlen(c1.flight) == 0) {
        fprintf(stderr, "SafrSSL CH1 failed: %s\n", c1.hs_err);
        return 3;
    }

    feed_rbio_hex(rbio, c1.flight);
    int r = SSL_accept(ssl);
    if (r <= 0 && SSL_get_error(ssl, r) != SSL_ERROR_WANT_READ) {
        char *alert_hex = drain_wbio_hex(wbio);
        if (strlen(alert_hex) > 0) {
            char *af[] = { (char *)bin, "--ossl-client", (char *)profile, (char *)s_group, (char *)s_alpn,
                           (char *)sni, (char *)ca_der_hex, (char *)cli_alg, (char *)cli_cert_hex, (char *)cli_sk_hex,
                           (char *)hrr_flag, alert_hex, "EMPTY", (char *)app_send, "0", NULL };
            CmdOut cf = run_child(af);
            int rc = cf.exit_code;
            printf("REJECTED %s\n", cf.hs_err);
            free(alert_hex); free_cmd_out(&cf); free_cmd_out(&c1);
            SSL_free(ssl); SSL_CTX_free(ctx);
            return rc != 0 ? 0 : 5;
        }
        die_ossl("SSL_accept_step1");
    }
    char *s1_hex = drain_wbio_hex(wbio);

    /* Apply live 70-test_sslrecords.t wire filters to OpenSSL 4.1.1 Server Flight 1 */
    if (strcmp(rec_filter, "test8") == 0 || strcmp(rec_filter, "test10") == 0 || strcmp(rec_filter, "test11") == 0) {
        size_t s1_len = 0;
        unsigned char *s1_raw = hex_to_bytes(s1_hex, &s1_len);
        if (strcmp(rec_filter, "test11") == 0) {
            /* Test 11: DATA_AFTER_SERVER_HELLO — append 4 handshake bytes inside plaintext ServerHello record! */
            size_t sh_pay = ((size_t)s1_raw[3] << 8) | s1_raw[4];
            size_t sh_tot = 5 + sh_pay;
            unsigned char *mut = (unsigned char *)malloc(sh_tot + 4);
            memcpy(mut, s1_raw, sh_tot);
            size_t np = sh_pay + 4;
            mut[3] = (unsigned char)((np >> 8) & 0xFF);
            mut[4] = (unsigned char)(np & 0xFF);
            mut[sh_tot] = 8; mut[sh_tot + 1] = 0; mut[sh_tot + 2] = 0; mut[sh_tot + 3] = 0;
            free(s1_hex);
            s1_hex = bytes_to_hex(mut, sh_tot + 4);
            free(mut);
        } else {
            /* Find first encrypted record (outer type == 23) in OpenSSL's live Server flight */
            size_t pos = 0;
            while (pos + 5 <= s1_len) {
                size_t pl = ((size_t)s1_raw[pos + 3] << 8) | s1_raw[pos + 4];
                if (s1_raw[pos] == 23) {
                    if (strcmp(rec_filter, "test8") == 0) s1_raw[pos + 2] = 0x02;      /* change_version 0x0302 */
                    else if (strcmp(rec_filter, "test10") == 0) s1_raw[pos] = 22;     /* change_outer_record_type 22 */
                    break;
                }
                pos += 5 + pl;
            }
            free(s1_hex);
            s1_hex = bytes_to_hex(s1_raw, s1_len);
        }
        free(s1_raw);
    }

    char ku_str[4];
    snprintf(ku_str, sizeof(ku_str), "%d", key_update);
    char *a2[] = { (char *)bin, "--ossl-client", (char *)profile, (char *)s_group, (char *)s_alpn,
                   (char *)sni, (char *)ca_der_hex, (char *)cli_alg, (char *)cli_cert_hex, (char *)cli_sk_hex,
                   (char *)hrr_flag, s1_hex, "EMPTY", (char *)app_send, ku_str, NULL };
    CmdOut c2 = run_child(a2);
    if (c2.exit_code != 0) {
        if (strlen(c2.alert) > 0) {
            feed_rbio_hex(rbio, c2.alert);
            (void)SSL_accept(ssl);
        }
        if (g_peer_alert_seen) {
            printf("REJECTED %s peer_alert=%d:%d\n", c2.hs_err, g_peer_alert_level, g_peer_alert_desc);
        } else {
            printf("REJECTED %s\n", c2.hs_err);
        }
        free(s1_hex); free_cmd_out(&c1); free_cmd_out(&c2);
        SSL_free(ssl); SSL_CTX_free(ctx);
        return 0;
    }

    char *s2_hex = NULL;
    if (strstr(c2.state, "hrr=1") != NULL && strstr(c2.state, "done=false") != NULL) {
        feed_rbio_hex(rbio, c2.flight);
        r = SSL_accept(ssl);
        if (r <= 0 && SSL_get_error(ssl, r) != SSL_ERROR_WANT_READ) die_ossl("SSL_accept_hrr");
        s2_hex = drain_wbio_hex(wbio);

        char sh_ver_report[40];
        sh_ver_report[0] = '\0';
        if (strcmp(rec_filter, "test16") == 0) {
            /* Test 16: change_server_hello_version — mutate post-HRR plaintext ServerHello record version 0x0303 -> 0x0301! */
            size_t s2_len = 0;
            unsigned char *s2_raw = hex_to_bytes(s2_hex, &s2_len);
            if (!(s2_len >= 5 && s2_raw[0] == 22 && s2_raw[1] == 0x03 && s2_raw[2] == 0x03)) {
                fprintf(stderr, "Test 16 expected plaintext ServerHello record with version 0x0303, got type=%u ver=%02x%02x len=%zu\n",
                        s2_len >= 1 ? (unsigned)s2_raw[0] : 0u,
                        s2_len >= 2 ? (unsigned)s2_raw[1] : 0u,
                        s2_len >= 3 ? (unsigned)s2_raw[2] : 0u,
                        s2_len);
                free(s2_raw);
                return 8;
            }
            unsigned char orig_v1 = s2_raw[1], orig_v2 = s2_raw[2];
            s2_raw[1] = 0x03; s2_raw[2] = 0x01;
            free(s2_hex);
            s2_hex = bytes_to_hex(s2_raw, s2_len);
            free(s2_raw);
            if (strlen(s2_hex) < 6) {
                free(s2_hex);
                return 8;
            }
            snprintf(sh_ver_report, sizeof(sh_ver_report), "sh_ver_mutated=%02x%02x->%.2s%.2s",
                     (unsigned)orig_v1, (unsigned)orig_v2, s2_hex + 2, s2_hex + 4);
        }

        char *a3[] = { (char *)bin, "--ossl-client", (char *)profile, (char *)s_group, (char *)s_alpn,
                       (char *)sni, (char *)ca_der_hex, (char *)cli_alg, (char *)cli_cert_hex, (char *)cli_sk_hex,
                       (char *)hrr_flag, s1_hex, s2_hex, (char *)app_send, "0", NULL };
        CmdOut c3 = run_child(a3);
        if (c3.exit_code != 0 || strstr(c3.state, "done=true") == NULL) {
            fprintf(stderr, "SafrSSL HRR flight2 failed: %s %s\n", c3.hs_err, c3.state);
            return 6;
        }
        feed_rbio_hex(rbio, c3.flight);
        if (SSL_accept(ssl) != 1) die_ossl("SSL_accept_hrr_complete");
        char rbuf[256];
        int rn = SSL_read(ssl, rbuf, sizeof(rbuf) - 1);
        if (rn <= 0) die_ossl("SSL_read_hrr");
        rbuf[rn] = '\0';
        if (strcmp(rbuf, app_send) != 0) {
            fprintf(stderr, "HRR app mismatch: got '%s' want '%s'\n", rbuf, app_send);
            return 7;
        }
        if (sh_ver_report[0] != '\0') {
            printf("OK_HRR %s cipher=%s recv=%s %s\n", sh_ver_report, SSL_get_cipher_name(ssl), rbuf, c3.state);
        } else {
            printf("OK_HRR cipher=%s recv=%s %s\n", SSL_get_cipher_name(ssl), rbuf, c3.state);
        }
        free(s2_hex); free_cmd_out(&c3);
    } else {
        feed_rbio_hex(rbio, c2.flight);
        if (SSL_accept(ssl) != 1) die_ossl("SSL_accept_complete");
        char rbuf[256];
        int rn = SSL_read(ssl, rbuf, sizeof(rbuf) - 1);
        if (rn <= 0) die_ossl("SSL_read_1rtt");
        rbuf[rn] = '\0';
        if (strcmp(rbuf, app_send) != 0) {
            fprintf(stderr, "1RTT app mismatch: got '%s' want '%s'\n", rbuf, app_send);
            return 7;
        }
        if (key_update) {
            char tmp[16];
            int kr = SSL_read(ssl, tmp, sizeof(tmp));
            if (kr > 0 || (kr <= 0 && SSL_get_error(ssl, kr) != SSL_ERROR_WANT_READ)) die_ossl("SSL_read_ku");
            const char *reply = "OSSL_POSTKU_OK";
            if (SSL_write(ssl, reply, (int)strlen(reply)) != (int)strlen(reply)) die_ossl("SSL_write_ku");
            s2_hex = drain_wbio_hex(wbio);
            char *a3[] = { (char *)bin, "--ossl-client", (char *)profile, (char *)s_group, (char *)s_alpn,
                           (char *)sni, (char *)ca_der_hex, (char *)cli_alg, (char *)cli_cert_hex, (char *)cli_sk_hex,
                           (char *)hrr_flag, s1_hex, s2_hex, (char *)app_send, "1", NULL };
            CmdOut c3 = run_child(a3);
            if (c3.exit_code != 0) { fprintf(stderr, "SafrSSL KU failed: %s\n", c3.hs_err); return 8; }
            size_t alen = 0;
            unsigned char *adec = hex_to_bytes(c3.appdata, &alen);
            if (alen != strlen(reply) || memcmp(adec, reply, alen) != 0) {
                fprintf(stderr, "KU reply mismatch\n"); return 8;
            }
            free(adec);
            feed_rbio_hex(rbio, c3.flight);
            rn = SSL_read(ssl, rbuf, sizeof(rbuf) - 1);
            if (rn <= 0) die_ossl("SSL_read_postku");
            rbuf[rn] = '\0';
            char want_post[256];
            snprintf(want_post, sizeof(want_post), "POSTKU:%s", app_send);
            if (strcmp(rbuf, want_post) != 0) {
                fprintf(stderr, "post-KU mismatch: got '%s' want '%s'\n", rbuf, want_post);
                return 8;
            }
            printf("OK_KU cipher=%s postku=%s %s\n", SSL_get_cipher_name(ssl), rbuf, c3.state);
            free(s2_hex); free_cmd_out(&c3);
        } else {
            const char *reply = "OSSL_SRV_OK";
            if (SSL_write(ssl, reply, (int)strlen(reply)) != (int)strlen(reply)) die_ossl("SSL_write_1rtt");
            s2_hex = drain_wbio_hex(wbio);
            char *a3[] = { (char *)bin, "--ossl-client", (char *)profile, (char *)s_group, (char *)s_alpn,
                           (char *)sni, (char *)ca_der_hex, (char *)cli_alg, (char *)cli_cert_hex, (char *)cli_sk_hex,
                           (char *)hrr_flag, s1_hex, s2_hex, (char *)app_send, "0", NULL };
            CmdOut c3 = run_child(a3);
            if (c3.exit_code != 0) { fprintf(stderr, "SafrSSL app read failed: %s\n", c3.hs_err); return 8; }
            size_t alen = 0;
            unsigned char *adec = hex_to_bytes(c3.appdata, &alen);
            if (alen != strlen(reply) || memcmp(adec, reply, alen) != 0) {
                fprintf(stderr, "1RTT reply mismatch (got len %zu)\n", alen); return 8;
            }
            free(adec);
            printf("OK_1RTT cipher=%s recv=%s %s\n", SSL_get_cipher_name(ssl), rbuf, c2.state);
            free(s2_hex); free_cmd_out(&c3);
        }
    }

    free(s1_hex); free_cmd_out(&c1); free_cmd_out(&c2);
    SSL_free(ssl);
    SSL_CTX_free(ctx);
    return 0;
}

/* Mode 2: OpenSSL 4.1.1 SSL_connect <-> SafrSSL Server (with optional HRR, mTLS, PSK resumption+replay, AND live 70-test_sslrecords.t AEAD filters!) */
static int cmd_ossl_client(int argc, char **argv) {
    if (argc != 22) { fprintf(stderr, "usage: ossl-client (20 args)\n"); return 2; }
    const char *bin = argv[2];
    const char *ca_pem = argv[3];
    const char *cli_cert_pem = argv[4];
    const char *cli_key_pem = argv[5];
    const char *groups = argv[6];
    const char *ciphers = argv[7];
    const char *alpn = argv[8];
    const char *sni = argv[9];
    int min_proto = atoi(argv[10]);
    int max_proto = atoi(argv[11]);
    const char *profile = argv[12];
    const char *srv_alg = argv[13];
    const char *srv_cert_hex = argv[14];
    const char *srv_sk_hex = argv[15];
    const char *srv_alpn = argv[16];
    const char *mtls_ca_hex = argv[17];
    const char *hrr_ck_hex = argv[18];
    const char *app_reply = argv[19];
    int issue_ticket = atoi(argv[20]);
    const char *rec_filter = argv[21]; /* NONE | test9 | test12 | test13 | test14 | test15 */

    g_cli_hs_secret_len = 0;
    g_srv_hs_secret_len = 0;
    g_srv_ap_secret_len = 0;
    g_cli_ap_secret_len = 0;
    g_peer_alert_seen = 0; g_peer_alert_level = 0; g_peer_alert_desc = 0;

    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    if (!ctx) die_ossl("SSL_CTX_new");
    SSL_CTX_set_info_callback(ctx, alert_info_cb);
    SSL_CTX_set_min_proto_version(ctx, min_proto == 12 ? TLS1_2_VERSION : TLS1_3_VERSION);
    SSL_CTX_set_max_proto_version(ctx, max_proto == 12 ? TLS1_2_VERSION : TLS1_3_VERSION);
    if (SSL_CTX_load_verify_locations(ctx, ca_pem, NULL) != 1) die_ossl("load_ca");
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
    if (strcmp(groups, "DEFAULT") != 0 && SSL_CTX_set1_groups_list(ctx, groups) != 1) die_ossl("set1_groups");
    if (strcmp(ciphers, "DEFAULT") != 0 && SSL_CTX_set_ciphersuites(ctx, ciphers) != 1) die_ossl("set_ciphersuites");
    if (strcmp(cli_cert_pem, "NONE") != 0) {
        if (SSL_CTX_use_certificate_file(ctx, cli_cert_pem, SSL_FILETYPE_PEM) != 1) die_ossl("cli_cert");
        if (SSL_CTX_use_PrivateKey_file(ctx, cli_key_pem, SSL_FILETYPE_PEM) != 1) die_ossl("cli_key");
    }
    if (issue_ticket) {
        SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_CLIENT);
        SSL_CTX_sess_set_new_cb(ctx, new_session_cb);
    }
    if (strcmp(rec_filter, "NONE") != 0) {
        SSL_CTX_set_keylog_callback(ctx, keylog_cb);
    }

    SSL *ssl = SSL_new(ctx);
    BIO *rbio = BIO_new(BIO_s_mem());
    BIO *wbio = BIO_new(BIO_s_mem());
    SSL_set_bio(ssl, rbio, wbio);
    SSL_set_connect_state(ssl);
    SSL_set_tlsext_host_name(ssl, sni);
    X509_VERIFY_PARAM_set1_host(SSL_get0_param(ssl), sni, 0);
    if (strcmp(alpn, "NONE") != 0) {
        unsigned char abuf[64];
        size_t al = strlen(alpn);
        abuf[0] = (unsigned char)al;
        memcpy(abuf + 1, alpn, al);
        SSL_set_alpn_protos(ssl, abuf, (unsigned int)(al + 1));
    }

    int r = SSL_connect(ssl);
    if (r <= 0 && SSL_get_error(ssl, r) != SSL_ERROR_WANT_READ) die_ossl("SSL_connect_ch1");
    char *ch1_hex = drain_wbio_hex(wbio);

    char *s1_args[] = { (char *)bin, "--ossl-server", (char *)profile, (char *)srv_alg,
                        (char *)srv_cert_hex, (char *)srv_sk_hex, (char *)srv_alpn,
                        (char *)mtls_ca_hex, (char *)hrr_ck_hex, ch1_hex, "EMPTY", "EMPTY",
                        "EMPTY", "0", NULL };
    CmdOut s1 = run_child(s1_args);
    if (s1.exit_code != 0) {
        if (strlen(s1.alert) > 0) {
            feed_rbio_hex(rbio, s1.alert);
            (void)SSL_connect(ssl);
        }
        if (g_peer_alert_seen) {
            printf("REJECTED %s peer_alert=%d:%d\n", s1.hs_err, g_peer_alert_level, g_peer_alert_desc);
        } else {
            printf("REJECTED %s\n", s1.hs_err);
        }
        free(ch1_hex); free_cmd_out(&s1);
        SSL_free(ssl); SSL_CTX_free(ctx);
        return 0;
    }

    char *c2_hex = NULL;
    char *c3_hex = NULL;
    if (strstr(s1.state, "hrr=1") != NULL) {
        feed_rbio_hex(rbio, s1.flight);
        r = SSL_connect(ssl);
        if (r <= 0 && SSL_get_error(ssl, r) != SSL_ERROR_WANT_READ) die_ossl("SSL_connect_hrr");
        c2_hex = drain_wbio_hex(wbio);

        char *s2_args[] = { (char *)bin, "--ossl-server", (char *)profile, (char *)srv_alg,
                            (char *)srv_cert_hex, (char *)srv_sk_hex, (char *)srv_alpn,
                            (char *)mtls_ca_hex, (char *)hrr_ck_hex, ch1_hex, c2_hex, "EMPTY",
                            "EMPTY", "0", NULL };
        CmdOut s2 = run_child(s2_args);
        if (s2.exit_code != 0) { fprintf(stderr, "SafrSSL HRR CH2 failed: %s\n", s2.hs_err); return 6; }

        feed_rbio_hex(rbio, s2.flight);
        if (SSL_connect(ssl) != 1) die_ossl("SSL_connect_hrr_complete");
        if (SSL_get_verify_result(ssl) != X509_V_OK) die_ossl("verify_result_hrr");
        const char *cmsg = "OSSL_CLI_HRR";
        if (SSL_write(ssl, cmsg, (int)strlen(cmsg)) != (int)strlen(cmsg)) die_ossl("SSL_write_hrr");
        c3_hex = drain_wbio_hex(wbio);

        char *s3_args[] = { (char *)bin, "--ossl-server", (char *)profile, (char *)srv_alg,
                            (char *)srv_cert_hex, (char *)srv_sk_hex, (char *)srv_alpn,
                            (char *)mtls_ca_hex, (char *)hrr_ck_hex, ch1_hex, c2_hex, c3_hex,
                            (char *)app_reply, "0", NULL };
        CmdOut s3 = run_child(s3_args);
        if (s3.exit_code != 0) { fprintf(stderr, "SafrSSL HRR fin failed: %s\n", s3.hs_err); return 6; }
        size_t alen = 0;
        unsigned char *adec = hex_to_bytes(s3.appdata, &alen);
        if (alen != strlen(cmsg) || memcmp(adec, cmsg, alen) != 0) {
            fprintf(stderr, "HRR cli app mismatch\n"); return 7;
        }
        free(adec);
        feed_rbio_hex(rbio, s3.flight);
        char rbuf[256];
        int rn = SSL_read(ssl, rbuf, sizeof(rbuf) - 1);
        if (rn <= 0) die_ossl("SSL_read_hrr_reply");
        rbuf[rn] = '\0';
        if (strcmp(rbuf, app_reply) != 0) { fprintf(stderr, "HRR reply mismatch\n"); return 7; }
        printf("OK_HRR cipher=%s reply=%s %s\n", SSL_get_cipher_name(ssl), rbuf, s3.state);
        free_cmd_out(&s2); free_cmd_out(&s3);
    } else if (strcmp(rec_filter, "NONE") != 0) {
        /* Live 70-test_sslrecords.t AEAD MITM proxy over OpenSSL 4.1.1 SSL_connect <-> SafrSSL Server! */
        feed_rbio_hex(rbio, s1.flight);
        if (SSL_connect(ssl) != 1) die_ossl("SSL_connect_recfilter");
        if (SSL_get_verify_result(ssl) != X509_V_OK) die_ossl("verify_result_recfilter");
        if (g_cli_hs_secret_len != 48 || g_cli_ap_secret_len != 48) {
            fprintf(stderr, "keylog did not capture 48B SHA-384 secrets (hs=%zu ap=%zu)\n", g_cli_hs_secret_len, g_cli_ap_secret_len);
            return 10;
        }
        c2_hex = drain_wbio_hex(wbio); /* [optional CCS] || ClientFinished (seq=0 under CLIENT_HANDSHAKE_TRAFFIC_SECRET) */

        unsigned char hs_key[32], hs_iv[12], ap_key[32], ap_iv[12];
        hkdf_expand_label_sha384(g_cli_hs_secret, 48, "key", hs_key, 32);
        hkdf_expand_label_sha384(g_cli_hs_secret, 48, "iv", hs_iv, 12);
        hkdf_expand_label_sha384(g_cli_ap_secret, 48, "key", ap_key, 32);
        hkdf_expand_label_sha384(g_cli_ap_secret, 48, "iv", ap_iv, 12);

        if (strcmp(rec_filter, "test12") == 0) {
            /* Test 12: DATA_AFTER_FINISHED — decrypt OpenSSL's live ClientFinished, append 5B KeyUpdate, re-seal! */
            size_t c2_len = 0;
            unsigned char *c2_raw = hex_to_bytes(c2_hex, &c2_len);
            size_t pos = 0;
            while (pos + 5 <= c2_len && c2_raw[pos] == 20) {
                pos += 5 + (((size_t)c2_raw[pos + 3] << 8) | c2_raw[pos + 4]);
            }
            size_t fin_rec_len = 5 + (((size_t)c2_raw[pos + 3] << 8) | c2_raw[pos + 4]);
            unsigned char itype = 0;
            size_t fin_pay_len = 0;
            unsigned char *fin_pt = aead_open_tls13_record(hs_key, hs_iv, 0, c2_raw + pos, fin_rec_len, &itype, &fin_pay_len);
            unsigned char *coal = (unsigned char *)malloc(fin_pay_len + 5);
            memcpy(coal, fin_pt, fin_pay_len);
            coal[fin_pay_len] = 0x18; coal[fin_pay_len + 1] = 0; coal[fin_pay_len + 2] = 0; coal[fin_pay_len + 3] = 1; coal[fin_pay_len + 4] = 0;
            size_t bad_len = 0;
            unsigned char *bad_rec = aead_seal_tls13_record(hs_key, hs_iv, 0, 22, coal, fin_pay_len + 5, &bad_len);
            char *bad_hex = bytes_to_hex(bad_rec, bad_len);

            char *t12_args[] = { (char *)bin, "--ossl-server", (char *)profile, (char *)srv_alg,
                                 (char *)srv_cert_hex, (char *)srv_sk_hex, (char *)srv_alpn,
                                 (char *)mtls_ca_hex, (char *)hrr_ck_hex, ch1_hex, bad_hex, "EMPTY",
                                 "EMPTY", "0", NULL };
            CmdOut s2 = run_child(t12_args);
            int pa_lvl = 0, pa_desc = 0;
            if (strlen(s2.alert) > 0 && g_srv_ap_secret_len == 48) {
                /* Post-ServerFinished, SafrSSL switches server write keys to SERVER_TRAFFIC_SECRET_0 (seq=0; SafrSSL#79 4f3221e). */
                unsigned char sap_k[32], sap_iv[12];
                hkdf_expand_label_sha384(g_srv_ap_secret, 48, "key", sap_k, 32);
                hkdf_expand_label_sha384(g_srv_ap_secret, 48, "iv", sap_iv, 12);
                size_t alen = 0;
                unsigned char *araw = hex_to_bytes(s2.alert, &alen);
                unsigned char a_itype = 0;
                size_t a_plen = 0;
                unsigned char *apt = aead_open_tls13_record(sap_k, sap_iv, 0, araw, alen, &a_itype, &a_plen);
                if (a_itype == 21 && a_plen == 2) { pa_lvl = apt[0]; pa_desc = apt[1]; }
                free(apt); free(araw);
            }
            printf("FILTER_TEST12 rc=%d %s peer_alert=%d:%d\n", s2.exit_code, s2.hs_err, pa_lvl, pa_desc);
            free(fin_pt); free(coal); free(bad_rec); free(bad_hex); free(c2_raw); free_cmd_out(&s2);
        } else {
            /* Tests 9, 13, 14, 15: feed real OpenSSL ClientFinished (c2_hex) then inject exact 70-test_sslrecords.t record(s) under CLIENT_TRAFFIC_SECRET_0 (seq=0..2)! */
            unsigned char *inj = NULL;
            size_t inj_len = 0;
            if (strcmp(rec_filter, "test9") == 0) {
                /* Test 9: unrecognized inner content type 0xFF sealed under real CLIENT_TRAFFIC_SECRET_0! */
                unsigned char b[1] = { 0x01 };
                inj = aead_seal_tls13_record(ap_key, ap_iv, 0, 0xFF, b, 1, &inj_len);
            } else if (strcmp(rec_filter, "test13") == 0) {
                /* Test 13: DATA_AFTER_KEY_UPDATE — two KeyUpdate messages coalesced in ONE encrypted handshake record */
                unsigned char ku2[10] = { 0x18, 0, 0, 1, 0, 0x18, 0, 0, 1, 0 };
                inj = aead_seal_tls13_record(ap_key, ap_iv, 0, 22, ku2, 10, &inj_len);
            } else if (strcmp(rec_filter, "test14") == 0) {
                /* Test 14: DATA_BETWEEN_KEY_UPDATE — 1B partial KeyUpdate + empty app_data + 4B KeyUpdate tail (70-test_sslrecords.t lines 604-660) */
                unsigned char p1[1] = { 0x18 };
                unsigned char p3[4] = { 0, 0, 1, 0 };
                size_t l1 = 0, l2 = 0, l3 = 0;
                unsigned char *r1 = aead_seal_tls13_record(ap_key, ap_iv, 0, 22, p1, 1, &l1);
                unsigned char *r2 = aead_seal_tls13_record(ap_key, ap_iv, 1, 23, NULL, 0, &l2);
                unsigned char *r3 = aead_seal_tls13_record(ap_key, ap_iv, 2, 22, p3, 4, &l3);
                inj_len = l1 + l2 + l3;
                inj = (unsigned char *)malloc(inj_len);
                memcpy(inj, r1, l1); memcpy(inj + l1, r2, l2); memcpy(inj + l1 + l2, r3, l3);
                free(r1); free(r2); free(r3);
            } else if (strcmp(rec_filter, "test15") == 0) {
                /* Test 15: NO_DATA_BETWEEN_KEY_UPDATE — 1B partial KeyUpdate + 4B KeyUpdate tail (MUST succeed!) */
                unsigned char p1[1] = { 0x18 };
                unsigned char p2[4] = { 0, 0, 1, 0 };
                size_t l1 = 0, l2 = 0;
                unsigned char *r1 = aead_seal_tls13_record(ap_key, ap_iv, 0, 22, p1, 1, &l1);
                unsigned char *r2 = aead_seal_tls13_record(ap_key, ap_iv, 1, 22, p2, 4, &l2);
                inj_len = l1 + l2;
                inj = (unsigned char *)malloc(inj_len);
                memcpy(inj, r1, l1); memcpy(inj + l1, r2, l2);
                free(r1); free(r2);
            }
            char *inj_hex = bytes_to_hex(inj, inj_len);
            char *tf_args[] = { (char *)bin, "--ossl-server", (char *)profile, (char *)srv_alg,
                                (char *)srv_cert_hex, (char *)srv_sk_hex, (char *)srv_alpn,
                                (char *)mtls_ca_hex, (char *)hrr_ck_hex, ch1_hex, c2_hex, inj_hex,
                                "EMPTY", "0", NULL };
            CmdOut s3 = run_child(tf_args);
            if (strcmp(rec_filter, "test15") == 0) {
                printf("FILTER_TEST15 rc=%d %s\n", s3.exit_code, s3.state);
            } else {
                if (strlen(s3.alert) > 0) {
                    feed_rbio_hex(rbio, s3.alert);
                    char tmpb[16];
                    (void)SSL_read(ssl, tmpb, sizeof(tmpb));
                }
                printf("FILTER_%s rc=%d %s peer_alert=%d:%d\n", rec_filter, s3.exit_code, s3.hs_err, g_peer_alert_level, g_peer_alert_desc);
            }
            free(inj); free(inj_hex); free_cmd_out(&s3);
        }
    } else {
        feed_rbio_hex(rbio, s1.flight);
        if (SSL_connect(ssl) != 1) die_ossl("SSL_connect_complete");
        if (SSL_get_verify_result(ssl) != X509_V_OK) die_ossl("verify_result");
        const char *cmsg = "OSSL_CLI_OK";
        if (SSL_write(ssl, cmsg, (int)strlen(cmsg)) != (int)strlen(cmsg)) die_ossl("SSL_write");
        c2_hex = drain_wbio_hex(wbio);

        char tflag[4];
        snprintf(tflag, sizeof(tflag), "%d", issue_ticket);
        char *s2_args[] = { (char *)bin, "--ossl-server", (char *)profile, (char *)srv_alg,
                            (char *)srv_cert_hex, (char *)srv_sk_hex, (char *)srv_alpn,
                            (char *)mtls_ca_hex, (char *)hrr_ck_hex, ch1_hex, c2_hex, "EMPTY",
                            (char *)app_reply, tflag, NULL };
        CmdOut s2 = run_child(s2_args);
        if (s2.exit_code != 0) { fprintf(stderr, "SafrSSL server fin failed: %s\n", s2.hs_err); return 6; }
        size_t alen = 0;
        unsigned char *adec = hex_to_bytes(s2.appdata, &alen);
        if (alen != strlen(cmsg) || memcmp(adec, cmsg, alen) != 0) {
            fprintf(stderr, "1RTT cli app mismatch (got len %zu)\n", alen); return 7;
        }
        free(adec);
        feed_rbio_hex(rbio, s2.flight);
        char rbuf[256];
        int rn = SSL_read(ssl, rbuf, sizeof(rbuf) - 1);
        if (rn <= 0) die_ossl("SSL_read_reply");
        rbuf[rn] = '\0';
        if (strcmp(rbuf, app_reply) != 0) { fprintf(stderr, "1RTT reply mismatch\n"); return 7; }

        if (issue_ticket) {
            if (!g_saved_session) { fprintf(stderr, "No OpenSSL SSL_SESSION received from NewSessionTicket!\n"); return 9; }
            SSL_SESSION *sess_replay = SSL_SESSION_dup(g_saved_session);
            if (!sess_replay) die_ossl("SSL_SESSION_dup");

            SSL *ssl2 = SSL_new(ctx);
            BIO *r2 = BIO_new(BIO_s_mem());
            BIO *w2 = BIO_new(BIO_s_mem());
            SSL_set_bio(ssl2, r2, w2);
            SSL_set_connect_state(ssl2);
            SSL_set_tlsext_host_name(ssl2, sni);
            X509_VERIFY_PARAM_set1_host(SSL_get0_param(ssl2), sni, 0);
            SSL_set_session(ssl2, g_saved_session);
            int r2s = SSL_connect(ssl2);
            if (r2s <= 0 && SSL_get_error(ssl2, r2s) != SSL_ERROR_WANT_READ) die_ossl("SSL_connect_res_ch1");
            char *res_ch1 = drain_wbio_hex(w2);

            char *r_args1[] = { (char *)bin, "--ossl-server-resume", (char *)srv_cert_hex, (char *)srv_sk_hex,
                                ch1_hex, c2_hex, res_ch1, "EMPTY", "EMPTY", "EMPTY", NULL };
            CmdOut rs1 = run_child(r_args1);
            if (rs1.exit_code != 0 || strstr(rs1.state, "psk=true") == NULL) {
                fprintf(stderr, "SafrSSL server resume SH failed: %s %s\n", rs1.hs_err, rs1.state); return 9;
            }
            feed_rbio_hex(r2, rs1.flight);
            if (SSL_connect(ssl2) != 1) die_ossl("SSL_connect_res_complete");
            if (SSL_session_reused(ssl2) != 1) {
                fprintf(stderr, "OpenSSL SSL_session_reused(ssl2) != 1!\n"); return 9;
            }
            const char *rmsg = "OSSL_RESUMED";
            if (SSL_write(ssl2, rmsg, (int)strlen(rmsg)) != (int)strlen(rmsg)) die_ossl("SSL_write_res");
            char *res_c2 = drain_wbio_hex(w2);

            SSL *ssl3 = SSL_new(ctx);
            BIO *r3 = BIO_new(BIO_s_mem());
            BIO *w3 = BIO_new(BIO_s_mem());
            SSL_set_bio(ssl3, r3, w3);
            SSL_set_connect_state(ssl3);
            SSL_set_tlsext_host_name(ssl3, sni);
            SSL_set_session(ssl3, sess_replay);
            int r3s = SSL_connect(ssl3);
            if (r3s <= 0 && SSL_get_error(ssl3, r3s) != SSL_ERROR_WANT_READ) die_ossl("SSL_connect_replay");
            char *rep_ch1 = drain_wbio_hex(w3);
            SSL_SESSION_free(sess_replay);

            char *r_args2[] = { (char *)bin, "--ossl-server-resume", (char *)srv_cert_hex, (char *)srv_sk_hex,
                                ch1_hex, c2_hex, res_ch1, res_c2, rep_ch1, "RES_REPLY", NULL };
            CmdOut rs2 = run_child(r_args2);
            if (rs2.exit_code != 0 || strstr(rs2.state, "replay=REPLAY_REJECTED_47") == NULL) {
                fprintf(stderr, "SafrSSL server resume/replay failed: %s %s\n", rs2.hs_err, rs2.state); return 9;
            }
            size_t ralen = 0;
            unsigned char *rad = hex_to_bytes(rs2.appdata, &ralen);
            if (ralen != strlen(rmsg) || memcmp(rad, rmsg, ralen) != 0) {
                fprintf(stderr, "Resumed app mismatch\n"); return 9;
            }
            free(rad);
            feed_rbio_hex(r2, rs2.flight);
            char rbuf2[256];
            int rn2 = SSL_read(ssl2, rbuf2, sizeof(rbuf2) - 1);
            if (rn2 <= 0) die_ossl("SSL_read_res_reply");
            rbuf2[rn2] = '\0';
            if (strcmp(rbuf2, "RES_REPLY") != 0) { fprintf(stderr, "Resumed reply mismatch\n"); return 9; }

            printf("OK_RESUME cipher=%s reused=1 reply=%s %s\n", SSL_get_cipher_name(ssl2), rbuf2, rs2.state);
            free(res_ch1); free(res_c2); free(rep_ch1);
            free_cmd_out(&rs1); free_cmd_out(&rs2);
            SSL_free(ssl2); SSL_free(ssl3);
            SSL_SESSION_free(g_saved_session); g_saved_session = NULL;
        } else {
            printf("OK_1RTT cipher=%s reply=%s %s\n", SSL_get_cipher_name(ssl), rbuf, s2.state);
        }
        free_cmd_out(&s2);
    }

    free(ch1_hex); free(c2_hex); free(c3_hex);
    free_cmd_out(&s1);
    SSL_free(ssl);
    SSL_CTX_free(ctx);
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 2) { fprintf(stderr, "missing subcommand\n"); return 2; }
    if (strcmp(argv[1], "version") == 0) { printf("%s\n", OpenSSL_version(OPENSSL_VERSION)); return 0; }
    if (strcmp(argv[1], "extract-key") == 0 && argc == 3) return cmd_extract_key(argv[2]);
    if (strcmp(argv[1], "ossl-server") == 0) return cmd_ossl_server(argc, argv);
    if (strcmp(argv[1], "ossl-client") == 0) return cmd_ossl_client(argc, argv);
    fprintf(stderr, "unknown subcommand\n");
    return 2;
}
EOF

"$CC_BIN" -O2 -Wall -Wextra -o "$WORKDIR/ossl_tls13_interop" "$WORKDIR/ossl_tls13_interop.c" -lssl -lcrypto
echo "OSSL_HELPER_BIN_SHA256=$(sha256sum "$WORKDIR/ossl_tls13_interop" | awk '{print $1}')"
echo "OPENSSL_LIBSSL_VERSION=$("$WORKDIR/ossl_tls13_interop" version)"

to_hex_file() { od -An -tx1 -v "$1" | tr -d ' \n'; }
CA_DER_HEX="$(to_hex_file "$WORKDIR/ca.der")"
SRV65_DER_HEX="$(to_hex_file "$WORKDIR/srv65.der")"
SRV44_DER_HEX="$(to_hex_file "$WORKDIR/srv44.der")"
SRV87_DER_HEX="$(to_hex_file "$WORKDIR/srv87.der")"
SRVSLH_DER_HEX="$(to_hex_file "$WORKDIR/srvslh.der")"
CLI65_DER_HEX="$(to_hex_file "$WORKDIR/cli65.der")"
SRV65_SK_HEX="$("$WORKDIR/ossl_tls13_interop" extract-key "$WORKDIR/srv65.key")"
SRV44_SK_HEX="$("$WORKDIR/ossl_tls13_interop" extract-key "$WORKDIR/srv44.key")"
SRV87_SK_HEX="$("$WORKDIR/ossl_tls13_interop" extract-key "$WORKDIR/srv87.key")"
SRVSLH_SK_HEX="$("$WORKDIR/ossl_tls13_interop" extract-key "$WORKDIR/srvslh.key")"
CLI65_SK_HEX="$("$WORKDIR/ossl_tls13_interop" extract-key "$WORKDIR/cli65.key")"

# =========================================================================
# 5. Live Bidirectional Interop: SafrSSL Client <-> OpenSSL 4.1.1 SSL_accept (11)
# =========================================================================

OUT="$("$WORKDIR/ossl_tls13_interop" ossl-server "$BIN" "$WORKDIR/srv65.pem" "$WORKDIR/srv65.key" "$WORKDIR/ca.pem" \
    "X25519MLKEM768" "TLS_AES_256_GCM_SHA384" "h2" 13 13 0 \
    "default" "x25519mlkem768" "h2" "pq.safrssl.example" "$CA_DER_HEX" "NONE" "EMPTY" "EMPTY" "0" "HELLO_OSSL_SRV" 0 "NONE")"
assert_contains "ossl_srv_x25519mlkem768_mldsa65_h2" "$OUT" "OK_1RTT cipher=TLS_AES_256_GCM_SHA384 recv=HELLO_OSSL_SRV"

OUT="$("$WORKDIR/ossl_tls13_interop" ossl-server "$BIN" "$WORKDIR/srv44.pem" "$WORKDIR/srv44.key" "$WORKDIR/ca.pem" \
    "X25519MLKEM768" "TLS_AES_256_GCM_SHA384" "NONE" 13 13 0 \
    "default" "x25519mlkem768" "NONE" "mldsa44.safrssl.example" "$CA_DER_HEX" "NONE" "EMPTY" "EMPTY" "0" "HELLO_MLDSA44" 0 "NONE")"
assert_contains "ossl_srv_x25519mlkem768_mldsa44" "$OUT" "OK_1RTT cipher=TLS_AES_256_GCM_SHA384 recv=HELLO_MLDSA44"

OUT="$("$WORKDIR/ossl_tls13_interop" ossl-server "$BIN" "$WORKDIR/srv87.pem" "$WORKDIR/srv87.key" "$WORKDIR/ca.pem" \
    "MLKEM1024" "TLS_AES_256_GCM_SHA384" "NONE" 13 13 0 \
    "cnsa20" "mlkem1024" "NONE" "cnsa.safrssl.example" "$CA_DER_HEX" "NONE" "EMPTY" "EMPTY" "0" "HELLO_CNSA_SRV" 0 "NONE")"
assert_contains "ossl_srv_cnsa20_mlkem1024_mldsa87" "$OUT" "OK_1RTT cipher=TLS_AES_256_GCM_SHA384 recv=HELLO_CNSA_SRV"

OUT="$("$WORKDIR/ossl_tls13_interop" ossl-server "$BIN" "$WORKDIR/srvslh.pem" "$WORKDIR/srvslh.key" "$WORKDIR/ca.pem" \
    "MLKEM768" "TLS_CHACHA20_POLY1305_SHA256" "NONE" 13 13 0 \
    "default" "mlkem768" "NONE" "slh.safrssl.example" "$CA_DER_HEX" "NONE" "EMPTY" "EMPTY" "0" "HELLO_SLH_SRV" 0 "NONE")"
assert_contains "ossl_srv_mlkem768_slhdsa_chacha20" "$OUT" "OK_1RTT cipher=TLS_CHACHA20_POLY1305_SHA256 recv=HELLO_SLH_SRV"

OUT="$("$WORKDIR/ossl_tls13_interop" ossl-server "$BIN" "$WORKDIR/srv87.pem" "$WORKDIR/srv87.key" "$WORKDIR/ca.pem" \
    "MLKEM1024" "TLS_AES_256_GCM_SHA384" "NONE" 13 13 0 \
    "default" "x25519mlkem768" "NONE" "cnsa.safrssl.example" "$CA_DER_HEX" "NONE" "EMPTY" "EMPTY" "1" "HELLO_HRR_OSSL" 0 "NONE")"
assert_contains "ossl_srv_live_hrr_mlkem1024" "$OUT" "OK_HRR cipher=TLS_AES_256_GCM_SHA384 recv=HELLO_HRR_OSSL"

OUT="$("$WORKDIR/ossl_tls13_interop" ossl-server "$BIN" "$WORKDIR/srv65.pem" "$WORKDIR/srv65.key" "$WORKDIR/ca.pem" \
    "X25519MLKEM768" "TLS_AES_256_GCM_SHA384" "NONE" 13 13 0 \
    "default" "x25519mlkem768" "NONE" "pq.safrssl.example" "$CA_DER_HEX" "NONE" "EMPTY" "EMPTY" "0" "KU_DATA" 1 "NONE")"
assert_contains "ossl_srv_live_keyupdate_bidirectional" "$OUT" "OK_KU cipher=TLS_AES_256_GCM_SHA384 postku=POSTKU:KU_DATA"

OUT="$("$WORKDIR/ossl_tls13_interop" ossl-server "$BIN" "$WORKDIR/srv65.pem" "$WORKDIR/srv65.key" "$WORKDIR/ca.pem" \
    "X25519MLKEM768" "TLS_AES_256_GCM_SHA384" "NONE" 13 13 1 \
    "default" "x25519mlkem768" "NONE" "pq.safrssl.example" "$CA_DER_HEX" "mldsa65" "$CLI65_DER_HEX" "$CLI65_SK_HEX" "0" "MTLS_HELLO" 0 "NONE")"
assert_contains "ossl_srv_live_mtls_mldsa65" "$OUT" "OK_1RTT cipher=TLS_AES_256_GCM_SHA384 recv=MTLS_HELLO"

# Exact-reason live downgrade refusals (SafrSSL Client refuses to offer TLS 1.2 or classical groups -> peer fatal alert -> SafrSSL retires & zeroes!)
OUT="$("$WORKDIR/ossl_tls13_interop" ossl-server "$BIN" "$WORKDIR/srv65.pem" "$WORKDIR/srv65.key" "$WORKDIR/ca.pem" \
    "X25519MLKEM768" "DEFAULT" "NONE" 12 12 0 \
    "default" "x25519mlkem768" "NONE" "pq.safrssl.example" "$CA_DER_HEX" "NONE" "EMPTY" "EMPTY" "0" "NO" 0 "NONE")"
assert_exact "ossl_srv_downgrade_tls12_refused" "$OUT" "REJECTED HS_ERR 911 70 HS_PEER_FATAL_ALERT retired=true zeroed=true"

OUT="$("$WORKDIR/ossl_tls13_interop" ossl-server "$BIN" "$WORKDIR/srv65.pem" "$WORKDIR/srv65.key" "$WORKDIR/ca.pem" \
    "X25519" "TLS_AES_256_GCM_SHA384" "NONE" 13 13 0 \
    "default" "x25519mlkem768" "NONE" "pq.safrssl.example" "$CA_DER_HEX" "NONE" "EMPTY" "EMPTY" "0" "NO" 0 "NONE")"
assert_exact "ossl_srv_downgrade_x25519_refused" "$OUT" "REJECTED HS_ERR 911 40 HS_PEER_FATAL_ALERT retired=true zeroed=true"

OUT="$("$WORKDIR/ossl_tls13_interop" ossl-server "$BIN" "$WORKDIR/srv65.pem" "$WORKDIR/srv65.key" "$WORKDIR/ca.pem" \
    "P-256" "TLS_AES_256_GCM_SHA384" "NONE" 13 13 0 \
    "default" "x25519mlkem768" "NONE" "pq.safrssl.example" "$CA_DER_HEX" "NONE" "EMPTY" "EMPTY" "0" "NO" 0 "NONE")"
assert_exact "ossl_srv_downgrade_p256_refused" "$OUT" "REJECTED HS_ERR 911 40 HS_PEER_FATAL_ALERT retired=true zeroed=true"

OUT="$("$WORKDIR/ossl_tls13_interop" ossl-server "$BIN" "$WORKDIR/srv65.pem" "$WORKDIR/srv65.key" "$WORKDIR/ca.pem" \
    "SecP256r1MLKEM768" "TLS_AES_256_GCM_SHA384" "NONE" 13 13 0 \
    "default" "x25519mlkem768" "NONE" "pq.safrssl.example" "$CA_DER_HEX" "NONE" "EMPTY" "EMPTY" "0" "NO" 0 "NONE")"
assert_exact "ossl_srv_downgrade_secp256r1mlkem768_refused" "$OUT" "REJECTED HS_ERR 911 40 HS_PEER_FATAL_ALERT retired=true zeroed=true"

# =========================================================================
# 6. Live Bidirectional Interop: OpenSSL 4.1.1 SSL_connect <-> SafrSSL Server (11)
# =========================================================================

OUT="$("$WORKDIR/ossl_tls13_interop" ossl-client "$BIN" "$WORKDIR/ca.pem" "NONE" "NONE" \
    "X25519MLKEM768" "TLS_AES_256_GCM_SHA384" "h2" "pq.safrssl.example" 13 13 \
    "default" "mldsa65" "$SRV65_DER_HEX" "$SRV65_SK_HEX" "h2" "EMPTY" "EMPTY" "SAFRSSL_SRV_OK" 0 "NONE")"
assert_contains "ossl_cli_x25519mlkem768_mldsa65_h2" "$OUT" "OK_1RTT cipher=TLS_AES_256_GCM_SHA384 reply=SAFRSSL_SRV_OK"

OUT="$("$WORKDIR/ossl_tls13_interop" ossl-client "$BIN" "$WORKDIR/ca.pem" "NONE" "NONE" \
    "X25519MLKEM768" "TLS_AES_256_GCM_SHA384" "NONE" "mldsa44.safrssl.example" 13 13 \
    "default" "mldsa44" "$SRV44_DER_HEX" "$SRV44_SK_HEX" "NONE" "EMPTY" "EMPTY" "SAFRSSL_M44_OK" 0 "NONE")"
assert_contains "ossl_cli_x25519mlkem768_mldsa44" "$OUT" "OK_1RTT cipher=TLS_AES_256_GCM_SHA384 reply=SAFRSSL_M44_OK"

OUT="$("$WORKDIR/ossl_tls13_interop" ossl-client "$BIN" "$WORKDIR/ca.pem" "NONE" "NONE" \
    "MLKEM1024" "TLS_AES_256_GCM_SHA384" "NONE" "cnsa.safrssl.example" 13 13 \
    "cnsa20" "mldsa87" "$SRV87_DER_HEX" "$SRV87_SK_HEX" "NONE" "EMPTY" "EMPTY" "SAFRSSL_CNSA_OK" 0 "NONE")"
assert_contains "ossl_cli_cnsa20_mlkem1024_mldsa87" "$OUT" "OK_1RTT cipher=TLS_AES_256_GCM_SHA384 reply=SAFRSSL_CNSA_OK"

OUT="$("$WORKDIR/ossl_tls13_interop" ossl-client "$BIN" "$WORKDIR/ca.pem" "NONE" "NONE" \
    "MLKEM768" "TLS_CHACHA20_POLY1305_SHA256" "NONE" "slh.safrssl.example" 13 13 \
    "default" "slhdsa_sha2_128f" "$SRVSLH_DER_HEX" "$SRVSLH_SK_HEX" "NONE" "EMPTY" "EMPTY" "SAFRSSL_SLH_OK" 0 "NONE")"
assert_contains "ossl_cli_mlkem768_slhdsa_chacha20" "$OUT" "OK_1RTT cipher=TLS_CHACHA20_POLY1305_SHA256 reply=SAFRSSL_SLH_OK"

OUT="$("$WORKDIR/ossl_tls13_interop" ossl-client "$BIN" "$WORKDIR/ca.pem" "NONE" "NONE" \
    "X25519MLKEM768:MLKEM1024" "TLS_AES_256_GCM_SHA384" "NONE" "cnsa.safrssl.example" 13 13 \
    "cnsa20" "mldsa87" "$SRV87_DER_HEX" "$SRV87_SK_HEX" "NONE" "EMPTY" "cafe010203040506" "SAFRSSL_HRR_OK" 0 "NONE")"
assert_contains "ossl_cli_live_hrr_with_cookie_cnsa20" "$OUT" "OK_HRR cipher=TLS_AES_256_GCM_SHA384 reply=SAFRSSL_HRR_OK"

OUT="$("$WORKDIR/ossl_tls13_interop" ossl-client "$BIN" "$WORKDIR/ca.pem" "$WORKDIR/cli65.pem" "$WORKDIR/cli65.key" \
    "X25519MLKEM768" "TLS_AES_256_GCM_SHA384" "NONE" "pq.safrssl.example" 13 13 \
    "default" "mldsa65" "$SRV65_DER_HEX" "$SRV65_SK_HEX" "NONE" "$CA_DER_HEX" "EMPTY" "SAFRSSL_MTLS_OK" 0 "NONE")"
assert_contains "ossl_cli_live_mtls_mldsa65" "$OUT" "OK_1RTT cipher=TLS_AES_256_GCM_SHA384 reply=SAFRSSL_MTLS_OK"

OUT="$("$WORKDIR/ossl_tls13_interop" ossl-client "$BIN" "$WORKDIR/ca.pem" "NONE" "NONE" \
    "X25519MLKEM768" "TLS_AES_256_GCM_SHA384" "NONE" "pq.safrssl.example" 13 13 \
    "default" "mldsa65" "$SRV65_DER_HEX" "$SRV65_SK_HEX" "NONE" "EMPTY" "EMPTY" "SAFRSSL_TICK_OK" 1 "NONE")"
assert_contains "ossl_cli_live_psk_resumption_and_replay_reject" "$OUT" "OK_RESUME cipher=TLS_AES_256_GCM_SHA384 reused=1 reply=RES_REPLY"

# Exact-reason live downgrade refusals by SafrSSL Server + OpenSSL 4.1.1 independently observing SafrSSL's wire fatal alert!
OUT="$("$WORKDIR/ossl_tls13_interop" ossl-client "$BIN" "$WORKDIR/ca.pem" "NONE" "NONE" \
    "X25519" "DEFAULT" "NONE" "pq.safrssl.example" 12 12 \
    "default" "mldsa65" "$SRV65_DER_HEX" "$SRV65_SK_HEX" "NONE" "EMPTY" "EMPTY" "NO" 0 "NONE")"
assert_exact "ossl_cli_downgrade_tls12_refused" "$OUT" "REJECTED HS_ERR 803 70 HS_PROTOCOL_VERSION_REJECTED retired=true zeroed=true peer_alert=2:70"

OUT="$("$WORKDIR/ossl_tls13_interop" ossl-client "$BIN" "$WORKDIR/ca.pem" "NONE" "NONE" \
    "X25519" "TLS_AES_256_GCM_SHA384" "NONE" "pq.safrssl.example" 13 13 \
    "default" "mldsa65" "$SRV65_DER_HEX" "$SRV65_SK_HEX" "NONE" "EMPTY" "EMPTY" "NO" 0 "NONE")"
assert_exact "ossl_cli_downgrade_x25519_refused" "$OUT" "REJECTED HS_ERR 809 71 HS_CLASSICAL_GROUP_REJECTED retired=true zeroed=true peer_alert=2:71"

OUT="$("$WORKDIR/ossl_tls13_interop" ossl-client "$BIN" "$WORKDIR/ca.pem" "NONE" "NONE" \
    "P-256" "TLS_AES_256_GCM_SHA384" "NONE" "pq.safrssl.example" 13 13 \
    "default" "mldsa65" "$SRV65_DER_HEX" "$SRV65_SK_HEX" "NONE" "EMPTY" "EMPTY" "NO" 0 "NONE")"
assert_exact "ossl_cli_downgrade_p256_refused" "$OUT" "REJECTED HS_ERR 809 71 HS_CLASSICAL_GROUP_REJECTED retired=true zeroed=true peer_alert=2:71"

OUT="$("$WORKDIR/ossl_tls13_interop" ossl-client "$BIN" "$WORKDIR/ca.pem" "NONE" "NONE" \
    "SecP256r1MLKEM768" "TLS_AES_256_GCM_SHA384" "NONE" "pq.safrssl.example" 13 13 \
    "default" "mldsa65" "$SRV65_DER_HEX" "$SRV65_SK_HEX" "NONE" "EMPTY" "EMPTY" "NO" 0 "NONE")"
assert_exact "ossl_cli_downgrade_secp256r1mlkem768_refused" "$OUT" "REJECTED HS_ERR 809 71 HS_CLASSICAL_GROUP_REJECTED retired=true zeroed=true peer_alert=2:71"

# =========================================================================
# 7. Live OpenSSL 4.1.1 70-test_sslrecords.t Tests 8..16 MITM Wire Proxy (9)
# =========================================================================
OUT="$("$WORKDIR/ossl_tls13_interop" ossl-server "$BIN" "$WORKDIR/srv65.pem" "$WORKDIR/srv65.key" "$WORKDIR/ca.pem" \
    "X25519MLKEM768" "TLS_AES_256_GCM_SHA384" "NONE" 13 13 0 \
    "default" "x25519mlkem768" "NONE" "pq.safrssl.example" "$CA_DER_HEX" "NONE" "EMPTY" "EMPTY" "0" "NO" 0 "test8")"
assert_exact "live_ossl_sslrecords_test8_changed_version" "$OUT" "REJECTED HS_ERR 603 70 REC_INVALID_VERSION retired=true zeroed=true peer_alert=2:70"

OUT="$("$WORKDIR/ossl_tls13_interop" ossl-client "$BIN" "$WORKDIR/ca.pem" "NONE" "NONE" \
    "X25519MLKEM768" "TLS_AES_256_GCM_SHA384" "NONE" "pq.safrssl.example" 13 13 \
    "default" "mldsa65" "$SRV65_DER_HEX" "$SRV65_SK_HEX" "NONE" "EMPTY" "EMPTY" "NO" 0 "test9")"
assert_exact "live_ossl_sslrecords_test9_unrecognized_inner_type" "$OUT" "FILTER_test9 rc=1 HS_ERR 604 10 REC_UNEXPECTED_MESSAGE retired=true zeroed=true peer_alert=2:10"

OUT="$("$WORKDIR/ossl_tls13_interop" ossl-server "$BIN" "$WORKDIR/srv65.pem" "$WORKDIR/srv65.key" "$WORKDIR/ca.pem" \
    "X25519MLKEM768" "TLS_AES_256_GCM_SHA384" "NONE" 13 13 0 \
    "default" "x25519mlkem768" "NONE" "pq.safrssl.example" "$CA_DER_HEX" "NONE" "EMPTY" "EMPTY" "0" "NO" 0 "test10")"
assert_exact "live_ossl_sslrecords_test10_wrong_outer_type" "$OUT" "REJECTED HS_ERR 604 10 REC_UNEXPECTED_MESSAGE retired=true zeroed=true peer_alert=2:10"

OUT="$("$WORKDIR/ossl_tls13_interop" ossl-server "$BIN" "$WORKDIR/srv65.pem" "$WORKDIR/srv65.key" "$WORKDIR/ca.pem" \
    "X25519MLKEM768" "TLS_AES_256_GCM_SHA384" "NONE" 13 13 0 \
    "default" "x25519mlkem768" "NONE" "pq.safrssl.example" "$CA_DER_HEX" "NONE" "EMPTY" "EMPTY" "0" "NO" 0 "test11")"
assert_exact "live_ossl_sslrecords_test11_serverhello_boundary" "$OUT" "REJECTED HS_ERR 902 10 HS_RECORD_BOUNDARY_VIOLATION retired=true zeroed=true peer_alert=2:10"

OUT="$("$WORKDIR/ossl_tls13_interop" ossl-client "$BIN" "$WORKDIR/ca.pem" "NONE" "NONE" \
    "X25519MLKEM768" "TLS_AES_256_GCM_SHA384" "NONE" "pq.safrssl.example" 13 13 \
    "default" "mldsa65" "$SRV65_DER_HEX" "$SRV65_SK_HEX" "NONE" "EMPTY" "EMPTY" "NO" 0 "test12")"
assert_exact "live_ossl_sslrecords_test12_finished_boundary" "$OUT" "FILTER_TEST12 rc=1 HS_ERR 902 10 HS_RECORD_BOUNDARY_VIOLATION retired=true zeroed=true peer_alert=2:10"

OUT="$("$WORKDIR/ossl_tls13_interop" ossl-client "$BIN" "$WORKDIR/ca.pem" "NONE" "NONE" \
    "X25519MLKEM768" "TLS_AES_256_GCM_SHA384" "NONE" "pq.safrssl.example" 13 13 \
    "default" "mldsa65" "$SRV65_DER_HEX" "$SRV65_SK_HEX" "NONE" "EMPTY" "EMPTY" "NO" 0 "test13")"
assert_exact "live_ossl_sslrecords_test13_keyupdate_boundary" "$OUT" "FILTER_test13 rc=1 HS_ERR 902 10 HS_RECORD_BOUNDARY_VIOLATION retired=true zeroed=true peer_alert=2:10"

OUT="$("$WORKDIR/ossl_tls13_interop" ossl-client "$BIN" "$WORKDIR/ca.pem" "NONE" "NONE" \
    "X25519MLKEM768" "TLS_AES_256_GCM_SHA384" "NONE" "pq.safrssl.example" 13 13 \
    "default" "mldsa65" "$SRV65_DER_HEX" "$SRV65_SK_HEX" "NONE" "EMPTY" "EMPTY" "NO" 0 "test14")"
assert_exact "live_ossl_sslrecords_test14_data_between_keyupdate" "$OUT" "FILTER_test14 rc=1 HS_ERR 903 10 HS_INTERLEAVED_APP_DATA retired=true zeroed=true peer_alert=2:10"

OUT="$("$WORKDIR/ossl_tls13_interop" ossl-client "$BIN" "$WORKDIR/ca.pem" "NONE" "NONE" \
    "X25519MLKEM768" "TLS_AES_256_GCM_SHA384" "NONE" "pq.safrssl.example" 13 13 \
    "default" "mldsa65" "$SRV65_DER_HEX" "$SRV65_SK_HEX" "NONE" "EMPTY" "EMPTY" "NO" 0 "test15")"
assert_exact "live_ossl_sslrecords_test15_fragmented_keyupdate_ok" "$OUT" "FILTER_TEST15 rc=0 done=true hrr=0 certOk=false ku=true cgen=1"

OUT="$("$WORKDIR/ossl_tls13_interop" ossl-server "$BIN" "$WORKDIR/srv87.pem" "$WORKDIR/srv87.key" "$WORKDIR/ca.pem" \
    "MLKEM1024" "TLS_AES_256_GCM_SHA384" "NONE" 13 13 0 \
    "default" "x25519mlkem768" "NONE" "cnsa.safrssl.example" "$CA_DER_HEX" "NONE" "EMPTY" "EMPTY" "1" "HELLO_T16" 0 "test16")"
assert_contains "live_ossl_sslrecords_test16_post_hrr_0301_ok" "$OUT" "OK_HRR sh_ver_mutated=0303->0301 cipher=TLS_AES_256_GCM_SHA384 recv=HELLO_T16"

echo "ALL_TLS13_HANDSHAKE_ORACLE_PASSED: $PASS/$EXPECTED"
if [[ "$PASS" -ne "$EXPECTED" ]]; then
    echo "FAIL [count_mismatch]: expected=$EXPECTED passed=$PASS" >&2
    exit 1
fi
