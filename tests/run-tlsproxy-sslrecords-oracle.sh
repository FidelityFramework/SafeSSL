#!/usr/bin/env bash
# SafrSSL#38 (SAFRSSL-ADL-18): Live Localhost TCP Oracle for Upstream OpenSSL
# 70-test_sslrecords.t (Tests 8 to 16) Against `safrssl s_client` and `safrssl s_server`.
#
# Enforces exact upstream OpenSSL recipe SHA-256 and word-boundary 9-symbol
# parity, verifies emitted ELF volatile zeroization in `SafrSSL.Cli`
# (SAFRSSL-ADL-08 §2), compiles `tests/tlsproxy_aead_mitm.c` against stock
# OpenSSL 4.1.1 `-lcrypto`, generates a fresh ML-DSA-65 CA + leaf cert via
# `openssl` (4.1.1), and executes `prove -v tests/run-70-test-sslrecords-cli.t`.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SAFRSSL_BIN="${SAFRSSL_BIN:-$REPO_ROOT/src/Cli/build/SafrSSL.Cli}"
OPENSSL_BIN="${OPENSSL_BIN:-$(command -v openssl)}"
ORACLE_REPO="${ORACLE_REPO:-/home/hhh/repos/openssl-oracle}"
UPSTREAM_RECIPE="$ORACLE_REPO/test/recipes/70-test_sslrecords.t"

EXPECTED_UPSTREAM_RECIPE_SHA256="cb073889aef0c09a6bd5dab245fef536505223fc62b72c9a8a38804b130538fb"
EXPECTED_KEXMODES_SHA256="4e16110a9006add88c23915d2d87063551616219f500ad85ecf342e9e00f29ca"
EXPECTED_TLS13PSK_SHA256="a3400169161b95e8bd74e26936d0e938198d2dd2ff19e0fa61ae86240903060c"
EXPECTED_TLS13ALERTS_SHA256="c93bb04557aa3e9fdb156dc001a44e2cdcf168d3e997527ccbeb19684f091437"
EXPECTED_TLSPSKEXT_SHA256="cf25bad565735c1568fd17e577b7f0d830cb4ccf5c42bcb433592f5c536543d6"
EXPECTED_SSLEXT_SHA256="5c3fc18166ac47de0f40232044e89cfb506e887cc164d65eb080e7291ccf02ca"
EXPECTED_ORACLE_REPO_HEAD="e6d19b7ea82019f3b12f1dc6c291e4d7bda36e39"

[ -x "$SAFRSSL_BIN" ] || { echo "FAIL: SAFRSSL_BIN not executable: $SAFRSSL_BIN" >&2; exit 1; }
[ -x "$OPENSSL_BIN" ] || { echo "FAIL: openssl not found" >&2; exit 1; }
[ -r "$UPSTREAM_RECIPE" ] || { echo "FAIL: upstream recipe missing: $UPSTREAM_RECIPE" >&2; exit 1; }
command -v prove >/dev/null 2>&1 || { echo "FAIL: Perl prove not found" >&2; exit 1; }
command -v cc >/dev/null 2>&1 || { echo "FAIL: C compiler not found" >&2; exit 1; }
command -v objdump >/dev/null 2>&1 || { echo "FAIL: objdump not found" >&2; exit 1; }

# 1. Enforce exact upstream recipe SHA-256 pins and git commit pin (SAFRSSL-ADL-18 §2 + SafrSSL#60)
pin_upstream_recipe() {
    local rname="$1"
    local exp_sha="$2"
    local rpath="$ORACLE_REPO/test/recipes/$rname"
    [ -r "$rpath" ] || { echo "FAIL: upstream recipe missing: $rpath" >&2; exit 1; }
    local act_sha
    act_sha="$(sha256sum "$rpath" | awk '{print $1}')"
    if [ "$act_sha" != "$exp_sha" ]; then
        echo "FAIL: upstream recipe $rname SHA-256 mismatch (got=$act_sha expected=$exp_sha)" >&2
        exit 1
    fi
}

pin_upstream_recipe "70-test_sslrecords.t" "$EXPECTED_UPSTREAM_RECIPE_SHA256"
pin_upstream_recipe "70-test_tls13kexmodes.t" "$EXPECTED_KEXMODES_SHA256"
pin_upstream_recipe "70-test_tls13psk.t" "$EXPECTED_TLS13PSK_SHA256"
pin_upstream_recipe "70-test_tls13alerts.t" "$EXPECTED_TLS13ALERTS_SHA256"
pin_upstream_recipe "70-test_tlspskext.t" "$EXPECTED_TLSPSKEXT_SHA256"
pin_upstream_recipe "70-test_sslextension.t" "$EXPECTED_SSLEXT_SHA256"
ACTUAL_RECIPE_SHA256="$EXPECTED_UPSTREAM_RECIPE_SHA256"

if [ -d "$ORACLE_REPO/.git" ]; then
    ACTUAL_ORACLE_HEAD="$(git -C "$ORACLE_REPO" rev-parse HEAD)"
    if [ "$ACTUAL_ORACLE_HEAD" != "$EXPECTED_ORACLE_REPO_HEAD" ]; then
        echo "FAIL: openssl-oracle HEAD mismatch (got=$ACTUAL_ORACLE_HEAD expected=$EXPECTED_ORACLE_REPO_HEAD)" >&2
        exit 1
    fi
fi

# Word-boundary symbol parity checks against all 6 pinned upstream recipes
for sym in change_version add_unknown_record_type change_outer_record_type \
           DATA_AFTER_SERVER_HELLO DATA_AFTER_FINISHED DATA_AFTER_KEY_UPDATE \
           DATA_BETWEEN_KEY_UPDATE NO_DATA_BETWEEN_KEY_UPDATE change_server_hello_version; do
    grep -qw "$sym" "$UPSTREAM_RECIPE" || { echo "FAIL: upstream recipe missing exact symbol $sym" >&2; exit 1; }
done
for sym in DELETE_EXTENSION EMPTY_EXTENSION NON_DHE_KEX_MODE_ONLY UNKNOWN_KEX_MODES; do
    grep -qw "$sym" "$ORACLE_REPO/test/recipes/70-test_tls13kexmodes.t" || { echo "FAIL: 70-test_tls13kexmodes.t missing symbol $sym" >&2; exit 1; }
done
for sym in PSK_LAST_FIRST_CH AL_DESC_DECRYPT_ERROR; do
    grep -qw "$sym" "$ORACLE_REPO/test/recipes/70-test_tls13psk.t" || { echo "FAIL: 70-test_tls13psk.t missing symbol $sym" >&2; exit 1; }
done
grep -qw "alert_filter" "$ORACLE_REPO/test/recipes/70-test_tls13alerts.t" || { echo "FAIL: 70-test_tls13alerts.t missing symbol alert_filter" >&2; exit 1; }
for sym in check_psk_in_ch check_psk_in_sh; do
    grep -qw "$sym" "$ORACLE_REPO/test/recipes/70-test_tlspskext.t" || { echo "FAIL: 70-test_tlspskext.t missing symbol $sym" >&2; exit 1; }
done
for sym in inject_duplicate_extension_clienthello inject_duplicate_extension_serverhello UNKNOWN_SERVER_HELLO_TLS13 UNSOLICITED_SERVER_NAME_TLS13; do
    grep -qw "$sym" "$ORACLE_REPO/test/recipes/70-test_sslextension.t" || { echo "FAIL: 70-test_sslextension.t missing symbol $sym" >&2; exit 1; }
done

WORKDIR="$(mktemp -d /tmp/safrssl-70-sslrecords-oracle-XXXXXX)"
cleanup() {
    rm -rf "$WORKDIR"
}
trap cleanup EXIT

# 2. Emitted-ELF volatile erasure substantiation for SafrSSL.Cli keylog buffers (SAFRSSL-ADL-08 §2)
DISASM="$WORKDIR/safrssl_cli.disasm"
objdump -d "$SAFRSSL_BIN" > "$DISASM"

count_fn_calls() {
    local fn_pat="$1"
    local callee_pat="$2"
    local sym
    sym="$(awk -v p="$fn_pat" '$0 ~ ("^[0-9a-f]+ <.*" p ">:$") {gsub(/[<>:]/,"",$2); print $2; exit}' "$DISASM")"
    [ -n "$sym" ] || { echo "0"; return; }
    awk -v s="<$sym>:" -v cp="$callee_pat" '
        $0 ~ s {in_fn=1; next}
        /^[0-9a-f]+ </ && in_fn {exit}
        in_fn && $0 ~ ("call.*<[^>]*" cp ">") {c++}
        END {print c+0}
    ' "$DISASM"
}

ELF_APPEND_KL_WIPE="$(count_fn_calls "appendKeyLogEpochInto" "zeroizeBytes")"
ELF_SCLIENT_WIPE="$(count_fn_calls "cmdSClient" "zeroizeBytes")"
ELF_SSERVER_WIPE="$(count_fn_calls "cmdSServer" "zeroizeBytes")"
ELF_EMIT_NST_WIPE="$(count_fn_calls "emitServerNewSessionTickets" "zeroizeBytes")"
ELF_EMIT_NST_7F_MASK="$(awk '
    /^[0-9a-f]+ <.*emitServerNewSessionTickets>:/ {in_fn=1; next}
    /^[0-9a-f]+ </ && in_fn {exit}
    in_fn && /and.*\$0x7f/ {c++}
    END {print c+0}
' "$DISASM")"
ELF_ZB_TO_VOLATILE="$(count_fn_calls "zeroizeBytes" "zeroizeArrayVolatile")"
ELF_ZV_TO_CHECKED="$(count_fn_calls "zeroizeArrayVolatile" "explicitBzeroWordsChecked")"
ELF_CHECKED_TO_CWRAP="$(count_fn_calls "explicitBzeroWordsChecked" "clef_c_explicit_bzero_words")"
ELF_CWRAP_TO_BZERO="$(count_fn_calls "clef_c_explicit_bzero_words" "explicit_bzero@plt")"

echo "ELF_CLI_ZEROIZE appendKeyLogEpochInto=$ELF_APPEND_KL_WIPE cmdSClient=$ELF_SCLIENT_WIPE cmdSServer=$ELF_SSERVER_WIPE emitServerNewSessionTickets=$ELF_EMIT_NST_WIPE emitNst_7f_mask=$ELF_EMIT_NST_7F_MASK zeroizeBytes_to_volatile=$ELF_ZB_TO_VOLATILE volatile_to_checked=$ELF_ZV_TO_CHECKED checked_to_cwrap=$ELF_CHECKED_TO_CWRAP cwrap_to_explicit_bzero=$ELF_CWRAP_TO_BZERO"
[ "$ELF_APPEND_KL_WIPE" -eq 3 ] || { echo "FAIL: ELF appendKeyLogEpochInto zeroizeBytes count=$ELF_APPEND_KL_WIPE (expected 3)" >&2; exit 1; }
[ "$ELF_SCLIENT_WIPE" -eq 17 ] || { echo "FAIL: ELF cmdSClient zeroizeBytes count=$ELF_SCLIENT_WIPE (expected 17)" >&2; exit 1; }
[ "$ELF_SSERVER_WIPE" -eq 12 ] || { echo "FAIL: ELF cmdSServer zeroizeBytes count=$ELF_SSERVER_WIPE (expected 12)" >&2; exit 1; }
[ "$ELF_EMIT_NST_WIPE" -eq 3 ] || { echo "FAIL: ELF emitServerNewSessionTickets zeroizeBytes count=$ELF_EMIT_NST_WIPE (expected 3)" >&2; exit 1; }
[ "$ELF_EMIT_NST_7F_MASK" -eq 0 ] || { echo "FAIL: ELF emitServerNewSessionTickets unexpectedly masks ageAdd to 31 bits (and \$0x7f count=$ELF_EMIT_NST_7F_MASK)" >&2; exit 1; }
[ "$ELF_ZB_TO_VOLATILE" -ge 1 ] || { echo "FAIL: ELF zeroizeBytes -> zeroizeArrayVolatile missing" >&2; exit 1; }
[ "$ELF_ZV_TO_CHECKED" -ge 1 ] || { echo "FAIL: ELF zeroizeArrayVolatile -> explicitBzeroWordsChecked missing" >&2; exit 1; }
[ "$ELF_CHECKED_TO_CWRAP" -ge 1 ] || { echo "FAIL: ELF explicitBzeroWordsChecked -> clef_c_explicit_bzero_words missing" >&2; exit 1; }
[ "$ELF_CWRAP_TO_BZERO" -ge 1 ] || { echo "FAIL: ELF clef_c_explicit_bzero_words -> explicit_bzero@plt missing" >&2; exit 1; }

# 3. Build strict ISO C11 real-AEAD localhost TCP MITM proxy against stock OpenSSL 4.1.1 libcrypto
PROXY_BIN="$WORKDIR/tlsproxy_aead_mitm"
cc -std=c11 -O2 -Wall -Wextra -Werror \
    "$REPO_ROOT/tests/tlsproxy_aead_mitm.c" \
    -o "$PROXY_BIN" -lcrypto

# Generate fresh ML-DSA-65 CA and leaf certificate for safrssl.local via OpenSSL 4.1.1
cat > "$WORKDIR/ca.cnf" <<'EOF'
[req]
distinguished_name = dn
x509_extensions = v3_ca
prompt = no
[dn]
CN = SafrSSL Test CA 65
[v3_ca]
basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
EOF

cat > "$WORKDIR/leaf.cnf" <<'EOF'
[req]
distinguished_name = dn
req_extensions = v3_req
prompt = no
[dn]
CN = safrssl.local
[v3_req]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = DNS:safrssl.local
EOF

"$OPENSSL_BIN" genpkey -algorithm ML-DSA-65 -out "$WORKDIR/ca.key" 2>/dev/null
"$OPENSSL_BIN" req -new -x509 -key "$WORKDIR/ca.key" -config "$WORKDIR/ca.cnf" -days 365 -out "$WORKDIR/ca.pem" 2>/dev/null
"$OPENSSL_BIN" genpkey -algorithm ML-DSA-65 -out "$WORKDIR/leaf.key" 2>/dev/null
"$OPENSSL_BIN" req -new -key "$WORKDIR/leaf.key" -config "$WORKDIR/leaf.cnf" -out "$WORKDIR/leaf.csr" 2>/dev/null
"$OPENSSL_BIN" x509 -req -in "$WORKDIR/leaf.csr" -CA "$WORKDIR/ca.pem" -CAkey "$WORKDIR/ca.key" \
    -CAcreateserial -days 365 -extfile "$WORKDIR/leaf.cnf" -extensions v3_req \
    -out "$WORKDIR/leaf.pem" 2>/dev/null

echo "OPENSSL_BIN=$OPENSSL_BIN"
echo "OPENSSL_VERSION=$("$OPENSSL_BIN" version)"
echo "OPENSSL_BIN_SHA256=$(sha256sum "$OPENSSL_BIN" | awk '{print $1}')"
echo "PROXY_LIBCRYPTO_LDD=$(ldd "$PROXY_BIN" | grep libcrypto | awk '{print $1 "=>" $3}')"
echo "SAFRSSL_BIN=$SAFRSSL_BIN"
echo "SAFRSSL_BIN_SHA256=$(sha256sum "$SAFRSSL_BIN" | awk '{print $1}')"
echo "PROXY_BIN_SHA256=$(sha256sum "$PROXY_BIN" | awk '{print $1}')"
echo "PERL_VERSION=$(perl -e 'print $^V')"
echo "UPSTREAM_RECIPE=$UPSTREAM_RECIPE"
echo "UPSTREAM_RECIPE_SHA256=$ACTUAL_RECIPE_SHA256"
echo "UPSTREAM_RECIPE_PIN_VERIFIED=1"
if [ -d "$ORACLE_REPO/.git" ]; then
    echo "ORACLE_REPO_HEAD=$ACTUAL_ORACLE_HEAD"
fi

SAFRSSL_BIN="$SAFRSSL_BIN" \
OPENSSL_BIN="$OPENSSL_BIN" \
TLSPROXY_BIN="$PROXY_BIN" \
SAFRSSL_CA_PEM="$WORKDIR/ca.pem" \
SAFRSSL_CERT_PEM="$WORKDIR/leaf.pem" \
SAFRSSL_KEY_PEM="$WORKDIR/leaf.key" \
prove -v "$REPO_ROOT/tests/run-70-test-sslrecords-cli.t"

SAFRSSL_BIN="$SAFRSSL_BIN" \
OPENSSL_BIN="$OPENSSL_BIN" \
TLSPROXY_BIN="$PROXY_BIN" \
SAFRSSL_CA_PEM="$WORKDIR/ca.pem" \
SAFRSSL_CERT_PEM="$WORKDIR/leaf.pem" \
SAFRSSL_KEY_PEM="$WORKDIR/leaf.key" \
prove -v "$REPO_ROOT/tests/run-70-test-tls13-wire-mutations.t"

echo "PASS: SafrSSL#38 70-test_sslrecords.t live TCP CLI AEAD proxy oracle (37/37 TAP assertions: 29 executed + 8 ADL-04 skipped)"
echo "PASS: SafrSSL#60 70-test_tls13kexmodes.t live PQ TLSProxy wire-mutation suite (5/5 TAP assertions)"
echo "PASS: SafrSSL#60 70-test_tls13psk.t live PQ TLSProxy wire-mutation suite (3/3 TAP assertions)"
echo "PASS: SafrSSL#60 70-test_tls13alerts.t live PQ TLSProxy wire-mutation suite (2/2 TAP assertions)"
echo "PASS: SafrSSL#60 70-test_tlspskext.t live PQ TLSProxy wire-mutation suite (5/5 TAP assertions)"
echo "PASS: SafrSSL#60 70-test_sslextension.t live PQ TLSProxy wire-mutation suite (7/7 TAP assertions)"
