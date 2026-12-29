#!/usr/bin/env bash
# SafrSSL#16 Tranche 1: Live OpenSSL 4.1.1 bidirectional PQ TLS 1.3 interop matrix,
# libssl.so.3 TCP ticket resumption + wolfSSL-class mTLS negative controls (#61)
# under both normal and ASan+LSan builds (0 bytes leaked), and live Cloudflare PQ edge check.
# Zero Python anywhere in this harness.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SAFRSSL_BIN="${SAFRSSL_BIN:-$ROOT_DIR/src/Cli/build/SafrSSL.Cli}"
OSSL_BIN="${OSSL_BIN:-$(command -v openssl)}"
BUILD_DIR="$ROOT_DIR/build"

[ -x "$SAFRSSL_BIN" ] || { echo "FAIL: SAFRSSL_BIN not executable: $SAFRSSL_BIN" >&2; exit 1; }
[ -x "$OSSL_BIN" ] || { echo "FAIL: openssl not found" >&2; exit 1; }
[ -f "$BUILD_DIR/libssl.so.3" ] || { echo "FAIL: missing $BUILD_DIR/libssl.so.3" >&2; exit 1; }
[ -f "$BUILD_DIR/libcrypto.so.3" ] || { echo "FAIL: missing $BUILD_DIR/libcrypto.so.3" >&2; exit 1; }

PASS=0
FAIL=0
check() {
    local ok="$1"
    local desc="$2"
    if [[ "$ok" == "1" ]]; then
        PASS=$((PASS + 1))
        echo "  [PASS] $desc"
    else
        FAIL=$((FAIL + 1))
        echo "  [FAIL] $desc" >&2
    fi
}

mkdir -p "$BUILD_DIR"
WORK="$(mktemp -d "$BUILD_DIR/.tmp-interop-matrix.XXXXXX")"
BG_PIDS=()
drop_pid() {
    local target="$1"
    local next=()
    local p
    for p in "${BG_PIDS[@]}"; do
        if [[ "$p" != "$target" ]]; then next+=("$p"); fi
    done
    BG_PIDS=("${next[@]}")
}
cleanup() {
    local p
    for p in "${BG_PIDS[@]}"; do
        kill "$p" 2>/dev/null || true
        wait "$p" 2>/dev/null || true
    done
    rm -rf "$WORK"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

wait_port_from_log() {
    local log="$1"
    local pat="$2"
    local i line port
    for i in $(seq 1 80); do
        if [[ -f "$log" ]]; then
            line="$(grep -m1 -E "$pat" "$log" 2>/dev/null || true)"
            if [[ -n "$line" ]]; then
                port="$(echo "$line" | sed -E 's/.*[:=]([0-9]+).*/\1/')"
                if [[ -n "$port" ]]; then
                    echo "$port"
                    return 0
                fi
            fi
        fi
        sleep 0.05
    done
    return 1
}

# Extract first ServerHello random from OpenSSL `-msg` log and verify RFC 8446 §4.1.3 HelloRetryRequest magic random.
has_hrr_server_hello() {
    local msg_log="$1"
    awk '
        function hx(s,   i, v, c) {
            v = 0
            for (i = 1; i <= length(s); i++) {
                c = tolower(substr(s, i, 1))
                v = v * 16 + index("0123456789abcdef", c) - 1
            }
            return v
        }
        /^[<>]{3} TLS 1\.3, Handshake \[length [0-9a-fA-F]+\], ServerHello$/ && !started {
            started = 1; next
        }
        started && /^    [0-9a-fA-F]{2}( [0-9a-fA-F]{2})*$/ {
            for (i = 1; i <= NF; i++) b[n++] = hx($i)
            next
        }
        started { exit }
        END {
            if (!started || n < 38 || b[0] != 2) exit 1
            r = ""
            for (i = 6; i < 38; i++) r = r sprintf("%02x", b[i])
            if (r == "cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c") {
                print "HRR_MAGIC=1"
                exit 0
            }
            print "HRR_MAGIC=0"
            exit 1
        }
    ' "$msg_log"
}

# Extract first issued NewSessionTicket.ticket hex bytes from `openssl s_client -msg` output (RFC 8446 §4.6.1).
nst_ticket_identity_hex() {
    local msg_log="$1"
    awk '
        function hx(s,   i, v, c) {
            v = 0
            for (i = 1; i <= length(s); i++) {
                c = tolower(substr(s, i, 1))
                v = v * 16 + index("0123456789abcdef", c) - 1
            }
            return v
        }
        /^<<< TLS 1\.3, Handshake \[length [0-9a-fA-F]+\], NewSessionTicket$/ && !started {
            started = 1; next
        }
        started && /^    [0-9a-fA-F]{2}( [0-9a-fA-F]{2})*$/ {
            for (i = 1; i <= NF; i++) {
                b[n++] = hx($i)
            }
            next
        }
        started { exit }
        END {
            if (!started || n < 16 || b[0] != 4) exit 1
            p = 4 + 4 + 4
            nlen = b[p]; p += 1 + nlen
            if (p + 2 > n) exit 1
            tlen = b[p]*256 + b[p+1]; p += 2
            if (tlen <= 0 || p + tlen > n) exit 1
            out = ""
            for (i = 0; i < tlen; i++) out = out sprintf("%02x", b[p + i])
            print out
            exit 0
        }
    ' "$msg_log"
}

# Parse first outbound ClientHello from `openssl s_client -msg` output and emit PSK_EXT=1 IDENT_LEN=<n> IDENT_HEX=<hex>.
ch_has_psk_ext() {
    local msg_log="$1"
    awk '
        function hx(s,   i, v, c) {
            v = 0
            for (i = 1; i <= length(s); i++) {
                c = tolower(substr(s, i, 1))
                v = v * 16 + index("0123456789abcdef", c) - 1
            }
            return v
        }
        /^>>> TLS 1\.3, Handshake \[length [0-9a-fA-F]+\], ClientHello$/ && !started {
            started = 1; next
        }
        started && /^    [0-9a-fA-F]{2}( [0-9a-fA-F]{2})*$/ {
            for (i = 1; i <= NF; i++) {
                b[n++] = hx($i)
            }
            next
        }
        started { exit }
        END {
            if (!started || n < 42 || b[0] != 1) { print "PSK_EXT=0 REASON=no_ch"; exit 1 }
            p = 38
            if (p >= n) { print "PSK_EXT=0 REASON=trunc_sid"; exit 1 }
            p += 1 + b[p]
            if (p + 2 > n) { print "PSK_EXT=0 REASON=trunc_cs"; exit 1 }
            cslen = b[p]*256 + b[p+1]; p += 2 + cslen
            if (p >= n) { print "PSK_EXT=0 REASON=trunc_cm"; exit 1 }
            p += 1 + b[p]
            if (p + 2 > n) { print "PSK_EXT=0 REASON=trunc_extlen"; exit 1 }
            extlen = b[p]*256 + b[p+1]; p += 2
            extend = p + extlen
            if (extend > n) { print "PSK_EXT=0 REASON=trunc_ext"; exit 1 }
            found = 0; ilen = 0; idhex = ""
            while (p + 4 <= extend) {
                et = b[p]*256 + b[p+1]
                el = b[p+2]*256 + b[p+3]
                p += 4
                if (p + el > extend) break
                if (et == 41 && el >= 4) {
                    ext_end = p + el
                    ilen = b[p]*256 + b[p+1]
                    ident_end = p + 2 + ilen
                    if (ilen >= 7 && ident_end <= ext_end) {
                        idlen = b[p+2]*256 + b[p+3]
                        if (idlen > 0 && p + 4 + idlen + 4 <= ident_end && ident_end + 2 <= ext_end) {
                            blen = b[ident_end]*256 + b[ident_end+1]
                            if (blen >= 33 && ident_end + 2 + blen == ext_end) {
                                idhex = ""
                                for (i = 0; i < idlen; i++) idhex = idhex sprintf("%02x", b[p + 4 + i])
                                found = 1
                            }
                        }
                    }
                }
                p += el
            }
            if (found) { printf "PSK_EXT=1 IDENT_VEC_LEN=%d IDENT_LEN=%d IDENT_HEX=%s\n", ilen, idlen, idhex; exit 0 }
            print "PSK_EXT=0 REASON=missing_ext_41"; exit 1
        }
    ' "$msg_log"
}

# Parse first outbound Client Certificate message from `openssl s_client -msg` output and report cert entry count and entry lengths.
client_cert_chain_info() {
    local msg_log="$1"
    awk '
        function hx(s,   i, v, c) {
            v = 0
            for (i = 1; i <= length(s); i++) {
                c = tolower(substr(s, i, 1))
                v = v * 16 + index("0123456789abcdef", c) - 1
            }
            return v
        }
        /^>>> TLS 1\.3, Handshake \[length [0-9a-fA-F]+\], Certificate$/ && !started {
            started = 1; next
        }
        started && /^    [0-9a-fA-F]{2}( [0-9a-fA-F]{2})*$/ {
            for (i = 1; i <= NF; i++) {
                b[n++] = hx($i)
            }
            next
        }
        started { exit }
        END {
            if (!started || n < 9 || b[0] != 11) { print "CERT_CNT=0"; exit 1 }
            p = 4
            p += 1 + b[p] # cert_request_context
            if (p + 3 > n) { print "CERT_CNT=0"; exit 1 }
            listlen = b[p]*65536 + b[p+1]*256 + b[p+2]; p += 3
            listend = p + listlen
            if (listend > n) { print "CERT_CNT=0"; exit 1 }
            cnt = 0; lens = ""
            while (p + 3 <= listend) {
                clen = b[p]*65536 + b[p+1]*256 + b[p+2]; p += 3
                if (p + clen + 2 > listend) break
                lens = (cnt == 0 ? "" : lens ",") clen
                cnt++
                p += clen
                exl = b[p]*256 + b[p+1]; p += 2 + exl
            }
            printf "CERT_CNT=%d LENS=%s\n", cnt, lens
            exit (cnt > 0 ? 0 : 1)
        }
    ' "$msg_log"
}

echo "=== 0. Environment & Provenance ==="
echo "  OPENSSL_BIN=$OSSL_BIN ($("$OSSL_BIN" version))"
echo "  SAFRSSL_BIN=$SAFRSSL_BIN"
echo "  SAFRSSL_BIN_SHA256=$(sha256sum "$SAFRSSL_BIN" | awk '{print $1}')"
echo "  LIBSSL_SHA256=$(sha256sum "$BUILD_DIR/libssl.so.3" | awk '{print $1}')"
echo "  LIBCRYPTO_SHA256=$(sha256sum "$BUILD_DIR/libcrypto.so.3" | awk '{print $1}')"

echo "=== 1. Generate Fresh OpenSSL 4.1.1 PQ PKI (ML-DSA-44/65/87, SLH-DSA-SHA2-128f, Rogue/Vhost CAs) ==="
cat > "$WORK/srv_ext.cnf" << 'EOF'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectAltName=DNS:server.safrssl.test,DNS:localhost,IP:127.0.0.1
EOF
cat > "$WORK/cli_ext.cnf" << 'EOF'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=clientAuth
subjectAltName=DNS:client.safrssl.test
EOF

gen_pki() {
    local tag="$1"
    local alg="$2"
    "$OSSL_BIN" genpkey -algorithm "$alg" -out "$WORK/ca_${tag}.key" 2>/dev/null
    "$OSSL_BIN" req -x509 -new -key "$WORK/ca_${tag}.key" -subj "/CN=SafrSSL-Root-${tag}" -days 365 \
        -addext "basicConstraints=critical,CA:TRUE" \
        -addext "keyUsage=critical,keyCertSign,cRLSign" \
        -out "$WORK/ca_${tag}.pem" 2>/dev/null
    "$OSSL_BIN" genpkey -algorithm "$alg" -out "$WORK/srv_${tag}.key" 2>/dev/null
    "$OSSL_BIN" req -new -key "$WORK/srv_${tag}.key" -subj "/CN=server.safrssl.test" -out "$WORK/srv_${tag}.csr" 2>/dev/null
    "$OSSL_BIN" x509 -req -in "$WORK/srv_${tag}.csr" -CA "$WORK/ca_${tag}.pem" -CAkey "$WORK/ca_${tag}.key" \
        -CAcreateserial -days 365 -extfile "$WORK/srv_ext.cnf" -out "$WORK/srv_${tag}.pem" 2>/dev/null
    "$OSSL_BIN" genpkey -algorithm "$alg" -out "$WORK/cli_${tag}.key" 2>/dev/null
    "$OSSL_BIN" req -new -key "$WORK/cli_${tag}.key" -subj "/CN=client.safrssl.test" -out "$WORK/cli_${tag}.csr" 2>/dev/null
    "$OSSL_BIN" x509 -req -in "$WORK/cli_${tag}.csr" -CA "$WORK/ca_${tag}.pem" -CAkey "$WORK/ca_${tag}.key" \
        -CAcreateserial -days 365 -extfile "$WORK/cli_ext.cnf" -out "$WORK/cli_${tag}.pem" 2>/dev/null
}

gen_pki mldsa44 ML-DSA-44
gen_pki mldsa65 ML-DSA-65
gen_pki mldsa87 ML-DSA-87
gen_pki slh128f SLH-DSA-SHA2-128f
gen_pki rogue   ML-DSA-65
gen_pki ca_b    ML-DSA-65

# Client cert signed by server's OWN CA (ca_mldsa65) while mTLS server trusts only ca_b (WolfSSL Control 2)
"$OSSL_BIN" genpkey -algorithm ML-DSA-65 -out "$WORK/cli_srvca.key" 2>/dev/null
"$OSSL_BIN" req -new -key "$WORK/cli_srvca.key" -subj "/CN=srvchain-client.safrssl.test" -out "$WORK/cli_srvca.csr" 2>/dev/null
"$OSSL_BIN" x509 -req -in "$WORK/cli_srvca.csr" -CA "$WORK/ca_mldsa65.pem" -CAkey "$WORK/ca_mldsa65.key" \
    -CAcreateserial -days 365 -extfile "$WORK/cli_ext.cnf" -out "$WORK/cli_srvca.pem" 2>/dev/null
cat "$WORK/srv_mldsa65.pem" "$WORK/ca_mldsa65.pem" > "$WORK/srv_mldsa65_fullchain.pem"

echo "=== 2. Compile ISO C11 cabi_libssl_mtls_resumption_server (normal + ASan/LSan) ==="
cc -std=c11 -Wall -Wextra -Werror -O2 -I"$ROOT_DIR/include" \
    "$ROOT_DIR/tests/cabi_libssl_mtls_resumption_server.c" \
    -L"$BUILD_DIR" -Wl,-rpath,"$BUILD_DIR" -lssl -lcrypto -lpthread \
    -o "$WORK/mtls_srv"
cc -std=c11 -Wall -Wextra -Werror -g -O1 -fsanitize=address,leak -I"$ROOT_DIR/include" \
    "$ROOT_DIR/tests/cabi_libssl_mtls_resumption_server.c" \
    -L"$BUILD_DIR" -Wl,-rpath,"$BUILD_DIR" -lssl -lcrypto -lpthread \
    -o "$WORK/mtls_srv_lsan"
cc -std=c11 -Wall -Wextra -Werror -O2 \
    "$ROOT_DIR/tests/ossl_b4_peer_helper.c" \
    -lssl -lcrypto \
    -o "$WORK/ossl_b4_helper"
check "1" "cabi_libssl_mtls_resumption_server.c (normal + ASan/LSan) and ossl_b4_peer_helper.c compiled cleanly (-std=c11 -Wall -Wextra -Werror)"

echo "=== 3. Bidirectional CLI Matrix: Groups (X25519MLKEM768, MLKEM768, MLKEM1024) ==="
for GRP in X25519MLKEM768 MLKEM768 MLKEM1024; do
    PURE_FLAG=""
    [[ "$GRP" != "X25519MLKEM768" ]] && PURE_FLAG="--pq-pure"
    # safrssl s_client -> openssl s_server
    "$OSSL_BIN" s_server -accept 127.0.0.1:0 -cert "$WORK/srv_mldsa65.pem" -key "$WORK/srv_mldsa65.key" \
        -tls1_3 -groups "$GRP" -msg -www -naccept 1 > "$WORK/ossl_grp_${GRP}.log" 2>&1 &
    SPID=$!; BG_PIDS+=("$SPID")
    PORT="$(wait_port_from_log "$WORK/ossl_grp_${GRP}.log" '^ACCEPT ')"
    set +e
    if [[ -n "$PURE_FLAG" ]]; then
        "$SAFRSSL_BIN" s_client "$PURE_FLAG" -connect "127.0.0.1:$PORT" -servername server.safrssl.test \
            -CAfile "$WORK/ca_mldsa65.pem" -groups "$GRP" -send $'GET / HTTP/1.0\r\n\r\n' > "$WORK/sc_grp_${GRP}.out" 2> "$WORK/sc_grp_${GRP}.err"
    else
        "$SAFRSSL_BIN" s_client -connect "127.0.0.1:$PORT" -servername server.safrssl.test \
            -CAfile "$WORK/ca_mldsa65.pem" -groups "$GRP" -send $'GET / HTTP/1.0\r\n\r\n' > "$WORK/sc_grp_${GRP}.out" 2> "$WORK/sc_grp_${GRP}.err"
    fi
    CRC=$?; wait "$SPID" 2>/dev/null; SRC=$?; drop_pid "$SPID"
    set -e
    check "$([[ "$CRC" -eq 0 && "$SRC" -eq 0 ]] && grep -q "Peer key exchange group: $GRP" "$WORK/sc_grp_${GRP}.out" && grep -q "HTTP/1.0 200 ok" "$WORK/sc_grp_${GRP}.out" && grep -q "ClientHello" "$WORK/ossl_grp_${GRP}.log" && echo 1 || echo 0)" \
        "safrssl s_client -> openssl s_server group=$GRP"

    # openssl s_client -> safrssl s_server
    if [[ -n "$PURE_FLAG" ]]; then
        "$SAFRSSL_BIN" s_server "$PURE_FLAG" -accept 127.0.0.1:0 -cert "$WORK/srv_mldsa65.pem" -key "$WORK/srv_mldsa65.key" \
            -groups "$GRP" -reply $'MAT_OK\n' -naccept 1 > "$WORK/ss_grp_${GRP}.log" 2>&1 &
    else
        "$SAFRSSL_BIN" s_server -accept 127.0.0.1:0 -cert "$WORK/srv_mldsa65.pem" -key "$WORK/srv_mldsa65.key" \
            -groups "$GRP" -reply $'MAT_OK\n' -naccept 1 > "$WORK/ss_grp_${GRP}.log" 2>&1 &
    fi
    SPID=$!; BG_PIDS+=("$SPID")
    PORT="$(wait_port_from_log "$WORK/ss_grp_${GRP}.log" '^ACCEPT ')"
    set +e
    printf 'PING\n' | "$OSSL_BIN" s_client -connect "127.0.0.1:$PORT" -servername server.safrssl.test \
        -CAfile "$WORK/ca_mldsa65.pem" -tls1_3 -groups "$GRP" -verify_return_error -ign_eof > "$WORK/oc_grp_${GRP}.out" 2> "$WORK/oc_grp_${GRP}.err"
    ORC=$?; wait "$SPID" 2>/dev/null; SRC=$?
    set -e
    check "$([[ "$ORC" -eq 0 && "$SRC" -eq 0 ]] && grep -q "MAT_OK" "$WORK/oc_grp_${GRP}.out" && grep -q "SERVER CONNECTED: TLSv1.3 .* $GRP" "$WORK/ss_grp_${GRP}.log" && echo 1 || echo 0)" \
        "openssl s_client -> safrssl s_server group=$GRP"
done

echo "=== 4. Bidirectional CLI Matrix: Signature Algorithms (ML-DSA-44/65/87, SLH-DSA-SHA2-128f) ==="
for TAG in mldsa44 mldsa65 mldsa87 slh128f; do
    "$OSSL_BIN" s_server -accept 127.0.0.1:0 -cert "$WORK/srv_${TAG}.pem" -key "$WORK/srv_${TAG}.key" \
        -tls1_3 -groups X25519MLKEM768 -www -naccept 1 > "$WORK/ossl_sig_${TAG}.log" 2>&1 &
    SPID=$!; BG_PIDS+=("$SPID")
    PORT="$(wait_port_from_log "$WORK/ossl_sig_${TAG}.log" '^ACCEPT ')"
    set +e
    "$SAFRSSL_BIN" s_client -connect "127.0.0.1:$PORT" -servername server.safrssl.test \
        -CAfile "$WORK/ca_${TAG}.pem" -send $'GET / HTTP/1.0\r\n\r\n' > "$WORK/sc_sig_${TAG}.out" 2> "$WORK/sc_sig_${TAG}.err"
    CRC=$?; wait "$SPID" 2>/dev/null; SRC=$?
    set -e
    check "$([[ "$CRC" -eq 0 && "$SRC" -eq 0 ]] && grep -q "HTTP/1.0 200 ok" "$WORK/sc_sig_${TAG}.out" && echo 1 || echo 0)" \
        "safrssl s_client -> openssl s_server sig=$TAG"

    "$SAFRSSL_BIN" s_server -accept 127.0.0.1:0 -cert "$WORK/srv_${TAG}.pem" -key "$WORK/srv_${TAG}.key" \
        -reply $'SIG_OK\n' -naccept 1 > "$WORK/ss_sig_${TAG}.log" 2>&1 &
    SPID=$!; BG_PIDS+=("$SPID")
    PORT="$(wait_port_from_log "$WORK/ss_sig_${TAG}.log" '^ACCEPT ')"
    set +e
    printf 'PING\n' | "$OSSL_BIN" s_client -connect "127.0.0.1:$PORT" -servername server.safrssl.test \
        -CAfile "$WORK/ca_${TAG}.pem" -tls1_3 -groups X25519MLKEM768 -verify_return_error -ign_eof > "$WORK/oc_sig_${TAG}.out" 2> "$WORK/oc_sig_${TAG}.err"
    ORC=$?; wait "$SPID" 2>/dev/null; SRC=$?
    set -e
    check "$([[ "$ORC" -eq 0 && "$SRC" -eq 0 ]] && grep -q "SIG_OK" "$WORK/oc_sig_${TAG}.out" && echo 1 || echo 0)" \
        "openssl s_client -> safrssl s_server sig=$TAG"
done

echo "=== 5. Bidirectional CLI Matrix: Cipher Suites (AES-256-GCM-SHA384, ChaCha20-Poly1305-SHA256) ==="
for SUITE in TLS_AES_256_GCM_SHA384 TLS_CHACHA20_POLY1305_SHA256; do
    "$OSSL_BIN" s_server -accept 127.0.0.1:0 -cert "$WORK/srv_mldsa65.pem" -key "$WORK/srv_mldsa65.key" \
        -tls1_3 -groups X25519MLKEM768 -ciphersuites "$SUITE" -www -naccept 1 > "$WORK/ossl_cs_${SUITE}.log" 2>&1 &
    SPID=$!; BG_PIDS+=("$SPID")
    PORT="$(wait_port_from_log "$WORK/ossl_cs_${SUITE}.log" '^ACCEPT ')"
    set +e
    "$SAFRSSL_BIN" s_client -connect "127.0.0.1:$PORT" -servername server.safrssl.test \
        -CAfile "$WORK/ca_mldsa65.pem" -ciphersuites "$SUITE" -send $'GET / HTTP/1.0\r\n\r\n' > "$WORK/sc_cs_${SUITE}.out" 2> "$WORK/sc_cs_${SUITE}.err"
    CRC=$?; wait "$SPID" 2>/dev/null; SRC=$?
    set -e
    check "$([[ "$CRC" -eq 0 && "$SRC" -eq 0 ]] && grep -q "Ciphersuite: $SUITE" "$WORK/sc_cs_${SUITE}.out" && grep -q "HTTP/1.0 200 ok" "$WORK/sc_cs_${SUITE}.out" && echo 1 || echo 0)" \
        "safrssl s_client -> openssl s_server suite=$SUITE"

    "$SAFRSSL_BIN" s_server -accept 127.0.0.1:0 -cert "$WORK/srv_mldsa65.pem" -key "$WORK/srv_mldsa65.key" \
        -ciphersuites "$SUITE" -reply $'CS_OK\n' -naccept 1 > "$WORK/ss_cs_${SUITE}.log" 2>&1 &
    SPID=$!; BG_PIDS+=("$SPID")
    PORT="$(wait_port_from_log "$WORK/ss_cs_${SUITE}.log" '^ACCEPT ')"
    set +e
    printf 'PING\n' | "$OSSL_BIN" s_client -connect "127.0.0.1:$PORT" -servername server.safrssl.test \
        -CAfile "$WORK/ca_mldsa65.pem" -tls1_3 -groups X25519MLKEM768 -ciphersuites "$SUITE" -verify_return_error -ign_eof > "$WORK/oc_cs_${SUITE}.out" 2> "$WORK/oc_cs_${SUITE}.err"
    ORC=$?; wait "$SPID" 2>/dev/null; SRC=$?
    set -e
    check "$([[ "$ORC" -eq 0 && "$SRC" -eq 0 ]] && grep -q "CS_OK" "$WORK/oc_cs_${SUITE}.out" && grep -q "SERVER CONNECTED: TLSv1.3 $SUITE" "$WORK/ss_cs_${SUITE}.log" && echo 1 || echo 0)" \
        "openssl s_client -> safrssl s_server suite=$SUITE"
done

echo "=== 6. Bidirectional HelloRetryRequest & KeyUpdate ==="
# HRR: safrssl offers X25519MLKEM768 first, openssl accepts only MLKEM1024 -> forces HelloRetryRequest
"$OSSL_BIN" s_server -accept 127.0.0.1:0 -cert "$WORK/srv_mldsa65.pem" -key "$WORK/srv_mldsa65.key" \
    -tls1_3 -groups MLKEM1024 -msg -www -naccept 1 > "$WORK/ossl_hrr.log" 2>&1 &
SPID=$!; BG_PIDS+=("$SPID")
PORT="$(wait_port_from_log "$WORK/ossl_hrr.log" '^ACCEPT ')"
set +e
"$SAFRSSL_BIN" s_client -connect "127.0.0.1:$PORT" -servername server.safrssl.test \
    -CAfile "$WORK/ca_mldsa65.pem" -groups X25519MLKEM768:MLKEM1024 -send $'GET / HTTP/1.0\r\n\r\n' > "$WORK/sc_hrr.out" 2> "$WORK/sc_hrr.err"
CRC=$?; wait "$SPID" 2>/dev/null; SRC=$?; drop_pid "$SPID"
set -e
check "$([[ "$CRC" -eq 0 && "$SRC" -eq 0 ]] && [[ "$(has_hrr_server_hello "$WORK/ossl_hrr.log" || true)" == "HRR_MAGIC=1" ]] && grep -q "Peer key exchange group: MLKEM1024" "$WORK/sc_hrr.out" && grep -q "HTTP/1.0 200 ok" "$WORK/sc_hrr.out" && echo 1 || echo 0)" \
    "HRR: safrssl s_client -> openssl s_server (RFC 8446 HRR magic random, X25519MLKEM768 -> MLKEM1024)"

# HRR: openssl offers X25519MLKEM768 first, safrssl accepts only MLKEM1024 -> forces HelloRetryRequest
"$SAFRSSL_BIN" s_server --pq-pure -accept 127.0.0.1:0 -cert "$WORK/srv_mldsa65.pem" -key "$WORK/srv_mldsa65.key" \
    -groups MLKEM1024 -reply $'HRR_OK\n' -naccept 1 > "$WORK/ss_hrr.log" 2>&1 &
SPID=$!; BG_PIDS+=("$SPID")
PORT="$(wait_port_from_log "$WORK/ss_hrr.log" '^ACCEPT ')"
set +e
printf 'PING\n' | "$OSSL_BIN" s_client -connect "127.0.0.1:$PORT" -servername server.safrssl.test \
    -CAfile "$WORK/ca_mldsa65.pem" -tls1_3 -groups X25519MLKEM768:MLKEM1024 -msg -verify_return_error -ign_eof > "$WORK/oc_hrr.out" 2> "$WORK/oc_hrr.err"
ORC=$?; wait "$SPID" 2>/dev/null; SRC=$?; drop_pid "$SPID"
set -e
check "$([[ "$ORC" -eq 0 && "$SRC" -eq 0 ]] && [[ "$(has_hrr_server_hello "$WORK/oc_hrr.out" || true)" == "HRR_MAGIC=1" ]] && grep -q "HRR_OK" "$WORK/oc_hrr.out" && grep -q "SERVER CONNECTED: TLSv1.3 .* MLKEM1024" "$WORK/ss_hrr.log" && echo 1 || echo 0)" \
    "HRR: openssl s_client -> safrssl s_server (RFC 8446 HRR magic random, X25519MLKEM768 -> MLKEM1024)"

# KeyUpdate: safrssl s_client -keyupdate -send -> openssl s_server (-msg confirms bidirectional KeyUpdate)
"$OSSL_BIN" s_server -accept 127.0.0.1:0 -cert "$WORK/srv_mldsa65.pem" -key "$WORK/srv_mldsa65.key" \
    -tls1_3 -groups X25519MLKEM768 -msg -www -naccept 1 > "$WORK/ossl_ku.log" 2>&1 &
SPID=$!; BG_PIDS+=("$SPID")
PORT="$(wait_port_from_log "$WORK/ossl_ku.log" '^ACCEPT ')"
set +e
"$SAFRSSL_BIN" s_client -connect "127.0.0.1:$PORT" -servername server.safrssl.test \
    -CAfile "$WORK/ca_mldsa65.pem" -keyupdate -send $'GET / HTTP/1.0\r\n\r\n' > "$WORK/sc_ku.out" 2> "$WORK/sc_ku.err"
CRC=$?; wait "$SPID" 2>/dev/null; SRC=$?
set -e
KU_MSG_CNT="$(grep -c 'KeyUpdate' "$WORK/ossl_ku.log" || true)"
check "$([[ "$CRC" -eq 0 && "$SRC" -eq 0 && "$KU_MSG_CNT" -eq 2 ]] && grep -q "KEY_UPDATE_SENT=1" "$WORK/sc_ku.out" && grep -q "KEY_UPDATE_COMPLETED=1" "$WORK/sc_ku.out" && grep -q "HTTP/1.0 200 ok" "$WORK/sc_ku.out" && echo 1 || echo 0)" \
    "KeyUpdate bidirectional: safrssl s_client -keyupdate -send -> openssl s_server -msg (msg_count=$KU_MSG_CNT)"

# KeyUpdate positive (no -send): safrssl s_client -keyupdate -> safrssl s_server (immediate KeyUpdate reply)
"$SAFRSSL_BIN" s_server -accept 127.0.0.1:0 -cert "$WORK/srv_mldsa65.pem" -key "$WORK/srv_mldsa65.key" \
    -reply $'KU_NOSEND_OK\n' -naccept 1 > "$WORK/ss_ku_ns.log" 2>&1 &
SPID=$!; BG_PIDS+=("$SPID")
PORT="$(wait_port_from_log "$WORK/ss_ku_ns.log" '^ACCEPT ')"
set +e
timeout -k 2 15 "$SAFRSSL_BIN" s_client -connect "127.0.0.1:$PORT" -servername server.safrssl.test \
    -CAfile "$WORK/ca_mldsa65.pem" -keyupdate > "$WORK/sc_ku_ns.out" 2> "$WORK/sc_ku_ns.err"
CRC=$?
if [[ "$CRC" -ne 0 ]]; then kill "$SPID" 2>/dev/null || true; fi
wait "$SPID" 2>/dev/null; SRC=$?
set -e
check "$([[ "$CRC" -eq 0 && "$SRC" -eq 0 ]] && grep -q "KEY_UPDATE_SENT=1" "$WORK/sc_ku_ns.out" && grep -q "KEY_UPDATE_COMPLETED=1" "$WORK/sc_ku_ns.out" && echo 1 || echo 0)" \
    "KeyUpdate positive (no -send): safrssl s_client -keyupdate -> safrssl s_server (KEY_UPDATE_COMPLETED=1)"

# KeyUpdate negative (fail-closed): safrssl s_client -keyupdate (no -send) -> openssl s_server -www (no KeyUpdate reply emitted)
"$OSSL_BIN" s_server -accept 127.0.0.1:0 -cert "$WORK/srv_mldsa65.pem" -key "$WORK/srv_mldsa65.key" \
    -tls1_3 -groups X25519MLKEM768 -msg -www -naccept 1 > "$WORK/ossl_ku_neg.log" 2>&1 &
SPID=$!; BG_PIDS+=("$SPID")
PORT="$(wait_port_from_log "$WORK/ossl_ku_neg.log" '^ACCEPT ')"
set +e
timeout -k 2 15 "$SAFRSSL_BIN" s_client -connect "127.0.0.1:$PORT" -servername server.safrssl.test \
    -CAfile "$WORK/ca_mldsa65.pem" -keyupdate > "$WORK/sc_ku_neg.out" 2> "$WORK/sc_ku_neg.err"
CRC=$?
kill "$SPID" 2>/dev/null || true
wait "$SPID" 2>/dev/null || true
set -e
KU_NEG_CNT="$(grep -c 'KeyUpdate' "$WORK/ossl_ku_neg.log" || true)"
check "$([[ "$CRC" -eq 1 && "$KU_NEG_CNT" -eq 1 ]] && grep -q "no peer KeyUpdate response received" "$WORK/sc_ku_neg.err" && ! grep -q "KEY_UPDATE_COMPLETED=1" "$WORK/sc_ku_neg.out" && echo 1 || echo 0)" \
    "KeyUpdate negative (fail-closed): safrssl s_client -keyupdate (no -send) rejects missing peer reply (rc=$CRC, msg_count=$KU_NEG_CNT)"

# KeyUpdate: openssl s_client (K command) -> safrssl s_server (do NOT pass -ign_eof, which disables interactive K)
"$SAFRSSL_BIN" s_server -accept 127.0.0.1:0 -cert "$WORK/srv_mldsa65.pem" -key "$WORK/srv_mldsa65.key" \
    -reply $'KU_SRV_OK\n' -naccept 1 > "$WORK/ss_ku.log" 2>&1 &
SPID=$!; BG_PIDS+=("$SPID")
PORT="$(wait_port_from_log "$WORK/ss_ku.log" '^ACCEPT ')"
set +e
(sleep 0.3; printf 'K\n'; sleep 0.3; printf 'AFTER_KU\n'; sleep 0.4) | timeout -k 2 15 "$OSSL_BIN" s_client -connect "127.0.0.1:$PORT" -servername server.safrssl.test \
    -CAfile "$WORK/ca_mldsa65.pem" -tls1_3 -groups X25519MLKEM768 -msg -verify_return_error > "$WORK/oc_ku.out" 2> "$WORK/oc_ku.err"
ORC=$?; wait "$SPID" 2>/dev/null; SRC=$?; drop_pid "$SPID"
set -e
KU_REV_CNT="$(grep -c 'KeyUpdate' "$WORK/oc_ku.out" || true)"
check "$([[ "$ORC" -eq 0 && "$SRC" -eq 0 && "$KU_REV_CNT" -eq 2 ]] && grep -q "KU_SRV_OK" "$WORK/oc_ku.out" && echo 1 || echo 0)" \
    "KeyUpdate bidirectional: openssl s_client (K) -> safrssl s_server (msg_count=$KU_REV_CNT)"

echo "=== 7. Bidirectional mTLS (Positive + Negative) ==="
# safrssl s_client (valid cert) -> openssl s_server -Verify 1
"$OSSL_BIN" s_server -accept 127.0.0.1:0 -cert "$WORK/srv_mldsa65.pem" -key "$WORK/srv_mldsa65.key" \
    -CAfile "$WORK/ca_mldsa65.pem" -Verify 1 -verify_return_error -tls1_3 -groups X25519MLKEM768 -www -naccept 1 > "$WORK/ossl_mtls_pos.log" 2>&1 &
SPID=$!; BG_PIDS+=("$SPID")
PORT="$(wait_port_from_log "$WORK/ossl_mtls_pos.log" '^ACCEPT ')"
set +e
"$SAFRSSL_BIN" s_client -connect "127.0.0.1:$PORT" -servername server.safrssl.test \
    -CAfile "$WORK/ca_mldsa65.pem" -cert "$WORK/cli_mldsa65.pem" -key "$WORK/cli_mldsa65.key" \
    -send $'GET / HTTP/1.0\r\n\r\n' > "$WORK/sc_mtls_pos.out" 2> "$WORK/sc_mtls_pos.err"
CRC=$?; wait "$SPID" 2>/dev/null; SRC=$?
set -e
check "$([[ "$CRC" -eq 0 && "$SRC" -eq 0 ]] && grep -q "HTTP/1.0 200 ok" "$WORK/sc_mtls_pos.out" && echo 1 || echo 0)" \
    "mTLS positive: safrssl s_client (valid cert) -> openssl s_server -Verify 1"

# safrssl s_client (rogue cert) -> openssl s_server -Verify 1 (MUST reject)
"$OSSL_BIN" s_server -accept 127.0.0.1:0 -cert "$WORK/srv_mldsa65.pem" -key "$WORK/srv_mldsa65.key" \
    -CAfile "$WORK/ca_mldsa65.pem" -Verify 1 -verify_return_error -tls1_3 -groups X25519MLKEM768 -www -naccept 1 > "$WORK/ossl_mtls_neg.log" 2>&1 &
SPID=$!; BG_PIDS+=("$SPID")
PORT="$(wait_port_from_log "$WORK/ossl_mtls_neg.log" '^ACCEPT ')"
set +e
"$SAFRSSL_BIN" s_client -connect "127.0.0.1:$PORT" -servername server.safrssl.test \
    -CAfile "$WORK/ca_mldsa65.pem" -cert "$WORK/cli_rogue.pem" -key "$WORK/cli_rogue.key" \
    -send $'GET / HTTP/1.0\r\n\r\n' > "$WORK/sc_mtls_neg.out" 2> "$WORK/sc_mtls_neg.err"
CRC=$?; wait "$SPID" 2>/dev/null; SRC=$?; drop_pid "$SPID"
set -e
check "$([[ "$CRC" -eq 1 ]] && grep -q "unable to get local issuer certificate" "$WORK/ossl_mtls_neg.log" && grep -q "certificate verify failed" "$WORK/ossl_mtls_neg.log" && echo 1 || echo 0)" \
    "mTLS negative: safrssl s_client (rogue cert) rejected by openssl s_server -Verify 1 (rc=$CRC)"

# openssl s_client (valid cert) -> safrssl s_server -Verify 1
"$SAFRSSL_BIN" s_server -accept 127.0.0.1:0 -cert "$WORK/srv_mldsa65.pem" -key "$WORK/srv_mldsa65.key" \
    -CAfile "$WORK/ca_mldsa65.pem" -Verify 1 -reply $'MTLS_CLI_OK\n' -naccept 1 > "$WORK/ss_mtls_pos.log" 2>&1 &
SPID=$!; BG_PIDS+=("$SPID")
PORT="$(wait_port_from_log "$WORK/ss_mtls_pos.log" '^ACCEPT ')"
set +e
printf 'PING\n' | "$OSSL_BIN" s_client -connect "127.0.0.1:$PORT" -servername server.safrssl.test \
    -CAfile "$WORK/ca_mldsa65.pem" -cert "$WORK/cli_mldsa65.pem" -key "$WORK/cli_mldsa65.key" \
    -tls1_3 -groups X25519MLKEM768 -verify_return_error -ign_eof > "$WORK/oc_mtls_pos.out" 2> "$WORK/oc_mtls_pos.err"
ORC=$?; wait "$SPID" 2>/dev/null; SRC=$?
set -e
check "$([[ "$ORC" -eq 0 && "$SRC" -eq 0 ]] && grep -q "MTLS_CLI_OK" "$WORK/oc_mtls_pos.out" && echo 1 || echo 0)" \
    "mTLS positive: openssl s_client (valid cert) -> safrssl s_server -Verify 1"

# openssl s_client (rogue cert) -> safrssl s_server -Verify 1 (MUST reject)
"$SAFRSSL_BIN" s_server -accept 127.0.0.1:0 -cert "$WORK/srv_mldsa65.pem" -key "$WORK/srv_mldsa65.key" \
    -CAfile "$WORK/ca_mldsa65.pem" -Verify 1 -reply $'MTLS_BAD\n' -naccept 1 > "$WORK/ss_mtls_neg.log" 2>&1 &
SPID=$!; BG_PIDS+=("$SPID")
PORT="$(wait_port_from_log "$WORK/ss_mtls_neg.log" '^ACCEPT ')"
set +e
printf 'PING\n' | "$OSSL_BIN" s_client -connect "127.0.0.1:$PORT" -servername server.safrssl.test \
    -CAfile "$WORK/ca_mldsa65.pem" -cert "$WORK/cli_rogue.pem" -key "$WORK/cli_rogue.key" \
    -tls1_3 -groups X25519MLKEM768 -verify_return_error -ign_eof > "$WORK/oc_mtls_neg.out" 2> "$WORK/oc_mtls_neg.err"
ORC=$?; wait "$SPID" 2>/dev/null; SRC=$?; drop_pid "$SPID"
set -e
check "$([[ "$SRC" -eq 1 ]] && ! grep -q "MTLS_BAD" "$WORK/oc_mtls_neg.out" && grep -q "handshake rejected (HS_PKIX_ERROR, alert=48)" "$WORK/ss_mtls_neg.log" && echo 1 || echo 0)" \
    "mTLS negative: openssl s_client (rogue cert) rejected by safrssl s_server -Verify 1 (exact alert=48, src=$SRC)"

echo "=== 8. Bidirectional Session Resumption (CLI -reconnect & OpenSSL -sess_out/-sess_in) ==="
# safrssl s_client -reconnect -> openssl s_server
timeout -k 2 20 "$OSSL_BIN" s_server -accept 127.0.0.1:0 -cert "$WORK/srv_mldsa65.pem" -key "$WORK/srv_mldsa65.key" \
    -tls1_3 -groups X25519MLKEM768 -num_tickets 2 -www -naccept 2 > "$WORK/ossl_res.log" 2>&1 &
SPID=$!; BG_PIDS+=("$SPID")
PORT="$(wait_port_from_log "$WORK/ossl_res.log" '^ACCEPT ')"
set +e
timeout -k 2 15 "$SAFRSSL_BIN" s_client -connect "127.0.0.1:$PORT" -servername server.safrssl.test \
    -CAfile "$WORK/ca_mldsa65.pem" -reconnect -send $'GET / HTTP/1.0\r\n\r\n' > "$WORK/sc_res.out" 2> "$WORK/sc_res.err"
CRC=$?
if [[ "$CRC" -ne 0 ]]; then kill "$SPID" 2>/dev/null || true; fi
wait "$SPID" 2>/dev/null; SRC=$?
set -e
if [[ "$CRC" -ne 0 || "$SRC" -ne 0 ]]; then
    echo "  DEBUG 8a crc=$CRC src=$SRC err=$(tr '\n' ' ' < "$WORK/sc_res.err")" >&2
fi
check "$([[ "$CRC" -eq 0 && "$SRC" -eq 0 ]] && grep -q "PSK_RESUMED=1" "$WORK/sc_res.out" && [[ "$(grep -c 'HTTP/1.0 200 ok' "$WORK/sc_res.out")" -eq 2 ]] && echo 1 || echo 0)" \
    "Resumption: safrssl s_client -reconnect -> openssl s_server (PSK_RESUMED=1 + 2x HTTP 200)"

# safrssl s_client -reconnect -> safrssl s_server -num_tickets 1 (16-byte ticket ID <= MAX_TICKET_ID_LEN=128)
timeout -k 2 20 "$SAFRSSL_BIN" s_server -accept 127.0.0.1:0 -cert "$WORK/srv_mldsa65.pem" -key "$WORK/srv_mldsa65.key" \
    -num_tickets 1 -reply $'S_RECONN_OK\n' -naccept 2 > "$WORK/ss_reconn.log" 2>&1 &
SPID=$!; BG_PIDS+=("$SPID")
PORT="$(wait_port_from_log "$WORK/ss_reconn.log" '^ACCEPT ')"
set +e
timeout -k 2 15 "$SAFRSSL_BIN" s_client -connect "127.0.0.1:$PORT" -servername server.safrssl.test \
    -CAfile "$WORK/ca_mldsa65.pem" -reconnect -send $'HELLO\n' > "$WORK/sc_reconn.out" 2> "$WORK/sc_reconn.err"
CRC=$?
if [[ "$CRC" -ne 0 ]]; then kill "$SPID" 2>/dev/null || true; fi
wait "$SPID" 2>/dev/null; SRC=$?
set -e
check "$([[ "$CRC" -eq 0 && "$SRC" -eq 0 ]] && grep -q "PSK_RESUMED=1" "$WORK/sc_reconn.out" && [[ "$(grep -c 'S_RECONN_OK' "$WORK/sc_reconn.out")" -eq 2 ]] && grep -q "SERVER PSK_RESUMED=true" "$WORK/ss_reconn.log" && echo 1 || echo 0)" \
    "Resumption: safrssl s_client -reconnect -> safrssl s_server -num_tickets 1 (PSK_RESUMED=1 + 2x reply)"

# openssl s_client (-sess_out/-sess_in) -> safrssl s_server -num_tickets 1
timeout -k 2 20 "$SAFRSSL_BIN" s_server -accept 127.0.0.1:0 -cert "$WORK/srv_mldsa65.pem" -key "$WORK/srv_mldsa65.key" \
    -num_tickets 1 -reply $'RES_SRV_OK\n' -naccept 2 > "$WORK/ss_res.log" 2>&1 &
SPID=$!; BG_PIDS+=("$SPID")
PORT="$(wait_port_from_log "$WORK/ss_res.log" '^ACCEPT ')"
set +e
printf 'PING1\n' | timeout -k 2 10 "$OSSL_BIN" s_client -connect "127.0.0.1:$PORT" -servername server.safrssl.test \
    -CAfile "$WORK/ca_mldsa65.pem" -tls1_3 -groups X25519MLKEM768 -sess_out "$WORK/cli.sess" \
    -verify_return_error -ign_eof > "$WORK/oc_res1.out" 2> "$WORK/oc_res1.err"
ORC1=$?
printf 'PING2\n' | timeout -k 2 10 "$OSSL_BIN" s_client -connect "127.0.0.1:$PORT" -servername server.safrssl.test \
    -CAfile "$WORK/ca_mldsa65.pem" -tls1_3 -groups X25519MLKEM768 -sess_in "$WORK/cli.sess" \
    -verify_return_error -ign_eof > "$WORK/oc_res2.out" 2> "$WORK/oc_res2.err"
ORC2=$?
if [[ "$ORC1" -ne 0 || "$ORC2" -ne 0 ]]; then kill "$SPID" 2>/dev/null || true; fi
wait "$SPID" 2>/dev/null; SRC=$?
set -e
if [[ "$ORC1" -ne 0 || "$ORC2" -ne 0 || "$SRC" -ne 0 ]]; then
    echo "  DEBUG 8b orc1=$ORC1 orc2=$ORC2 src=$SRC srv=$(tr '\n' ' ' < "$WORK/ss_res.log")" >&2
fi
check "$([[ "$ORC1" -eq 0 && "$ORC2" -eq 0 && "$SRC" -eq 0 ]] && grep -q "Reused, TLSv1.3" "$WORK/oc_res2.out" && grep -q "SERVER PSK_RESUMED=true" "$WORK/ss_res.log" && echo 1 || echo 0)" \
    "Resumption: openssl s_client (-sess_out/-sess_in) -> safrssl s_server (Reused, TLSv1.3)"

# PQ mTLS -reconnect against OpenSSL 4.1.1 s_server -Verify 1 (stateless NSTs 4.2 KB to 17.6 KB, incl. >16 KB fragmented SLH-DSA)
for TAG in mldsa44 mldsa65 mldsa87 slh128f; do
    timeout -k 2 45 "$OSSL_BIN" s_server -accept 127.0.0.1:0 -cert "$WORK/srv_${TAG}.pem" -key "$WORK/srv_${TAG}.key" \
        -CAfile "$WORK/ca_${TAG}.pem" -Verify 1 -verify_return_error \
        -tls1_3 -groups X25519MLKEM768 -num_tickets 2 -www -naccept 2 > "$WORK/ossl_mtls_res_${TAG}.log" 2>&1 &
    SPID=$!; BG_PIDS+=("$SPID")
    PORT="$(wait_port_from_log "$WORK/ossl_mtls_res_${TAG}.log" '^ACCEPT ')"
    set +e
    timeout -k 2 35 "$SAFRSSL_BIN" s_client -connect "127.0.0.1:$PORT" -servername server.safrssl.test \
        -CAfile "$WORK/ca_${TAG}.pem" -cert "$WORK/cli_${TAG}.pem" -key "$WORK/cli_${TAG}.key" \
        -reconnect -send $'GET / HTTP/1.0\r\n\r\n' > "$WORK/sc_mtls_res_${TAG}.out" 2> "$WORK/sc_mtls_res_${TAG}.err"
    CRC=$?
    if [[ "$CRC" -ne 0 ]]; then kill "$SPID" 2>/dev/null || true; fi
    wait "$SPID" 2>/dev/null; SRC=$?
    set -e
    if [[ "$CRC" -ne 0 || "$SRC" -ne 0 ]]; then
        echo "  DEBUG 8d_${TAG} crc=$CRC src=$SRC err=$(tr '\n' ' ' < "$WORK/sc_mtls_res_${TAG}.err")" >&2
    fi
    check "$([[ "$CRC" -eq 0 && "$SRC" -eq 0 ]] && grep -q "PSK_RESUMED=1" "$WORK/sc_mtls_res_${TAG}.out" && [[ "$(grep -c 'HTTP/1.0 200 ok' "$WORK/sc_mtls_res_${TAG}.out")" -eq 2 ]] && echo 1 || echo 0)" \
        "mTLS Resumption: safrssl s_client -reconnect ($TAG) -> openssl s_server -Verify 1 (PSK_RESUMED=1 + 2x HTTP 200)"
done

echo "=== 9. Live libssl.so.3 TCP Resumption + WolfSSL mTLS Controls (#61) + ASan/LSan (0 B leaked) ==="
run_libssl_controls() {
    local label="$1"
    local srv_bin="$2"
    local use_lsan="$3"
    local lsan_env=""
    [[ "$use_lsan" == "1" ]] && lsan_env="ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 LSAN_OPTIONS=detect_leaks=1:halt_on_error=1"

    # Helper to launch server with optional ASan/LSan
    launch_srv() {
        local log="$1"; shift
        if [[ "$use_lsan" == "1" ]]; then
            env ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 LSAN_OPTIONS=detect_leaks=1:halt_on_error=1 \
                "$srv_bin" "$@" > "$log" 2>&1 &
        else
            "$srv_bin" "$@" > "$log" 2>&1 &
        fi
        LAST_SPID=$!
        BG_PIDS+=("$LAST_SPID")
    }

    local ltag="${label}"
    local PORT SPID RC1 RC2 SRC

    # 9a. Positive TLS 1.3 ticket resumption on libssl.so.3
    launch_srv "$WORK/ls_${ltag}_pos.log" --serve 0 "$WORK/srv_mldsa65.pem" "$WORK/srv_mldsa65.key" "-" none 0 2 $'LIBSSL_RES_OK\n'
    SPID="$LAST_SPID"
    PORT="$(wait_port_from_log "$WORK/ls_${ltag}_pos.log" '^READY port=')"
    rm -f "$WORK/ls_${ltag}_pos.sess"
    set +e
    printf 'P1\n' | "$OSSL_BIN" s_client -connect "127.0.0.1:$PORT" -servername server.safrssl.test \
        -CAfile "$WORK/ca_mldsa65.pem" -tls1_3 -groups X25519MLKEM768 -sess_out "$WORK/ls_${ltag}_pos.sess" \
        -verify_return_error -ign_eof > "$WORK/ls_${ltag}_pos1.out" 2>&1
    RC1=$?
    printf 'P2\n' | "$OSSL_BIN" s_client -connect "127.0.0.1:$PORT" -servername server.safrssl.test \
        -CAfile "$WORK/ca_mldsa65.pem" -tls1_3 -groups X25519MLKEM768 -sess_in "$WORK/ls_${ltag}_pos.sess" \
        -verify_return_error -ign_eof > "$WORK/ls_${ltag}_pos2.out" 2>&1
    RC2=$?
    wait "$SPID" 2>/dev/null; SRC=$?; drop_pid "$SPID"
    set -e
    check "$([[ "$RC1" -eq 0 && "$RC2" -eq 0 && "$SRC" -eq 0 ]] && grep -q "Reused, TLSv1.3" "$WORK/ls_${ltag}_pos2.out" && grep -q "LIBSSL_RES_OK" "$WORK/ls_${ltag}_pos1.out" && grep -q "LIBSSL_RES_OK" "$WORK/ls_${ltag}_pos2.out" && grep -q "CONN idx=0 ok=1 err=0" "$WORK/ls_${ltag}_pos.log" && grep -q "CONN idx=1 ok=1 err=0" "$WORK/ls_${ltag}_pos.log" && ! grep -q "LeakSanitizer" "$WORK/ls_${ltag}_pos.log" && echo 1 || echo 0)" \
        "[$ltag] 9a. libssl.so.3 positive TLS 1.3 ticket resumption (Reused, both ok=1 err=0, src=$SRC)"

    # 9b. Positive mTLS ticket resumption on libssl.so.3 (incl. restored leaf DER check on resumed conn2)
    local CLI65_DER_LEN CLI65_DER_SHA256
    CLI65_DER_LEN="$("$OSSL_BIN" x509 -in "$WORK/cli_mldsa65.pem" -outform DER | wc -c)"
    CLI65_DER_SHA256="$("$OSSL_BIN" x509 -in "$WORK/cli_mldsa65.pem" -outform DER | sha256sum | awk '{print $1}')"
    launch_srv "$WORK/ls_${ltag}_mtls.log" --serve 0 "$WORK/srv_mldsa65.pem" "$WORK/srv_mldsa65.key" "$WORK/ca_mldsa65.pem" req 0 2 $'LIBSSL_MTLS_RES_OK\n'
    SPID="$LAST_SPID"
    PORT="$(wait_port_from_log "$WORK/ls_${ltag}_mtls.log" '^READY port=')"
    rm -f "$WORK/ls_${ltag}_mtls.sess"
    set +e
    printf 'M1\n' | "$OSSL_BIN" s_client -connect "127.0.0.1:$PORT" -servername server.safrssl.test \
        -CAfile "$WORK/ca_mldsa65.pem" -cert "$WORK/cli_mldsa65.pem" -key "$WORK/cli_mldsa65.key" \
        -tls1_3 -groups X25519MLKEM768 -sess_out "$WORK/ls_${ltag}_mtls.sess" \
        -verify_return_error -ign_eof > "$WORK/ls_${ltag}_mtls1.out" 2>&1
    RC1=$?
    printf 'M2\n' | "$OSSL_BIN" s_client -connect "127.0.0.1:$PORT" -servername server.safrssl.test \
        -CAfile "$WORK/ca_mldsa65.pem" -cert "$WORK/cli_mldsa65.pem" -key "$WORK/cli_mldsa65.key" \
        -tls1_3 -groups X25519MLKEM768 -sess_in "$WORK/ls_${ltag}_mtls.sess" \
        -verify_return_error -ign_eof > "$WORK/ls_${ltag}_mtls2.out" 2>&1
    RC2=$?
    wait "$SPID" 2>/dev/null; SRC=$?; drop_pid "$SPID"
    set -e
    check "$([[ "$RC1" -eq 0 && "$RC2" -eq 0 && "$SRC" -eq 0 ]] && grep -q "Reused, TLSv1.3" "$WORK/ls_${ltag}_mtls2.out" && grep -q "LIBSSL_MTLS_RES_OK" "$WORK/ls_${ltag}_mtls1.out" && grep -q "LIBSSL_MTLS_RES_OK" "$WORK/ls_${ltag}_mtls2.out" && grep -q "CONN idx=0 ok=1 err=0 .* peer_cert=1 alert=0x0 peer_der_len=${CLI65_DER_LEN} peer_sha256=${CLI65_DER_SHA256}" "$WORK/ls_${ltag}_mtls.log" && grep -q "CONN idx=1 ok=1 err=0 .* peer_cert=1 alert=0x0 peer_der_len=${CLI65_DER_LEN} peer_sha256=${CLI65_DER_SHA256}" "$WORK/ls_${ltag}_mtls.log" && ! grep -q "LeakSanitizer" "$WORK/ls_${ltag}_mtls.log" && echo 1 || echo 0)" \
        "[$ltag] 9b. libssl.so.3 positive mTLS ticket resumption (Reused, both ok=1 err=0, leaf DER sha256=${CLI65_DER_SHA256:0:12}.., src=$SRC)"

    # 9c. SSL_OP_NO_TICKET negative control (0 tickets issued, empty session file, valid app reply)
    launch_srv "$WORK/ls_${ltag}_notick.log" --serve 0 "$WORK/srv_mldsa65.pem" "$WORK/srv_mldsa65.key" "-" none 1 1 $'LIBSSL_NOTICK_OK\n'
    SPID="$LAST_SPID"
    PORT="$(wait_port_from_log "$WORK/ls_${ltag}_notick.log" '^READY port=')"
    rm -f "$WORK/ls_${ltag}_notick.sess"
    set +e
    printf 'N1\n' | "$OSSL_BIN" s_client -connect "127.0.0.1:$PORT" -servername server.safrssl.test \
        -CAfile "$WORK/ca_mldsa65.pem" -tls1_3 -groups X25519MLKEM768 -sess_out "$WORK/ls_${ltag}_notick.sess" \
        -verify_return_error -ign_eof > "$WORK/ls_${ltag}_notick1.out" 2>&1
    RC1=$?
    wait "$SPID" 2>/dev/null; SRC=$?; drop_pid "$SPID"
    set -e
    local SESS_SZ=0
    [[ -f "$WORK/ls_${ltag}_notick.sess" ]] && SESS_SZ="$(wc -c < "$WORK/ls_${ltag}_notick.sess")"
    check "$([[ "$RC1" -eq 0 && "$SRC" -eq 0 && "$SESS_SZ" -eq 0 ]] && grep -q "LIBSSL_NOTICK_OK" "$WORK/ls_${ltag}_notick1.out" && grep -q "CONN idx=0 ok=1 err=0" "$WORK/ls_${ltag}_notick.log" && ! grep -q "LeakSanitizer" "$WORK/ls_${ltag}_notick.log" && echo 1 || echo 0)" \
        "[$ltag] 9c. SSL_OP_NO_TICKET negative control (0 tickets issued, sess_bytes=$SESS_SZ, app_ok, src=$SRC)"

    # 9c2. Independent SSL_OP_NO_TICKET store-guard control: conn1 issues ticket, then SSL_OP_NO_TICKET set before conn2
    launch_srv "$WORK/ls_${ltag}_notick_res.log" --serve-no-ticket-resume 0 "$WORK/srv_mldsa65.pem" "$WORK/srv_mldsa65.key" $'LIBSSL_NOTICK_RES_OK\n'
    SPID="$LAST_SPID"
    PORT="$(wait_port_from_log "$WORK/ls_${ltag}_notick_res.log" '^READY port=')"
    rm -f "$WORK/ls_${ltag}_notick_res1.sess" "$WORK/ls_${ltag}_notick_res2.sess"
    set +e
    printf 'NR1\n' | "$OSSL_BIN" s_client -connect "127.0.0.1:$PORT" -servername server.safrssl.test \
        -CAfile "$WORK/ca_mldsa65.pem" -tls1_3 -groups X25519MLKEM768 -msg -sess_out "$WORK/ls_${ltag}_notick_res1.sess" \
        -verify_return_error -ign_eof > "$WORK/ls_${ltag}_notick_res1.out" 2>&1
    RC1=$?
    printf 'NR2\n' | "$OSSL_BIN" s_client -connect "127.0.0.1:$PORT" -servername server.safrssl.test \
        -CAfile "$WORK/ca_mldsa65.pem" -tls1_3 -groups X25519MLKEM768 -msg -sess_in "$WORK/ls_${ltag}_notick_res1.sess" -sess_out "$WORK/ls_${ltag}_notick_res2.sess" \
        -verify_return_error -ign_eof > "$WORK/ls_${ltag}_notick_res2.out" 2>&1
    RC2=$?
    wait "$SPID" 2>/dev/null; SRC=$?; drop_pid "$SPID"
    set -e
    local WNT_TID WNT_PSK WNT_OFFER SESS2_SZ=0
    WNT_TID="$(nst_ticket_identity_hex "$WORK/ls_${ltag}_notick_res1.out" || true)"
    WNT_PSK="$(ch_has_psk_ext "$WORK/ls_${ltag}_notick_res2.out" || true)"
    WNT_OFFER="$(echo "$WNT_PSK" | sed -n 's/.*IDENT_HEX=\([0-9a-f]*\).*/\1/p')"
    [[ -f "$WORK/ls_${ltag}_notick_res2.sess" ]] && SESS2_SZ="$(wc -c < "$WORK/ls_${ltag}_notick_res2.sess")"
    check "$([[ "$RC1" -eq 0 && "$RC2" -eq 0 && "$SRC" -eq 0 && "$SESS2_SZ" -eq 0 ]] && [[ -n "$WNT_TID" && "$WNT_TID" == "$WNT_OFFER" ]] && grep -q "New, TLSv1.3" "$WORK/ls_${ltag}_notick_res2.out" && ! grep -q "Reused, TLSv1.3" "$WORK/ls_${ltag}_notick_res2.out" && grep -q "CONN idx=1 ok=1 err=0" "$WORK/ls_${ltag}_notick_res.log" && ! grep -q "LeakSanitizer" "$WORK/ls_${ltag}_notick_res.log" && echo 1 || echo 0)" \
        "[$ltag] 9c2. SSL_OP_NO_TICKET store-guard control (exact offered PSK declined, New TLSv1.3, sess2_bytes=$SESS2_SZ, src=$SRC)"

    # 9d. WolfSSL Control 1: client sends rogue leaf + untrusted rogue CA in chain on conn1; conn2 sends leaf only and stays rejected
    local ROGUE_LEAF_DER ROGUE_CA_DER W1A_CHAIN
    ROGUE_LEAF_DER="$("$OSSL_BIN" x509 -in "$WORK/cli_rogue.pem" -outform DER | wc -c)"
    ROGUE_CA_DER="$("$OSSL_BIN" x509 -in "$WORK/ca_rogue.pem" -outform DER | wc -c)"
    launch_srv "$WORK/ls_${ltag}_w1.log" --serve 0 "$WORK/srv_mldsa65.pem" "$WORK/srv_mldsa65.key" "$WORK/ca_mldsa65.pem" req 0 2 $'W1_SHOULD_NOT_SEND\n'
    SPID="$LAST_SPID"
    PORT="$(wait_port_from_log "$WORK/ls_${ltag}_w1.log" '^READY port=')"
    set +e
    printf 'X1\n' | "$OSSL_BIN" s_client -connect "127.0.0.1:$PORT" -servername server.safrssl.test \
        -verifyCAfile "$WORK/ca_mldsa65.pem" -cert "$WORK/cli_rogue.pem" -key "$WORK/cli_rogue.key" -cert_chain "$WORK/ca_rogue.pem" \
        -tls1_3 -groups X25519MLKEM768 -msg -verify_return_error -ign_eof > "$WORK/ls_${ltag}_w1a.out" 2>&1
    printf 'X2\n' | "$OSSL_BIN" s_client -connect "127.0.0.1:$PORT" -servername server.safrssl.test \
        -verifyCAfile "$WORK/ca_mldsa65.pem" -cert "$WORK/cli_rogue.pem" -key "$WORK/cli_rogue.key" \
        -tls1_3 -groups X25519MLKEM768 -msg -verify_return_error -ign_eof > "$WORK/ls_${ltag}_w1b.out" 2>&1
    wait "$SPID" 2>/dev/null; SRC=$?; drop_pid "$SPID"
    set -e
    W1A_CHAIN="$(client_cert_chain_info "$WORK/ls_${ltag}_w1a.out" || true)"
    local W1B_CHAIN
    W1B_CHAIN="$(client_cert_chain_info "$WORK/ls_${ltag}_w1b.out" || true)"
    check "$([[ "$SRC" -eq 0 && "$W1A_CHAIN" == "CERT_CNT=2 LENS=${ROGUE_LEAF_DER},${ROGUE_CA_DER}" && "$W1B_CHAIN" == "CERT_CNT=1 LENS=${ROGUE_LEAF_DER}" ]] && grep -q "CONN idx=0 ok=0 err=1 read_rc=-99 write_rc=-99 shutdown_rc=-99 verify_result=1 peer_cert=0 alert=0x12a" "$WORK/ls_${ltag}_w1.log" && grep -q "CONN idx=1 ok=0 err=1 read_rc=-99 write_rc=-99 shutdown_rc=-99 verify_result=20 peer_cert=0 alert=0x130" "$WORK/ls_${ltag}_w1.log" && ! grep -q "LeakSanitizer" "$WORK/ls_${ltag}_w1.log" && echo 1 || echo 0)" \
        "[$ltag] 9d. WolfSSL Control 1: untrusted CA in conn1 chain ($W1A_CHAIN, vr=1 alert=0x12a) does NOT contaminate conn2 ($W1B_CHAIN, vr=20 alert=0x130, src=$SRC)"

    # 9e. WolfSSL Control 2: No server-chain leakage into client trust anchors (use -verifyCAfile so client sends leaf only)
    launch_srv "$WORK/ls_${ltag}_w2.log" --serve 0 "$WORK/srv_mldsa65_fullchain.pem" "$WORK/srv_mldsa65.key" "$WORK/ca_ca_b.pem" req 0 1 $'W2_SHOULD_NOT_SEND\n'
    SPID="$LAST_SPID"
    PORT="$(wait_port_from_log "$WORK/ls_${ltag}_w2.log" '^READY port=')"
    set +e
    printf 'X3\n' | "$OSSL_BIN" s_client -connect "127.0.0.1:$PORT" -servername server.safrssl.test \
        -verifyCAfile "$WORK/ca_mldsa65.pem" -cert "$WORK/cli_srvca.pem" -key "$WORK/cli_srvca.key" \
        -tls1_3 -groups X25519MLKEM768 -msg -verify_return_error -ign_eof > "$WORK/ls_${ltag}_w2.out" 2>&1
    wait "$SPID" 2>/dev/null; SRC=$?; drop_pid "$SPID"
    set -e
    local W2_CHAIN
    W2_CHAIN="$(client_cert_chain_info "$WORK/ls_${ltag}_w2.out" || true)"
    check "$([[ "$SRC" -eq 0 ]] && [[ "$W2_CHAIN" == CERT_CNT=1* ]] && [[ -s "$WORK/ls_${ltag}_w2.log" ]] && grep -q "CONN idx=0 ok=0 err=1 read_rc=-99 write_rc=-99 shutdown_rc=-99 verify_result=20 peer_cert=0 alert=0x130" "$WORK/ls_${ltag}_w2.log" && ! grep -q "LeakSanitizer" "$WORK/ls_${ltag}_w2.log" && echo 1 || echo 0)" \
        "[$ltag] 9e. WolfSSL Control 2: server-chain CA NOT leaked into client trust anchors ($W2_CHAIN, exact vr=20 alert=0x130, src=$SRC)"

    # 9f. WolfSSL Control 3a: Non-mTLS ticket on SSL_VERIFY_PEER|FAIL_IF_NO_PEER_CERT WITHOUT client cert
    launch_srv "$WORK/ls_${ltag}_w3a.log" --serve-seq 0 "$WORK/srv_mldsa65.pem" "$WORK/srv_mldsa65.key" "$WORK/ca_mldsa65.pem" "none,req" $'W3A_OK\n'
    SPID="$LAST_SPID"
    PORT="$(wait_port_from_log "$WORK/ls_${ltag}_w3a.log" '^READY port=')"
    rm -f "$WORK/ls_${ltag}_w3a.sess"
    set +e
    printf 'A1\n' | "$OSSL_BIN" s_client -connect "127.0.0.1:$PORT" -servername server.safrssl.test \
        -verifyCAfile "$WORK/ca_mldsa65.pem" -tls1_3 -groups X25519MLKEM768 -msg -sess_out "$WORK/ls_${ltag}_w3a.sess" \
        -verify_return_error -ign_eof > "$WORK/ls_${ltag}_w3a1.out" 2>&1
    RC1=$?
    printf 'A2\n' | "$OSSL_BIN" s_client -connect "127.0.0.1:$PORT" -servername server.safrssl.test \
        -verifyCAfile "$WORK/ca_mldsa65.pem" -tls1_3 -groups X25519MLKEM768 -sess_in "$WORK/ls_${ltag}_w3a.sess" \
        -msg -verify_return_error -ign_eof > "$WORK/ls_${ltag}_w3a2.out" 2>&1
    RC2=$?
    wait "$SPID" 2>/dev/null; SRC=$?; drop_pid "$SPID"
    set -e
    local W3A_TID W3A_PSK W3A_OFFER
    W3A_TID="$(nst_ticket_identity_hex "$WORK/ls_${ltag}_w3a1.out" || true)"
    W3A_PSK="$(ch_has_psk_ext "$WORK/ls_${ltag}_w3a2.out" || true)"
    W3A_OFFER="$(echo "$W3A_PSK" | sed -n 's/.*IDENT_HEX=\([0-9a-f]*\).*/\1/p')"
    check "$([[ "$RC1" -eq 0 && "$RC2" -eq 1 && "$SRC" -eq 0 ]] && [[ -n "$W3A_TID" && "$W3A_TID" == "$W3A_OFFER" ]] && [[ -s "$WORK/ls_${ltag}_w3a.log" && -s "$WORK/ls_${ltag}_w3a2.out" ]] && grep -q "CONN idx=0 ok=1 err=0" "$WORK/ls_${ltag}_w3a.log" && grep -q "CONN idx=1 ok=0 err=1 read_rc=-99 write_rc=-99 shutdown_rc=-99 verify_result=0 peer_cert=0 alert=0x174" "$WORK/ls_${ltag}_w3a.log" && ! grep -q "Reused, TLSv1.3" "$WORK/ls_${ltag}_w3a2.out" && ! grep -q "LeakSanitizer" "$WORK/ls_${ltag}_w3a.log" && echo 1 || echo 0)" \
        "[$ltag] 9f. WolfSSL Control 3a (#61): exact issued NST identity matched offered PSK without cert refused with alert 0x174 (rc2=$RC2, src=$SRC)"

    # 9g. WolfSSL Control 3b: Non-mTLS ticket on SSL_VERIFY_PEER|FAIL_IF_NO_PEER_CERT WITH valid client cert
    launch_srv "$WORK/ls_${ltag}_w3b.log" --serve-seq 0 "$WORK/srv_mldsa65.pem" "$WORK/srv_mldsa65.key" "$WORK/ca_mldsa65.pem" "none,req" $'W3B_OK\n'
    SPID="$LAST_SPID"
    PORT="$(wait_port_from_log "$WORK/ls_${ltag}_w3b.log" '^READY port=')"
    rm -f "$WORK/ls_${ltag}_w3b.sess"
    set +e
    printf 'B1\n' | "$OSSL_BIN" s_client -connect "127.0.0.1:$PORT" -servername server.safrssl.test \
        -verifyCAfile "$WORK/ca_mldsa65.pem" -tls1_3 -groups X25519MLKEM768 -msg -sess_out "$WORK/ls_${ltag}_w3b.sess" \
        -verify_return_error -ign_eof > "$WORK/ls_${ltag}_w3b1.out" 2>&1
    RC1=$?
    printf 'B2\n' | "$OSSL_BIN" s_client -connect "127.0.0.1:$PORT" -servername server.safrssl.test \
        -verifyCAfile "$WORK/ca_mldsa65.pem" -cert "$WORK/cli_mldsa65.pem" -key "$WORK/cli_mldsa65.key" \
        -tls1_3 -groups X25519MLKEM768 -sess_in "$WORK/ls_${ltag}_w3b.sess" \
        -msg -verify_return_error -ign_eof > "$WORK/ls_${ltag}_w3b2.out" 2>&1
    RC2=$?
    wait "$SPID" 2>/dev/null; SRC=$?; drop_pid "$SPID"
    set -e
    local W3B_TID W3B_PSK W3B_OFFER
    W3B_TID="$(nst_ticket_identity_hex "$WORK/ls_${ltag}_w3b1.out" || true)"
    W3B_PSK="$(ch_has_psk_ext "$WORK/ls_${ltag}_w3b2.out" || true)"
    W3B_OFFER="$(echo "$W3B_PSK" | sed -n 's/.*IDENT_HEX=\([0-9a-f]*\).*/\1/p')"
    check "$([[ "$RC1" -eq 0 && "$RC2" -eq 0 && "$SRC" -eq 0 ]] && [[ -n "$W3B_TID" && "$W3B_TID" == "$W3B_OFFER" ]] && grep -q "CONN idx=1 ok=1 err=0 read_rc=[1-9].* verify_result=0 peer_cert=1" "$WORK/ls_${ltag}_w3b.log" && grep -q "W3B_OK" "$WORK/ls_${ltag}_w3b2.out" && grep -q "New, TLSv1.3" "$WORK/ls_${ltag}_w3b2.out" && ! grep -q "Reused, TLSv1.3" "$WORK/ls_${ltag}_w3b2.out" && ! grep -q "LeakSanitizer" "$WORK/ls_${ltag}_w3b.log" && echo 1 || echo 0)" \
        "[$ltag] 9g. WolfSSL Control 3b (#61): exact issued NST identity matched offered PSK with valid cert forces full mTLS (New, peer_cert=1, src=$SRC)"

    # 9h. WolfSSL Control 3c (vhost): distinct SSL_CTX trust-bundle switch declines ticket & rejects old CA cert
    launch_srv "$WORK/ls_${ltag}_w3c.log" --serve-vhost 0 "$WORK/srv_mldsa65.pem" "$WORK/srv_mldsa65.key" "$WORK/ca_mldsa65.pem" "$WORK/ca_ca_b.pem" $'W3C_OK\n'
    SPID="$LAST_SPID"
    PORT="$(wait_port_from_log "$WORK/ls_${ltag}_w3c.log" '^READY port=')"
    rm -f "$WORK/ls_${ltag}_w3c.sess"
    set +e
    printf 'C1\n' | "$OSSL_BIN" s_client -connect "127.0.0.1:$PORT" -servername server.safrssl.test \
        -verifyCAfile "$WORK/ca_mldsa65.pem" -cert "$WORK/cli_mldsa65.pem" -key "$WORK/cli_mldsa65.key" \
        -tls1_3 -groups X25519MLKEM768 -msg -sess_out "$WORK/ls_${ltag}_w3c.sess" \
        -verify_return_error -ign_eof > "$WORK/ls_${ltag}_w3c1.out" 2>&1
    RC1=$?
    printf 'C2\n' | "$OSSL_BIN" s_client -connect "127.0.0.1:$PORT" -servername server.safrssl.test \
        -verifyCAfile "$WORK/ca_mldsa65.pem" -cert "$WORK/cli_mldsa65.pem" -key "$WORK/cli_mldsa65.key" \
        -tls1_3 -groups X25519MLKEM768 -sess_in "$WORK/ls_${ltag}_w3c.sess" \
        -msg -verify_return_error -ign_eof > "$WORK/ls_${ltag}_w3c2.out" 2>&1
    RC2=$?
    wait "$SPID" 2>/dev/null; SRC=$?; drop_pid "$SPID"
    set -e
    local W3C_TID W3C_PSK W3C_OFFER W3C_CHAIN
    W3C_TID="$(nst_ticket_identity_hex "$WORK/ls_${ltag}_w3c1.out" || true)"
    W3C_PSK="$(ch_has_psk_ext "$WORK/ls_${ltag}_w3c2.out" || true)"
    W3C_OFFER="$(echo "$W3C_PSK" | sed -n 's/.*IDENT_HEX=\([0-9a-f]*\).*/\1/p')"
    W3C_CHAIN="$(client_cert_chain_info "$WORK/ls_${ltag}_w3c2.out" || true)"
    check "$([[ "$RC1" -eq 0 && "$RC2" -eq 1 && "$SRC" -eq 0 ]] && [[ -n "$W3C_TID" && "$W3C_TID" == "$W3C_OFFER" ]] && [[ "$W3C_CHAIN" == CERT_CNT=1* ]] && [[ -s "$WORK/ls_${ltag}_w3c.log" && -s "$WORK/ls_${ltag}_w3c2.out" ]] && grep -q "CONN idx=0 ok=1 err=0" "$WORK/ls_${ltag}_w3c.log" && grep -q "CONN idx=1 ok=0 err=1 read_rc=-99 write_rc=-99 shutdown_rc=-99 verify_result=20 peer_cert=0 alert=0x130" "$WORK/ls_${ltag}_w3c.log" && ! grep -q "Reused, TLSv1.3" "$WORK/ls_${ltag}_w3c2.out" && ! grep -q "LeakSanitizer" "$WORK/ls_${ltag}_w3c.log" && echo 1 || echo 0)" \
        "[$ltag] 9h. WolfSSL Control 3c (#61): cross-vhost switch declines exact matched PSK ($W3C_CHAIN, vr=20 alert=0x130, rc2=$RC2, src=$SRC)"

    # 9i. WolfSSL Control 3c-same-ctx: trust-bundle switch on SAME SSL_CTX (shared TicketStore) declines ticket & forces full mTLS
    launch_srv "$WORK/ls_${ltag}_w3d.log" --serve-trust-switch 0 "$WORK/srv_mldsa65.pem" "$WORK/srv_mldsa65.key" "$WORK/ca_mldsa65.pem" "$WORK/ca_ca_b.pem" $'W3D_OK\n'
    SPID="$LAST_SPID"
    PORT="$(wait_port_from_log "$WORK/ls_${ltag}_w3d.log" '^READY port=')"
    rm -f "$WORK/ls_${ltag}_w3d.sess"
    set +e
    printf 'D1\n' | "$OSSL_BIN" s_client -connect "127.0.0.1:$PORT" -servername server.safrssl.test \
        -verifyCAfile "$WORK/ca_mldsa65.pem" -cert "$WORK/cli_mldsa65.pem" -key "$WORK/cli_mldsa65.key" \
        -tls1_3 -groups X25519MLKEM768 -msg -sess_out "$WORK/ls_${ltag}_w3d.sess" \
        -verify_return_error -ign_eof > "$WORK/ls_${ltag}_w3d1.out" 2>&1
    RC1=$?
    printf 'D2\n' | "$OSSL_BIN" s_client -connect "127.0.0.1:$PORT" -servername server.safrssl.test \
        -verifyCAfile "$WORK/ca_mldsa65.pem" -cert "$WORK/cli_ca_b.pem" -key "$WORK/cli_ca_b.key" \
        -tls1_3 -groups X25519MLKEM768 -sess_in "$WORK/ls_${ltag}_w3d.sess" \
        -msg -verify_return_error -ign_eof > "$WORK/ls_${ltag}_w3d2.out" 2>&1
    RC2=$?
    wait "$SPID" 2>/dev/null; SRC=$?; drop_pid "$SPID"
    set -e
    local W3D_TID W3D_PSK W3D_OFFER
    W3D_TID="$(nst_ticket_identity_hex "$WORK/ls_${ltag}_w3d1.out" || true)"
    W3D_PSK="$(ch_has_psk_ext "$WORK/ls_${ltag}_w3d2.out" || true)"
    W3D_OFFER="$(echo "$W3D_PSK" | sed -n 's/.*IDENT_HEX=\([0-9a-f]*\).*/\1/p')"
    check "$([[ "$RC1" -eq 0 && "$RC2" -eq 0 && "$SRC" -eq 0 ]] && [[ -n "$W3D_TID" && "$W3D_TID" == "$W3D_OFFER" ]] && grep -q "CONN idx=1 ok=1 err=0 read_rc=[1-9].* verify_result=0 peer_cert=1" "$WORK/ls_${ltag}_w3d.log" && grep -q "W3D_OK" "$WORK/ls_${ltag}_w3d2.out" && grep -q "New, TLSv1.3" "$WORK/ls_${ltag}_w3d2.out" && ! grep -q "Reused, TLSv1.3" "$WORK/ls_${ltag}_w3d2.out" && ! grep -q "LeakSanitizer" "$WORK/ls_${ltag}_w3d.log" && echo 1 || echo 0)" \
        "[$ltag] 9i. WolfSSL Control 3c-same-ctx (#61): same-SSL_CTX switch declines exact matched PSK & forces full mTLS (New, vr=0, src=$SRC)"

    # 9j. B2 SSL_CTX lifecycle steady-state heap check (N=50, 2N=100 under normal; ASan/LSan leak-free)
    local CTX_LC_OUT CTX_LC_RC
    set +e
    if [[ "$use_lsan" == "1" ]]; then
        CTX_LC_OUT="$(env ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 LSAN_OPTIONS=detect_leaks=1:halt_on_error=1 "$srv_bin" --ctx-lifecycle-check 50 0 2>&1)"
    else
        CTX_LC_OUT="$("$srv_bin" --ctx-lifecycle-check 50 1 2>&1)"
    fi
    CTX_LC_RC=$?
    set -e
    check "$([[ "$CTX_LC_RC" -eq 0 ]] && ! echo "$CTX_LC_OUT" | grep -q "LeakSanitizer" && echo 1 || echo 0)" \
        "[$ltag] 9j. B2 SSL_CTX_new/SSL_CTX_free steady-state lifecycle (N=50/2N=100: $(echo "$CTX_LC_OUT" | tr '\n' ' '))"

    # 9j2. SSL_new/SSL_free steady-state heap check (N=50, 2N=100 under normal d1=0 d2=0; ASan/LSan leak-free)
    local SSL_LC_OUT SSL_LC_RC
    set +e
    if [[ "$use_lsan" == "1" ]]; then
        SSL_LC_OUT="$(env ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 LSAN_OPTIONS=detect_leaks=1:halt_on_error=1 "$srv_bin" --ssl-lifecycle-check 50 0 2>&1)"
    else
        SSL_LC_OUT="$("$srv_bin" --ssl-lifecycle-check 50 1 2>&1)"
    fi
    SSL_LC_RC=$?
    set -e
    check "$([[ "$SSL_LC_RC" -eq 0 ]] && ! echo "$SSL_LC_OUT" | grep -q "LeakSanitizer" && echo 1 || echo 0)" \
        "[$ltag] 9j2. SSL_new/SSL_free steady-state lifecycle (N=50/2N=100: $(echo "$SSL_LC_OUT" | tr '\n' ' '))"
}

run_libssl_controls "normal" "$WORK/mtls_srv" 0
run_libssl_controls "asan_lsan" "$WORK/mtls_srv_lsan" 1

echo "=== 9k. I2 Discriminating CLI -reconnect -send Reply Controls (conn1 & conn2 timeout + close_notify) ==="
for TGT in conn1 conn2; do
    for FMODE in timeout close; do
        "$WORK/mtls_srv" --serve-reconnect-fault 0 "$WORK/srv_mldsa65.pem" "$WORK/srv_mldsa65.key" "$TGT" "$FMODE" $'RFAULT_OK\n' > "$WORK/rf_${TGT}_${FMODE}.log" 2>&1 &
        SPID=$!; BG_PIDS+=("$SPID")
        PORT="$(wait_port_from_log "$WORK/rf_${TGT}_${FMODE}.log" '^READY port=')"
        set +e
        timeout -k 2 15 "$SAFRSSL_BIN" s_client -connect "127.0.0.1:$PORT" -servername server.safrssl.test \
            -CAfile "$WORK/ca_mldsa65.pem" -reconnect -send $'GET / HTTP/1.0\r\n\r\n' > "$WORK/rf_${TGT}_${FMODE}.out" 2> "$WORK/rf_${TGT}_${FMODE}.err"
        CRC=$?
        wait "$SPID" 2>/dev/null; SRC=$?; drop_pid "$SPID"
        set -e
        if [[ "$TGT" == "conn1" && "$FMODE" == "timeout" ]]; then
            check "$([[ "$CRC" -eq 1 && "$SRC" -eq 0 ]] && grep -q "CONN idx=0 ok=1" "$WORK/rf_${TGT}_${FMODE}.log" && grep -q "did not receive initial application-data response before timeout" "$WORK/rf_${TGT}_${FMODE}.err" && echo 1 || echo 0)" \
                "I2 reconnect fault ($TGT/$FMODE): fail-closed rc=$CRC"
        elif [[ "$TGT" == "conn1" && "$FMODE" == "close" ]]; then
            check "$([[ "$CRC" -eq 1 && "$SRC" -eq 0 ]] && grep -q "CONN idx=0 ok=1" "$WORK/rf_${TGT}_${FMODE}.log" && grep -q "peer closed before initial application-data response" "$WORK/rf_${TGT}_${FMODE}.err" && echo 1 || echo 0)" \
                "I2 reconnect fault ($TGT/$FMODE): fail-closed rc=$CRC"
        elif [[ "$TGT" == "conn2" && "$FMODE" == "timeout" ]]; then
            check "$([[ "$CRC" -eq 1 && "$SRC" -eq 0 ]] && grep -q "CONN idx=0 ok=1" "$WORK/rf_${TGT}_${FMODE}.log" && grep -q "CONN idx=1 ok=1" "$WORK/rf_${TGT}_${FMODE}.log" && grep -q "reconnect sent app-data but no response received before timeout" "$WORK/rf_${TGT}_${FMODE}.err" && echo 1 || echo 0)" \
                "I2 reconnect fault ($TGT/$FMODE): fail-closed rc=$CRC"
        else
            check "$([[ "$CRC" -eq 1 && "$SRC" -eq 0 ]] && grep -q "CONN idx=0 ok=1" "$WORK/rf_${TGT}_${FMODE}.log" && grep -q "CONN idx=1 ok=1" "$WORK/rf_${TGT}_${FMODE}.log" && grep -q "reconnect peer closed before app-data response" "$WORK/rf_${TGT}_${FMODE}.err" && echo 1 || echo 0)" \
                "I2 reconnect fault ($TGT/$FMODE): fail-closed rc=$CRC"
        fi
    done
done

echo "=== 9l. I3 Deferred & Immediate NST Transmission Failure Rollback (flush_fail, free_abandon, immediate_epipe) ==="
for DMODE in flush_fail free_abandon immediate_epipe; do
    "$WORK/mtls_srv" --serve-deferred-nst-rollback 0 "$WORK/srv_mldsa65.pem" "$WORK/srv_mldsa65.key" "$DMODE" $'DEFERRED_OK\n' > "$WORK/dnst_${DMODE}.log" 2>&1 &
    SPID=$!; BG_PIDS+=("$SPID")
    PORT="$(wait_port_from_log "$WORK/dnst_${DMODE}.log" '^READY port=')"
    rm -f "$WORK/dnst_${DMODE}.sess"
    set +e
    printf 'D1\n' | timeout -k 2 15 "$OSSL_BIN" s_client -connect "127.0.0.1:$PORT" -servername server.safrssl.test \
        -CAfile "$WORK/ca_mldsa65.pem" -tls1_3 -groups X25519MLKEM768 -msg -sess_out "$WORK/dnst_${DMODE}.sess" \
        -verify_return_error -ign_eof > "$WORK/dnst_${DMODE}_1.out" 2>&1
    RC1=$?
    printf 'D2\n' | timeout -k 2 15 "$OSSL_BIN" s_client -connect "127.0.0.1:$PORT" -servername server.safrssl.test \
        -CAfile "$WORK/ca_mldsa65.pem" -tls1_3 -groups X25519MLKEM768 -msg -sess_in "$WORK/dnst_${DMODE}.sess" \
        -verify_return_error -ign_eof > "$WORK/dnst_${DMODE}_2.out" 2>&1
    RC2=$?
    wait "$SPID" 2>/dev/null; SRC=$?; drop_pid "$SPID"
    set -e
    DNST_TID="$(nst_ticket_identity_hex "$WORK/dnst_${DMODE}_1.out" || true)"
    DNST_PSK="$(ch_has_psk_ext "$WORK/dnst_${DMODE}_2.out" || true)"
    DNST_OFFER="$(echo "$DNST_PSK" | sed -n 's/.*IDENT_HEX=\([0-9a-f]*\).*/\1/p')"
    echo "  dnst_${DMODE}: src=$SRC rc1=$RC1 rc2=$RC2 tid=${DNST_TID:0:16}.. offer=${DNST_OFFER:0:16}.. log=$(grep -E '^DEFERRED_NST|^CONN ' "$WORK/dnst_${DMODE}.log" | tr '\n' ' ')"
    DNST_RC1_OK=0
    if [[ "$RC1" -eq 0 || "$RC1" -eq 1 || "$RC1" -eq 104 ]]; then DNST_RC1_OK=1; fi
    DNST_HDR_OK=0
    if [[ "$DMODE" == "flush_fail" ]]; then
        grep -q "DEFERRED_NST mode=flush_fail accept_rc=-1 accept_err=3 .* flush_rc=-1 flush_err=5 srv1_freed_early=0" "$WORK/dnst_${DMODE}.log" && DNST_HDR_OK=1
    elif [[ "$DMODE" == "free_abandon" ]]; then
        grep -q "DEFERRED_NST mode=free_abandon accept_rc=-1 accept_err=3 .* srv1_freed_early=1" "$WORK/dnst_${DMODE}.log" && DNST_HDR_OK=1
    else
        grep -q "DEFERRED_NST mode=immediate_epipe accept_rc=-1 accept_err=5 .* srv1_freed_early=0" "$WORK/dnst_${DMODE}.log" && DNST_HDR_OK=1
    fi
    check "$([[ "$SRC" -eq 0 && "$DNST_RC1_OK" -eq 1 && "$RC2" -eq 0 && "$DNST_HDR_OK" -eq 1 ]] && [[ -n "$DNST_TID" && "$DNST_TID" == "$DNST_OFFER" ]] && grep -q "CONN idx=1 ok=1 err=0" "$WORK/dnst_${DMODE}.log" && grep -q "DEFERRED_OK" "$WORK/dnst_${DMODE}_2.out" && grep -q "New, TLSv1.3" "$WORK/dnst_${DMODE}_2.out" && ! grep -q "Reused, TLSv1.3" "$WORK/dnst_${DMODE}_2.out" && echo 1 || echo 0)" \
        "I3 NST rollback ($DMODE): failed ticket rolled back prior to conn2, exact offered PSK NOT resumed (New, TLSv1.3, rc1=$RC1)"
done

echo "=== 9m. B4 KeyUpdate Wrong-Mode, Early-App-Data, and App-Before-Ticket Ordering Controls ==="
# B4a: peer sends ONLY KeyUpdate(update_requested), never update_not_requested
"$WORK/ossl_b4_helper" --ku-wrong-mode 0 "$WORK/srv_mldsa65.pem" "$WORK/srv_mldsa65.key" 0 > "$WORK/b4a_srv.log" 2>&1 &
SPID=$!; BG_PIDS+=("$SPID")
PORT="$(wait_port_from_log "$WORK/b4a_srv.log" '^READY port=')"
set +e
timeout -k 2 15 "$SAFRSSL_BIN" s_client -connect "127.0.0.1:$PORT" -servername server.safrssl.test \
    -CAfile "$WORK/ca_mldsa65.pem" -keyupdate > "$WORK/b4a_cli.out" 2> "$WORK/b4a_cli.err"
CRC=$?; wait "$SPID" 2>/dev/null; SRC=$?; drop_pid "$SPID"
set -e
check "$([[ "$CRC" -eq 1 && "$SRC" -eq 0 ]] && grep -q "B4_KU_PEER ok=1 ku_ok=1 hs_ok=1 wr_ok=1 early_app=0" "$WORK/b4a_srv.log" && ! grep -q "KEY_UPDATE_COMPLETED=1" "$WORK/b4a_cli.out" && grep -q "KeyUpdate requested but peer closed connection before KeyUpdate response" "$WORK/b4a_cli.err" && echo 1 || echo 0)" \
    "B4a KeyUpdate wrong-mode-only (update_requested): fail-closed rc=$CRC, KEY_UPDATE_COMPLETED absent"

# B4b: peer sends KeyUpdate(update_requested) + EARLY_APP_DATA before update_not_requested
"$WORK/ossl_b4_helper" --ku-wrong-mode 0 "$WORK/srv_mldsa65.pem" "$WORK/srv_mldsa65.key" 1 > "$WORK/b4b_srv.log" 2>&1 &
SPID=$!; BG_PIDS+=("$SPID")
PORT="$(wait_port_from_log "$WORK/b4b_srv.log" '^READY port=')"
set +e
timeout -k 2 15 "$SAFRSSL_BIN" s_client -connect "127.0.0.1:$PORT" -servername server.safrssl.test \
    -CAfile "$WORK/ca_mldsa65.pem" -keyupdate -send $'PING\n' > "$WORK/b4b_cli.out" 2> "$WORK/b4b_cli.err"
CRC=$?; wait "$SPID" 2>/dev/null; SRC=$?; drop_pid "$SPID"
set -e
check "$([[ "$CRC" -eq 1 && "$SRC" -eq 0 ]] && grep -q "B4_KU_PEER ok=1 ku_ok=1 hs_ok=1 wr_ok=1 early_app=1" "$WORK/b4b_srv.log" && ! grep -q "EARLY_APP_DATA" "$WORK/b4b_cli.out" && ! grep -q "KEY_UPDATE_COMPLETED=1" "$WORK/b4b_cli.out" && grep -q "KeyUpdate requested but peer sent application data before KeyUpdate response" "$WORK/b4b_cli.err" && echo 1 || echo 0)" \
    "B4b KeyUpdate early app-data guard: fail-closed rc=$CRC, EARLY_APP_DATA withheld"

# B4c: peer sends APP_FIRST_OK BEFORE NewSessionTicket; -reconnect must wait for ticket and resume
"$WORK/ossl_b4_helper" --app-before-ticket 0 "$WORK/srv_mldsa65.pem" "$WORK/srv_mldsa65.key" > "$WORK/b4c_srv.log" 2>&1 &
SPID=$!; BG_PIDS+=("$SPID")
PORT="$(wait_port_from_log "$WORK/b4c_srv.log" '^READY port=')"
set +e
timeout -k 2 15 "$SAFRSSL_BIN" s_client -connect "127.0.0.1:$PORT" -servername server.safrssl.test \
    -CAfile "$WORK/ca_mldsa65.pem" -reconnect -send $'PING\n' > "$WORK/b4c_cli.out" 2> "$WORK/b4c_cli.err"
CRC=$?; wait "$SPID" 2>/dev/null; SRC=$?; drop_pid "$SPID"
set -e
check "$([[ "$CRC" -eq 0 && "$SRC" -eq 0 ]] && grep -q "APP_FIRST_OK" "$WORK/b4c_cli.out" && grep -q "PSK_RESUMED=1" "$WORK/b4c_cli.out" && grep -q "APP_SECOND_OK" "$WORK/b4c_cli.out" && grep -q "B4_APP_BEFORE_TICKET_CONN1 w1_ok=1 nst_q=1 nst_fl=1" "$WORK/b4c_srv.log" && grep -q "B4_APP_BEFORE_TICKET conn1_ok=1 conn2_ok=1 conn2_reused=1" "$WORK/b4c_srv.log" && echo 1 || echo 0)" \
    "B4c app-data-before-ticket ordering: waited for NST and resumed (conn2_reused=1, rc=$CRC)"

echo "=== 10. Live Cloudflare PQ Edge Verification (cloudflare.com:443) ==="
CF_IPV4="$(getent ahostsv4 cloudflare.com | awk 'NR==1{print $1}' || true)"
if [[ -n "$CF_IPV4" ]]; then
    set +e
    printf 'HEAD / HTTP/1.1\r\nHost: cloudflare.com\r\nConnection: close\r\n\r\n' | \
        "$OSSL_BIN" s_client -connect "${CF_IPV4}:443" -servername cloudflare.com \
        -tls1_3 -groups X25519MLKEM768 -ign_eof > "$WORK/cf_ossl.out" 2> "$WORK/cf_ossl.err"
    CF_ORC=$?
    "$SAFRSSL_BIN" s_client -connect "${CF_IPV4}:443" -servername cloudflare.com \
        -CAfile "$WORK/ca_mldsa65.pem" -groups X25519MLKEM768 -timeout 8000 > "$WORK/cf_safrssl.out" 2> "$WORK/cf_safrssl.err"
    CF_SRC=$?
    set -e
    echo "  cloudflare ipv4=$CF_IPV4 ossl_rc=$CF_ORC safrssl_rc=$CF_SRC"
    echo "  openssl negotiated: $(grep -E 'Negotiated TLS1\.3 group:|Peer signature type:' "$WORK/cf_ossl.out" | tr '\n' ' ')"
    echo "  safrssl stderr: $(tail -n 3 "$WORK/cf_safrssl.err" | tr '\n' ' ')"
    check "$([[ "$CF_ORC" -eq 0 ]] && grep -qxF "Negotiated TLS1.3 group: X25519MLKEM768" "$WORK/cf_ossl.out" && grep -qxF "Peer signature type: ecdsa_secp256r1_sha256" "$WORK/cf_ossl.out" && echo 1 || echo 0)" \
        "Cloudflare PQ edge (OpenSSL 4.1.1): exact X25519MLKEM768 + ecdsa_secp256r1_sha256"
    check "$([[ "$CF_SRC" -eq 1 ]] && grep -qxF "safrssl s_client: handshake failed (HS_PKIX_ERROR, alert=71) [code=102]" "$WORK/cf_safrssl.err" && echo 1 || echo 0)" \
        "Cloudflare PQ edge (SafrSSL): exact rc=1 and HS_PKIX_ERROR, alert=71 [code=102]"
else
    check "0" "Cloudflare IPv4 DNS resolution failed"
fi

echo ""
echo "=== SafrSSL#16 Tranche 1 Interop Matrix Summary: $PASS passed, $FAIL failed ==="
[[ "$FAIL" -eq 0 ]]
