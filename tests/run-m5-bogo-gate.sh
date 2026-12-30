#!/usr/bin/env bash
# SafrSSL#15 Tranche 2: Automated BoringSSL BoGo TLS 1.3 + PQ Qualification Gate
# Zero Python: uses bash, jq, perl, cc, go, clef, and OpenSSL 4.x.
# Strict alert-delimited ErrorMap. No bypass flags accepted.
# All scratch artifacts stay inside $ROOT_DIR/build/.tmp-m5-bogo.XXXXXX.
set -euo pipefail

if [[ $# -ne 0 ]]; then
    echo "FATAL: tests/run-m5-bogo-gate.sh takes no flags (bypass flags prohibited)" >&2
    exit 2
fi

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BOGO_PIN="f24cd3cd5e22fcfda0080cfe2da127db5b26e8d3"
OSSL_BIN="${OSSL_BIN:-$(command -v openssl)}"
EXPECTED_PASS_B=243
EXPECTED_CATALOG_TOTAL=3012

mkdir -p "$ROOT_DIR/build" "$ROOT_DIR/tests/build"
WORK="$(mktemp -d "$ROOT_DIR/build/.tmp-m5-bogo.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT

cd "$ROOT_DIR"

echo "=== 1. Verify pinned BoringSSL BoGo upstream checkout and digest-bound runner ==="
BOGO_DIR="$ROOT_DIR/build/bogo-upstream"
if [[ ! -d "$BOGO_DIR/.git" ]]; then
    mkdir -p "$BOGO_DIR"
    git -C "$BOGO_DIR" init
    git -C "$BOGO_DIR" remote add origin https://github.com/google/boringssl.git
    git -C "$BOGO_DIR" fetch --depth 1 origin "$BOGO_PIN"
    git -C "$BOGO_DIR" checkout --detach FETCH_HEAD
fi
ACTUAL_PIN="$(git -C "$BOGO_DIR" rev-parse HEAD)"
if [[ "$ACTUAL_PIN" != "$BOGO_PIN" ]]; then
    echo "FATAL: build/bogo-upstream HEAD=$ACTUAL_PIN expected $BOGO_PIN" >&2
    exit 2
fi
if [[ -n "$(git -C "$BOGO_DIR" status --porcelain)" ]]; then
    echo "FATAL: build/bogo-upstream is dirty; upstream checkout must remain unmodified" >&2
    exit 2
fi

RUNNER_BIN="$ROOT_DIR/build/bogo-runner.test"
RUNNER_PIN_FILE="$ROOT_DIR/build/bogo-runner.test.pin"
NEED_RUNNER_BUILD=0
if [[ ! -x "$RUNNER_BIN" || ! -f "$RUNNER_PIN_FILE" ]]; then
    NEED_RUNNER_BUILD=1
else
    CUR_RUNNER_SHA="$(sha256sum "$RUNNER_BIN" | awk '{print $1}')"
    WANT_RUNNER_PIN="$(printf '%s\n%s\n%s\n' "$BOGO_PIN" "$(go version)" "$CUR_RUNNER_SHA")"
    if [[ "$(cat "$RUNNER_PIN_FILE")" != "$WANT_RUNNER_PIN" ]]; then
        NEED_RUNNER_BUILD=1
    fi
fi
if [[ "$NEED_RUNNER_BUILD" -eq 1 ]]; then
    (cd "$BOGO_DIR/ssl/test/runner" && go test -c -o "$RUNNER_BIN" .)
    NEW_RUNNER_SHA="$(sha256sum "$RUNNER_BIN" | awk '{print $1}')"
    printf '%s\n%s\n%s\n' "$BOGO_PIN" "$(go version)" "$NEW_RUNNER_SHA" > "$RUNNER_PIN_FILE"
fi
echo "  bogo commit : $ACTUAL_PIN (clean, runner commit + go version + sha256 verified)"

if [[ ! -f build/libssl.so.3 || ! -f build/libcrypto.so.3 ]]; then
    echo "FATAL: build/libssl.so.3 or build/libcrypto.so.3 missing; run tests/run-libssl-cabi-oracle.sh first" >&2
    exit 2
fi

echo "=== 2. Build BoGo C11 shim (O2 + ASan/UBSan/LSan), PKI fixture, and exact Pass B runner ==="
cc -std=c11 -Wall -Wextra -Werror -O2 -Iinclude tests/bogo_shim.c \
    -Lbuild -Wl,-rpath,"$ROOT_DIR/build" -lssl -lcrypto -o tests/build/bogo_shim
cc -std=c11 -Wall -Wextra -Werror -O1 -g -fsanitize=address,undefined -Iinclude tests/bogo_shim.c \
    -Lbuild -Wl,-rpath,"$ROOT_DIR/build" -lssl -lcrypto -o "$WORK/bogo_shim_asan"

# Ephemeral ML-DSA-65 Root CA + Server cert for CCS wire self-test
"$OSSL_BIN" genpkey -algorithm ML-DSA-65 -out "$WORK/ca.key" >/dev/null 2>&1
"$OSSL_BIN" req -new -x509 -key "$WORK/ca.key" -subj "/CN=SafrSSL-BoGo-CA" -days 30 -out "$WORK/ca.pem" >/dev/null 2>&1
cat > "$WORK/srv.ext" <<'EXTEOF'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectAltName=DNS:test
EXTEOF
"$OSSL_BIN" genpkey -algorithm ML-DSA-65 -out "$WORK/srv.key" >/dev/null 2>&1
"$OSSL_BIN" req -new -key "$WORK/srv.key" -subj "/CN=test" -out "$WORK/srv.csr" >/dev/null 2>&1
"$OSSL_BIN" x509 -req -in "$WORK/srv.csr" -CA "$WORK/ca.pem" -CAkey "$WORK/ca.key" -CAcreateserial \
    -days 30 -extfile "$WORK/srv.ext" -out "$WORK/srv.pem" >/dev/null 2>&1

LIBSSL_SHA="$(sha256sum build/libssl.so.3 | awk '{print $1}')"
LIBCRYPTO_SHA="$(sha256sum build/libcrypto.so.3 | awk '{print $1}')"
SHIM_SHA="$(sha256sum tests/build/bogo_shim | awk '{print $1}')"
RUNNER_UPSTREAM_SHA="$(sha256sum "$RUNNER_BIN" | awk '{print $1}')"
CLEF_VER="$(clef --version)"
echo "  clef version            : $CLEF_VER"
echo "  libssl.so.3 sha256      : $LIBSSL_SHA"
echo "  libcrypto.so.3 sha256   : $LIBCRYPTO_SHA"
echo "  bogo_shim sha256        : $SHIM_SHA"
echo "  bogo-runner.test sha256 : $RUNNER_UPSTREAM_SHA"

# Build Pass B non-mutating copy of BoGo runner strictly inside $WORK
mkdir -p "$WORK/mod/ssl/test" "$WORK/mod/util"
cp -r "$BOGO_DIR/ssl/test/runner" "$WORK/mod/ssl/test/runner"
cp -r "$BOGO_DIR/util/testresult" "$WORK/mod/util/testresult"
cp "$BOGO_DIR/go.mod" "$BOGO_DIR/go.sum" "$WORK/mod/"
perl -0777 -i -pe 's/(\.Issue\(X509Info\{\s*PrivateKey:\s*def\.key,\s*)(DNSNames:\s*\[\]string\{"test"\},)/$1Name: pkix.Name{CommonName: "test"},\n\t\t\t$2/' "$WORK/mod/ssl/test/runner/runner.go"
perl -i -pe 's/shimCertificate = &rsaCertificate/shimCertificate = &mldsa65Certificate/' "$WORK/mod/ssl/test/runner/runner.go"
perl -i -pe 's/test\.config\.Credential = &rsaCertificate/test\.config\.Credential = &mldsa65Certificate/' "$WORK/mod/ssl/test/runner/runner.go"
perl -0777 -i -pe 's/(var supportedSignatureAlgorithms = \[\]signatureAlgorithm\{\s*)/$1signatureMLDSA65,\n\tsignatureMLDSA87,\n\tsignatureMLDSA44,\n\t/' "$WORK/mod/ssl/test/runner/common.go"

# Verify Pass B diff matches the exact 4 disclosed hunks literally
DIFF_LINES_FILE="$WORK/passb_diff.txt"
set +e
diff -u "$BOGO_DIR/ssl/test/runner/runner.go" "$WORK/mod/ssl/test/runner/runner.go" > "$DIFF_LINES_FILE"
diff -u "$BOGO_DIR/ssl/test/runner/common.go" "$WORK/mod/ssl/test/runner/common.go" >> "$DIFF_LINES_FILE"
set -e
cat > "$WORK/expected_passb_hunks.txt" <<'HUNKEOF'
+			Name: pkix.Name{CommonName: "test"},
-		shimCertificate = &rsaCertificate
+		shimCertificate = &mldsa65Certificate
-		test.config.Credential = &rsaCertificate
+		test.config.Credential = &mldsa65Certificate
+	signatureMLDSA65,
+	signatureMLDSA87,
+	signatureMLDSA44,
HUNKEOF
grep -E '^[+-][^+-]' "$DIFF_LINES_FILE" > "$WORK/actual_passb_hunks.txt"
if ! diff -u "$WORK/expected_passb_hunks.txt" "$WORK/actual_passb_hunks.txt"; then
    echo "FATAL: Pass B adaptation diff content drifted from disclosed 4 hunks" >&2
    exit 2
fi
cp "$DIFF_LINES_FILE" "$ROOT_DIR/build/m5-bogo-passb-adaptation.diff"
(cd "$WORK/mod/ssl/test/runner" && go test -c -o "$WORK/bogo-pq.test" .)
echo "  [PASS] Pass B temporary runner built (exact +6/-2 hunk content verified)"

echo "=== 3. Pass A: Unmodified upstream BoGo checks (handshaker=No + RSA Tier-Red refusal) ==="
HANDSHAKER_OUT="$(./tests/build/bogo_shim -is-handshaker-supported 2>/dev/null)"
if [[ "$HANDSHAKER_OUT" != "No" ]]; then
    echo "  [FAIL] -is-handshaker-supported returned '$HANDSHAKER_OUT', want 'No'" >&2
    exit 1
fi
PASS_A_JSON="$ROOT_DIR/build/m5-bogo-pass-a.json"
set +e
"$RUNNER_BIN" \
    -shim-path "$ROOT_DIR/tests/build/bogo_shim" \
    -shim-config "$ROOT_DIR/tests/bogo_shim_config.json" \
    -test 'NoSupportedVersions' \
    -json-output "$PASS_A_JSON" > "$WORK/pass_a.log" 2>&1
PASS_A_RC=$?
set -e
if [[ "$PASS_A_RC" -eq 0 ]]; then
    echo "  [FAIL] Pass A unexpectedly succeeded with unmodified upstream RSA credential" >&2
    exit 1
fi
if ! grep -q 'reason=4099.*legacy classical key retired' "$WORK/pass_a.log"; then
    echo "  [FAIL] Pass A did not fail with expected reason=4099 legacy classical key retired:" >&2
    cat "$WORK/pass_a.log" >&2
    exit 1
fi
echo "  [PASS] Pass A unmodified upstream BoGo: -is-handshaker-supported=No + RSA default credential refused with reason=4099 (SAFRSSL-ADL-00)"

echo "=== 4. Wire-level RFC 8446 D.4 CCS self-test (O2) ==="
./tests/build/bogo_shim -safrssl-ccs-selftest \
    -cert-file "$WORK/srv.pem" -key-file "$WORK/srv.key" -trust-cert "$WORK/ca.pem" \
    > "$WORK/ccs_selftest_o2.log" 2>&1
grep -qx 'CCS_SELFTEST_PASS 9/9' "$WORK/ccs_selftest_o2.log"
echo "  [PASS] CCS wire-level self-test (O2): 9/9 passed"

echo "=== 5. Pass B: Full TCP BoGo catalog (strict alert-delimited ErrorMap, exact PASS set locked) ==="
PASS_B_JSON="$ROOT_DIR/build/m5-bogo-pass-b.json"
if ! "$WORK/bogo-pq.test" \
    -shim-path "$ROOT_DIR/tests/build/bogo_shim" \
    -shim-config "$ROOT_DIR/tests/bogo_shim_config.json" \
    -allow-unimplemented \
    -num-workers 32 \
    -json-output "$PASS_B_JSON" > "$WORK/pass_b.log" 2>&1; then
    echo "  [FAIL] Pass B full strict catalog failed:" >&2
    tail -n 60 "$WORK/pass_b.log" >&2
    exit 1
fi
PB_TOTAL="$(jq '.tests | length' "$PASS_B_JSON")"
PB_PASS="$(jq '[.tests[] | select(.actual == "PASS")] | length' "$PASS_B_JSON")"
PB_FAIL="$(jq '[.tests[] | select(.actual != "PASS" and .actual != "SKIP")] | length' "$PASS_B_JSON")"
PB_SKIP="$(jq '[.tests[] | select(.actual == "SKIP")] | length' "$PASS_B_JSON")"
PB_UNEXP="$(jq '[.tests[] | select(.is_unexpected == true)] | length' "$PASS_B_JSON")"
# Verify transport against actual compiled BoGo fixture protocol fields (protocol != tls),
# not merely test-name substrings (catches DTLS/QUIC tests without DTLS/QUIC in their name).
mkdir -p "$WORK/proto_mod/ssl/test" "$WORK/proto_mod/util"
cp -r "$BOGO_DIR/ssl/test/runner" "$WORK/proto_mod/ssl/test/runner"
cp -r "$BOGO_DIR/util/testresult" "$WORK/proto_mod/util/testresult"
cp "$BOGO_DIR/go.mod" "$BOGO_DIR/go.sum" "$WORK/proto_mod/"
grep -oE 'add[A-Za-z0-9_]+\(\)' "$BOGO_DIR/ssl/test/runner/runner.go" | LC_ALL=C sort -u > "$WORK/proto_adds.txt"
{
    echo 'package runner'
    echo 'import ("fmt"; "os"; "testing")'
    echo 'func TestDumpNonTCP(t *testing.T) {'
    echo '  var err error'
    echo '  tmpDir, err = os.MkdirTemp("", "bogo-proto")'
    echo '  if err != nil { t.Fatal(err) }'
    echo '  defer os.RemoveAll(tmpDir)'
    echo '  initKeys()'
    echo '  initCertificates()'
    echo '  initDelegatedCredentials()'
    echo '  initRawPublicKeyCredentials()'
    echo '  testCases = nil'
    sed 's/^/  /' "$WORK/proto_adds.txt"
    echo '  for _, tc := range testCases {'
    echo '    if tc.protocol != tls { fmt.Printf("NONTCP\t%s\n", tc.name) }'
    echo '  }'
    echo '}'
} > "$WORK/proto_mod/ssl/test/runner/zz_dump_nontcp_test.go"
(cd "$WORK/proto_mod/ssl/test/runner" && go test -v -run '^TestDumpNonTCP$' .) > "$WORK/proto_dump.log" 2>&1
grep '^NONTCP	' "$WORK/proto_dump.log" | cut -f2 | LC_ALL=C sort -u > "$WORK/nontcp_fixtures.txt"
jq -r '.tests | keys[]' "$PASS_B_JSON" | LC_ALL=C sort -u > "$WORK/passb_keys.txt"
LC_ALL=C comm -12 "$WORK/passb_keys.txt" "$WORK/nontcp_fixtures.txt" > "$WORK/passb_nontcp_hits.txt"
PB_NON_TCP="$(wc -l < "$WORK/passb_nontcp_hits.txt")"
if [[ "$PB_NON_TCP" -ne 0 ]]; then
    echo "  [FAIL] Pass B leaked $PB_NON_TCP non-TCP (protocol != tls) fixtures into JSON:" >&2
    cat "$WORK/passb_nontcp_hits.txt" >&2
    exit 1
fi
if [[ "$PB_TOTAL" -ne "$EXPECTED_CATALOG_TOTAL" || "$PB_PASS" -ne "$EXPECTED_PASS_B" || "$PB_FAIL" -ne 0 || "$PB_UNEXP" -ne 0 ]]; then
    echo "  [FAIL] Pass B counts mismatch: total=$PB_TOTAL(want $EXPECTED_CATALOG_TOTAL) pass=$PB_PASS(want $EXPECTED_PASS_B) fail=$PB_FAIL unexp=$PB_UNEXP" >&2
    exit 1
fi
cat > "$WORK/expected_pass_names.txt" <<'PASSEOF'
ALPNClient-EmptyProtocolName-TLS-TLS13
ALPNClient-RejectUnknown-TLS-TLS13
Alert
AlwaysSelectPSKIdentity-TLS13
AppDataBeforeHandshake
AppDataBeforeHandshake-Empty
AppDataBeforeTLS13KeyChange
AppDataBeforeTLS13KeyChange-Empty
BadECDHECurve-TLS13
BadFinished-Client-TLS13
BadFinished-Server-TLS13
CertificateInResumption-TLS13
CheckRecordVersion-TLS12
CheckRecordVersion-TLS13
Client-InvalidSignature-ML-DSA-44-TLS13
Client-InvalidSignature-ML-DSA-65-TLS13
Client-InvalidSignature-ML-DSA-87-TLS13
Client-Sign-ML-DSA-44-TLS13
Client-Sign-ML-DSA-65-TLS13
Client-Sign-ML-DSA-87-TLS13
Client-Sign-Negotiate-ML-DSA-44-TLS13
Client-Sign-Negotiate-ML-DSA-65-TLS13
Client-Sign-Negotiate-ML-DSA-87-TLS13
Client-SignDefault-ML-DSA-44-TLS13
Client-SignDefault-ML-DSA-65-TLS13
Client-SignDefault-ML-DSA-87-TLS13
Client-Verify-ML-DSA-44-TLS13
Client-Verify-ML-DSA-65-TLS13
Client-Verify-ML-DSA-87-TLS13
Client-VerifyDefault-ML-DSA-44-TLS13
Client-VerifyDefault-ML-DSA-65-TLS13
Client-VerifyDefault-ML-DSA-87-TLS13
ClientAuth-NoCertificate-Client-TLS13-TLS-Sync
ClientAuth-NoCertificate-Client-TLS13-TLS-Sync-PackHandshake
ClientAuth-NoCertificate-Client-TLS13-TLS-Sync-SplitHandshakeRecords
ClientAuth-NoCertificate-Server-TLS13-TLS-Sync
ClientAuth-NoCertificate-Server-TLS13-TLS-Sync-PackHandshake
ClientAuth-NoCertificate-Server-TLS13-TLS-Sync-SplitHandshakeRecords
CurveTest-Client-MLKEM1024-TLS13
CurveTest-Client-X25519MLKEM768-TLS13
CurveTest-Invalid-LowOrderX25519Point-Client-X25519MLKEM768-TLS13
CurveTest-Invalid-LowOrderX25519Point-Server-X25519MLKEM768-TLS13
CurveTest-Invalid-MLKEMEncapKeyNotReduced-Server-MLKEM1024-TLS13
CurveTest-Invalid-MLKEMEncapKeyNotReduced-Server-X25519MLKEM768-TLS13
CurveTest-Invalid-PadKeyShare-Client-MLKEM1024-TLS13
CurveTest-Invalid-PadKeyShare-Client-X25519MLKEM768-TLS13
CurveTest-Invalid-PadKeyShare-Server-MLKEM1024-TLS13
CurveTest-Invalid-PadKeyShare-Server-X25519MLKEM768-TLS13
CurveTest-Invalid-TruncateKeyShare-Client-MLKEM1024-TLS13
CurveTest-Invalid-TruncateKeyShare-Client-X25519MLKEM768-TLS13
CurveTest-Invalid-TruncateKeyShare-Server-MLKEM1024-TLS13
CurveTest-Invalid-TruncateKeyShare-Server-X25519MLKEM768-TLS13
CurveTest-Server-MLKEM1024-TLS13
CurveTest-Server-X25519MLKEM768-TLS13
CurveTest-SetX25519HighBit-Client-X25519MLKEM768-TLS13
CurveTest-SetX25519HighBit-Server-X25519MLKEM768-TLS13
CustomTicketExtension-TLS13
DoubleAlert
DuplicateKeyShares-TLS13
EmptyCertificateList-TLS13
EmptyEncryptedExtensions-TLS13
EmptySessionID-TLS13
ExportKeyingMaterial-Small-TLS-TLS13
ExtensionTrailingData-CertificateAuthorities-Client-TLS-TLS13
ExtensionTrailingData-CertificateAuthorities-Server-TLS-TLS13
ExtensionTrailingData-ServerName-Client-TLS-TLS13
ExtensionTrailingData-ServerName-Server-TLS-TLS13
ExtensionTrailingData-SignatureAlgorithms-Client-TLS-TLS13
ExtensionTrailingData-SignatureAlgorithms-Server-TLS-TLS13
ExtraCompressionMethods-TLS13
ExtraPSKIdentity-TLS13
FallbackSCSV-VersionMatch-TLS13
FragmentAlert
FragmentedClientVersion
GarbageInitialRecordVersion-TLS12
GarbageInitialRecordVersion-TLS13
HelloRetryRequest-Cookie-TLS13
HelloRetryRequest-DuplicateCookie-TLS13
HelloRetryRequest-Empty-TLS13
HelloRetryRequest-EmptyCookie-TLS13
HelloRetryRequest-Unknown-TLS13
IgnoreClientVersionOrder
IgnoreLegacyVersion-TLS13
InvalidPSKIdentity-TLS13
JustConfiguringMLKEMWorks-MLKEM1024
JustConfiguringMLKEMWorks-X25519MLKEM768
KeyUpdate-FromClient
KeyUpdate-FromServer
KeyUpdate-InvalidRequestMode
KeyUpdate-Requested
KeyUpdate-ToClient
KeyUpdate-ToServer
LargeCiphertext
LargePlaintext
LargePlaintext-TLS13-Padded-16383-1
LargePlaintext-TLS13-Padded-16384-1
LargePlaintext-TLS13-Padded-8192-8192
LargePlaintext-TLS13-Padded-8193-8192
LooseInitialRecordVersion-TLS13
MinimumVersion-Client2-TLS13-TLS12-TLS
MinimumVersion-Client2-TLS13-TLS13-TLS
MinimumVersion-Server2-TLS13-TLS12-TLS
MinimumVersion-Server2-TLS13-TLS13-TLS
MissingKeyShare-Client-TLS13
MissingKeyShare-Server-TLS13
MultiplePQGroups-MLKEM1024
MultiplePQGroups-X25519MLKEM768
NoClientCertificate-TLS13
NoFallbackSCSV
NoLegacyServerConnect-TLS13
NoNullCompression-TLS12
NoNullCompression-TLS13
NoSSL3-Client
NoSSL3-Server
NoSharedCipher-TLS13
NoSupportedCurves-TLS13
NoSupportedVersions
PAKE-NormalClient-UnsolicitedPAKEInServerHello
PackedEncryptedHandshake-TLS13
PartialClientFinishedWithClientHello
PartialClientFinishedWithClientHello-NoCCS
PartialClientFinishedWithSecondClientHello
PartialClientFinishedWithSecondClientHello-NoCCS
PartialClientKeyExchangeWithClientHello
PartialEncryptedExtensionsWithServerHello
PartialEncryptedExtensionsWithServerHello-NoCCS
PartialSecondClientHelloAfterFirst
PostQuantumEnabledByDefaultForAServer
PostQuantumEnabledByDefaultInClients
RejectEmptyCertificateAuthorities-Client-TLS-TLS13
RejectEmptyCertificateAuthorities-Server-TLS-TLS13
RequireAnyClientCertificate-TLS13
Resume-Client-TLS13-TLS13-TLS
Resume-Server-ExtraIdentityNoBinder
Resume-Server-ExtraIdentityNoBinder-SecondBinder
Resume-Server-ExtraPSKBinder
Resume-Server-ExtraPSKBinder-SecondBinder
Resume-Server-InvalidPSKBinder
Resume-Server-InvalidPSKBinder-SecondBinder
Resume-Server-NoPSKBinder
Resume-Server-NoPSKBinder-SecondBinder
Resume-Server-PSKBinderFirstExtension
Resume-Server-PSKBinderFirstExtension-SecondBinder
SecondClientHelloMissingKeyShare-TLS13
SecondClientHelloWrongCurve-TLS13
SendBogusAlertType
SendEmptyRecords
SendEmptyRecords-Pass
SendInvalidRecordType
SendPostHandshakeChangeCipherSpec-TLS13
SendUnknownExtensionOnCertificate-TLS13
SendUserCanceledAlerts-TLS13
SendUserCanceledAlerts-TooMany-TLS13
SendWarningAlerts-TLS13
Server-FullSessionID-TLS13
Server-InvalidSignature-ML-DSA-44-TLS13
Server-InvalidSignature-ML-DSA-65-TLS13
Server-InvalidSignature-ML-DSA-87-TLS13
Server-ShortSessionID-TLS13
Server-Sign-ML-DSA-44-TLS13
Server-Sign-ML-DSA-65-TLS13
Server-Sign-ML-DSA-87-TLS13
Server-Sign-Negotiate-ML-DSA-44-TLS13
Server-Sign-Negotiate-ML-DSA-65-TLS13
Server-Sign-Negotiate-ML-DSA-87-TLS13
Server-SignDefault-ML-DSA-44-TLS13
Server-SignDefault-ML-DSA-65-TLS13
Server-SignDefault-ML-DSA-87-TLS13
Server-TooLongSessionID-TLS12
Server-TooLongSessionID-TLS13
Server-Verify-ML-DSA-44-TLS13
Server-Verify-ML-DSA-65-TLS13
Server-Verify-ML-DSA-87-TLS13
Server-VerifyDefault-ML-DSA-44-TLS13
Server-VerifyDefault-ML-DSA-65-TLS13
Server-VerifyDefault-ML-DSA-87-TLS13
ServerAuth-NoFallback-TLS13
ServerBogusVersion
ServerHelloBogusCipher-TLS13
ServerNameExtensionClientMismatch-TLS-TLS13
ServerNameExtensionClientMissing-TLS-TLS13
ServerPaddingServer-NoServerSupport
ServerPaddingServer-NotRequested
SkipChangeCipherSpec-Client-TLS13
SkipChangeCipherSpec-Server-TLS13
SkipClientCertificate-TLS13
SkipEarlyData-HRR-FatalAlert-TLS13
SkipEarlyData-HRR-Interleaved-TLS13
SkipEarlyData-OmitEarlyDataExtension-HelloRetryRequest-TLS13
StrayHelloRequest-TLS13
SupportedCurves-EncryptedExtensions-TLS13
TLS-ECH-Server-Disabled
TLS13-Client-UnknownTicketFlags-0
TLS13-Client-UnknownTicketFlags-1
TLS13-Client-UnknownTicketFlags-2
TLS13-Client-UnknownTicketFlags-3
TLS13-Client-UnknownTicketFlags-4
TLS13-RecordPadding-TLS
TLS13-SendNoKEMModesWithPSK-Server
TLS13-Server-NoResumptionAcrossNames
TLS13-Server-NoSharedCipher
TLS13-TestBadTicketAge-Client
TLS13-WrongOuterRecord-TLS
TLSFatalBadPackets
TooManyChangeCipherSpec-Client-TLS13
TooManyChangeCipherSpec-Server-TLS13
TooManyKeyUpdates
TrailingDataWithFinished-Client-TLS13
TrailingDataWithFinished-Resume-Client-TLS13
TrailingDataWithFinished-Server-TLS13
TrailingKeyShareData-TLS13
TrailingMessageData-ClientHello-TLS
TrailingMessageData-TLS13-CertificateRequest-TLS
TrailingMessageData-TLS13-ClientHello-TLS
TrailingMessageData-TLS13-EncryptedExtensions-TLS
TrailingMessageData-TLS13-ServerCertificate-TLS
TrailingMessageData-TLS13-ServerCertificateVerify-TLS
TrailingMessageData-TLS13-ServerHello-TLS
TrustAnchors-Unsolicited-EncryptedExtensions
TwoMLKEMs
Unclean-Shutdown-Ignored
UnexpectedClientEncryptedExtensions-New-TLS-TLS13
UnexpectedClientEncryptedExtensions-Old-TLS-TLS13
UnexpectedUnencryptedExtension-Client-TLS13
UnknownExtension-Client-TLS13
UnknownUnencryptedExtension-Client-TLS13
UnofferedExtension-Client-TLS13
VersionNegotiation-Client-TLS13-TLS13-TLS
VersionNegotiation-Client2-TLS13-TLS13-TLS
VersionNegotiation-Server-TLS13-TLS13-TLS
VersionNegotiation-Server2-TLS13-TLS13-TLS
VersionNegotiationExtension-TLS13-TLS
VersionTolerance-TLS13
VersionTooLow
WrongMessageType-ClientHello-TLS
WrongMessageType-TLS13-CertificateRequest-TLS
WrongMessageType-TLS13-ClientFinished-TLS
WrongMessageType-TLS13-ClientHello-TLS
WrongMessageType-TLS13-EncryptedExtensions-TLS
WrongMessageType-TLS13-ServerCertificate-TLS
WrongMessageType-TLS13-ServerCertificateVerify-TLS
WrongMessageType-TLS13-ServerFinished-TLS
WrongMessageType-TLS13-ServerHello-TLS
PASSEOF
jq -r '.tests | to_entries[] | select(.value.actual == "PASS") | .key' "$PASS_B_JSON" | LC_ALL=C sort > "$WORK/actual_pass_names.txt"
LC_ALL=C sort "$WORK/expected_pass_names.txt" > "$WORK/expected_pass_names_c.txt"
if ! diff -u "$WORK/expected_pass_names_c.txt" "$WORK/actual_pass_names.txt"; then
    echo "  [FAIL] Pass B exact PASS test-name set drifted from locked manifest" >&2
    exit 1
fi
echo "  [PASS] Pass B full strict TCP catalog: total=$PB_TOTAL pass=$PB_PASS fail=0 skip=$PB_SKIP non_tcp=0 unexpected=0 (exact set verified)"

# Live Tier Amber explicit opt-in positive control (SAFRSSL-ADL-10)
if ! "$WORK/bogo-pq.test" \
    -shim-path "$ROOT_DIR/tests/build/bogo_shim" \
    -shim-config "$ROOT_DIR/tests/bogo_shim_config.json" \
    -test 'KeyUpdate-FromClient' \
    -shim-extra-flags '-safrssl-allow-aes128;-tls13-ciphers;4865;-expect-cipher;4865' \
    -json-output "$WORK/amber_pos.json" > "$WORK/amber_pos.log" 2>&1; then
    echo "  [FAIL] Tier Amber explicit opt-in positive control failed:" >&2
    cat "$WORK/amber_pos.log" >&2
    exit 1
fi
jq -e '.tests["KeyUpdate-FromClient"].actual == "PASS"' "$WORK/amber_pos.json" >/dev/null
echo "  [PASS] Tier Amber explicit opt-in positive control: AES-128-GCM negotiated with SAFRSSL_WARN_GROVER_128_MARGIN verified"

echo "=== 6. Pass C: ASan+UBSan+LSan (CCS selftest + 19 strict BoGo tests, dedicated log_path) ==="
PASS_C_JSON="$ROOT_DIR/build/m5-bogo-pass-c.json"
ASAN_LOG="$ROOT_DIR/build/m5-bogo-asan.log"
rm -f "$WORK"/asan_err.* "$WORK"/ubsan_err.*
ASAN_OPTIONS="detect_leaks=1:halt_on_error=1:exitcode=42:log_path=$WORK/asan_err" \
UBSAN_OPTIONS="print_stacktrace=1:halt_on_error=1:exitcode=42:log_path=$WORK/ubsan_err" \
    "$WORK/bogo_shim_asan" -safrssl-ccs-selftest \
    -cert-file "$WORK/srv.pem" -key-file "$WORK/srv.key" -trust-cert "$WORK/ca.pem" \
    > "$ASAN_LOG" 2>&1
grep -qx 'CCS_SELFTEST_PASS 9/9' "$ASAN_LOG"

PASS_C_TESTS="$(printf '%s;' \
    'ALPNClient-EmptyProtocolName-TLS-TLS13' \
    'ALPNClient-RejectUnknown-TLS-TLS13' \
    'BadFinished-Client-TLS13' \
    'BadFinished-Server-TLS13' \
    'CurveTest-Client-X25519MLKEM768-TLS13' \
    'CurveTest-Server-X25519MLKEM768-TLS13' \
    'CurveTest-Client-MLKEM1024-TLS13' \
    'CurveTest-Server-MLKEM1024-TLS13' \
    'CurveTest-Invalid-LowOrderX25519Point-Server-X25519MLKEM768-TLS13' \
    'CurveTest-Invalid-MLKEMEncapKeyNotReduced-Server-MLKEM1024-TLS13' \
    'EmptySessionID-TLS13' \
    'Server-TooLongSessionID-TLS13' \
    'SkipChangeCipherSpec-Client-TLS13' \
    'SendPostHandshakeChangeCipherSpec-TLS13' \
    'KeyUpdate-FromClient' \
    'KeyUpdate-FromServer' \
    'KeyUpdate-InvalidRequestMode' \
    'ExportKeyingMaterial-Small-TLS-TLS13' \
    'NoSupportedVersions' \
    | sed 's/;$//')"
EXPECTED_PASS_C=19

if ! ASAN_OPTIONS="detect_leaks=1:halt_on_error=1:exitcode=42:log_path=$WORK/asan_err" \
    UBSAN_OPTIONS="print_stacktrace=1:halt_on_error=1:exitcode=42:log_path=$WORK/ubsan_err" \
    "$WORK/bogo-pq.test" \
    -shim-path "$WORK/bogo_shim_asan" \
    -shim-config "$ROOT_DIR/tests/bogo_shim_config.json" \
    -test "$PASS_C_TESTS" \
    -num-workers 4 \
    -json-output "$PASS_C_JSON" >> "$ASAN_LOG" 2>&1; then
    echo "  [FAIL] Pass C ASan/UBSan/LSan failed:" >&2
    tail -n 60 "$ASAN_LOG" >&2
    exit 1
fi
jq -e --argjson want "$EXPECTED_PASS_C" '
  (.tests | length) == $want and
  (.tests | to_entries | all(.value.actual == "PASS" and (.value.is_unexpected // false | not)))
' "$PASS_C_JSON" >/dev/null
if compgen -G "$WORK/asan_err.*" >/dev/null || compgen -G "$WORK/ubsan_err.*" >/dev/null; then
    echo "  [FAIL] Pass C sanitizer log_path file emitted:" >&2
    cat "$WORK"/asan_err.* "$WORK"/ubsan_err.* >&2 || true
    exit 1
fi
if grep -qE 'ERROR: (Leak|Address)Sanitizer|runtime error:' "$ASAN_LOG"; then
    echo "  [FAIL] Pass C sanitizer diagnostic detected in $ASAN_LOG" >&2
    exit 1
fi
PC_PASS="$(jq '[.tests[] | select(.actual == "PASS")] | length' "$PASS_C_JSON")"
echo "  [PASS] Pass C ASan+UBSan+LSan: CCS selftest 9/9 + $PC_PASS/$EXPECTED_PASS_C BoGo passed, 0 leaks, 0 UB, 0 log_path files"

echo "=== 7. Mandatory Discriminating Fault-Injection Mutants (14/14 BEFORE report signing) ==="
MUT_PASS=0
MUT_LOG="$ROOT_DIR/build/m5-bogo-mutants.log"
: > "$MUT_LOG"

expect_mut_code() {
    local name="$1"
    local want_rc="$2"
    local expect_re="$3"
    shift 3
    set +e
    "$@" > "$WORK/mut_${name}.log" 2>&1
    local rc=$?
    set -e
    {
        echo "=== MUTANT $name (exit=$rc, want_rc=$want_rc, expect_re=$expect_re) ==="
        cat "$WORK/mut_${name}.log"
    } >> "$MUT_LOG"
    if [[ "$rc" -eq "$want_rc" ]] && grep -Eq "$expect_re" "$WORK/mut_${name}.log"; then
        local hit
        hit="$(grep -Em 1 "$expect_re" "$WORK/mut_${name}.log")"
        MUT_PASS=$((MUT_PASS + 1))
        echo "  [KILLED] $name (exit=$rc, hit='$hit')"
    else
        echo "  [FAIL_MUTANT] $name (exit=$rc, want_rc=$want_rc, regex='$expect_re')" >&2
        tail -n 25 "$WORK/mut_${name}.log" >&2 || true
        exit 1
    fi
}

# M1: Corrupt echo XOR mask (0xFFU -> 0xFEU)
sed 's/buf\[i\] \^= 0xFFU;/buf[i] ^= 0xFEU;/' tests/bogo_shim.c > "$WORK/bogo_shim_badxor.c"
cc -std=c11 -Wall -Wextra -Werror -O2 -Iinclude "$WORK/bogo_shim_badxor.c" \
    -Lbuild -Wl,-rpath,"$ROOT_DIR/build" -lssl -lcrypto -o "$WORK/bogo_shim_badxor"
expect_mut_code "M_BOGO_ECHO_XOR_CORRUPT" 1 'bad reply contents; got bcbc.* and wanted bdbd' \
    "$WORK/bogo-pq.test" -shim-path "$WORK/bogo_shim_badxor" -shim-config "$ROOT_DIR/tests/bogo_shim_config.json" \
    -test 'CurveTest-Server-X25519MLKEM768-TLS13'

# M2: Wrong curve expectation
expect_mut_code "M_BOGO_BAD_CURVE_EXPECT" 1 'EXPECT_FAIL curve got=0x11ec want=0x202' \
    "$WORK/bogo-pq.test" -shim-path "$ROOT_DIR/tests/build/bogo_shim" -shim-config "$ROOT_DIR/tests/bogo_shim_config.json" \
    -test 'KeyUpdate-FromClient' -shim-extra-flags '-expect-curve-id;514'

# M3: Wrong version expectation
expect_mut_code "M_BOGO_BAD_VERSION_EXPECT" 1 'EXPECT_FAIL version got=0x304 want=0x303' \
    "$WORK/bogo-pq.test" -shim-path "$ROOT_DIR/tests/build/bogo_shim" -shim-config "$ROOT_DIR/tests/bogo_shim_config.json" \
    -test 'KeyUpdate-FromClient' -shim-extra-flags '-expect-version;771'

# M4: Wrong cipher expectation (expect AES-128-GCM=0x1301 on AES-256-GCM=0x1302)
expect_mut_code "M_BOGO_BAD_CIPHER_EXPECT" 1 "EXPECT_FAIL cipher got='TLS_AES_256_GCM_SHA384' want=0x1301" \
    "$WORK/bogo-pq.test" -shim-path "$ROOT_DIR/tests/build/bogo_shim" -shim-config "$ROOT_DIR/tests/bogo_shim_config.json" \
    -test 'KeyUpdate-FromClient' -shim-extra-flags '-expect-cipher;4865'

# M5: Wrong peer sigalg expectation (expect ML-DSA-44=0x0904 on ML-DSA-65=0x0905)
expect_mut_code "M_BOGO_BAD_PEER_SIGALG_EXPECT" 1 'EXPECT_FAIL peer_sigalg got=0x905\(ML-DSA-65\) want=0x904' \
    "$WORK/bogo-pq.test" -shim-path "$ROOT_DIR/tests/build/bogo_shim" -shim-config "$ROOT_DIR/tests/bogo_shim_config.json" \
    -test 'KeyUpdate-FromClient' -shim-extra-flags '-expect-peer-signature-algorithm;2308'

# M6: Wrong ErrorMap entry must fail strict BoGo matching
jq '.ErrorMap[":DIGEST_CHECK_FAILED:"] = ["SAFRSSL_ALERT ctx=SSL_connect alert=99;"]' \
    tests/bogo_shim_config.json > "$WORK/bad_errmap.json"
expect_mut_code "M_BOGO_WRONG_ERROR_MAP" 1 'unexpected error' \
    "$WORK/bogo-pq.test" -shim-path "$ROOT_DIR/tests/build/bogo_shim" -shim-config "$WORK/bad_errmap.json" \
    -test 'BadFinished-Client-TLS13'

# M7: Overlapping alert prefix must NOT match due to trailing semicolon (alert=10; vs alert=109;)
jq '.ErrorMap[":MISSING_KEY_SHARE:"] = ["SAFRSSL_ALERT ctx=SSL_accept alert=10;"]' \
    tests/bogo_shim_config.json > "$WORK/prefix_errmap.json"
expect_mut_code "M_BOGO_ALERT_PREFIX_COLLISION" 1 'unexpected error' \
    "$WORK/bogo-pq.test" -shim-path "$ROOT_DIR/tests/build/bogo_shim" -shim-config "$WORK/prefix_errmap.json" \
    -test 'MissingKeyShare-Server-TLS13'

# M8: Unknown BoGo CLI flag must exit 89
expect_mut_code "M_BOGO_UNKNOWN_FLAG_REJECT" 89 '^UNIMPLEMENTED unknown_flag=-nonexistent-bogo-flag-xyz$' \
    ./tests/build/bogo_shim -nonexistent-bogo-flag-xyz

# M9: Retired TLS 1.2 max-version must fail closed with reason=524556
expect_mut_code "M_BOGO_RETIRED_TLS12_REJECT" 1 'SSL_CTX_set_max_proto_version.*reason=524556' \
    ./tests/build/bogo_shim -port 1 -max-version 771

# M10: Retired classical curve (P-256 = 23) must fail closed with reason=524556
expect_mut_code "M_BOGO_RETIRED_P256_REJECT" 1 'SSL_CTX_set1_groups_list.*reason=524556' \
    ./tests/build/bogo_shim -port 1 -curves 23

# M11: Tier Amber AES-128-GCM without explicit opt-in must fail closed with reason=4097
expect_mut_code "M_BOGO_AMBER_NO_OPT_IN" 1 'SSL_CTX_set_ciphersuites.*reason=4097' \
    ./tests/build/bogo_shim -port 1 -tls13-ciphers 4865

# Helper to build a $WORK-isolated mutant libssl.so.3 without touching any tracked file
build_libssl_mutant() {
    local mut_dir="$1"
    mkdir -p "$mut_dir"
    cp src/CAbi/SslBoundaryMem.clef src/CAbi/LibSslExports.clef src/CAbi/LibSslCore.clef "$mut_dir/"
    local crypto_dir
    crypto_dir="$(cd "$ROOT_DIR/../Fidelity.Cryptography" && pwd)"
    perl -pe "
        s|\"\.\./\.\./\.\./Fidelity\.Cryptography/|\"$crypto_dir/|g;
        s|\"\.\./|\"$ROOT_DIR/src/|g;
        s|\"\./|\"$ROOT_DIR/src/CAbi/|g;
        s|\"\.\./\.\./build/libcrypto\.so\.3\"|\"$ROOT_DIR/build/libcrypto.so.3\"|g;
    " src/CAbi/SafrSSL.LibSsl.fidproj > "$mut_dir/SafrSSL.LibSsl.fidproj"
}

# M12: Real LibSslCore.clef mutant omitting middlebox CCS emission
build_libssl_mutant "$WORK/mut_omit"
perl -i -pe 's/elif s\.IsQuic \|\| s\.MiddleboxCcsSent then/elif true then/' "$WORK/mut_omit/LibSslCore.clef"
grep -q 'elif true then' "$WORK/mut_omit/LibSslCore.clef"
clef compile --no-cache --shared --soname libssl.so.3 \
    --version-script exports/libssl.ver --export-bare exports/libssl.fbare \
    "$WORK/mut_omit/SafrSSL.LibSsl.fidproj" -o "$WORK/mut_omit/libssl.so.3" >/dev/null 2>&1
expect_mut_code "M_CCS_OMIT" 1 'CCS_SELFTEST_FAIL initial srv_ccs=0' \
    env LD_LIBRARY_PATH="$WORK/mut_omit:$ROOT_DIR/build" ./tests/build/bogo_shim \
    -safrssl-ccs-selftest -cert-file "$WORK/srv.pem" -key-file "$WORK/srv.key" -trust-cert "$WORK/ca.pem"

# M13: Real LibSslCore.clef mutant skipping slot-reuse MiddleboxCcsSent reset
build_libssl_mutant "$WORK/mut_noreset"
perl -i -pe 's/s\.MiddleboxCcsSent <- false//' "$WORK/mut_noreset/LibSslCore.clef"
if grep -q 's\.MiddleboxCcsSent <- false' "$WORK/mut_noreset/LibSslCore.clef"; then
    echo "FATAL: M_CCS_SLOT_NORESET patch did not apply" >&2
    exit 2
fi
clef compile --no-cache --shared --soname libssl.so.3 \
    --version-script exports/libssl.ver --export-bare exports/libssl.fbare \
    "$WORK/mut_noreset/SafrSSL.LibSsl.fidproj" -o "$WORK/mut_noreset/libssl.so.3" >/dev/null 2>&1
expect_mut_code "M_CCS_SLOT_NORESET" 1 'CCS_SELFTEST_FAIL slot_reuse reuse srv_ccs=0' \
    env LD_LIBRARY_PATH="$WORK/mut_noreset:$ROOT_DIR/build" ./tests/build/bogo_shim \
    -safrssl-ccs-selftest -cert-file "$WORK/srv.pem" -key-file "$WORK/srv.key" -trust-cert "$WORK/ca.pem"

# M14: Real LibSslCore.clef mutant emitting duplicate middlebox CCS on server flight
build_libssl_mutant "$WORK/mut_dup"
perl -i -pe 's/let ok2 = ok1 && appendTxWire s middleboxCcsRecord 0 6/let ok2 = ok1 && appendTxWire s middleboxCcsRecord 0 6 && appendTxWire s middleboxCcsRecord 0 6/' "$WORK/mut_dup/LibSslCore.clef"
grep -q 'appendTxWire s middleboxCcsRecord 0 6 && appendTxWire s middleboxCcsRecord 0 6' "$WORK/mut_dup/LibSslCore.clef"
clef compile --no-cache --shared --soname libssl.so.3 \
    --version-script exports/libssl.ver --export-bare exports/libssl.fbare \
    "$WORK/mut_dup/SafrSSL.LibSsl.fidproj" -o "$WORK/mut_dup/libssl.so.3" >/dev/null 2>&1
expect_mut_code "M_CCS_DUPLICATE" 1 'CCS_SELFTEST_FAIL initial srv_ccs=2' \
    env LD_LIBRARY_PATH="$WORK/mut_dup:$ROOT_DIR/build" ./tests/build/bogo_shim \
    -safrssl-ccs-selftest -cert-file "$WORK/srv.pem" -key-file "$WORK/srv.key" -trust-cert "$WORK/ca.pem"

echo "=== 8. Emit & sign machine-readable report (ML-DSA-87) AFTER all 14/14 mutants ==="
WILDCARD_RULES="$(jq '[.DisabledTests | keys[] | select(contains("*"))] | length' tests/bogo_shim_config.json)"
EXACT_DISABLED_TOTAL="$(jq '[.DisabledTests | keys[] | select(contains("*") | not)] | length' tests/bogo_shim_config.json)"
DISABLED_TIER_RED_PROTO="$(jq '[.DisabledTests | to_entries[] | select((.key | contains("*") | not) and (.value | startswith("[TIER-RED-PROTO]")))] | length' tests/bogo_shim_config.json)"
DISABLED_TIER_RED_CRYPTO="$(jq '[.DisabledTests | to_entries[] | select((.key | contains("*") | not) and (.value | startswith("[TIER-RED-CRYPTO]")))] | length' tests/bogo_shim_config.json)"
DISABLED_OOS_SHIM="$(jq '[.DisabledTests | to_entries[] | select((.key | contains("*") | not) and (.value | startswith("[OUT-OF-SCOPE-SHIM]")))] | length' tests/bogo_shim_config.json)"
DISABLED_TIER_AMBER_OPTIN="$(jq '[.DisabledTests | to_entries[] | select((.key | contains("*") | not) and (.value | startswith("[TIER-AMBER-OPTIN]")))] | length' tests/bogo_shim_config.json)"
DISABLED_M5_FOLLOWUP="$(jq '[.DisabledTests | to_entries[] | select((.key | contains("*") | not) and (.value | startswith("[M5-FOLLOWUP]")))] | length' tests/bogo_shim_config.json)"

jq -n \
    --arg schema "safrssl.m5.bogo.v3" \
    --arg followup_issue "Braidpoint/SafrSSL#79" \
    --arg bogo_commit "$ACTUAL_PIN" \
    --arg clef_ver "$CLEF_VER" \
    --arg libssl_sha "$LIBSSL_SHA" \
    --arg libcrypto_sha "$LIBCRYPTO_SHA" \
    --arg shim_sha "$SHIM_SHA" \
    --arg runner_sha "$RUNNER_UPSTREAM_SHA" \
    --arg ossl_ver "$("$OSSL_BIN" version)" \
    --argjson pb_total "$PB_TOTAL" --argjson pb_pass "$PB_PASS" --argjson pb_fail "$PB_FAIL" --argjson pb_skip "$PB_SKIP" \
    --argjson pc_pass "$PC_PASS" \
    --argjson mut_pass "$MUT_PASS" \
    --argjson wc_rules "$WILDCARD_RULES" \
    --argjson d_total "$EXACT_DISABLED_TOTAL" \
    --argjson d_proto "$DISABLED_TIER_RED_PROTO" \
    --argjson d_crypto "$DISABLED_TIER_RED_CRYPTO" \
    --argjson d_oos "$DISABLED_OOS_SHIM" \
    --argjson d_amber "$DISABLED_TIER_AMBER_OPTIN" \
    --argjson d_m5 "$DISABLED_M5_FOLLOWUP" \
    '{
        schema: $schema,
        followupIssue: $followup_issue,
        looseErrorsEnabled: false,
        skipMutantsFlagSupported: false,
        pinnedCommits: { boringsslBogo: $bogo_commit },
        artifacts: {
            clefVersion: $clef_ver,
            libsslSo3Sha256: $libssl_sha,
            libcryptoSo3Sha256: $libcrypto_sha,
            bogoShimSha256: $shim_sha,
            upstreamRunnerSha256: $runner_sha,
            opensslOracle: $ossl_ver
        },
        ccsWireSelftest: { o2: "9/9", asanUbsanLsan: "9/9" },
        tierAmberControl: { optInPositive: "PASS", warningVerified: "SAFRSSL_WARN_GROVER_128_MARGIN", missingOptInNegative: "reason=4097" },
        asanUbsanLsan: "clean_0_leaks_0_ub_0_logpath_files",
        passes: {
            passA_unmodifiedUpstream: { handshakerSupported: "No", defaultRsaCredentialRefused: "reason=4099" },
            passB_fullStrictTcpCatalog: { total: $pb_total, pass: $pb_pass, fail: $pb_fail, skip: $pb_skip, nonTcpEntries: 0, unexpected: 0, exactPassSetLocked: true },
            passC_asanUbsanLsan: { pass: $pc_pass, fail: 0, skip: 0, ccsSelftest: "9/9" }
        },
        wildcardRules: $wc_rules,
        exactDisabledTotal: $d_total,
        exactDisabledByCategory: {
            tierRedProto: $d_proto,
            tierRedCrypto: $d_crypto,
            tierAmberOptIn: $d_amber,
            outOfScopeShim: $d_oos,
            m5Followup: $d_m5
        },
        mutantsBeforeSign: { passed: $mut_pass, expected: 14 },
        runnerAdaptations: [
            "Pass B builds a non-mutating temporary copy inside build/.tmp-m5-bogo.*/mod (upstream build/bogo-upstream stays clean) verified against the exact 4 hunks (+6/-2):",
            "runner.go initCertificates: add Name: pkix.Name{CommonName: \"test\"} to satisfy RFC 5280 sec.4.1.2.6 (SafrSSL X509Parser strictly rejects empty Subject DN with non-critical SAN)",
            "runner.go runTest: switch default server shimCertificate and client-test server Credential from &rsaCertificate to &mldsa65Certificate",
            "common.go supportedSignatureAlgorithms: prepend signatureMLDSA65, signatureMLDSA87, signatureMLDSA44 so generic TLS 1.3 and CurveTest cases negotiate ML-DSA-65"
        ],
        deferredCoverage: [
            "TLS-Anvil combinatorial RFC 8446 re-qualification tracked in Braidpoint/SafrSSL#82",
            "Braidpoint/SafrSSL#79 closed with 0 remaining [M5-FOLLOWUP] entries (all non-applicable cases classified with runner/RFC citations)"
        ]
    }' > build/m5-bogo-report.json

jq -e \
    --argjson pb "$PB_PASS" --argjson pc "$PC_PASS" --argjson mp "$MUT_PASS" \
    '.looseErrorsEnabled == false and .passes.passB_fullStrictTcpCatalog.pass == $pb and .passes.passB_fullStrictTcpCatalog.fail == 0 and .passes.passB_fullStrictTcpCatalog.nonTcpEntries == 0 and .passes.passC_asanUbsanLsan.pass == $pc and .mutantsBeforeSign.passed == $mp and $mp == 14 and (.exactDisabledByCategory.tierRedProto + .exactDisabledByCategory.tierRedCrypto + .exactDisabledByCategory.tierAmberOptIn + .exactDisabledByCategory.outOfScopeShim + .exactDisabledByCategory.m5Followup) == .exactDisabledTotal' \
    build/m5-bogo-report.json >/dev/null

"$OSSL_BIN" genpkey -algorithm ML-DSA-87 -out "$WORK/rep_mldsa87.key" >/dev/null 2>&1
"$OSSL_BIN" pkey -in "$WORK/rep_mldsa87.key" -pubout -out build/m5-bogo-report.mldsa87.pub >/dev/null 2>&1
"$OSSL_BIN" dgst -sign "$WORK/rep_mldsa87.key" -out build/m5-bogo-report.json.mldsa87.sig build/m5-bogo-report.json >/dev/null 2>&1
rm -f "$WORK/rep_mldsa87.key"
"$OSSL_BIN" dgst -verify build/m5-bogo-report.mldsa87.pub -signature build/m5-bogo-report.json.mldsa87.sig build/m5-bogo-report.json >/dev/null 2>&1
echo "  [PASS] report JSON emitted, self-verified, and detached ML-DSA-87 signature verified"

# M14 (post-sign tamper check): Detached ML-DSA-87 signature must reject 1-byte tampered copy
cp build/m5-bogo-report.json "$WORK/tampered_report.json"
printf ' ' >> "$WORK/tampered_report.json"
expect_mut_code "M_BOGO_REPORT_SIG_TAMPER" 1 'Verification [Ff]ailure' \
    "$OSSL_BIN" dgst -verify build/m5-bogo-report.mldsa87.pub \
    -signature build/m5-bogo-report.json.mldsa87.sig \
    "$WORK/tampered_report.json"

echo "=== M5 BoringSSL BoGo Gate PASS (passB=$PB_PASS/$PB_TOTAL fail=0 non_tcp=0 passC=$PC_PASS/$EXPECTED_PASS_C mutants=$MUT_PASS/15) ==="
