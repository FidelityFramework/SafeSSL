# SafrSSL Agent & Engineering Contract

SafrSSL is a clean-room, post-quantum replacement for OpenSSL (`libcrypto`, `libssl`, `safrssl` CLI) written in Pure-NTU Clef over `Fidelity.Cryptography` and `Fidelity.Platform`. All architectural rulings live on the [SafrSSL Wiki](https://forge.brdpt.dev/Braidpoint/SafrSSL/wiki/Home) and [Architectural Decision Ledger](https://forge.brdpt.dev/Braidpoint/SafrSSL/wiki/Architectural-Decision-Ledger) (`SAFRSSL-ADL-00` through `SAFRSSL-ADL-19`).

## Non-Negotiable Rules

1. **Pure-NTU Zone A Core:** All protocol, policy, ASN.1, PKIX, and TLS 1.3 modules are `gradeZero` Pure-NTU Clef with explicit `signature ... end` contracts, `Result<'T, 'E>` error returns, zero `.NET` runtime dependencies, zero exceptions, zero `box`, zero reflection, and zero Python tooling anywhere in the repository or test harnesses.
2. **Single Source of Truth for Primitives (`SAFRSSL-ADL-06`):** Never duplicate cryptographic algorithms inside `SafrSSL`. All primitives live in `Fidelity.Cryptography` and advance in lock-step.
3. **Three-Tier Primitive Rubric (`SAFRSSL-ADL-00`, `SAFRSSL-ADL-10`):**
   - **Tier Green (Default):** PQ public-key (`ML-KEM`, `X25519MLKEM768`, `ML-DSA`, `SLH-DSA`, `FN-DSA`, PLANTS MTCs) plus retained strong classical symmetric/hash/MAC/KDF primitives (`BLAKE3`, `BLAKE2b/s`, `SHA-256/384/512`, `SHA-3/SHAKE/KMAC`, `AES-256/192-GCM`, `AES-256-GCM-SIV/CCM/KW`, `ChaCha20/XChaCha20-Poly1305`, `HMAC`, `CMAC`, `HKDF`, `Argon2id`, `scrypt`, `PBKDF2`, SP 800-90A/B DRBGs).
   - **Tier Amber (Explicit Opt-In + Structured Warning + Profile/Property Locks):** `AES-128-GCM` (`TLS_AES_128_GCM_SHA256`), `AES-256-XTS`/`CTR`, decrypt-only `AES-256-CBC` migration, and strictly non-signature `MD5`/`SHA-1` checksums. Never silent defaults; emit `SAFRSSL_WARN_*`; hard-blocked under `CNSA-2.0`/`PQ-STRICT` and barred from signing/PKIX/TLS APIs where inapplicable.
   - **Tier Red (Permanently Excluded):** SSLv2/SSLv3/TLS <= 1.2, RSA, DSA, FFDHE, NIST P-256/P-384/P-521, Ed25519/Ed448 signing, classical-only TLS key exchange, DES/3DES/RC4/RC2/Blowfish/AES-ECB, arbitrary weak keygen (`< 128`-bit), MD5/SHA-1 signatures/certs/TLS, and dynamic `dlopen` `ENGINE` loading.
4. **Flat Bounded State & Permanent Error Retirement (`SAFRSSL-ADL-07`):** Zero linked-list free lists or recursive pointer trees. Streaming decoders preserve `I(s) /\ 0 <= k <= C - u` on `NeedInput` and permanently withdraw resumption authority on any terminal error or fatal alert.
5. **Active Marshaling & Farscape Export Thin-Shim (`SAFRSSL-ADL-02`, `SAFRSSL-ADL-08`):** The C ABI (`libcrypto`, `libssl`) uses Farscape's export-side thin-shim projection over curated OpenSSL 3.5+ headers with generation-tagged opaque handles `(slot, generation, typeTag)` and caller-buffer snapshots. Bind volatile byte zeroization to every ephemeral secret's retirement boundary.
6. **Zero Fallbacks:** Every error fails closed with an explicit typed error or RFC 8446 fatal alert. Never mask or downgrade on error.
7. **OpenSSL Oracle & Adversarial Blind Audit (`SAFRSSL-ADL-09`):** Validate every increment against official KATs and the live OpenSSL 4.x/3.5+ oracle (`openssl` / `test/recipes/*`), include positive, exact-reason negative, and fault-injection controls, and run independent adversarial review (Codex + Claude Code) under `fidelity-colloquium` and `fidelity-blind-audit` before landing on `main`.
8. **Branch & Lease Discipline:** All work is on `main` (no branches, no out-of-tree patches). Run all builds and test suites under Bozzetto work leases (`acquire_full_build_lease` / `acquire_test_suite_lease`).

## Clef 0.7.0.3 & Pre-Audit Engineering Invariants

9. **Clef `0.7.0.3` (pure-Clef native toolchain, zero-.NET) Codegen & Memory Discipline:**
   - `View.slice lo hi v` is **inclusive** `[lo..hi]` (`length = hi - lo + 1`). Never slice `0 0` for an empty view; guard `len > 0` or pass `Array.zeroCreate 0` / an explicit flag.
   - Never call `Array.zeroCreate` on payload-DU, `Result`, or record arrays (`clef#239`); use flat `int array` SoA tables.
   - Keep dynamic local arrays `<= 16` per lexical block (`Alex#78`), always `let`-bind dynamic buffers (no anonymous `View.ofArray (Array.zeroCreate n)` arguments), use indexed `while` loops over views (`clef#246`), keep helper functions top-level (`clef#234`), and keep hot/reusable workspaces stack-resident (`0/0` allocs) or strictly matched `malloc == free` with zeroization on every exit path.
   - **Landed M9 C-ABI surface:** `78/78` `libssl` exports, `192/192` `libcrypto` exports, macro-only `SAFRSSL_CTRL_*` controls (`0x53410001..23`: STEKS `#62`, SNI hot-reload and OCSP/CRL revocation `#63`, RFC 8446 §4.6.2 Post-Handshake Auth `#64`), and out-of-band static `EkmOutStage` pool staging (`ekmStage0..7`) for `SSL_export_keying_material` caller zeroization with zero steady-state heap delta (`N50_delta=0`, `N100_delta=0`).
10. **Parser, Policy & Revocation Seams:**
   - Public parser/validator entrypoints accept a single self-contained `ReadOnlyView<int>` and return typed `Result<'T, 'E>` diagnostics (never parallel `rawBase`, `baseOffset`, and `FlatDecoder` arguments or lossy `bool` error collapse). Internal decoder slices extract bytes via `Asn1.windowStart`, `Asn1.remaining`, and `Asn1.copyBoundRangeInto` with zero manual caller offset arithmetic.
   - Every local `FlatDecoder` rejection path calls `Asn1.retireDecoder`.
   - Enforce `SafrSSL.Policy.admit` on every algorithm parameter (including hash suites and cosigners) and enforce `ChainValidator.isValidCaIssuer` in standalone revocation entrypoints.
11. **Pre-Cycle-1 Verification Gate:**
   - Use the `clef-native-tranche` skill (`~/.gemini/config/skills/clef-native-tranche/scripts/verify-tranche.sh`) before dispatching Cycle 1 blind audits. Every new accept path, refusal path (preserving exact nested error identity), and oracle expectation (`test "$out" = "$want"`) must carry a discriminating control and a verified controlled-`exit=1` mutant (zero crashes, zero shadowed guards).
