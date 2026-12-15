# SafeSSL

SafeSSL is a clean-room, post-quantum replacement for OpenSSL (`libcrypto`, `libssl`, and the `safessl` CLI), written in Pure-NTU [Clef](https://clef-lang.com/) over [`Fidelity.Cryptography`](https://github.com/FidelityFramework/Fidelity.Cryptography) and compiled natively for Linux, Windows, and macOS for free community distribution.

## Why SafeSSL Exists

Cryptography is not a monolith. As outlined in Braidpoint's [*Not Everything Will Be Broken*](https://braidpoint.tech/blog/not-everything-will-be-broken/) and [*The Mosca Moment: Quantum Y2K*](https://braidpoint.tech/blog/the-mosca-moment-quantum-y2k/), quantum algorithms and AI-assisted cryptanalysis target a specific, bounded set of classical public-key assumptions (RSA, finite-field Diffie-Hellman, and classical elliptic curves including NIST P-256), while modern symmetric ciphers and cryptographic hash families retain strong margins at 256-bit security levels.

Legacy TLS stacks carry decades of protocol negotiation, ASN.1 parser complexity, and classical fallback paths that can neither be audited cleanly nor safely pruned without breaking compatibility assumptions. SafeSSL takes the opposite stance: start from a small, verifiable TLS 1.3 and PKIX core backed by NIST post-quantum primitives, bounded flat state representations, active boundary validation, and deterministic secret erasure on connection retirement.

Every SafeSSL release ships with two public verification artifacts:
- **Public Verification Dossier:** machine-checked proofs spanning compiler structural bounds, constant-time observation checks, secret-erasure lowering checks, and TLS 1.3 protocol/key-schedule derivations.
- **OpenSSL Compatibility & Qualification Matrix:** reproducible results across all in-scope OpenSSL `test/recipes/*` suites, RFC 8448 vectors, NIST ACVP, Wycheproof, BoGo, and TLS-Anvil, with explicit accounting for retired classical tests.

## What SafeSSL Builds

- **Primitives (via [`Fidelity.Cryptography`](https://github.com/FidelityFramework/Fidelity.Cryptography)):** ML-KEM (FIPS 203), ML-DSA (FIPS 204), SLH-DSA (FIPS 205), FN-DSA (FIPS 206, see [*Fixing on Falcon*](https://clef-lang.com/blog/fixing-on-falcon/)), X25519+ML-KEM-768 hybrid key exchange (RFC 10024), Merkle Tree Certificates (PLANTS), AES-256-GCM, ChaCha20-Poly1305, SHA-256/384/512, SHA-3/SHAKE, BLAKE3, HMAC, HKDF, and SP 800-90A/B DRBGs.
- **PKIX & X.509v3:** strict canonical ASN.1 DER/PEM codec, LAMPS post-quantum certificates (RFC 9881, RFC 9909), Merkle Tree Certificates, and native OS trust-store integration on Linux, Windows, and macOS.
- **Transport:** TLS 1.3 (RFC 8446) state machine and record layer with `TLS_AES_256_GCM_SHA384` and `TLS_CHACHA20_POLY1305_SHA256`, hybrid (`X25519MLKEM768`) and pure (`ML-KEM-768`, `ML-KEM-1024`) key exchange, and post-quantum authentication.
- **Distribution Surface:** native Clef packages, a drop-in C-ABI facade (`libcrypto` / `libssl`) for Linux, Windows, and macOS, and the `safessl` CLI.

## What SafeSSL Omits by Design

SafeSSL refuses to carry legacy attack surface forward. The following are permanently excluded from SafeSSL core:

- **Legacy Protocols:** SSLv2, SSLv3, TLS 1.0, TLS 1.1, TLS 1.2, DTLS 1.0/1.2, static RSA key transport, and TLS compression.
- **Weakened & Classical Public-Key Primitives:** RSA, DSA, finite-field DH, and classical elliptic-curve key generation, signing, or classical-only key exchange (including NIST P-256, P-384, P-521, and Ed25519). `X25519` exists strictly inside hybrid wire slots paired with `ML-KEM-768` and can never negotiate a classical-only handshake.
- **Reduced-Margin & Legacy Symmetric / Hash Primitives:** AES-128, CBC/CTR/OFB/CFB modes, 3DES, RC4, ChaCha20 without Poly1305, MD5/SHA-1 certificates or handshake signatures, and arbitrary-length symmetric key generation.
- **Dynamic Engine & Provider Bloat:** runtime `dlopen` cryptographic engine loading, permissive non-canonical BER/DER decoding, and unbounded heap-linked parser structures.

## Background & References

- **Braidpoint:** [*Not Everything Will Be Broken*](https://braidpoint.tech/blog/not-everything-will-be-broken/) | [*The Mosca Moment: Quantum Y2K*](https://braidpoint.tech/blog/the-mosca-moment-quantum-y2k/) | [*Quantum-Resistant WireGuard with PSKs*](https://braidpoint.tech/blog/quantum-wireguard-with-psks/)
- **Clef & Fidelity:** [*Fixing on Falcon*](https://clef-lang.com/blog/fixing-on-falcon/) | [`Fidelity.Cryptography` (GitHub Mirror)](https://github.com/FidelityFramework/Fidelity.Cryptography)
- **Governance & Planning:** [SafeSSL Wiki & Architectural Decision Ledger](https://forge.spkez.dev/FidelityFramework/SafeSSL/wiki/Home) | [Milestones & Issues](https://forge.spkez.dev/FidelityFramework/SafeSSL/issues)
