# SafeSSL

SafeSSL is a clean-room, post-quantum replacement for OpenSSL (`libcrypto`, `libssl`, and the `safessl` CLI), written in Pure-NTU [Clef](https://clef-lang.com/) over [`Fidelity.Cryptography`](https://github.com/FidelityFramework/Fidelity.Cryptography) and compiled natively for Linux, Windows, macOS, and embedded targets. SafeSSL is dual-licensed under **GNU AGPLv3 (`AGPL-3.0-only`)** and the **Braidpoint Commercial License**.

## Why SafeSSL Exists

Cryptography is not a monolith. As outlined in Braidpoint's [*Not Everything Will Be Broken*](https://braidpoint.tech/blog/not-everything-will-be-broken/) and [*The Mosca Moment: Quantum Y2K*](https://braidpoint.tech/blog/the-mosca-moment-quantum-y2k/), quantum algorithms and AI-assisted cryptanalysis target a specific, bounded set of classical public-key assumptions (RSA, finite-field Diffie-Hellman, and classical elliptic curves including NIST P-256), while strong modern symmetric ciphers, hashes, MACs, and KDFs remain sound when assessed by algorithm, parameters, and security property.

Legacy TLS stacks carry decades of protocol negotiation, ASN.1 parser complexity, and classical fallback paths that can neither be audited cleanly nor safely pruned without breaking compatibility assumptions. SafeSSL takes a differentiated, primitive-level stance: replace the broken and threatened public-key layers with standardized post-quantum cryptography, retain the full suite of strong classical symmetric and hash primitives (including BLAKE3, BLAKE2, SHA-2, SHA-3/SHAKE, AES-GCM, ChaCha20-Poly1305, HMAC, HKDF, and Argon2id), gate reduced-margin or property-limited forms behind explicit opt-in warnings, and build the entire TLS 1.3 and PKIX stack over bounded flat state, active boundary validation, and deterministic secret erasure.

Every SafeSSL release ships with two public verification artifacts:
- **Public Verification Dossier:** machine-checked proofs spanning compiler structural bounds, constant-time observation checks, secret-erasure lowering checks, and TLS 1.3 protocol and key-schedule derivations.
- **OpenSSL Compatibility & Qualification Matrix:** reproducible results across all in-scope OpenSSL `test/recipes/*` suites, RFC 8448 vectors, NIST ACVP, Wycheproof, BoGo, and TLS-Anvil, with explicit accounting for warned opt-in profiles and retired classical tests.

## What SafeSSL Builds

- **Post-Quantum Public-Key (via [`Fidelity.Cryptography`](https://github.com/FidelityFramework/Fidelity.Cryptography)):** ML-KEM (FIPS 203), ML-DSA (FIPS 204), SLH-DSA (FIPS 205), FN-DSA (FIPS 206, see [*Fixing on Falcon*](https://clef-lang.com/blog/fixing-on-falcon/)), X25519+ML-KEM-768 hybrid key exchange (RFC 10024), and Merkle Tree Certificates (PLANTS).
- **Retained Strong Classical Symmetric, Hash, MAC & KDF Primitives:** BLAKE3 (hashing, keyed MAC, KDF/XOF), BLAKE2b/BLAKE2s, SHA-256/384/512, SHA-3/SHAKE/KMAC, AES-256-GCM, AES-192-GCM, AES-256-GCM-SIV/CCM/XTS/KW, ChaCha20-Poly1305, XChaCha20-Poly1305, HMAC, HKDF, AES-256-CMAC, Argon2id, scrypt, PBKDF2-HMAC-SHA2, and SP 800-90A/B DRBGs.
- **Explicitly Warned Opt-In Forms:** reduced-margin or property-limited classical forms permitted by NIST general guidance (such as `AES-128-GCM` / `TLS_AES_128_GCM_SHA256` outside CNSA 2.0 profiles, authenticated `AES-256-CTR`, or strictly non-signature checksum digests) are never silent defaults; they require explicit opt-in, emit structured security advisories, and are barred from profiles or properties they do not satisfy.
- **PKIX, TLS 1.3 & Distribution:** strict canonical ASN.1 DER/PEM codec, LAMPS PQ X.509v3 (RFC 9881, RFC 9909), PLANTS Merkle Tree Certificates, TLS 1.3 (RFC 8446) and QUIC hooks, native OS trust-store integration, a drop-in C-ABI facade (`libcrypto` / `libssl`) for Linux, Windows, and macOS, and the `safessl` CLI.

## What SafeSSL Omits by Design

SafeSSL refuses to carry broken or Shor-vulnerable public-key and legacy protocol attack surface forward. The following are permanently excluded from SafeSSL core:

- **Legacy Protocols:** SSLv2, SSLv3, TLS 1.0, TLS 1.1, TLS 1.2, DTLS 1.0/1.2, static RSA key transport, TLS renegotiation, and TLS compression.
- **Weakened & Classical Public-Key Primitives:** RSA, DSA, finite-field DH, and classical elliptic-curve key generation, signing, or classical-only key exchange (including NIST P-256, P-384, P-521, and Ed25519). `X25519` exists strictly inside hybrid wire slots paired with `ML-KEM-768` and can never negotiate a classical-only handshake.
- **Broken Ciphers, Unsafe Modes & Weak Key Generation:** DES, 3DES, RC4, RC2, Blowfish, IDEA, AES-ECB, unauthenticated TLS CBC modes, arbitrary weak key-length generation, and any use of MD5 or SHA-1 in digital signatures, certificates, CSRs, or TLS transcripts.
- **Dynamic Engine & Parser Bloat:** runtime `dlopen` cryptographic engine loading, permissive non-canonical BER/DER decoding, and unbounded heap-linked parser structures.

## Licensing

SafeSSL is a commercial software product built with the Fidelity Framework and is dual-licensed (`SAFESSL-ADL-19`):

- **Open Source:** [GNU Affero General Public License v3.0 (`AGPL-3.0-only`)](LICENSE) for open-source projects, evaluation, research, and AGPL-compatible deployments.
- **Commercial:** [Braidpoint Commercial License](LICENSE-COMMERCIAL.md) for proprietary software, OEM/embedded devices, commercial SaaS/cloud deployments, enterprise warranty/indemnification, multi-year LTS security branches, SLAs, FIPS 140-3 / CNSA 2.0 compliance builds, and **KeyStation** / **Post-Quantum Credential** ensemble deployments.
- **Framework Boundary:** The underlying Fidelity Framework core (`clef`, `Composer`, `Alex`, `Farscape`, `Fidelity.Platform`, `Fidelity.Cryptography` primitives, and `clef.dossier.v1` verification tooling) remains permissively licensed under **Apache-2.0**.
- **Contributions (CLA):** External contributions require an executed Braidpoint Contributor License Agreement (CLA) prior to merge.

## Background & References

- **Braidpoint:** [*Not Everything Will Be Broken*](https://braidpoint.tech/blog/not-everything-will-be-broken/) | [*The Mosca Moment: Quantum Y2K*](https://braidpoint.tech/blog/the-mosca-moment-quantum-y2k/) | [*Quantum-Resistant WireGuard with PSKs*](https://braidpoint.tech/blog/quantum-wireguard-with-psks/)
- **Clef & Fidelity:** [*Fixing on Falcon*](https://clef-lang.com/blog/fixing-on-falcon/) | [`Fidelity.Cryptography` (GitHub Mirror)](https://github.com/FidelityFramework/Fidelity.Cryptography)
- **Governance & Planning:** [SafeSSL Wiki & Architectural Decision Ledger](https://forge.spkez.dev/FidelityFramework/SafeSSL/wiki/Home) | [Milestones & Issues](https://forge.spkez.dev/FidelityFramework/SafeSSL/issues)
