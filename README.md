# SafrSSL

Post-quantum TLS 1.3 in [Clef](https://clef-lang.com/). SafrSSL brings a native Clef interface, the `safrssl` command line and OpenSSL-compatible `libssl` and `libcrypto` interfaces into one project.

**In development** · [Architecture](https://forge.brdpt.dev/Braidpoint/SafrSSL/wiki/Architecture-and-Cross-Platform-Distribution) · [Install guide](https://forge.brdpt.dev/Braidpoint/SafrSSL/wiki/C-Shim-Installation-and-Deployment-Guide) · [Qualification](https://forge.brdpt.dev/Braidpoint/SafrSSL/wiki/Public-Proof-Dossier-and-OpenSSL-Test-Qualification) · [Decision ledger](https://forge.brdpt.dev/Braidpoint/SafrSSL/wiki/Architectural-Decision-Ledger) · [Roadmap](https://forge.brdpt.dev/Braidpoint/SafrSSL/wiki/Implementation-Roadmap) · [Issues](https://forge.brdpt.dev/Braidpoint/SafrSSL/issues)

## Start here

| I work with | First stop | What to check |
|---|---|---|
| 🟦 **Clef** | [TLS 1.3](src/Tls13) · [Certificate validation](src/Pkix) | Follow the handshake, certificate policy and typed errors. |
| 🟪 **C and C++** | [Headers](include/openssl) · [Exports](exports) · [Install guide](https://forge.brdpt.dev/Braidpoint/SafrSSL/wiki/C-Shim-Installation-and-Deployment-Guide) | Compare the symbols your application needs with the [compatibility scope](https://forge.brdpt.dev/Braidpoint/SafrSSL/wiki/Architectural-Decision-Ledger). |
| 🟩 **Command line** | [CLI](src/Cli) · [Packaging work](https://forge.brdpt.dev/Braidpoint/SafrSSL/issues/20) | Check the command surface and target before choosing an artifact. |
| 🟧 **Verification** | [Tests](tests) · [Qualification matrix](https://forge.brdpt.dev/Braidpoint/SafrSSL/wiki/Public-Proof-Dossier-and-OpenSSL-Test-Qualification) | Match the result to its exact build, target and declared exclusions. |

## How the policy works

```mermaid
flowchart LR
    accTitle: SafrSSL policy decisions
    accDescr: The selected profile and intended operation determine whether a request is eligible, requires explicit opt-in, or is refused.
    A["Operation and profile"] --> B{"Policy"}
    B --> G["Green · eligible"]
    B --> Y["Amber · restricted"]
    B --> R["Red · refuse"]
    Y --> C{"Allowed and opted in?"}
    C -->|Yes| D["Proceed with warning"]
    C -->|No| R
    classDef base fill:#dbeafe,stroke:#2563eb,color:#172554
    classDef green fill:#ccfbf1,stroke:#0f766e,color:#134e4a
    classDef amber fill:#fef3c7,stroke:#b45309,color:#78350f
    classDef red fill:#ffe4e6,stroke:#be123c,color:#881337
    class A,B base
    class G green
    class Y,C,D amber
    class R red
```

An operation can be eligible under one profile and unavailable under another. Restricted operations require both policy permission and explicit opt-in. An excluded operation fails without a downgrade. See the [policy tables](https://forge.brdpt.dev/Braidpoint/SafrSSL/wiki/Post-Quantum-Relevancy-and-P256-Retirement) for the precise rules.

## Follow the boundaries

- [Fidelity.Cryptography](https://forge.brdpt.dev/FidelityFramework/Fidelity.Cryptography/wiki/Architecture-and-Package-Ownership) owns reusable cryptographic operations. [Fidelity.Platform](https://forge.brdpt.dev/FidelityFramework/Fidelity.Platform) supplies target facilities.
- [Fidelity.Transport](https://forge.brdpt.dev/FidelityFramework/Fidelity.Transport/wiki/Network-Sockets-Unikernel-IP-PQ-TLS-1.3-and-QUIC) has its own native TLS path. Its TR-013 decision keeps SafrSSL outside the dependency graph.
- [Fidelity.Storage](https://forge.brdpt.dev/FidelityFramework/Fidelity.Storage/wiki/Storage-and-transport-security) describes how a separately built SafrSSL peer could exercise a remote storage service. Permission to open a file and permission to use its sealing key are separate decisions.

## Moving an existing checkout

The project has moved from `FidelityFramework/SafeSSL` to [Braidpoint/SafrSSL](https://forge.brdpt.dev/Braidpoint/SafrSSL). From the existing checkout, update the standard SSH remote.

```sh
git remote set-url origin ssh://forge.brdpt.dev:2222/Braidpoint/SafrSSL.git
git remote -v
```

This form uses your configured SSH username. If you normally supply one explicitly, keep it before the host. For HTTPS use `https://forge.brdpt.dev/Braidpoint/SafrSSL.git`. Update project-owned identifiers to `SafrSSL`, the command and header to `safrssl` and `<openssl/safrssl.h>`, and the extension symbol prefix to `SAFRSSL_`. The compatibility library names remain `libssl` and `libcrypto`.

## Release evidence

A release needs a build-specific [proof dossier and compatibility matrix](https://forge.brdpt.dev/Braidpoint/SafrSSL/wiki/Public-Proof-Dossier-and-OpenSSL-Test-Qualification). Check the [milestones](https://forge.brdpt.dev/Braidpoint/SafrSSL/milestones) for current work on qualification, hardware and packages. The [security review guide](https://forge.brdpt.dev/Braidpoint/SafrSSL/wiki/Structural-Non-Exploitability-and-OpenSSL-Vulnerability-Classes) explains the limits of structural claims.

## Licensing

SafrSSL is a commercial software product built with the Fidelity Framework and is dual-licensed under [SAFRSSL-ADL-19](https://forge.brdpt.dev/Braidpoint/SafrSSL/wiki/Architectural-Decision-Ledger).

- **Open Source:** [GNU Affero General Public License v3.0 (`AGPL-3.0-only`)](LICENSE) for open-source projects, evaluation, research, and AGPL-compatible deployments.
- **Commercial:** [Braidpoint Commercial License](LICENSE-COMMERCIAL.md) for proprietary software, OEM/embedded devices, commercial SaaS/cloud deployments, enterprise warranty/indemnification, multi-year LTS security branches, SLAs, FIPS 140-3 / CNSA 2.0 compliance builds, and **KeyStation** / **Post-Quantum Credential** ensemble deployments.
- **Framework Boundary:** The underlying Fidelity Framework infrastructure (`clef`, `Composer`, `Alex`, `Farscape`, `Fidelity.Platform`, `Fidelity.Cryptography`, and `clef.dossier.v1` verification tooling) is dual-licensed under its respective open-source licenses (such as Apache-2.0 or MIT) or the **Braidpoint Commercial License** for commercial development agreements, enterprise tooling, warranty/indemnification, SLAs, LTS support, and regulated certification workflows outside the terms of the open-source license.
- **Contributions (CLA):** External contributions require an executed Braidpoint Contributor License Agreement (CLA) prior to merge.

## Background & References

- **Braidpoint:** [*Not Everything Will Be Broken*](https://braidpoint.tech/blog/not-everything-will-be-broken/) | [*The Mosca Moment: Quantum Y2K*](https://braidpoint.tech/blog/the-mosca-moment-quantum-y2k/) | [*Quantum-Resistant WireGuard with PSKs*](https://braidpoint.tech/blog/quantum-wireguard-with-psks/)
- **Clef & Fidelity:** [*Fixing on Falcon*](https://clef-lang.com/blog/fixing-on-falcon/) | [`Fidelity.Cryptography`](https://forge.brdpt.dev/FidelityFramework/Fidelity.Cryptography)
- [SafrSSL wiki](https://forge.brdpt.dev/Braidpoint/SafrSSL/wiki/Home) · [Decision ledger](https://forge.brdpt.dev/Braidpoint/SafrSSL/wiki/Architectural-Decision-Ledger) · [Issues](https://forge.brdpt.dev/Braidpoint/SafrSSL/issues) · [Milestones](https://forge.brdpt.dev/Braidpoint/SafrSSL/milestones)
