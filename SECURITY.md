# Security Policy

## Supported Versions

`@syzygy-pqc/mtc-ca` is maintained under the Apache-2.0 open-source license by **Syzygy Holdings B.V.**

| Version | Supported | Notes |
| :--- | :--- | :--- |
| `1.0.x` | Yes | Current production release (`draft-ietf-plants-merkle-tree-certs-09`, Dual-PQC FIPS 204 ML-DSA-87 + FIPS 205 SLH-DSA-SHAKE-256s Signed Tree Heads, RFC 6962 domain-separated Merkle proofs) |
| `< 1.0` | No | Upgrade to `1.0.0` or later |

## Cryptographic & Supply-Chain Guarantees

1. **Minimal Dependency Footprint**: Runtime dependencies are strictly limited to `@noble/post-quantum` (audited pure JS FIPS 204 / FIPS 205 primitives) and Node.js 22 built-ins (`node:crypto`).
2. **RFC 6962 / IETF MTC Domain Separation**: Leaf hashes are prefixed with `0x00` (`H(0x00 || canonicalLeafBytes)`) and internal Merkle tree nodes are prefixed with `0x01` (`H(0x01 || left || right)`), preventing second-preimage leaf/internal-node confusion attacks.
3. **Dual-PQC Algorithm Diversity**: Every Signed Tree Head (Landmark) carries **both** a lattice-based **FIPS 204 `ML-DSA-87`** signature (4,627 B) and a stateless hash-based **FIPS 205 `SLH-DSA-SHAKE-256s`** signature (29,792 B). Offline verification requires both signatures to pass simultaneously.
4. **Timing-Safe Root Comparison**: Reconstructed Merkle tree roots are compared against the signed Landmark `rootHashHex` using `crypto.timingSafeEqual`.
5. **100% Offline Verification & Zero Telemetry**: All certificate proof verification, tree construction, and Dual-PQC signature checks execute locally with zero outbound network calls, eliminating OCSP responder tracking and CRL privacy leaks.

## Reporting a Vulnerability

If you discover a cryptographic verification bypass, Merkle proof collision bug, canonicalization flaw, or signature parsing issue:

1. **Do NOT open a public GitHub issue** for unpatched security vulnerabilities.
2. Submit a private report via **GitHub Security Advisories** at:
   `https://github.com/arrowv14342492abdoul-ship-it/syzygy-mtc-ca/security/advisories/new`
3. Include:
   - Affected `@syzygy-pqc/mtc-ca` version and Node.js version
   - Minimal sanitized proof bundle or test vector reproducing the issue (never include production CA private keys)
4. We aim to acknowledge reports within **48 hours** and release a verified fix with regression tests within **7 days** for critical findings.
