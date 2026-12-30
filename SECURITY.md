# Security Policy — `@syzygy-pqc/mtc-ca`

## Supported Versions

`@syzygy-pqc/mtc-ca` is maintained under the Apache-2.0 open-source license by **Syzygy Holdings B.V.**

| Version | Supported | Notes |
| :--- | :--- | :--- |
| `1.1.x` | Yes | Current release (`draft-ietf-plants-merkle-tree-certs-09`, Dual-PQC STH, deterministic `(leafIndex, treeSize)` path binding, `mtc-bin` compact binary framing, RFC 9162 consistency proofs, RFC 9525 SAN verification) |
| `< 1.1` | No | Upgrade to `1.1.0` (fixes `leafIndex` / `landmarkId` / `spec` verifier binding) |

## Cryptographic & Supply-Chain Guarantees

1. **Minimal Dependency Footprint (1 Audited Package):** Runtime dependencies are strictly limited to `@noble/post-quantum` (`^0.8.0`, audited pure-JS FIPS 204 / FIPS 205 primitives) and Node.js `>=22` built-in `node:crypto`.
2. **RFC 6962 / RFC 9162 Domain Separation & Deterministic Path Binding:** Leaf hashes use `0x00` prefix and internal nodes use `0x01` prefix. Sibling left/right directions are derived strictly from `(leafIndex, treeSize)` rather than prover-supplied flags, and `0 <= leafIndex < issuedLeafCount`, `landmarkId`, and `spec` are enforced before accepting any certificate.
3. **Dual-PQC Algorithm Diversity:** Every Signed Tree Head requires both **FIPS 204 `ML-DSA-87`** (`4,627 B`) and **FIPS 205 `SLH-DSA-SHAKE-256s`** (`29,792 B`) signatures to verify simultaneously.
4. **Timing-Safe Root Comparison:** Merkle root and consistency proof comparisons use `crypto.timingSafeEqual`.
5. **100% Offline Verification:** Zero outbound network calls during verification.

## Reporting a Vulnerability

Submit a private report via GitHub Security Advisories at `https://github.com/arrowv14342492abdoul-ship-it/syzygy-mtc-ca/security/advisories/new` or contact `security@syzygy-pqc.eu`.
