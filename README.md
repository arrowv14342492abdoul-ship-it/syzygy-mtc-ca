# `@syzygy-pqc/mtc-ca`

**IETF `draft-ietf-plants-merkle-tree-certs-09` (Dec 11, 2026) Merkle Tree Certificate Private CA SDK & CLI** — Apache-2.0 Open-Core.

Built by **Syzygy Holdings B.V.**

> **Why Merkle Tree Certificates (MTC)?** A standard 3-certificate raw **FIPS 204 `ML-DSA-87`** X.509 TLS 1.3 chain bloats handshakes to **~18,400 bytes** (exceeding the initial TCP `cwnd` of ~14 KB and triggering extra round-trips on mobile/edge networks), and a Dual-PQC X.509 chain reaches **~77,984 bytes**. By batch-signing an epoch Merkle Tree Root (`SignedTreeHead` / Landmark) once with **both FIPS 204 `ML-DSA-87` AND FIPS 205 `SLH-DSA-SHAKE-256s`**, each server transmits only its leaf assertion + an `O(log₂ N)` sibling inclusion proof (**~768 bytes** for a 65,536-leaf epoch; **~896 bytes** for a 1,048,576-leaf epoch) — delivering **>95% TLS 1.3 handshake size savings** while eliminating CRL downloads and OCSP privacy leaks via short-lived 24-hour epoch windows.

---

## TLS 1.3 Handshake Wire Size Comparison

| Credential Profile | Cryptographic Root | Wire Size (Bytes) | Savings vs Raw ML-DSA-87 X.509 |
|---|---|---:|---:|
| **IETF MTC (`syz-mtc1`, 65,536 leaves, SHA-256)** | Dual-PQC (`ML-DSA-87` + `SLH-DSA-256s`) | **~768 B** | **95.8% smaller** |
| **IETF MTC (`syz-mtc1`, 1,048,576 leaves, SHA-256)** | Dual-PQC (`ML-DSA-87` + `SLH-DSA-256s`) | **~896 B** | **95.1% smaller** |
| Classical ECDSA P-256 (3-cert X.509 chain) | Classical (Quantum-Vulnerable) | 1,920 B | N/A (not PQC) |
| Raw FIPS 204 `ML-DSA-87` (3-cert X.509 chain) | Lattice-Only PQC | 18,400 B | Baseline |
| Dual-PQC `ML-DSA-87 + SLH-DSA-256s` (3-cert X.509) | Lattice + Hash-Based PQC | 77,984 B | -323.8% (4.2x larger) |

---

## Cryptographic Stack

- **Merkle Tree Hashing**: RFC 6962 / IETF MTC domain-separated `SHA-256` or `SHA-512` (`0x00 || canonicalLeafBytes` for leaves, `0x01 || left || right` for internal nodes).
- **Primary Landmark Signature**: **FIPS 204 `ML-DSA-87`** (2,592 B public key, 4,627 B signature).
- **Secondary Landmark Signature**: **FIPS 205 `SLH-DSA-SHAKE-256s`** (64 B public key, 29,792 B signature) — stateless hash-based backstop providing cryptographic algorithm diversity.
- **Zero-Telemetry Offline Verification**: `verifyMerkleTreeCertificate()` validates both Dual-PQC STH signatures and exact Merkle path reconstruction using `crypto.timingSafeEqual`.
- **Minimal Dependencies**: Depends ONLY on `@noble/post-quantum` and Node.js 22 `node:crypto`.

---

## Quick Start

```bash
# Install
npm install @syzygy-pqc/mtc-ca

# Run live cryptographic selftest (Dual-PQC STH + valid verify + 1-byte tamper rejection + byte savings)
mtc-ca selftest

# Issue a verifiable Merkle Tree Certificate bundle for a domain
mtc-ca issue --domain api.example.com --san www.example.com,edge.example.com --tree-size 65536 --out cert-bundle.json

# Verify offline (and optionally test 1-byte sibling tamper rejection)
mtc-ca verify cert-bundle.json
mtc-ca verify cert-bundle.json --tamper-sibling
```

## Programmatic ESM SDK

```js
import {
  createCaIdentity,
  normalizeLeafAssertion,
  buildMerkleTree,
  signTreeHead,
  issueMerkleTreeCertificate,
  verifyMerkleTreeCertificate,
} from '@syzygy-pqc/mtc-ca';

// 1. Create Dual-PQC CA Trust Anchor (ML-DSA-87 + SLH-DSA-SHAKE-256s)
const ca = createCaIdentity({ trustAnchorName: 'Acme Enterprise MTC Root CA' });

// 2. Build a domain-separated RFC 6962 / IETF MTC epoch tree (65,536 leaf capacity)
const leaves = [
  normalizeLeafAssertion({ subjectCn: 'api.example.com', sanDns: ['api.example.com', 'edge.example.com'], epochId: 'epoch-2026-12-24-001' }),
  normalizeLeafAssertion({ subjectCn: 'payments.example.com', epochId: 'epoch-2026-12-24-001' }),
];
const tree = buildMerkleTree(leaves, { hashAlg: 'sha256', epochId: 'epoch-2026-12-24-001', targetTreeSize: 65536 });

// 3. Sign the Merkle Root (Landmark / STH) ONCE with ML-DSA-87 + SLH-DSA-SHAKE-256s
const sth = signTreeHead(tree, ca);

// 4. Issue compact syz-mtc1.* credential (~768 B TLS wire size — >95% smaller than X.509 ML-DSA-87!)
const issued = issueMerkleTreeCertificate(tree, 0, sth);

// 5. Offline verify BOTH Dual-PQC STH signatures AND O(log2 N) Merkle inclusion path
const result = verifyMerkleTreeCertificate(issued.token, sth, ca.rootPublicKeys);
console.log(result.valid, issued.bandwidthComparison.savingsVsX509MlDsa87Pct);
```

## Docker Usage

```bash
docker build -t syzygy-mtc-ca .
docker run --rm syzygy-mtc-ca
```

## License

Apache License 2.0
