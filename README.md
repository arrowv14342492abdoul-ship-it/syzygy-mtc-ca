# `@syzygy-pqc/mtc-ca`

<!-- SYZYGY_W87_BADGES_START -->
[![npm version](https://img.shields.io/npm/v/%40syzygy-pqc%2Fmtc-ca?color=06b6d4&label=npm)](https://www.npmjs.com/package/@syzygy-pqc/mtc-ca)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-10b981.svg)](./LICENSE)
[![Node.js >=22](https://img.shields.io/badge/node-%3E%3D22-3b82f6.svg)](https://nodejs.org)
[![Commercial Pro & x402](https://img.shields.io/badge/SYZYGY%20Pro%20%26%20x402-syzygy--pqc.eu-8b5cf6.svg)](https://syzygy-pqc.eu/?dealroom=commercial&pkg=mtc-ca&cliff=cnsa2-cra-nis2-jan1&sku=syz-pqc-radar-mtc-starter-mo)
<!-- SYZYGY_W87_BADGES_END -->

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

<!-- SYZYGY_W87_PLG_START -->
---

## Commercial Pro, Enterprise Fleet & Autonomous `x402` API

This CLI is **€0 Forever (Apache-2.0)** for local and CI/CD verification. Need continuous multi-cluster automation, offline FIPS 204 ML-DSA-87 compliance certificates (`.syzygy-lic.json`), or pay-per-call AI agent verification?

| Tier | Deployment & Capabilities | Pricing | Action |
| :--- | :--- | :--- | :--- |
| **Apache-2.0 Open-Core** | Local CLI, GitHub Actions, SARIF / CycloneDX CBOM | **€0 Forever** | `yarn add @syzygy-pqc/mtc-ca` |
| **Pro Starter (Self-Serve Card / SEPA)** | 14-day business-email trial or instant `.syzygy-lic.json` ML-DSA-87 license (`--license`) | **From €349/mo** | [Start Pro / 14d Trial](https://syzygy-pqc.eu/?dealroom=commercial&pkg=mtc-ca&cliff=cnsa2-cra-nis2-jan1&sku=syz-pqc-radar-mtc-starter-mo) |
| **Enterprise Suite (`SYZ-MTC-CA Sovereign`)** | Multi-cluster SLA, DORA Art. 28 exit escrow, PEPPOL BIS 3.0 PO / SEPA Instant (-1% rebate) | **Fixed-Firm Commercial** | [Commercial Deal-Room](https://syzygy-pqc.eu/?dealroom=commercial&pkg=mtc-ca&cliff=cnsa2-cra-nis2-jan1&sku=syz-pqc-radar-mtc-starter-mo) |
| **Autonomous `x402` v2 API** | Pay-per-call Base Mainnet EURC/USDC or prepaid credits (`POST /api/x402/invoke/dual-pqc-sign`) | **Micro-metered** | [`dual-pqc-sign`](https://syzygy-pqc.eu/api/x402/invoke/dual-pqc-sign) |

- **Offline License Verification:** Pass `--license ./org.syzygy-lic.json` (or `SYZYGY_LICENSE`) for offline FIPS 204 ML-DSA-87 attestation badges in CI logs.
- **Sovereign Portal & Security Contact:** [https://syzygy-pqc.eu](https://syzygy-pqc.eu/?dealroom=commercial) · `security@syzygy-pqc.eu` · Maintained by **Syzygy Holdings B.V.** (Netherlands · Standalone EU Entity).
<!-- SYZYGY_W87_PLG_END -->
