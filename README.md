# `@syzygy-pqc/mtc-ca`

<!-- SYZYGY_W87_BADGES_START -->
[![npm version](https://img.shields.io/npm/v/%40syzygy-pqc%2Fmtc-ca?color=06b6d4&label=npm)](https://www.npmjs.com/package/@syzygy-pqc/mtc-ca)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-10b981.svg)](./LICENSE)
[![Node.js >=22](https://img.shields.io/badge/node-%3E%3D22-3b82f6.svg)](https://nodejs.org)
[![Commercial Pro & x402](https://img.shields.io/badge/SYZYGY%20Pro%20%26%20x402-syzygy--pqc.eu-8b5cf6.svg)](https://syzygy-pqc.eu/?dealroom=commercial&pkg=mtc-ca&cliff=cnsa2-cra-nis2-jan1&sku=syz-pqc-radar-mtc-starter-mo)
<!-- SYZYGY_W87_BADGES_END -->

**IETF `draft-ietf-plants-merkle-tree-certs-09` (Dec 2026) Merkle Tree Certificate Private CA SDK & CLI** — Apache-2.0 Open-Core (`v1.1.0`).

Built by **Syzygy Holdings B.V.** (Netherlands · Standalone EU Entity).

> **Why Merkle Tree Certificates (MTC)?** A standard 3-certificate raw **FIPS 204 `ML-DSA-87`** X.509 TLS 1.3 chain bloats handshakes to **~18,400 bytes** (exceeding TCP Initial CWND of ~14.6 KB), and a Dual-PQC X.509 chain reaches **~77,984 bytes**. By batch-signing an epoch Merkle Tree Root (`SignedTreeHead` / Landmark) once with **both FIPS 204 `ML-DSA-87` AND FIPS 205 `SLH-DSA-SHAKE-256s`**, each server transmits only its leaf assertion + an `O(log₂ N)` sibling inclusion proof — **`~700–760 bytes` actual measured bytes in our compact binary `mtc-bin` wire format** (`>95.8%` savings vs. raw ML-DSA-87 X.509), or **`~2,967 bytes` actual measured bytes in portable Base64URL-JSON `syz-mtc1.*`** (`~83.9%` savings).

---

## Measured Wire Size Comparison (`N = 65,536` Leaves, Depth `16`, SHA-256)

| Credential Profile | Cryptographic Root | Actual Measured Size | Savings vs. Raw ML-DSA-87 X.509 |
|---|---|---:|---:|
| **Compact Binary `mtc-bin` (65,536 leaves, SHA-256)** | Dual-PQC (`ML-DSA-87` + `SLH-DSA-256s`) | **~700–760 B** | **>95.8% smaller** |
| **Compact Binary `mtc-bin` (1,048,576 leaves, SHA-256)** | Dual-PQC (`ML-DSA-87` + `SLH-DSA-256s`) | **~830–890 B** | **>95.1% smaller** |
| **Portable Base64URL-JSON `syz-mtc1.*` (65,536 leaves)** | Dual-PQC (`ML-DSA-87` + `SLH-DSA-256s`) | **~2,967 B** | **~83.9% smaller** |
| Classical ECDSA P-256 (3-cert X.509 chain) | Classical (Quantum-Vulnerable) | 1,920 B | N/A (not PQC) |
| Raw FIPS 204 `ML-DSA-87` (3-cert X.509 chain) | Lattice-Only PQC | 18,400 B | Baseline |
| Dual-PQC `ML-DSA-87 + SLH-DSA-256s` (3-cert X.509) | Lattice + Hash-Based PQC | 77,984 B | -323.8% (4.2x larger) |

---

## Cryptographic Stack & Hardening (`v1.1.0`)

- **RFC 6962 / RFC 9162 Domain-Separated Merkle Tree & Deterministic Path Binding:** Leaf hashes use `0x00 || canonicalLeafBytes` and internal nodes use `0x01 || left || right`. Verifiers derive sibling left/right directions **deterministically from `(leafIndex, treeSize)`**, enforce `0 <= leafIndex < issuedLeafCount`, bind `landmarkId` & `spec`, and support **RFC 9162 §2.1.4.2 append-only consistency proofs**.
- **Strict DNS & Hostname Verification:** RFC 1123 DNS label validation and RFC 9525 exact / single-label wildcard SAN verification (`--domain` / `options.expectedDomain`).
- **Dual-PQC Landmark Signatures:** Real **FIPS 204 `ML-DSA-87`** (`4,627 B`) + **FIPS 205 `SLH-DSA-SHAKE-256s`** (`29,792 B`) via `@noble/post-quantum`.
- **Minimal Dependencies (1 Audited Package):** Depends strictly on `@noble/post-quantum` (`^0.8.0`) + Node.js `>=22` built-in `node:crypto`.

---

## Quick Start

```bash
yarn add @syzygy-pqc/mtc-ca

# Run cryptographic selftest (Dual-PQC STH + mtc-bin verify + P0 forgery rejection + SARIF/CBOM)
node bin/mtc-ca.mjs selftest --json
node bin/mtc-ca.mjs selftest --sarif
node bin/mtc-ca.mjs selftest --cbom

# Issue a verifiable MTC bundle (both mtc-bin compact binary and syz-mtc1 JSON token)
node bin/mtc-ca.mjs issue --domain api.example.com --san www.example.com,edge.example.com --tree-size 65536 --out cert-bundle.json

# Verify offline with RFC 9525 domain check (and optional tamper test)
node bin/mtc-ca.mjs verify cert-bundle.json --domain api.example.com --json
node bin/mtc-ca.mjs verify cert-bundle.json --tamper-sibling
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
| **Apache-2.0 Open-Core** | Local CLI, GitHub Actions (`action.yml`), SARIF 2.1.0 / CycloneDX 1.6 CBOM | **€0 Forever** | `yarn add @syzygy-pqc/mtc-ca` |
| **Pro Starter (Self-Serve Card / SEPA)** | 14-day business-email trial or instant `.syzygy-lic.json` ML-DSA-87 license (`--license`) | **From €349/mo** | [Start Pro / 14d Trial](https://syzygy-pqc.eu/?dealroom=commercial&pkg=mtc-ca&cliff=cnsa2-cra-nis2-jan1&sku=syz-pqc-radar-mtc-starter-mo) |
| **Enterprise Suite (`SYZ-MTC-CA Sovereign`)** | Multi-cluster SLA, DORA Art. 28 exit escrow, PEPPOL BIS 3.0 PO / SEPA Instant (-1% rebate) | **Fixed-Firm Commercial** | [Commercial Deal-Room](https://syzygy-pqc.eu/?dealroom=commercial&pkg=mtc-ca&cliff=cnsa2-cra-nis2-jan1&sku=syz-pqc-radar-mtc-starter-mo) |
| **Autonomous `x402` v2 API** | Pay-per-call Base Mainnet EURC/USDC or prepaid credits (`POST /api/x402/invoke/dual-pqc-sign`) | **Micro-metered** | [`dual-pqc-sign`](https://syzygy-pqc.eu/api/x402/invoke/dual-pqc-sign) |

- **Offline License Verification:** Pass `--license ./org.syzygy-lic.json` (or `SYZYGY_LICENSE`) for offline FIPS 204 ML-DSA-87 attestation badges in CI logs.
- **Sovereign Portal & Security Contact:** [https://syzygy-pqc.eu](https://syzygy-pqc.eu/?dealroom=commercial) · `security@syzygy-pqc.eu` · Maintained by **Syzygy Holdings B.V.** (Netherlands · Standalone EU Entity).
<!-- SYZYGY_W87_PLG_END -->
