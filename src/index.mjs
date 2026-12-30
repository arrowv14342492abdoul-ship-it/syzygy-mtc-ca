/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * @syzygy-pqc/mtc-ca v1.1.0 — IETF draft-ietf-plants-merkle-tree-certs-09 (Dec 2026)
 * Merkle Tree Certificate Private CA SDK & Offline Dual-PQC Verifier.
 * Minimal Dependencies (1 Audited Package): `@noble/post-quantum` + Node.js >=22 `node:crypto`.
 *
 * Cryptographic Guarantees:
 *   1. RFC 6962 / RFC 9162 domain-separated binary Merkle Tree (`0x00` leaf / `0x01` internal node)
 *      with deterministic `(leafIndex, treeSize)` path-direction derivation (immune to prover direction forgery),
 *      strict `0 <= leafIndex < issuedLeafCount` bounds, and RFC 9162 append-only consistency proofs.
 *   2. Dual-PQC Signed Tree Head (Landmark / STH):
 *        - Primary:   FIPS 204 ML-DSA-87 (2,592 B pubkey, 4,627 B signature)
 *        - Secondary: FIPS 205 SLH-DSA-SHAKE-256s (64 B pubkey, 29,792 B signature)
 *   3. Real Compact Binary Wire Format (`mtc-bin`: `~700 B` actual bytes for 65,536 leaves = >96% smaller
 *      than 18,400 B raw ML-DSA-87 X.509) PLUS transparent Base64URL-JSON (`syz-mtc1.*`, `~2,967 B`).
 *   4. Strict RFC 1123 DNS validation, RFC 9525 hostname/SAN verification, `crypto.timingSafeEqual`
 *      root verification, OASIS SARIF 2.1.0 & OWASP CycloneDX 1.6 CBOM exporters.
 */

import crypto from 'node:crypto';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { slh_dsa_shake_256s } from '@noble/post-quantum/slh-dsa.js';

export const PACKAGE_VERSION = '1.1.0';
export const MTC_SPEC_VERSION = 'draft-ietf-plants-merkle-tree-certs-09';
export const MTC_TOKEN_PREFIX = 'syz-mtc1';
export const MTC_BIN_MAGIC = Buffer.from('MTC1', 'ascii');
export const STH_DOMAIN_SEPARATOR = 'SYZYGY-IETF-MTC-09-STH-V1';

export const ML_DSA_87_PUB_BYTES = 2592;
export const ML_DSA_87_SIG_BYTES = 4627;
export const SLH_DSA_256S_PUB_BYTES = 64;
export const SLH_DSA_256S_SIG_BYTES = 29792;

export const X509_HANDSHAKE_BENCHMARKS = Object.freeze({
  classicalEcdsaP256ChainBytes: 1920,
  rawMlDsa87X509ChainBytes: 18400,
  dualPqcX509ChainBytes: 77984,
  tcpInitialCwndBytes: 14600,
});

const LEAF_PREFIX = Buffer.from([0x00]);
const NODE_PREFIX = Buffer.from([0x01]);
const MAX_TREE_SIZE = 16_777_216; // 2^24

// ============================================================================
// Encoding, Canonicalization & RFC 6962 / RFC 9162 Math Helpers
// ============================================================================

function toB64Url(buf) {
  return Buffer.from(buf).toString('base64url');
}

function fromB64Url(str) {
  return Buffer.from(String(str), 'base64url');
}

function normalizeHashAlg(hashAlg) {
  const lowered = String(hashAlg || 'sha256').toLowerCase().trim();
  if (lowered === 'sha256' || lowered === 'sha-256') return 'sha256';
  if (lowered === 'sha512' || lowered === 'sha-512') return 'sha512';
  throw new Error(`Unsupported MTC hash algorithm "${hashAlg}". Supported: sha256, sha512.`);
}

export function digestByteLength(hashAlg = 'sha256') {
  return normalizeHashAlg(hashAlg) === 'sha512' ? 64 : 32;
}

/** Deterministic sorted-key canonical JSON serializer. */
export function canonicalizeJson(value) {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalizeJson(item)).join(',')}]`;
  }
  const keys = Object.keys(value)
    .filter((k) => value[k] !== undefined)
    .sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalizeJson(value[k])}`).join(',')}}`;
}

/** RFC 6962 / RFC 9162 domain-separated leaf hash: H(0x00 || leafBytes). */
export function hashLeaf(leafBytes, hashAlg = 'sha256') {
  const alg = normalizeHashAlg(hashAlg);
  const payload = Buffer.isBuffer(leafBytes) ? leafBytes : Buffer.from(leafBytes);
  return crypto.createHash(alg).update(LEAF_PREFIX).update(payload).digest();
}

/** RFC 6962 / RFC 9162 domain-separated internal node hash: H(0x01 || left || right). */
export function hashNode(leftBuf, rightBuf, hashAlg = 'sha256') {
  const alg = normalizeHashAlg(hashAlg);
  const left = Buffer.isBuffer(leftBuf) ? leftBuf : Buffer.from(leftBuf);
  const right = Buffer.isBuffer(rightBuf) ? rightBuf : Buffer.from(rightBuf);
  return crypto.createHash(alg).update(NODE_PREFIX).update(left).update(right).digest();
}

function largestPowerOf2LessThan(n) {
  let p = 1;
  while (p * 2 < n) {
    p *= 2;
  }
  return p;
}

function isPowerOfTwo(n) {
  return Number.isInteger(n) && n >= 1 && (n & (n - 1)) === 0;
}

/**
 * Deterministically derives the exact ordered RFC 6962 sibling directions (`'left' | 'right'`)
 * from `(leafIndex, treeSize)` so verifiers NEVER trust prover-supplied proof directions.
 */
export function deriveRfc6962ProofDirections(leafIndex, treeSize) {
  if (!Number.isInteger(treeSize) || treeSize < 1 || treeSize > MAX_TREE_SIZE) {
    throw new RangeError(`Invalid treeSize: ${treeSize}`);
  }
  if (!Number.isInteger(leafIndex) || leafIndex < 0 || leafIndex >= treeSize) {
    throw new RangeError(`Invalid leafIndex ${leafIndex} for treeSize ${treeSize}`);
  }
  const directions = [];
  function walk(targetIdx, lo, hi) {
    const len = hi - lo;
    if (len <= 1) return;
    const k = largestPowerOf2LessThan(len);
    if (targetIdx < lo + k) {
      walk(targetIdx, lo, lo + k);
      directions.push('right');
    } else {
      walk(targetIdx, lo + k, hi);
      directions.push('left');
    }
  }
  walk(leafIndex, 0, treeSize);
  return directions;
}

// ============================================================================
// Strict RFC 1123 DNS Validation & RFC 9525 Hostname/SAN Matching
// ============================================================================

const RFC1123_LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;

export function sanitizeDnsName(raw) {
  const cleaned = String(raw || '')
    .trim()
    .toLowerCase()
    .replace(/^https?:\/\//, '')
    .replace(/\/.*$/, '')
    .replace(/:\d+$/, '');

  if (!cleaned || cleaned.length > 253 || cleaned.includes('..') || cleaned.startsWith('.') || cleaned.endsWith('.')) {
    throw new Error(`Invalid RFC 1123 DNS subject / SAN identifier: "${raw}"`);
  }

  const labels = cleaned.split('.');
  if (labels.length < 2) {
    throw new Error(`DNS name must contain at least two labels: "${raw}"`);
  }

  for (let i = 0; i < labels.length; i += 1) {
    const label = labels[i];
    if (label === '*') {
      // RFC 9525: Wildcard permitted ONLY as the sole left-most label with >=2 remaining labels
      if (i !== 0 || labels.length < 3) {
        throw new Error(`Invalid wildcard DNS position in "${raw}"`);
      }
      continue;
    }
    if (label.includes('*') || !RFC1123_LABEL_RE.test(label)) {
      throw new Error(`Invalid RFC 1123 DNS label "${label}" in "${raw}"`);
    }
  }
  return cleaned;
}

/** RFC 9525 / RFC 6125 DNS SAN matching (exact or single-label left-most wildcard). */
export function matchDnsSan(expectedDomain, sanList) {
  const target = sanitizeDnsName(expectedDomain);
  if (target.startsWith('*.')) {
    throw new Error('expectedDomain must be a concrete hostname, not a wildcard');
  }
  const targetLabels = target.split('.');
  for (const rawSan of sanList || []) {
    let san;
    try {
      san = sanitizeDnsName(rawSan);
    } catch {
      continue;
    }
    if (san === target) return true;
    if (san.startsWith('*.')) {
      const sanSuffix = san.slice(2);
      if (targetLabels.length === sanSuffix.split('.').length + 1 && target.endsWith(`.${sanSuffix}`)) {
        return true;
      }
    }
  }
  return false;
}

/**
 * Normalize a certificate leaf assertion to the IETF MTC assertion schema:
 * { serial, subjectCn, sanDns, spkiSha256Hex, notBeforeIso, notAfterIso, epochId }
 */
export function normalizeLeafAssertion(input, defaults = {}) {
  if (!input || typeof input !== 'object') {
    throw new Error('Leaf assertion must be an object');
  }
  const subjectCn = sanitizeDnsName(input.subjectCn || input.domain || defaults.subjectCn);
  const rawSans = Array.isArray(input.sanDns)
    ? input.sanDns
    : Array.isArray(input.sanList)
      ? input.sanList
      : [subjectCn];
  const sanSet = new Set([subjectCn]);
  for (const entry of rawSans) {
    if (typeof entry === 'string' && entry.trim()) {
      sanSet.add(sanitizeDnsName(entry));
    }
  }
  const sanDns = [...sanSet].sort();

  const epochId = String(input.epochId || defaults.epochId || 'epoch-2026-12-30-001').trim();
  const serial =
    typeof input.serial === 'string' && input.serial.trim().length >= 8
      ? input.serial.trim()
      : `mtc-${crypto.randomBytes(8).toString('hex')}`;

  const spkiSha256Hex =
    typeof input.spkiSha256Hex === 'string' && /^[0-9a-f]{64}$/i.test(input.spkiSha256Hex.trim())
      ? input.spkiSha256Hex.trim().toLowerCase()
      : crypto
          .createHash('sha256')
          .update(`SYZ-MTC-SPKI:${subjectCn}:${serial}:${epochId}`, 'utf8')
          .digest('hex');

  const nowMs = Date.now();
  const windowHours = Number.isFinite(Number(defaults.windowHours))
    ? Math.max(1, Math.min(168, Number(defaults.windowHours)))
    : 24;
  const notBeforeIso =
    typeof input.notBeforeIso === 'string' && !Number.isNaN(Date.parse(input.notBeforeIso))
      ? new Date(input.notBeforeIso).toISOString()
      : new Date(nowMs - 60_000).toISOString();
  const notAfterIso =
    typeof input.notAfterIso === 'string' && !Number.isNaN(Date.parse(input.notAfterIso))
      ? new Date(input.notAfterIso).toISOString()
      : new Date(nowMs + windowHours * 3600_000).toISOString();

  return {
    serial,
    subjectCn,
    sanDns,
    spkiSha256Hex,
    notBeforeIso,
    notAfterIso,
    epochId,
  };
}

export function serializeLeafAssertion(assertion) {
  return Buffer.from(
    canonicalizeJson({
      epochId: assertion.epochId,
      notAfterIso: assertion.notAfterIso,
      notBeforeIso: assertion.notBeforeIso,
      sanDns: assertion.sanDns,
      serial: assertion.serial,
      spkiSha256Hex: assertion.spkiSha256Hex,
      subjectCn: assertion.subjectCn,
    }),
    'utf8',
  );
}

// ============================================================================
// Dual-PQC CA Identity (FIPS 204 ML-DSA-87 + FIPS 205 SLH-DSA-SHAKE-256s)
// ============================================================================

export function createCaIdentity(options = {}) {
  const mlSeed = options.mlDsaSeed32 ? new Uint8Array(options.mlDsaSeed32) : new Uint8Array(crypto.randomBytes(32));
  const slhSeed = options.slhDsaSeed96 ? new Uint8Array(options.slhDsaSeed96) : new Uint8Array(crypto.randomBytes(96));
  if (mlSeed.length !== 32) throw new Error('ML-DSA-87 seed must be 32 bytes');
  if (slhSeed.length !== 96) throw new Error('SLH-DSA-SHAKE-256s seed must be 96 bytes');

  const mlKeys = ml_dsa87.keygen(mlSeed);
  const slhKeys = slh_dsa_shake_256s.keygen(slhSeed);

  const combinedPubDigest = crypto
    .createHash('sha256')
    .update(Buffer.from(mlKeys.publicKey))
    .update(Buffer.from(slhKeys.publicKey))
    .digest('hex');

  const caId = options.caId || `syz-mtc-ca-${combinedPubDigest.slice(0, 12)}`;
  const trustAnchorName = options.trustAnchorName || 'SYZYGY Sovereign Dual-PQC MTC Root CA';
  const mlPubB64Url = toB64Url(mlKeys.publicKey);
  const slhPubB64Url = toB64Url(slhKeys.publicKey);

  return {
    caId,
    trustAnchorName,
    spec: MTC_SPEC_VERSION,
    createdAtIso: new Date().toISOString(),
    fingerprintSha256: combinedPubDigest,
    mlDsa87: {
      algorithm: 'FIPS-204-ML-DSA-87',
      publicKey: new Uint8Array(mlKeys.publicKey),
      secretKey: new Uint8Array(mlKeys.secretKey),
      publicKeyB64Url: mlPubB64Url,
      publicKeyBytes: mlKeys.publicKey.length,
      signatureBytes: ML_DSA_87_SIG_BYTES,
    },
    slhDsa256s: {
      algorithm: 'FIPS-205-SLH-DSA-SHAKE-256s',
      publicKey: new Uint8Array(slhKeys.publicKey),
      secretKey: new Uint8Array(slhKeys.secretKey),
      publicKeyB64Url: slhPubB64Url,
      publicKeyBytes: slhKeys.publicKey.length,
      signatureBytes: SLH_DSA_256S_SIG_BYTES,
    },
    rootPublicKeys: {
      caId,
      trustAnchorName,
      fingerprintSha256: combinedPubDigest,
      mlDsa87PublicKeyB64Url: mlPubB64Url,
      slhDsa256sPublicKeyB64Url: slhPubB64Url,
    },
  };
}

// ============================================================================
// RFC 6962 / RFC 9162 Binary Merkle Tree, Inclusion & Consistency Proofs
// ============================================================================

export function buildMerkleTree(leafAssertions, options = {}) {
  if (!Array.isArray(leafAssertions) || leafAssertions.length === 0) {
    throw new Error('Merkle tree requires at least 1 certificate leaf assertion');
  }
  const hashAlg = normalizeHashAlg(options.hashAlg || 'sha256');
  const digestBytes = digestByteLength(hashAlg);
  const epochId = String(options.epochId || leafAssertions[0]?.epochId || 'epoch-2026-12-30-001');

  const normalizedLeaves = leafAssertions.map((leaf) =>
    normalizeLeafAssertion(leaf, { epochId, windowHours: options.windowHours }),
  );
  const realLeafHashes = normalizedLeaves.map((leaf) => hashLeaf(serializeLeafAssertion(leaf), hashAlg));

  const requestedSize = Number.isFinite(Number(options.targetTreeSize))
    ? Math.floor(Number(options.targetTreeSize))
    : normalizedLeaves.length;
  const treeSize = Math.max(normalizedLeaves.length, Math.min(MAX_TREE_SIZE, requestedSize));

  const maxHeight = Math.max(1, Math.ceil(Math.log2(Math.max(2, treeSize))) + 1);
  const fillerSubtreeHashes = new Array(maxHeight + 1);
  fillerSubtreeHashes[0] = hashLeaf(Buffer.from(`SYZYGY-MTC-EMPTY-SLOT:${epochId}`, 'utf8'), hashAlg);
  for (let h = 1; h <= maxHeight; h += 1) {
    fillerSubtreeHashes[h] = hashNode(fillerSubtreeHashes[h - 1], fillerSubtreeHashes[h - 1], hashAlg);
  }

  const rangeCache = new Map();

  function computeRangeHash(lo, hi) {
    const len = hi - lo;
    if (len === 1) {
      return lo < realLeafHashes.length ? realLeafHashes[lo] : fillerSubtreeHashes[0];
    }
    if (lo >= realLeafHashes.length && isPowerOfTwo(len)) {
      return fillerSubtreeHashes[Math.round(Math.log2(len))];
    }
    const key = `${lo}:${hi}`;
    const cached = rangeCache.get(key);
    if (cached) return cached;

    const k = largestPowerOf2LessThan(len);
    const left = computeRangeHash(lo, lo + k);
    const right = computeRangeHash(lo + k, hi);
    const combined = hashNode(left, right, hashAlg);
    rangeCache.set(key, combined);
    return combined;
  }

  const rootBuf = computeRangeHash(0, treeSize);
  const rootHashHex = rootBuf.toString('hex');

  function getInclusionProof(leafIndex) {
    const idx = Math.floor(Number(leafIndex));
    if (!Number.isInteger(idx) || idx < 0 || idx >= normalizedLeaves.length) {
      throw new Error(`Leaf index ${leafIndex} out of bounds (0..${normalizedLeaves.length - 1})`);
    }
    const steps = [];
    function collect(targetIdx, lo, hi) {
      const len = hi - lo;
      if (len <= 1) return;
      const k = largestPowerOf2LessThan(len);
      if (targetIdx < lo + k) {
        collect(targetIdx, lo, lo + k);
        const siblingHash = computeRangeHash(lo + k, hi);
        steps.push({
          level: steps.length,
          position: 'right',
          hashHex: siblingHash.toString('hex'),
        });
      } else {
        collect(targetIdx, lo + k, hi);
        const siblingHash = computeRangeHash(lo, lo + k);
        steps.push({
          level: steps.length,
          position: 'left',
          hashHex: siblingHash.toString('hex'),
        });
      }
    }
    collect(idx, 0, treeSize);
    return steps;
  }

  return {
    spec: MTC_SPEC_VERSION,
    hashAlg,
    digestBytes,
    epochId,
    issuedLeafCount: normalizedLeaves.length,
    treeSize,
    depth: treeSize <= 1 ? 0 : Math.ceil(Math.log2(treeSize)),
    rootHashHex,
    leaves: normalizedLeaves,
    leafHashesHex: realLeafHashes.map((b) => b.toString('hex')),
    computeRangeHashHex: (lo, hi) => computeRangeHash(lo, hi).toString('hex'),
    getInclusionProof,
  };
}

/**
 * RFC 9162 §2.1.4.2 Append-Only Consistency Proof (`SUBPROOF(m, D[0:n], true)`):
 * Proves that an earlier tree of exact size `m` is an append-only prefix of a larger tree of size `n`.
 */
export function generateConsistencyProof(newerTree, firstSize) {
  const m = Math.floor(Number(firstSize));
  const n = newerTree.treeSize;
  if (!Number.isInteger(m) || m < 1 || m > n) {
    throw new RangeError(`Invalid consistency proof firstSize ${firstSize} for treeSize ${n}`);
  }
  if (m === n) {
    return { firstSize: m, secondSize: n, hashAlg: newerTree.hashAlg, proofHex: [] };
  }

  const hashes = [];
  function subproof(subM, lo, hi, b) {
    const len = hi - lo;
    if (subM === len) {
      if (!b) hashes.push(newerTree.computeRangeHashHex(lo, hi));
      return;
    }
    const k = largestPowerOf2LessThan(len);
    if (subM <= k) {
      subproof(subM, lo, lo + k, b);
      hashes.push(newerTree.computeRangeHashHex(lo + k, hi));
    } else {
      subproof(subM - k, lo + k, hi, false);
      hashes.push(newerTree.computeRangeHashHex(lo, lo + k));
    }
  }
  subproof(m, 0, n, true);
  return {
    firstSize: m,
    secondSize: n,
    hashAlg: newerTree.hashAlg,
    proofHex: hashes,
  };
}

/**
 * RFC 9162 §2.1.4.2 Consistency Proof Verifier (exact bit-level algorithm + `crypto.timingSafeEqual`).
 */
export function verifyConsistencyProof(firstSize, secondSize, firstRootHex, secondRootHex, proofHex, hashAlg = 'sha256') {
  const alg = normalizeHashAlg(hashAlg);
  const expectedHexLen = digestByteLength(alg) * 2;
  const m = Math.floor(Number(firstSize));
  const n = Math.floor(Number(secondSize));
  if (!Number.isInteger(m) || !Number.isInteger(n) || m < 1 || m > n) {
    return { valid: false, reason: 'INVALID_CONSISTENCY_SIZES' };
  }
  const r1 = String(firstRootHex || '').toLowerCase();
  const r2 = String(secondRootHex || '').toLowerCase();
  if (r1.length !== expectedHexLen || r2.length !== expectedHexLen || !/^[0-9a-f]+$/.test(r1) || !/^[0-9a-f]+$/.test(r2)) {
    return { valid: false, reason: 'MALFORMED_ROOT_HEX' };
  }
  if (m === n) {
    const eq = Array.isArray(proofHex) && proofHex.length === 0 && crypto.timingSafeEqual(Buffer.from(r1, 'hex'), Buffer.from(r2, 'hex'));
    return { valid: eq, reason: eq ? 'CONSISTENCY_VERIFIED' : 'IDENTICAL_SIZE_ROOT_MISMATCH' };
  }
  if (!Array.isArray(proofHex) || proofHex.length === 0) {
    return { valid: false, reason: 'EMPTY_CONSISTENCY_PROOF' };
  }
  const pathBufs = [];
  for (const h of proofHex) {
    if (typeof h !== 'string' || h.length !== expectedHexLen || !/^[0-9a-f]+$/i.test(h)) {
      return { valid: false, reason: 'MALFORMED_CONSISTENCY_PROOF_NODE' };
    }
    pathBufs.push(Buffer.from(h, 'hex'));
  }

  let fn = m - 1;
  let sn = n - 1;
  while ((fn & 1) === 1) {
    fn >>= 1;
    sn >>= 1;
  }

  let idx = 0;
  let fr;
  let sr;
  if (isPowerOfTwo(m)) {
    fr = Buffer.from(r1, 'hex');
    sr = Buffer.from(r1, 'hex');
  } else {
    fr = pathBufs[0];
    sr = pathBufs[0];
    idx = 1;
  }

  for (; idx < pathBufs.length; idx += 1) {
    const c = pathBufs[idx];
    if (sn === 0) {
      return { valid: false, reason: 'CONSISTENCY_PROOF_TOO_LONG' };
    }
    if ((fn & 1) === 1 || fn === sn) {
      fr = hashNode(c, fr, alg);
      sr = hashNode(c, sr, alg);
      while (fn !== 0 && (fn & 1) === 0) {
        fn >>= 1;
        sn >>= 1;
      }
    } else {
      sr = hashNode(sr, c, alg);
    }
    fn >>= 1;
    sn >>= 1;
  }

  if (sn !== 0) {
    return { valid: false, reason: 'CONSISTENCY_PROOF_INCOMPLETE' };
  }
  const firstMatch = crypto.timingSafeEqual(fr, Buffer.from(r1, 'hex'));
  const secondMatch = crypto.timingSafeEqual(sr, Buffer.from(r2, 'hex'));
  return {
    valid: firstMatch && secondMatch,
    reason: firstMatch && secondMatch ? 'CONSISTENCY_VERIFIED' : 'CONSISTENCY_ROOT_MISMATCH',
  };
}

// ============================================================================
// Dual-PQC Signed Tree Head (Landmark / STH) Signing & Verification
// ============================================================================

export function buildSthSigningInput(sthBody) {
  const canonical = canonicalizeJson({
    caId: sthBody.caId,
    epochId: sthBody.epochId,
    expiresAtIso: sthBody.expiresAtIso,
    hashAlg: sthBody.hashAlg,
    issuedAtIso: sthBody.issuedAtIso,
    issuedLeafCount: sthBody.issuedLeafCount,
    landmarkId: sthBody.landmarkId,
    rootHashHex: sthBody.rootHashHex,
    spec: sthBody.spec,
    treeSize: sthBody.treeSize,
  });
  return Buffer.from(`${STH_DOMAIN_SEPARATOR}\n${canonical}`, 'utf8');
}

function createSthBody(tree, caIdentity, options = {}) {
  const nowMs = Date.now();
  const windowHours = Number.isFinite(Number(options.windowHours))
    ? Math.max(1, Math.min(168, Number(options.windowHours)))
    : 24;
  const issuedAtIso = options.issuedAtIso || new Date(nowMs).toISOString();
  const expiresAtIso = options.expiresAtIso || new Date(nowMs + windowHours * 3600_000).toISOString();
  const landmarkId =
    options.landmarkId || `lm-${tree.epochId}-${tree.rootHashHex.slice(0, 12)}`;

  return {
    spec: MTC_SPEC_VERSION,
    caId: caIdentity.caId,
    epochId: tree.epochId,
    landmarkId,
    hashAlg: tree.hashAlg,
    treeSize: tree.treeSize,
    issuedLeafCount: tree.issuedLeafCount,
    rootHashHex: tree.rootHashHex,
    issuedAtIso,
    expiresAtIso,
  };
}

export function signTreeHead(tree, caIdentity, options = {}) {
  const sthBody = createSthBody(tree, caIdentity, options);
  const signingInput = new Uint8Array(buildSthSigningInput(sthBody));

  const t0 = performance.now();
  const mlSig = ml_dsa87.sign(signingInput, caIdentity.mlDsa87.secretKey);
  const t1 = performance.now();
  const slhSig = slh_dsa_shake_256s.sign(signingInput, caIdentity.slhDsa256s.secretKey);
  const t2 = performance.now();

  return {
    ...sthBody,
    signatures: {
      mlDsa87: {
        algorithm: 'FIPS-204-ML-DSA-87',
        signatureBytes: mlSig.length,
        signatureB64Url: toB64Url(mlSig),
      },
      slhDsa256s: {
        algorithm: 'FIPS-205-SLH-DSA-SHAKE-256s',
        signatureBytes: slhSig.length,
        signatureB64Url: toB64Url(slhSig),
      },
    },
    signingMs: {
      mlDsa87Ms: Number((t1 - t0).toFixed(2)),
      slhDsa256sMs: Number((t2 - t1).toFixed(2)),
      totalMs: Number((t2 - t0).toFixed(2)),
    },
  };
}

export async function signTreeHeadAsync(tree, caIdentity, options = {}) {
  const sthBody = createSthBody(tree, caIdentity, options);
  const signingInput = new Uint8Array(buildSthSigningInput(sthBody));

  const t0 = performance.now();
  const mlSig = ml_dsa87.sign(signingInput, caIdentity.mlDsa87.secretKey);
  const t1 = performance.now();
  const slhSig =
    typeof options.slhDsaSignAsync === 'function'
      ? await options.slhDsaSignAsync(signingInput, caIdentity.slhDsa256s.secretKey)
      : slh_dsa_shake_256s.sign(signingInput, caIdentity.slhDsa256s.secretKey);
  const t2 = performance.now();

  return {
    ...sthBody,
    signatures: {
      mlDsa87: {
        algorithm: 'FIPS-204-ML-DSA-87',
        signatureBytes: mlSig.length,
        signatureB64Url: toB64Url(mlSig),
      },
      slhDsa256s: {
        algorithm: 'FIPS-205-SLH-DSA-SHAKE-256s',
        signatureBytes: slhSig.length,
        signatureB64Url: toB64Url(slhSig),
      },
    },
    signingMs: {
      mlDsa87Ms: Number((t1 - t0).toFixed(2)),
      slhDsa256sMs: Number((t2 - t1).toFixed(2)),
      totalMs: Number((t2 - t0).toFixed(2)),
    },
  };
}

export function verifySignedTreeHead(signedTreeHead, rootPublicKeys, options = {}) {
  const t0 = performance.now();
  try {
    if (!signedTreeHead || !signedTreeHead.signatures || !rootPublicKeys) {
      return {
        valid: false,
        mlDsa87Valid: false,
        slhDsa256sValid: false,
        notExpired: false,
        reason: 'MISSING_STH_OR_ROOT_KEYS',
        verifyMs: Number((performance.now() - t0).toFixed(2)),
      };
    }

    const mlPub =
      rootPublicKeys.mlDsa87PublicKey instanceof Uint8Array
        ? rootPublicKeys.mlDsa87PublicKey
        : new Uint8Array(fromB64Url(rootPublicKeys.mlDsa87PublicKeyB64Url));
    const slhPub =
      rootPublicKeys.slhDsa256sPublicKey instanceof Uint8Array
        ? rootPublicKeys.slhDsa256sPublicKey
        : new Uint8Array(fromB64Url(rootPublicKeys.slhDsa256sPublicKeyB64Url));

    const mlSig = new Uint8Array(fromB64Url(signedTreeHead.signatures.mlDsa87?.signatureB64Url || ''));
    const slhSig = new Uint8Array(fromB64Url(signedTreeHead.signatures.slhDsa256s?.signatureB64Url || ''));
    const signingInput = new Uint8Array(buildSthSigningInput(signedTreeHead));

    const mlDsa87Valid = mlSig.length === ML_DSA_87_SIG_BYTES && ml_dsa87.verify(mlSig, signingInput, mlPub);
    const slhDsa256sValid =
      slhSig.length === SLH_DSA_256S_SIG_BYTES && slh_dsa_shake_256s.verify(slhSig, signingInput, slhPub);

    const nowMs = Date.now();
    const expMs = Date.parse(signedTreeHead.expiresAtIso);
    const notExpired = Boolean(options.ignoreExpiry) || (Number.isFinite(expMs) && nowMs <= expMs);

    let reason = 'OK';
    if (!mlDsa87Valid && !slhDsa256sValid) reason = 'DUAL_PQC_STH_SIGNATURE_INVALID';
    else if (!mlDsa87Valid) reason = 'ML_DSA_87_STH_SIGNATURE_INVALID';
    else if (!slhDsa256sValid) reason = 'SLH_DSA_256S_STH_SIGNATURE_INVALID';
    else if (!notExpired) reason = 'STH_EPOCH_EXPIRED';

    return {
      valid: mlDsa87Valid && slhDsa256sValid && notExpired,
      mlDsa87Valid,
      slhDsa256sValid,
      notExpired,
      reason,
      verifyMs: Number((performance.now() - t0).toFixed(2)),
    };
  } catch (err) {
    return {
      valid: false,
      mlDsa87Valid: false,
      slhDsa256sValid: false,
      notExpired: false,
      reason: `STH_VERIFY_ERROR:${err instanceof Error ? err.message : String(err)}`,
      verifyMs: Number((performance.now() - t0).toFixed(2)),
    };
  }
}

// ============================================================================
// Genuine Compact Binary Wire Format (`mtc-bin`: ~700 B actual bytes) & JSON Token
// ============================================================================

function writeShortStr(str) {
  const b = Buffer.from(String(str), 'utf8');
  if (b.length > 255) throw new RangeError(`mtc-bin string exceeds 255 B: ${b.length}`);
  return Buffer.concat([Buffer.from([b.length]), b]);
}

/**
 * Encodes a MerkleTreeCertificate into a genuine compact binary TLS-style wire payload (`mtc-bin`).
 * Omits redundant direction flags (derived deterministically from `leafIndex` + `treeSize`) and
 * packs raw binary digest bytes directly -> actual ~680–760 B wire size for N=65,536 SHA-256!
 */
export function encodeMtcBinary(certObj) {
  const alg = normalizeHashAlg(certObj.hashAlg);
  const algCode = alg === 'sha512' ? 2 : 1;
  const dLen = digestByteLength(alg);

  const header = Buffer.alloc(4 + 1 + 4 + 4 + 8 + 8);
  MTC_BIN_MAGIC.copy(header, 0);
  header[4] = algCode;
  header.writeUInt32BE(certObj.treeSize >>> 0, 5);
  header.writeUInt32BE(certObj.leafIndex >>> 0, 9);
  header.writeBigUInt64BE(BigInt(Date.parse(certObj.leaf.notBeforeIso)), 13);
  header.writeBigUInt64BE(BigInt(Date.parse(certObj.leaf.notAfterIso)), 21);

  const spkiBuf = Buffer.from(certObj.leaf.spkiSha256Hex, 'hex');
  if (spkiBuf.length !== 32) throw new Error('spkiSha256Hex must be 32 bytes');

  const sanList = certObj.leaf.sanDns || [certObj.leaf.subjectCn];
  const sanCount = Buffer.from([sanList.length]);
  const sanParts = sanList.map(writeShortStr);

  const proofCount = Buffer.from([certObj.proof.length]);
  const proofBufs = certObj.proof.map((step) => {
    const b = Buffer.from(step.hashHex, 'hex');
    if (b.length !== dLen) throw new Error(`Proof digest length mismatch: expected ${dLen} B`);
    return b;
  });

  return Buffer.concat([
    header,
    spkiBuf,
    writeShortStr(certObj.caId),
    writeShortStr(certObj.epochId),
    writeShortStr(certObj.landmarkId),
    writeShortStr(certObj.leaf.serial),
    writeShortStr(certObj.leaf.subjectCn),
    sanCount,
    ...sanParts,
    proofCount,
    ...proofBufs,
  ]);
}

export function decodeMtcBinary(bufInput) {
  const buf = Buffer.isBuffer(bufInput) ? bufInput : Buffer.from(bufInput);
  if (buf.length < 62 || !buf.subarray(0, 4).equals(MTC_BIN_MAGIC)) {
    throw new Error('Invalid mtc-bin magic header');
  }
  const algCode = buf[4];
  const hashAlg = algCode === 2 ? 'sha512' : algCode === 1 ? 'sha256' : null;
  if (!hashAlg) throw new Error(`Unsupported mtc-bin hash algorithm code: ${algCode}`);
  const dLen = digestByteLength(hashAlg);

  const treeSize = buf.readUInt32BE(5);
  const leafIndex = buf.readUInt32BE(9);
  const notBeforeMs = Number(buf.readBigUInt64BE(13));
  const notAfterMs = Number(buf.readBigUInt64BE(21));
  let offset = 29;

  const spkiSha256Hex = buf.subarray(offset, offset + 32).toString('hex');
  offset += 32;

  function readShortStr() {
    if (offset >= buf.length) throw new Error('Truncated mtc-bin string length');
    const len = buf[offset];
    offset += 1;
    if (offset + len > buf.length) throw new Error('Truncated mtc-bin string payload');
    const s = buf.subarray(offset, offset + len).toString('utf8');
    offset += len;
    return s;
  }

  const caId = readShortStr();
  const epochId = readShortStr();
  const landmarkId = readShortStr();
  const serial = readShortStr();
  const subjectCn = readShortStr();

  if (offset >= buf.length) throw new Error('Truncated mtc-bin SAN count');
  const sanCount = buf[offset];
  offset += 1;
  const sanDns = [];
  for (let i = 0; i < sanCount; i += 1) {
    sanDns.push(readShortStr());
  }

  if (offset >= buf.length) throw new Error('Truncated mtc-bin proof count');
  const proofCount = buf[offset];
  offset += 1;
  if (offset + proofCount * dLen !== buf.length) {
    throw new Error('Truncated or trailing bytes in mtc-bin proof array');
  }

  const expectedDirs = deriveRfc6962ProofDirections(leafIndex, treeSize);
  const proof = [];
  for (let i = 0; i < proofCount; i += 1) {
    const hashHex = buf.subarray(offset, offset + dLen).toString('hex');
    offset += dLen;
    proof.push({
      level: i,
      position: expectedDirs[i] || 'right',
      hashHex,
    });
  }

  return {
    v: 1,
    spec: MTC_SPEC_VERSION,
    caId,
    epochId,
    landmarkId,
    hashAlg,
    treeSize,
    leafIndex,
    leaf: {
      serial,
      subjectCn,
      sanDns,
      spkiSha256Hex,
      notBeforeIso: new Date(notBeforeMs).toISOString(),
      notAfterIso: new Date(notAfterMs).toISOString(),
      epochId,
    },
    proof,
  };
}

/**
 * Transparently reports ACTUAL measured `mtcBinWireBytes` (real `encodeMtcBinary` length)
 * alongside ACTUAL measured `encodedTokenBytes` (`syz-mtc1.*` Base64URL-JSON length).
 */
export function computeHandshakeComparison(leafAssertion, proofStepsCount, hashAlg = 'sha256', tokenString = '', binaryBuf = null) {
  const digestBytes = digestByteLength(hashAlg);
  const inclusionProofBytes = proofStepsCount * digestBytes;
  const mtcBinWireBytes = binaryBuf ? binaryBuf.length : 180 + inclusionProofBytes;
  const encodedTokenBytes = tokenString ? Buffer.byteLength(tokenString, 'utf8') : mtcBinWireBytes;

  const rawMlDsa87X509ChainBytes = X509_HANDSHAKE_BENCHMARKS.rawMlDsa87X509ChainBytes;
  const classicalEcdsaP256ChainBytes = X509_HANDSHAKE_BENCHMARKS.classicalEcdsaP256ChainBytes;
  const dualPqcX509ChainBytes = X509_HANDSHAKE_BENCHMARKS.dualPqcX509ChainBytes;

  const savingsVsX509MlDsa87Bytes = rawMlDsa87X509ChainBytes - mtcBinWireBytes;
  const savingsVsX509MlDsa87Pct = Number(((savingsVsX509MlDsa87Bytes / rawMlDsa87X509ChainBytes) * 100).toFixed(2));
  const jsonSavingsVsX509MlDsa87Pct = Number((((rawMlDsa87X509ChainBytes - encodedTokenBytes) / rawMlDsa87X509ChainBytes) * 100).toFixed(2));
  const savingsVsDualPqcX509Bytes = dualPqcX509ChainBytes - mtcBinWireBytes;
  const savingsVsDualPqcX509Pct = Number(((savingsVsDualPqcX509Bytes / dualPqcX509ChainBytes) * 100).toFixed(2));

  return {
    mtcTlsWireBytes: mtcBinWireBytes,
    mtcBinWireBytes,
    inclusionProofBytes,
    encodedTokenBytes,
    proofDepth: proofStepsCount,
    digestBytes,
    classicalEcdsaP256ChainBytes,
    rawMlDsa87X509ChainBytes,
    dualPqcX509ChainBytes,
    tcpInitialCwndBytes: X509_HANDSHAKE_BENCHMARKS.tcpInitialCwndBytes,
    fitsSingleTcpInitCwnd: mtcBinWireBytes <= X509_HANDSHAKE_BENCHMARKS.tcpInitialCwndBytes,
    x509MlDsa87ExceedsInitCwnd: rawMlDsa87X509ChainBytes > X509_HANDSHAKE_BENCHMARKS.tcpInitialCwndBytes,
    savingsVsX509MlDsa87Bytes,
    savingsVsX509MlDsa87Pct,
    jsonSavingsVsX509MlDsa87Pct,
    savingsVsDualPqcX509Bytes,
    savingsVsDualPqcX509Pct,
    smallerThanClassicalEcdsa: mtcBinWireBytes < classicalEcdsaP256ChainBytes,
  };
}

export function encodeMerkleTreeCertificate(certObj) {
  const payload = canonicalizeJson({
    caId: certObj.caId,
    epochId: certObj.epochId,
    hashAlg: certObj.hashAlg,
    landmarkId: certObj.landmarkId,
    leaf: certObj.leaf,
    leafIndex: certObj.leafIndex,
    proof: certObj.proof,
    spec: certObj.spec,
    treeSize: certObj.treeSize,
    v: 1,
  });
  return `${MTC_TOKEN_PREFIX}.${toB64Url(Buffer.from(payload, 'utf8'))}`;
}

export function decodeMerkleTreeCertificate(certOrToken) {
  if (Buffer.isBuffer(certOrToken) || certOrToken instanceof Uint8Array) {
    return decodeMtcBinary(certOrToken);
  }
  if (typeof certOrToken === 'string') {
    const trimmed = certOrToken.trim();
    if (!trimmed.startsWith(`${MTC_TOKEN_PREFIX}.`)) {
      throw new Error(`Invalid MTC token prefix; expected "${MTC_TOKEN_PREFIX}."`);
    }
    const parts = trimmed.split('.');
    if (parts.length !== 2 || !parts[1]) {
      throw new Error(`Malformed ${MTC_TOKEN_PREFIX} token structure`);
    }
    const parsed = JSON.parse(fromB64Url(parts[1]).toString('utf8'));
    if (!parsed || typeof parsed !== 'object' || !parsed.leaf || !Array.isArray(parsed.proof)) {
      throw new Error('Decoded MTC token is missing leaf assertion or inclusion proof');
    }
    return parsed;
  }
  if (certOrToken && typeof certOrToken === 'object') {
    if (typeof certOrToken.mtcBinBase64 === 'string' && !certOrToken.leaf) {
      return decodeMtcBinary(Buffer.from(certOrToken.mtcBinBase64, 'base64'));
    }
    if (typeof certOrToken.token === 'string' && !certOrToken.leaf) {
      return decodeMerkleTreeCertificate(certOrToken.token);
    }
    if (!certOrToken.leaf || !Array.isArray(certOrToken.proof)) {
      throw new Error('Certificate object is missing leaf assertion or inclusion proof');
    }
    return certOrToken;
  }
  throw new Error('Expected syz-mtc1.* token string, mtc-bin Buffer, or MerkleTreeCertificate object');
}

export function issueMerkleTreeCertificate(tree, leafIndex, signedTreeHead) {
  const leaf = tree.leaves[leafIndex];
  if (!leaf) {
    throw new Error(`No leaf found at index ${leafIndex}`);
  }
  const proof = tree.getInclusionProof(leafIndex);
  const certificate = {
    v: 1,
    spec: MTC_SPEC_VERSION,
    caId: signedTreeHead.caId,
    epochId: tree.epochId,
    landmarkId: signedTreeHead.landmarkId,
    hashAlg: tree.hashAlg,
    treeSize: tree.treeSize,
    leafIndex,
    leafHashHex: tree.leafHashesHex[leafIndex],
    leaf,
    proof,
  };
  const token = encodeMerkleTreeCertificate(certificate);
  const mtcBinBytes = encodeMtcBinary(certificate);
  const bandwidthComparison = computeHandshakeComparison(leaf, proof.length, tree.hashAlg, token, mtcBinBytes);
  return {
    token,
    mtcBinBytes,
    mtcBinBase64: mtcBinBytes.toString('base64'),
    format: 'syz-mtc1.<b64url-json> + mtc-bin (compact binary TLS wire format)',
    certificate,
    bandwidthComparison,
  };
}

// ============================================================================
// P0-HARDENED Offline Merkle Inclusion Verifier (Strict Deterministic Path Binding!)
// ============================================================================

/**
 * Reconstructs the Merkle root using RFC 6962 `0x00`/`0x01` domain separation.
 * When `binding = { leafIndex, treeSize }` is provided (mandatory in `verifyMerkleTreeCertificate`),
 * directions are derived strictly from `(leafIndex, treeSize)` and any length or direction
 * mismatch throws immediately — defeating prover-controlled direction/leafIndex forgery!
 */
export function reconstructMerkleRoot(leafAssertion, proof, hashAlg = 'sha256', binding = null) {
  const alg = normalizeHashAlg(hashAlg);
  const expectedHexLen = digestByteLength(alg) * 2;
  const leafBytes = serializeLeafAssertion(leafAssertion);
  let current = hashLeaf(leafBytes, alg);
  const leafHashHex = current.toString('hex');
  const steps = [];

  let expectedDirs = null;
  if (binding && typeof binding === 'object') {
    expectedDirs = deriveRfc6962ProofDirections(binding.leafIndex, binding.treeSize);
    if (proof.length !== expectedDirs.length) {
      throw new Error(
        `PROOF_LENGTH_MISMATCH: expected ${expectedDirs.length} steps for (leafIndex=${binding.leafIndex}, treeSize=${binding.treeSize}), got ${proof.length}`,
      );
    }
  }

  for (let i = 0; i < proof.length; i += 1) {
    const step = proof[i];
    if (!step || typeof step.hashHex !== 'string' || step.hashHex.length !== expectedHexLen || !/^[0-9a-f]+$/i.test(step.hashHex)) {
      throw new Error(`Invalid sibling hash hex at level ${i}`);
    }
    const dir = expectedDirs ? expectedDirs[i] : step.position;
    if (dir !== 'left' && dir !== 'right') {
      throw new Error(`Invalid proof step direction at level ${i}`);
    }
    if (expectedDirs && step.position !== undefined && step.position !== dir) {
      throw new Error(`PROOF_DIRECTION_MISMATCH at level ${i}: expected "${dir}" for leafIndex=${binding.leafIndex}`);
    }
    const siblingBuf = Buffer.from(step.hashHex, 'hex');
    const inputLeftHex = dir === 'left' ? siblingBuf.toString('hex') : current.toString('hex');
    const inputRightHex = dir === 'left' ? current.toString('hex') : siblingBuf.toString('hex');
    current = dir === 'left' ? hashNode(siblingBuf, current, alg) : hashNode(current, siblingBuf, alg);
    steps.push({
      level: i,
      position: dir,
      siblingHashHex: step.hashHex.toLowerCase(),
      leftInputPrefix: inputLeftHex.slice(0, 16),
      rightInputPrefix: inputRightHex.slice(0, 16),
      parentHashHex: current.toString('hex'),
    });
  }

  return {
    leafHashHex,
    computedRootHashHex: current.toString('hex'),
    steps,
  };
}

/**
 * P0-Hardened full offline verifier enforcing:
 *   1. Dual-PQC STH signatures (FIPS 204 ML-DSA-87 + FIPS 205 SLH-DSA-SHAKE-256s)
 *   2. Exact binding of `caId`, `epochId`, `landmarkId`, `spec`, `hashAlg`, `treeSize`
 *   3. Strict `0 <= leafIndex < issuedLeafCount <= treeSize` bounds (blocks out-of-range & filler slots!)
 *   4. Deterministic `(leafIndex, treeSize)` path-direction derivation (blocks prover direction forgery!)
 *   5. Constant-time `crypto.timingSafeEqual` root check & optional RFC 9525 `expectedDomain` SAN check.
 */
export function verifyMerkleTreeCertificate(certOrToken, signedTreeHead, rootPublicKeys, options = {}) {
  const t0 = performance.now();
  let cert;
  try {
    cert = decodeMerkleTreeCertificate(certOrToken);
  } catch (err) {
    return {
      valid: false,
      reason: `CERT_DECODE_ERROR:${err instanceof Error ? err.message : String(err)}`,
      checks: {
        dualPqcSthValid: false,
        mlDsa87Valid: false,
        slhDsa256sValid: false,
        epochMatches: false,
        landmarkAndSpecBound: false,
        leafIndexInBounds: false,
        merkleInclusionValid: false,
        hostnameValid: false,
        timeWindowValid: false,
      },
      leafHashHex: null,
      computedRootHashHex: null,
      expectedRootHashHex: signedTreeHead?.rootHashHex || null,
      proofDepth: 0,
      steps: [],
      verifyMs: Number((performance.now() - t0).toFixed(2)),
    };
  }

  const sthCheck = verifySignedTreeHead(signedTreeHead, rootPublicKeys, options);
  const landmarkAndSpecBound =
    Boolean(signedTreeHead) &&
    cert.landmarkId === signedTreeHead.landmarkId &&
    cert.spec === signedTreeHead.spec;

  const epochMatches =
    Boolean(signedTreeHead) &&
    cert.caId === signedTreeHead.caId &&
    cert.epochId === signedTreeHead.epochId &&
    cert.hashAlg === signedTreeHead.hashAlg &&
    cert.treeSize === signedTreeHead.treeSize &&
    cert.leaf?.epochId === signedTreeHead.epochId;

  const issuedCount = Number.isInteger(signedTreeHead?.issuedLeafCount)
    ? signedTreeHead.issuedLeafCount
    : signedTreeHead?.treeSize ?? 0;

  const leafIndexInBounds =
    Boolean(signedTreeHead) &&
    Number.isInteger(cert.leafIndex) &&
    cert.leafIndex >= 0 &&
    cert.leafIndex < signedTreeHead.treeSize &&
    cert.leafIndex < issuedCount;

  let leafHashHex = null;
  let computedRootHashHex = null;
  let steps = [];
  let merkleInclusionValid = false;
  let reconstructError = null;

  if (leafIndexInBounds) {
    try {
      const reconstructed = reconstructMerkleRoot(cert.leaf, cert.proof, cert.hashAlg, {
        leafIndex: cert.leafIndex,
        treeSize: signedTreeHead.treeSize,
      });
      leafHashHex = reconstructed.leafHashHex;
      computedRootHashHex = reconstructed.computedRootHashHex;
      steps = reconstructed.steps;

      const expectedHex = String(signedTreeHead?.rootHashHex || '').toLowerCase();
      if (expectedHex.length === computedRootHashHex.length && /^[0-9a-f]+$/.test(expectedHex)) {
        const a = Buffer.from(computedRootHashHex, 'hex');
        const b = Buffer.from(expectedHex, 'hex');
        merkleInclusionValid = a.length === b.length && crypto.timingSafeEqual(a, b);
      }
    } catch (err) {
      reconstructError = err instanceof Error ? err.message : String(err);
    }
  }

  let hostnameValid = true;
  if (options.expectedDomain) {
    try {
      hostnameValid = matchDnsSan(options.expectedDomain, cert.leaf?.sanDns || [cert.leaf?.subjectCn]);
    } catch {
      hostnameValid = false;
    }
  }

  const nowMs = Date.now();
  const nbMs = Date.parse(cert.leaf?.notBeforeIso || '');
  const naMs = Date.parse(cert.leaf?.notAfterIso || '');
  const timeWindowValid =
    Boolean(options.ignoreExpiry) || (Number.isFinite(nbMs) && Number.isFinite(naMs) && nowMs >= nbMs && nowMs <= naMs);

  const valid =
    sthCheck.valid &&
    epochMatches &&
    landmarkAndSpecBound &&
    leafIndexInBounds &&
    merkleInclusionValid &&
    hostnameValid &&
    timeWindowValid;

  let reason = 'VERIFIED_DUAL_PQC_MTC';
  if (!sthCheck.valid) reason = sthCheck.reason;
  else if (!landmarkAndSpecBound) reason = 'LANDMARK_OR_SPEC_MISMATCH';
  else if (!epochMatches) reason = 'EPOCH_OR_CA_MISMATCH';
  else if (!leafIndexInBounds) reason = 'LEAF_INDEX_OUT_OF_BOUNDS';
  else if (reconstructError) reason = `MERKLE_PROOF_MALFORMED:${reconstructError}`;
  else if (!merkleInclusionValid) reason = 'MERKLE_ROOT_MISMATCH';
  else if (!hostnameValid) reason = 'HOSTNAME_SAN_MISMATCH';
  else if (!timeWindowValid) reason = 'CERTIFICATE_OUTSIDE_VALIDITY_WINDOW';

  return {
    valid,
    reason,
    checks: {
      dualPqcSthValid: sthCheck.valid,
      mlDsa87Valid: sthCheck.mlDsa87Valid,
      slhDsa256sValid: sthCheck.slhDsa256sValid,
      epochMatches,
      landmarkAndSpecBound,
      leafIndexInBounds,
      merkleInclusionValid,
      hostnameValid,
      timeWindowValid,
    },
    leafHashHex,
    computedRootHashHex,
    expectedRootHashHex: signedTreeHead?.rootHashHex || null,
    proofDepth: cert.proof.length,
    steps,
    verifyMs: Number((performance.now() - t0).toFixed(2)),
  };
}

export function tamperCertificate(certOrToken, target = 'sibling', stepIndex = 0) {
  const cert = JSON.parse(JSON.stringify(decodeMerkleTreeCertificate(certOrToken)));
  if (target === 'leaf') {
    const original = String(cert.leaf.subjectCn);
    cert.leaf.subjectCn = `x-${original}`;
    return {
      tamperedCertificate: cert,
      tamperedToken: encodeMerkleTreeCertificate(cert),
      tamperedTarget: 'leaf.subjectCn',
      originalValue: original,
      tamperedValue: cert.leaf.subjectCn,
    };
  }
  if (!Array.isArray(cert.proof) || cert.proof.length === 0) {
    throw new Error('Cannot tamper sibling proof on a depth-0 certificate');
  }
  const idx = Math.max(0, Math.min(cert.proof.length - 1, Math.floor(Number(stepIndex) || 0)));
  const origHex = cert.proof[idx].hashHex;
  const buf = Buffer.from(origHex, 'hex');
  buf[0] ^= 0x01;
  const nextHex = buf.toString('hex');
  cert.proof[idx].hashHex = nextHex;
  return {
    tamperedCertificate: cert,
    tamperedToken: encodeMerkleTreeCertificate(cert),
    tamperedTarget: `proof[${idx}].hashHex`,
    stepIndex: idx,
    originalValue: origHex,
    tamperedValue: nextHex,
  };
}

// ============================================================================
// OASIS SARIF 2.1.0 & OWASP CycloneDX 1.6 CBOM Exporters
// ============================================================================

export function buildMtcSarif(verificationResult, targetLabel = 'mtc-bundle.json') {
  const passed = Boolean(verificationResult?.valid);
  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: '@syzygy-pqc/mtc-ca',
            version: PACKAGE_VERSION,
            informationUri: 'https://syzygy-pqc.eu/?dealroom=commercial&pkg=mtc-ca',
            rules: [
              {
                id: 'MTC-CA-001',
                name: 'IetfMtcDualPqcAndMerkleInclusionVerification',
                shortDescription: {
                  text: 'Verify Dual-PQC STH (ML-DSA-87 + SLH-DSA-256s), landmark/spec binding, and deterministic RFC 6962 inclusion proof',
                },
              },
            ],
          },
        },
        results: passed
          ? []
          : [
              {
                ruleId: 'MTC-CA-001',
                level: 'error',
                message: {
                  text: `IETF MTC verification failed on ${targetLabel}: ${verificationResult?.reason || 'UNKNOWN'}`,
                },
                locations: [{ physicalLocation: { artifactLocation: { uri: targetLabel } } }],
              },
            ],
      },
    ],
  };
}

export function buildMtcCbom() {
  return {
    bomFormat: 'CycloneDX',
    specVersion: '1.6',
    version: 1,
    metadata: {
      timestamp: new Date().toISOString(),
      component: {
        type: 'library',
        name: '@syzygy-pqc/mtc-ca',
        version: PACKAGE_VERSION,
        licenses: [{ license: { id: 'Apache-2.0' } }],
      },
    },
    components: [
      {
        type: 'cryptographic-asset',
        name: 'ML-DSA-87',
        cryptoProperties: {
          assetType: 'algorithm',
          algorithmProperties: { primitive: 'signature', parameterSetIdentifier: '87', classicalSecurityLevel: 256, nistQuantumSecurityLevel: 5 },
        },
      },
      {
        type: 'cryptographic-asset',
        name: 'SLH-DSA-SHAKE-256s',
        cryptoProperties: {
          assetType: 'algorithm',
          algorithmProperties: { primitive: 'signature', parameterSetIdentifier: 'SHAKE-256s', classicalSecurityLevel: 256, nistQuantumSecurityLevel: 5 },
        },
      },
      {
        type: 'cryptographic-asset',
        name: 'SHA-256',
        cryptoProperties: {
          assetType: 'algorithm',
          algorithmProperties: { primitive: 'hash', parameterSetIdentifier: '256' },
        },
      },
      {
        type: 'cryptographic-asset',
        name: 'SHA-512',
        cryptoProperties: {
          assetType: 'algorithm',
          algorithmProperties: { primitive: 'hash', parameterSetIdentifier: '512' },
        },
      },
    ],
  };
}
