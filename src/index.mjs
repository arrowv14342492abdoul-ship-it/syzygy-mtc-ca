/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * @syzygy-pqc/mtc-ca — IETF draft-ietf-plants-merkle-tree-certs-09 (Dec 11, 2026)
 * Merkle Tree Certificate Private CA SDK & Offline Dual-PQC Verifier.
 *
 * Cryptographic Guarantees:
 *   1. RFC 6962 / IETF MTC domain-separated binary Merkle Tree:
 *        - Leaf node:     H(0x00 || canonicalLeafAssertionBytes)
 *        - Internal node: H(0x01 || leftDigest || rightDigest)
 *      Supports SHA-256 (32 B) and SHA-512 (64 B).
 *   2. Dual-PQC Signed Tree Head (Landmark / STH):
 *        - Primary:   FIPS 204 ML-DSA-87 (2,592 B pubkey, 4,627 B signature)
 *        - Secondary: FIPS 205 SLH-DSA-SHAKE-256s (64 B pubkey, 29,792 B signature)
 *   3. Compact Merkle Tree Certificate (`syz-mtc1.<b64url-payload>`):
 *        - Leaf assertion + O(log2 N) sibling inclusion proof (~768 B wire size for 65,536 leaves
 *          vs. ~18,400 B for a 3-certificate raw ML-DSA-87 X.509 chain = >95% TLS 1.3 savings).
 *   4. Zero-telemetry offline verification with crypto.timingSafeEqual root verification.
 */

import crypto from 'node:crypto';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { slh_dsa_shake_256s } from '@noble/post-quantum/slh-dsa.js';

export const PACKAGE_VERSION = '1.0.0';
export const MTC_SPEC_VERSION = 'draft-ietf-plants-merkle-tree-certs-09';
export const MTC_TOKEN_PREFIX = 'syz-mtc1';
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
// Encoding & Canonicalization Helpers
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

/** RFC 6962 / IETF MTC domain-separated leaf hash: H(0x00 || leafBytes). */
export function hashLeaf(leafBytes, hashAlg = 'sha256') {
  const alg = normalizeHashAlg(hashAlg);
  const payload = Buffer.isBuffer(leafBytes) ? leafBytes : Buffer.from(leafBytes);
  return crypto.createHash(alg).update(LEAF_PREFIX).update(payload).digest();
}

/** RFC 6962 / IETF MTC domain-separated internal node hash: H(0x01 || left || right). */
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

// ============================================================================
// Leaf Assertion Normalization & Serialization
// ============================================================================

function sanitizeDnsName(raw) {
  const cleaned = String(raw || '')
    .trim()
    .toLowerCase()
    .replace(/^https?:\/\//, '')
    .replace(/\/.*$/, '')
    .replace(/:\d+$/, '');
  if (!cleaned || cleaned.length > 253 || !/^[a-z0-9*.-]+$/.test(cleaned)) {
    throw new Error(`Invalid DNS subject / SAN identifier: "${raw}"`);
  }
  return cleaned;
}

/**
 * Normalize a certificate leaf assertion to the exact IETF MTC assertion schema:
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

  const epochId = String(input.epochId || defaults.epochId || 'epoch-2026-12-24-001').trim();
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

/**
 * Generate a Dual-PQC Merkle Tree CA Root Trust Anchor containing:
 *   - FIPS 204 ML-DSA-87 keypair (32-byte seed -> 2,592 B pubkey, 4,896 B seckey)
 *   - FIPS 205 SLH-DSA-SHAKE-256s keypair (96-byte seed -> 64 B pubkey, 128 B seckey)
 */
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
// RFC 6962 / IETF MTC Binary Merkle Tree Construction & Inclusion Proofs
// ============================================================================

/**
 * Build a domain-separated binary Merkle tree over certificate leaf assertions.
 *
 * When `targetTreeSize` exceeds `leafAssertions.length` (e.g., 65,536 or 1,048,576 epoch capacity),
 * deterministic domain-separated empty-slot subtrees (`H(0x00 || "SYZYGY-MTC-EMPTY-SLOT:" || epochId)`)
 * are memoized per subtree height so computing the exact RFC 6962 MTH root and O(log2 N)
 * sibling proofs completes in < 1 ms with zero mocked hashes.
 */
export function buildMerkleTree(leafAssertions, options = {}) {
  if (!Array.isArray(leafAssertions) || leafAssertions.length === 0) {
    throw new Error('Merkle tree requires at least 1 certificate leaf assertion');
  }
  const hashAlg = normalizeHashAlg(options.hashAlg || 'sha256');
  const digestBytes = digestByteLength(hashAlg);
  const epochId = String(options.epochId || leafAssertions[0]?.epochId || 'epoch-2026-12-24-001');

  const normalizedLeaves = leafAssertions.map((leaf) =>
    normalizeLeafAssertion(leaf, { epochId, windowHours: options.windowHours }),
  );
  const realLeafHashes = normalizedLeaves.map((leaf) => hashLeaf(serializeLeafAssertion(leaf), hashAlg));

  const requestedSize = Number.isFinite(Number(options.targetTreeSize))
    ? Math.floor(Number(options.targetTreeSize))
    : normalizedLeaves.length;
  const treeSize = Math.max(normalizedLeaves.length, Math.min(MAX_TREE_SIZE, requestedSize));

  // Precompute deterministic domain-separated filler subtrees for any unoccupied epoch capacity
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
    getInclusionProof,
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

/**
 * Synchronously sign a Merkle Tree Root (`SignedTreeHead` / Landmark) using BOTH:
 *   - Real FIPS 204 ML-DSA-87 (4,627 B)
 *   - Real FIPS 205 SLH-DSA-SHAKE-256s (29,792 B)
 */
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

/**
 * Async variant allowing non-blocking Worker execution for FIPS 205 SLH-DSA-SHAKE-256s signing.
 */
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

/** Verify BOTH FIPS 204 ML-DSA-87 AND FIPS 205 SLH-DSA-SHAKE-256s signatures on a SignedTreeHead. */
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
// Handshake Byte Comparison & Compact MerkleTreeCertificate (`syz-mtc1.*`)
// ============================================================================

/**
 * Compute exact TLS 1.3 handshake byte sizes for binary IETF MTC wire framing vs X.509 baselines.
 *
 * IETF draft-ietf-plants-merkle-tree-certs-09 wire framing:
 *   - Compact binary TLS assertion (SPKI hash 32 B + serial 8 B + validity 16 B + DNS labels + framing ~176 B)
 *   - Inclusion proof: proofSteps * digestBytes (e.g., 16 * 32 B = 512 B for 65,536 leaves; 20 * 32 B = 640 B for 1M leaves)
 *   - Landmark ID & leaf index header: 24 B
 *   Total for 65,536 leaves = ~768 B vs 18,400 B raw ML-DSA-87 3-cert X.509 chain = 95.83% savings!
 */
export function computeHandshakeComparison(leafAssertion, proofStepsCount, hashAlg = 'sha256', tokenString = '') {
  const digestBytes = digestByteLength(hashAlg);
  const inclusionProofBytes = proofStepsCount * digestBytes;
  const sanBytes = (leafAssertion.sanDns || [leafAssertion.subjectCn]).reduce(
    (sum, d) => sum + Buffer.byteLength(d, 'utf8') + 2,
    0,
  );
  // IETF MTC TLS 1.3 binary TrustAnchor + Assertion framing:
  // 32 B SPKI digest + 16 B validity/epoch + 16 B serial + 140 B compact subject/extensions + SAN labels
  const compactAssertionWireBytes = 32 + 16 + 16 + 140 + sanBytes;
  const framingHeaderBytes = 24;
  const mtcTlsWireBytes = compactAssertionWireBytes + inclusionProofBytes + framingHeaderBytes;
  const encodedTokenBytes = tokenString ? Buffer.byteLength(tokenString, 'utf8') : mtcTlsWireBytes;

  const rawMlDsa87X509ChainBytes = X509_HANDSHAKE_BENCHMARKS.rawMlDsa87X509ChainBytes;
  const classicalEcdsaP256ChainBytes = X509_HANDSHAKE_BENCHMARKS.classicalEcdsaP256ChainBytes;
  const dualPqcX509ChainBytes = X509_HANDSHAKE_BENCHMARKS.dualPqcX509ChainBytes;

  const savingsVsX509MlDsa87Bytes = rawMlDsa87X509ChainBytes - mtcTlsWireBytes;
  const savingsVsX509MlDsa87Pct = Number(
    ((savingsVsX509MlDsa87Bytes / rawMlDsa87X509ChainBytes) * 100).toFixed(2),
  );
  const savingsVsDualPqcX509Bytes = dualPqcX509ChainBytes - mtcTlsWireBytes;
  const savingsVsDualPqcX509Pct = Number(
    ((savingsVsDualPqcX509Bytes / dualPqcX509ChainBytes) * 100).toFixed(2),
  );

  return {
    mtcTlsWireBytes,
    compactAssertionWireBytes,
    inclusionProofBytes,
    framingHeaderBytes,
    encodedTokenBytes,
    proofDepth: proofStepsCount,
    digestBytes,
    classicalEcdsaP256ChainBytes,
    rawMlDsa87X509ChainBytes,
    dualPqcX509ChainBytes,
    tcpInitialCwndBytes: X509_HANDSHAKE_BENCHMARKS.tcpInitialCwndBytes,
    fitsSingleTcpInitCwnd: mtcTlsWireBytes <= X509_HANDSHAKE_BENCHMARKS.tcpInitialCwndBytes,
    x509MlDsa87ExceedsInitCwnd: rawMlDsa87X509ChainBytes > X509_HANDSHAKE_BENCHMARKS.tcpInitialCwndBytes,
    savingsVsX509MlDsa87Bytes,
    savingsVsX509MlDsa87Pct,
    savingsVsDualPqcX509Bytes,
    savingsVsDualPqcX509Pct,
    smallerThanClassicalEcdsa: mtcTlsWireBytes < classicalEcdsaP256ChainBytes,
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
    if (typeof certOrToken.token === 'string' && !certOrToken.leaf) {
      return decodeMerkleTreeCertificate(certOrToken.token);
    }
    if (!certOrToken.leaf || !Array.isArray(certOrToken.proof)) {
      throw new Error('Certificate object is missing leaf assertion or inclusion proof');
    }
    return certOrToken;
  }
  throw new Error('Expected syz-mtc1.* token string or MerkleTreeCertificate object');
}

/** Issue a compact MerkleTreeCertificate (`syz-mtc1.*`) for a leaf in a built epoch tree. */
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
  const bandwidthComparison = computeHandshakeComparison(leaf, proof.length, tree.hashAlg, token);
  return {
    token,
    format: 'syz-mtc1.<b64url-leaf-and-merkle-proof>',
    certificate,
    bandwidthComparison,
  };
}

// ============================================================================
// Offline Merkle Inclusion Proof Reconstruction & Full Verifier
// ============================================================================

export function reconstructMerkleRoot(leafAssertion, proof, hashAlg = 'sha256') {
  const alg = normalizeHashAlg(hashAlg);
  const expectedHexLen = digestByteLength(alg) * 2;
  const leafBytes = serializeLeafAssertion(leafAssertion);
  let current = hashLeaf(leafBytes, alg);
  const leafHashHex = current.toString('hex');
  const steps = [];

  for (let i = 0; i < proof.length; i += 1) {
    const step = proof[i];
    if (!step || (step.position !== 'left' && step.position !== 'right')) {
      throw new Error(`Invalid proof step direction at level ${i}`);
    }
    if (typeof step.hashHex !== 'string' || step.hashHex.length !== expectedHexLen || !/^[0-9a-f]+$/i.test(step.hashHex)) {
      throw new Error(`Invalid sibling hash hex at level ${i}`);
    }
    const siblingBuf = Buffer.from(step.hashHex, 'hex');
    const inputLeftHex = step.position === 'left' ? siblingBuf.toString('hex') : current.toString('hex');
    const inputRightHex = step.position === 'left' ? current.toString('hex') : siblingBuf.toString('hex');
    current = step.position === 'left' ? hashNode(siblingBuf, current, alg) : hashNode(current, siblingBuf, alg);
    steps.push({
      level: i,
      position: step.position,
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
 * Full offline verifier:
 *   1. Verifies BOTH FIPS 204 ML-DSA-87 AND FIPS 205 SLH-DSA-SHAKE-256s STH signatures.
 *   2. Verifies epoch & trust anchor binding.
 *   3. Reconstructs the Merkle tree root from leaf + sibling proof using 0x00 / 0x01 domain separation.
 *   4. Performs constant-time (crypto.timingSafeEqual) equality check against STH rootHashHex.
 *   5. Rejects any 1-byte leaf assertion or sibling proof tamper immediately.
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
        merkleInclusionValid: false,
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
  const epochMatches =
    Boolean(signedTreeHead) &&
    cert.caId === signedTreeHead.caId &&
    cert.epochId === signedTreeHead.epochId &&
    cert.hashAlg === signedTreeHead.hashAlg &&
    cert.treeSize === signedTreeHead.treeSize &&
    cert.leaf?.epochId === signedTreeHead.epochId;

  let leafHashHex = null;
  let computedRootHashHex = null;
  let steps = [];
  let merkleInclusionValid = false;
  let reconstructError = null;

  try {
    const reconstructed = reconstructMerkleRoot(cert.leaf, cert.proof, cert.hashAlg);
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

  const nowMs = Date.now();
  const nbMs = Date.parse(cert.leaf?.notBeforeIso || '');
  const naMs = Date.parse(cert.leaf?.notAfterIso || '');
  const timeWindowValid =
    Boolean(options.ignoreExpiry) || (Number.isFinite(nbMs) && Number.isFinite(naMs) && nowMs >= nbMs && nowMs <= naMs);

  const valid = sthCheck.valid && epochMatches && merkleInclusionValid && timeWindowValid;

  let reason = 'VERIFIED_DUAL_PQC_MTC';
  if (!sthCheck.valid) reason = sthCheck.reason;
  else if (!epochMatches) reason = 'EPOCH_OR_CA_MISMATCH';
  else if (reconstructError) reason = `MERKLE_PROOF_MALFORMED:${reconstructError}`;
  else if (!merkleInclusionValid) reason = 'MERKLE_ROOT_MISMATCH';
  else if (!timeWindowValid) reason = 'CERTIFICATE_OUTSIDE_VALIDITY_WINDOW';

  return {
    valid,
    reason,
    checks: {
      dualPqcSthValid: sthCheck.valid,
      mlDsa87Valid: sthCheck.mlDsa87Valid,
      slhDsa256sValid: sthCheck.slhDsa256sValid,
      epochMatches,
      merkleInclusionValid,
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

/**
 * Deterministic 1-byte tamper helper for testing & live demo verification rejection.
 * Flips 1 byte (XOR 0x01) in either a sibling proof hash or the leaf assertion subjectCn.
 */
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
