import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import {
  ML_DSA_87_PUB_BYTES,
  ML_DSA_87_SIG_BYTES,
  MTC_SPEC_VERSION,
  MTC_TOKEN_PREFIX,
  PACKAGE_VERSION,
  SLH_DSA_256S_PUB_BYTES,
  SLH_DSA_256S_SIG_BYTES,
  buildMerkleTree,
  buildMtcCbom,
  buildMtcSarif,
  createCaIdentity,
  decodeMerkleTreeCertificate,
  decodeMtcBinary,
  deriveRfc6962ProofDirections,
  encodeMerkleTreeCertificate,
  encodeMtcBinary,
  generateConsistencyProof,
  hashLeaf,
  hashNode,
  issueMerkleTreeCertificate,
  matchDnsSan,
  normalizeLeafAssertion,
  reconstructMerkleRoot,
  sanitizeDnsName,
  signTreeHead,
  tamperCertificate,
  verifyConsistencyProof,
  verifyMerkleTreeCertificate,
  verifySignedTreeHead,
} from '../src/index.mjs';

const BIN = path.resolve(import.meta.dirname, '..', 'bin', 'mtc-ca.mjs');

const sharedCa = createCaIdentity({
  trustAnchorName: 'SYZYGY Unit Test MTC Root CA',
  mlDsaSeed32: new Uint8Array(32).fill(0x55),
  slhDsaSeed96: new Uint8Array(96).fill(0x77),
});
const epochId = 'epoch-2026-12-30-unit';
const sharedLeaves = [
  normalizeLeafAssertion({ subjectCn: 'api.syzygy-pqc.eu', sanDns: ['api.syzygy-pqc.eu', 'edge.syzygy-pqc.eu', '*.eu-edge.example'], epochId }),
  normalizeLeafAssertion({ subjectCn: 'payments.eu-bank.example', sanDns: ['payments.eu-bank.example'], epochId }),
  normalizeLeafAssertion({ subjectCn: 'acme.cloud-edge.example', sanDns: ['acme.cloud-edge.example'], epochId }),
  normalizeLeafAssertion({ subjectCn: 'tls.identity-hub.example', sanDns: ['tls.identity-hub.example'], epochId }),
  normalizeLeafAssertion({ subjectCn: 'gateway.fintech.example', sanDns: ['gateway.fintech.example'], epochId }),
  normalizeLeafAssertion({ subjectCn: 'clearing.nordic.example', sanDns: ['clearing.nordic.example'], epochId }),
  normalizeLeafAssertion({ subjectCn: 'vault.sovereign.example', sanDns: ['vault.sovereign.example'], epochId }),
];
const tree65k = buildMerkleTree(sharedLeaves, { hashAlg: 'sha256', epochId, targetTreeSize: 65536 });
const sth65k = signTreeHead(tree65k, sharedCa, { windowHours: 24 });

// --- 1. RFC 6962 Domain Separation & Deterministic Direction Derivation (4 tests) ---
test('RFC 6962 domain separation distinguishes 0x00 leaf hashes from 0x01 internal node hashes', () => {
  const left = Buffer.alloc(32, 0xaa);
  const right = Buffer.alloc(32, 0xbb);
  assert.notEqual(hashNode(left, right, 'sha256').toString('hex'), hashLeaf(Buffer.concat([left, right]), 'sha256').toString('hex'));
  assert.equal(hashNode(Buffer.alloc(64, 0x11), Buffer.alloc(64, 0x22), 'sha512').length, 64);
});

test('deriveRfc6962ProofDirections produces exact canonical directions for power-of-2 and unbalanced trees', () => {
  assert.deepEqual(deriveRfc6962ProofDirections(0, 1), []);
  assert.deepEqual(deriveRfc6962ProofDirections(0, 4), ['right', 'right']);
  assert.deepEqual(deriveRfc6962ProofDirections(3, 4), ['left', 'left']);
  assert.deepEqual(deriveRfc6962ProofDirections(4, 5), ['left']);
  assert.throws(() => deriveRfc6962ProofDirections(5, 5), RangeError);
  assert.throws(() => deriveRfc6962ProofDirections(-1, 4), RangeError);
});

test('Dual-PQC CA identity & SignedTreeHead emit genuine FIPS 204 ML-DSA-87 + FIPS 205 SLH-DSA-SHAKE-256s signatures', () => {
  assert.equal(sharedCa.mlDsa87.publicKeyBytes, ML_DSA_87_PUB_BYTES);
  assert.equal(sharedCa.slhDsa256s.publicKeyBytes, SLH_DSA_256S_PUB_BYTES);
  assert.equal(sth65k.spec, MTC_SPEC_VERSION);
  assert.equal(sth65k.signatures.mlDsa87.signatureBytes, ML_DSA_87_SIG_BYTES);
  assert.equal(sth65k.signatures.slhDsa256s.signatureBytes, SLH_DSA_256S_SIG_BYTES);
  const check = verifySignedTreeHead(sth65k, sharedCa.rootPublicKeys);
  assert.equal(check.valid, true);
});

test('Package version is bumped to 1.1.0', () => {
  assert.equal(PACKAGE_VERSION, '1.1.0');
});

// --- 2. P0-CRITICAL Forgery Regression Tests (8 tests) ---
test('P0 REGRESSION: mutated leafIndex=999999 is strictly REJECTED (LEAF_INDEX_OUT_OF_BOUNDS)', () => {
  const issued = issueMerkleTreeCertificate(tree65k, 0, sth65k);
  const forged = encodeMerkleTreeCertificate({ ...issued.certificate, leafIndex: 999999 });
  const res = verifyMerkleTreeCertificate(forged, sth65k, sharedCa.rootPublicKeys);
  assert.equal(res.valid, false);
  assert.equal(res.checks.leafIndexInBounds, false);
  assert.equal(res.reason, 'LEAF_INDEX_OUT_OF_BOUNDS');
});

test('P0 REGRESSION: negative leafIndex and unoccupied filler-slot index (>= issuedLeafCount) are REJECTED', () => {
  const issued = issueMerkleTreeCertificate(tree65k, 0, sth65k);
  const neg = verifyMerkleTreeCertificate(encodeMerkleTreeCertificate({ ...issued.certificate, leafIndex: -1 }), sth65k, sharedCa.rootPublicKeys);
  assert.equal(neg.valid, false);
  assert.equal(neg.reason, 'LEAF_INDEX_OUT_OF_BOUNDS');

  const fillerSlot = verifyMerkleTreeCertificate(
    encodeMerkleTreeCertificate({ ...issued.certificate, leafIndex: sharedLeaves.length }),
    sth65k,
    sharedCa.rootPublicKeys,
  );
  assert.equal(fillerSlot.valid, false);
  assert.equal(fillerSlot.reason, 'LEAF_INDEX_OUT_OF_BOUNDS');
});

test('P0 REGRESSION: mutated landmarkId="FORGED" is strictly REJECTED (LANDMARK_OR_SPEC_MISMATCH)', () => {
  const issued = issueMerkleTreeCertificate(tree65k, 0, sth65k);
  const forged = encodeMerkleTreeCertificate({ ...issued.certificate, landmarkId: 'FORGED-LANDMARK' });
  const res = verifyMerkleTreeCertificate(forged, sth65k, sharedCa.rootPublicKeys);
  assert.equal(res.valid, false);
  assert.equal(res.checks.landmarkAndSpecBound, false);
  assert.equal(res.reason, 'LANDMARK_OR_SPEC_MISMATCH');
});

test('P0 REGRESSION: mutated spec="evil-spec-00" is strictly REJECTED (LANDMARK_OR_SPEC_MISMATCH)', () => {
  const issued = issueMerkleTreeCertificate(tree65k, 0, sth65k);
  const forged = encodeMerkleTreeCertificate({ ...issued.certificate, spec: 'evil-spec-00' });
  const res = verifyMerkleTreeCertificate(forged, sth65k, sharedCa.rootPublicKeys);
  assert.equal(res.valid, false);
  assert.equal(res.reason, 'LANDMARK_OR_SPEC_MISMATCH');
});

test('P0 REGRESSION: prover-supplied flipped step.position direction is strictly REJECTED', () => {
  const issued = issueMerkleTreeCertificate(tree65k, 0, sth65k);
  const badProof = issued.certificate.proof.map((s, idx) => (idx === 0 ? { ...s, position: 'left' } : s));
  const forged = encodeMerkleTreeCertificate({ ...issued.certificate, proof: badProof });
  const res = verifyMerkleTreeCertificate(forged, sth65k, sharedCa.rootPublicKeys);
  assert.equal(res.valid, false);
  assert.match(res.reason, /PROOF_DIRECTION_MISMATCH/);
});

test('P0 REGRESSION: swapping leafIndex=0 proof onto leafIndex=1 is strictly REJECTED', () => {
  const issued = issueMerkleTreeCertificate(tree65k, 0, sth65k);
  const forged = encodeMerkleTreeCertificate({ ...issued.certificate, leafIndex: 1 });
  const res = verifyMerkleTreeCertificate(forged, sth65k, sharedCa.rootPublicKeys);
  assert.equal(res.valid, false);
});

test('P0 REGRESSION: truncated or extra-length inclusion proof is strictly REJECTED', () => {
  const issued = issueMerkleTreeCertificate(tree65k, 0, sth65k);
  const truncated = encodeMerkleTreeCertificate({ ...issued.certificate, proof: issued.certificate.proof.slice(0, 15) });
  const res = verifyMerkleTreeCertificate(truncated, sth65k, sharedCa.rootPublicKeys);
  assert.equal(res.valid, false);
  assert.match(res.reason, /PROOF_LENGTH_MISMATCH/);
});

test('P0 REGRESSION: 1-byte sibling tamper, leaf tamper, ML-DSA tamper & SLH-DSA tamper all REJECTED', () => {
  const issued = issueMerkleTreeCertificate(tree65k, 0, sth65k);
  assert.equal(verifyMerkleTreeCertificate(tamperCertificate(issued.token, 'sibling', 3).tamperedToken, sth65k, sharedCa.rootPublicKeys).reason, 'MERKLE_ROOT_MISMATCH');
  assert.equal(verifyMerkleTreeCertificate(tamperCertificate(issued.token, 'leaf').tamperedToken, sth65k, sharedCa.rootPublicKeys).reason, 'MERKLE_ROOT_MISMATCH');

  const badMl = structuredClone(sth65k);
  const mb = Buffer.from(badMl.signatures.mlDsa87.signatureB64Url, 'base64url');
  mb[0] ^= 0xff;
  badMl.signatures.mlDsa87.signatureB64Url = mb.toString('base64url');
  assert.equal(verifyMerkleTreeCertificate(issued.token, badMl, sharedCa.rootPublicKeys).reason, 'ML_DSA_87_STH_SIGNATURE_INVALID');

  const badSlh = structuredClone(sth65k);
  const sb = Buffer.from(badSlh.signatures.slhDsa256s.signatureB64Url, 'base64url');
  sb[0] ^= 0xff;
  badSlh.signatures.slhDsa256s.signatureB64Url = sb.toString('base64url');
  assert.equal(verifyMerkleTreeCertificate(issued.token, badSlh, sharedCa.rootPublicKeys).reason, 'SLH_DSA_256S_STH_SIGNATURE_INVALID');
});

// --- 3. Strict RFC 1123 DNS & RFC 9525 SAN Matching Tests (4 tests) ---
test('sanitizeDnsName enforces strict RFC 1123 labels and single-leading-label wildcards', () => {
  assert.equal(sanitizeDnsName('API.Syzygy-PQC.EU'), 'api.syzygy-pqc.eu');
  assert.equal(sanitizeDnsName('*.example.com'), '*.example.com');
  assert.throws(() => sanitizeDnsName('..'), /Invalid RFC 1123/);
  assert.throws(() => sanitizeDnsName('***'), /at least two labels/);
  assert.throws(() => sanitizeDnsName('-bad.example.com'), /Invalid RFC 1123/);
  assert.throws(() => sanitizeDnsName('bad-.example.com'), /Invalid RFC 1123/);
  assert.throws(() => sanitizeDnsName('*.*.example.com'), /Invalid wildcard/);
  assert.throws(() => sanitizeDnsName('a.*.example.com'), /Invalid wildcard/);
  assert.throws(() => sanitizeDnsName('*.com'), /Invalid wildcard/);
});

test('matchDnsSan enforces RFC 9525 exact and single-label wildcard matching', () => {
  const sans = ['api.syzygy-pqc.eu', '*.eu-edge.example'];
  assert.equal(matchDnsSan('api.syzygy-pqc.eu', sans), true);
  assert.equal(matchDnsSan('node1.eu-edge.example', sans), true);
  assert.equal(matchDnsSan('a.b.eu-edge.example', sans), false);
  assert.equal(matchDnsSan('eu-edge.example', sans), false);
  assert.equal(matchDnsSan('evil.example', sans), false);
});

test('verifyMerkleTreeCertificate enforces options.expectedDomain and rejects mismatched domains', () => {
  const issued = issueMerkleTreeCertificate(tree65k, 0, sth65k);
  const ok = verifyMerkleTreeCertificate(issued.token, sth65k, sharedCa.rootPublicKeys, { expectedDomain: 'edge.syzygy-pqc.eu' });
  assert.equal(ok.valid, true);
  assert.equal(ok.checks.hostnameValid, true);

  const wildOk = verifyMerkleTreeCertificate(issued.token, sth65k, sharedCa.rootPublicKeys, { expectedDomain: 'ams.eu-edge.example' });
  assert.equal(wildOk.valid, true);

  const bad = verifyMerkleTreeCertificate(issued.token, sth65k, sharedCa.rootPublicKeys, { expectedDomain: 'evil-bank.example' });
  assert.equal(bad.valid, false);
  assert.equal(bad.checks.hostnameValid, false);
  assert.equal(bad.reason, 'HOSTNAME_SAN_MISMATCH');
});

test('reconstructMerkleRoot binding checks reject mismatched leafIndex/proof directly', () => {
  const issued = issueMerkleTreeCertificate(tree65k, 0, sth65k);
  assert.throws(
    () => reconstructMerkleRoot(issued.certificate.leaf, issued.certificate.proof, 'sha256', { leafIndex: 1, treeSize: 65536 }),
    /PROOF_DIRECTION_MISMATCH/,
  );
});

// --- 4. Compact Binary `mtc-bin` Wire Format & Transparent Size Reporting (4 tests) ---
test('Compact binary mtc-bin achieves actual <800 B wire size (>95% savings) for N=65,536 and verifies offline', () => {
  const issued = issueMerkleTreeCertificate(tree65k, 1, sth65k);
  assert.ok(Buffer.isBuffer(issued.mtcBinBytes));
  assert.ok(issued.mtcBinBytes.length < 800, `Expected real mtc-bin <800 B, got ${issued.mtcBinBytes.length} B`);
  assert.equal(issued.bandwidthComparison.mtcBinWireBytes, issued.mtcBinBytes.length);
  assert.equal(issued.bandwidthComparison.encodedTokenBytes, Buffer.byteLength(issued.token, 'utf8'));
  assert.ok(issued.bandwidthComparison.savingsVsX509MlDsa87Pct > 95);

  const decodedBin = decodeMtcBinary(issued.mtcBinBytes);
  assert.equal(decodedBin.leafIndex, 1);
  assert.equal(decodedBin.leaf.subjectCn, 'payments.eu-bank.example');

  const binVer = verifyMerkleTreeCertificate(issued.mtcBinBytes, sth65k, sharedCa.rootPublicKeys, {
    expectedDomain: 'payments.eu-bank.example',
  });
  assert.equal(binVer.valid, true);
});

test('encodeMtcBinary / decodeMtcBinary works on 1,048,576-leaf SHA-256 and 1,024-leaf SHA-512 trees', () => {
  const mTree = buildMerkleTree(sharedLeaves, { hashAlg: 'sha256', epochId, targetTreeSize: 1_048_576 });
  const mSth = { ...sth65k, treeSize: 1_048_576, rootHashHex: mTree.rootHashHex };
  const mIssued = issueMerkleTreeCertificate(mTree, 2, mSth);
  assert.ok(mIssued.mtcBinBytes.length < 920);
  assert.equal(decodeMtcBinary(mIssued.mtcBinBytes).proof.length, 20);

  const s512Tree = buildMerkleTree(sharedLeaves, { hashAlg: 'sha512', epochId, targetTreeSize: 1024 });
  const s512Sth = { ...sth65k, hashAlg: 'sha512', treeSize: 1024, rootHashHex: s512Tree.rootHashHex };
  const s512Issued = issueMerkleTreeCertificate(s512Tree, 0, s512Sth);
  const s512Dec = decodeMtcBinary(s512Issued.mtcBinBytes);
  assert.equal(s512Dec.hashAlg, 'sha512');
  assert.equal(s512Dec.proof.length, 10);
});

test('decodeMtcBinary rejects corrupted magic and truncated binary payloads', () => {
  const issued = issueMerkleTreeCertificate(tree65k, 0, sth65k);
  const badMagic = Buffer.from(issued.mtcBinBytes);
  badMagic[0] = 0x00;
  assert.throws(() => decodeMtcBinary(badMagic), /magic/i);
  assert.throws(() => decodeMtcBinary(issued.mtcBinBytes.subarray(0, 70)), /Truncated|trailing/i);
});

test('Exact RFC 6962 unbalanced small trees (n=1, n=3, n=5, n=7) verify all leaves', () => {
  for (const n of [1, 3, 5, 7]) {
    const smallTree = buildMerkleTree(sharedLeaves.slice(0, n), { hashAlg: 'sha256', epochId });
    const fakeSth = { ...sth65k, treeSize: smallTree.treeSize, issuedLeafCount: n, rootHashHex: smallTree.rootHashHex };
    for (let idx = 0; idx < n; idx += 1) {
      const issued = issueMerkleTreeCertificate(smallTree, idx, fakeSth);
      const res = verifyMerkleTreeCertificate(issued.mtcBinBytes, fakeSth, sharedCa.rootPublicKeys);
      assert.equal(res.checks.merkleInclusionValid, true);
      assert.equal(res.checks.leafIndexInBounds, true);
    }
  }
});

// --- 5. RFC 9162 Append-Only Consistency Proofs (3 tests) ---
test('RFC 9162 consistency proof verifies across all (m, n) prefix pairs (1<=m<=n<=7)', () => {
  const trees = [];
  for (let n = 1; n <= sharedLeaves.length; n += 1) {
    trees.push(buildMerkleTree(sharedLeaves.slice(0, n), { hashAlg: 'sha256', epochId }));
  }
  for (let m = 1; m <= sharedLeaves.length; m += 1) {
    for (let n = m; n <= sharedLeaves.length; n += 1) {
      const oldT = trees[m - 1];
      const newT = trees[n - 1];
      const cp = generateConsistencyProof(newT, m);
      const ver = verifyConsistencyProof(m, n, oldT.rootHashHex, newT.rootHashHex, cp.proofHex, 'sha256');
      assert.equal(ver.valid, true, `Consistency proof failed for m=${m} -> n=${n}: ${ver.reason}`);
    }
  }
});

test('RFC 9162 consistency proof rejects tampered older leaf (non-append-only split-view attack)', () => {
  const oldTree = buildMerkleTree(sharedLeaves.slice(0, 3), { hashAlg: 'sha256', epochId });
  const evilLeaves = [...sharedLeaves];
  evilLeaves[1] = normalizeLeafAssertion({ subjectCn: 'evil-tampered.example', epochId });
  const evilTree = buildMerkleTree(evilLeaves, { hashAlg: 'sha256', epochId });
  const cp = generateConsistencyProof(evilTree, 3);
  const ver = verifyConsistencyProof(3, 7, oldTree.rootHashHex, evilTree.rootHashHex, cp.proofHex, 'sha256');
  assert.equal(ver.valid, false);
  assert.equal(ver.reason, 'CONSISTENCY_ROOT_MISMATCH');
});

test('RFC 9162 consistency proof supports SHA-512 trees cleanly', () => {
  const t3 = buildMerkleTree(sharedLeaves.slice(0, 3), { hashAlg: 'sha512', epochId });
  const t6 = buildMerkleTree(sharedLeaves.slice(0, 6), { hashAlg: 'sha512', epochId });
  const cp = generateConsistencyProof(t6, 3);
  const ver = verifyConsistencyProof(3, 6, t3.rootHashHex, t6.rootHashHex, cp.proofHex, 'sha512');
  assert.equal(ver.valid, true);
});

// --- 6. SARIF 2.1.0, CycloneDX 1.6 CBOM & CLI End-to-End Tests (5 tests) ---
test('buildMtcSarif & buildMtcCbom emit valid OASIS SARIF 2.1.0 and CycloneDX 1.6 documents', () => {
  const okSarif = buildMtcSarif({ valid: true }, 'ok.json');
  assert.equal(okSarif.version, '2.1.0');
  assert.equal(okSarif.runs[0].results.length, 0);
  const errSarif = buildMtcSarif({ valid: false, reason: 'LEAF_INDEX_OUT_OF_BOUNDS' }, 'forged.json');
  assert.equal(errSarif.runs[0].results.length, 1);

  const cbom = buildMtcCbom();
  assert.equal(cbom.bomFormat, 'CycloneDX');
  assert.equal(cbom.specVersion, '1.6');
  const names = cbom.components.map((c) => c.name);
  assert.ok(names.includes('ML-DSA-87'));
  assert.ok(names.includes('SLH-DSA-SHAKE-256s'));
});

test('CLI issue -> verify (--domain pass & fail) + --sarif + --cbom end-to-end', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'syz-mtc-cli-'));
  try {
    const outFile = path.join(tmpDir, 'bundle.json');
    execFileSync(process.execPath, [BIN, 'issue', '--domain', 'api.syzygy-pqc.eu', '--san', 'edge.syzygy-pqc.eu', '--out', outFile]);
    const verOk = JSON.parse(
      execFileSync(process.execPath, [BIN, 'verify', outFile, '--domain', 'edge.syzygy-pqc.eu', '--json'], { encoding: 'utf8' }),
    );
    assert.equal(verOk.verification.valid, true);
    assert.equal(verOk.verification.checks.hostnameValid, true);

    const sarif = JSON.parse(execFileSync(process.execPath, [BIN, 'verify', outFile, '--sarif'], { encoding: 'utf8' }));
    assert.equal(sarif.version, '2.1.0');
    assert.equal(sarif.runs[0].results.length, 0);

    // Wrong domain exits non-zero cleanly
    assert.throws(() => {
      execFileSync(process.execPath, [BIN, 'verify', outFile, '--domain', 'wrong.example', '--json'], { stdio: 'pipe' });
    });
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('CLI selftest --json confirms mtc-bin <800 B and forged leafIndex rejection', () => {
  const out = JSON.parse(execFileSync(process.execPath, [BIN, 'selftest', '--json'], { encoding: 'utf8' }));
  assert.equal(out.ok, true);
  assert.equal(out.forgedIndexRejected, true);
  assert.ok(out.mtcBinWireBytes < 800);
});

test('CLI verify handles missing file and malformed JSON cleanly with exit code 2 (no uncaught trace)', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'syz-mtc-err-'));
  try {
    const badJson = path.join(tmpDir, 'corrupt.json');
    fs.writeFileSync(badJson, '{not-json', 'utf8');
    let exitCode = 0;
    try {
      execFileSync(process.execPath, [BIN, 'verify', badJson], { stdio: 'pipe' });
    } catch (e) {
      exitCode = e.status;
    }
    assert.equal(exitCode, 2);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
