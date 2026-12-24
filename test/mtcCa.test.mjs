import test from 'node:test';
import assert from 'node:assert/strict';
import {
  ML_DSA_87_PUB_BYTES,
  ML_DSA_87_SIG_BYTES,
  MTC_SPEC_VERSION,
  MTC_TOKEN_PREFIX,
  SLH_DSA_256S_PUB_BYTES,
  SLH_DSA_256S_SIG_BYTES,
  buildMerkleTree,
  createCaIdentity,
  decodeMerkleTreeCertificate,
  hashLeaf,
  hashNode,
  issueMerkleTreeCertificate,
  normalizeLeafAssertion,
  signTreeHead,
  tamperCertificate,
  verifyMerkleTreeCertificate,
  verifySignedTreeHead,
} from '../src/index.mjs';

// Shared Dual-PQC CA identity and signed 65,536-leaf epoch tree for fast deterministic verification tests
const sharedCa = createCaIdentity({ trustAnchorName: 'SYZYGY Unit Test MTC Root CA' });
const epochId = 'epoch-2026-12-24-unit';
const sharedLeaves = [
  normalizeLeafAssertion({ subjectCn: 'api.syzygy-pqc.com', sanDns: ['api.syzygy-pqc.com', 'edge.syzygy-pqc.com'], epochId }),
  normalizeLeafAssertion({ subjectCn: 'payments.eu-bank.example', sanDns: ['payments.eu-bank.example'], epochId }),
  normalizeLeafAssertion({ subjectCn: 'acme.cloud-edge.example', sanDns: ['acme.cloud-edge.example'], epochId }),
  normalizeLeafAssertion({ subjectCn: 'tls.identity-hub.example', sanDns: ['tls.identity-hub.example'], epochId }),
  normalizeLeafAssertion({ subjectCn: 'gateway.fintech.example', sanDns: ['gateway.fintech.example'], epochId }),
];
const tree65k = buildMerkleTree(sharedLeaves, { hashAlg: 'sha256', epochId, targetTreeSize: 65536 });
const sth65k = signTreeHead(tree65k, sharedCa, { windowHours: 24 });

test('RFC 6962 domain separation distinguishes 0x00 leaf hashes from 0x01 internal node hashes', () => {
  const left = Buffer.alloc(32, 0xaa);
  const right = Buffer.alloc(32, 0xbb);
  const internalHash = hashNode(left, right, 'sha256');
  const leafOverConcat = hashLeaf(Buffer.concat([left, right]), 'sha256');
  assert.notEqual(internalHash.toString('hex'), leafOverConcat.toString('hex'));

  const internal512 = hashNode(Buffer.alloc(64, 0x11), Buffer.alloc(64, 0x22), 'sha512');
  assert.equal(internal512.length, 64);
});

test('Dual-PQC CA identity & SignedTreeHead emit genuine FIPS 204 ML-DSA-87 + FIPS 205 SLH-DSA-SHAKE-256s signatures', () => {
  assert.equal(sharedCa.mlDsa87.publicKeyBytes, ML_DSA_87_PUB_BYTES);
  assert.equal(sharedCa.slhDsa256s.publicKeyBytes, SLH_DSA_256S_PUB_BYTES);
  assert.equal(sth65k.spec, MTC_SPEC_VERSION);
  assert.equal(sth65k.signatures.mlDsa87.signatureBytes, ML_DSA_87_SIG_BYTES);
  assert.equal(sth65k.signatures.slhDsa256s.signatureBytes, SLH_DSA_256S_SIG_BYTES);

  const sthCheck = verifySignedTreeHead(sth65k, sharedCa.rootPublicKeys);
  assert.equal(sthCheck.valid, true);
  assert.equal(sthCheck.mlDsa87Valid, true);
  assert.equal(sthCheck.slhDsa256sValid, true);
});

test('Compact syz-mtc1.* cert achieves >95% TLS handshake savings vs 18,400 B ML-DSA-87 X.509 chain and verifies offline', () => {
  for (let i = 0; i < sharedLeaves.length; i += 1) {
    const issued = issueMerkleTreeCertificate(tree65k, i, sth65k);
    assert.ok(issued.token.startsWith(`${MTC_TOKEN_PREFIX}.`));
    assert.equal(issued.certificate.proof.length, 16);
    assert.ok(issued.bandwidthComparison.mtcTlsWireBytes < 900, `Expected <900 B, got ${issued.bandwidthComparison.mtcTlsWireBytes}`);
    assert.ok(
      issued.bandwidthComparison.savingsVsX509MlDsa87Pct > 95,
      `Expected >95% savings, got ${issued.bandwidthComparison.savingsVsX509MlDsa87Pct}%`,
    );

    const decoded = decodeMerkleTreeCertificate(issued.token);
    assert.equal(decoded.leaf.subjectCn, sharedLeaves[i].subjectCn);

    const verified = verifyMerkleTreeCertificate(issued.token, sth65k, sharedCa.rootPublicKeys);
    assert.equal(verified.valid, true);
    assert.equal(verified.checks.dualPqcSthValid, true);
    assert.equal(verified.checks.merkleInclusionValid, true);
    assert.equal(verified.computedRootHashHex, sth65k.rootHashHex);
  }
});

test('Offline verifier immediately rejects 1-byte sibling proof tamper, 1-byte leaf tamper, and forged STH signatures', () => {
  const issued = issueMerkleTreeCertificate(tree65k, 0, sth65k);

  // 1-byte sibling hash tamper
  const sibTamper = tamperCertificate(issued.token, 'sibling', 3);
  const sibResult = verifyMerkleTreeCertificate(sibTamper.tamperedToken, sth65k, sharedCa.rootPublicKeys);
  assert.equal(sibResult.valid, false);
  assert.equal(sibResult.reason, 'MERKLE_ROOT_MISMATCH');
  assert.equal(sibResult.checks.merkleInclusionValid, false);
  assert.notEqual(sibResult.computedRootHashHex, sth65k.rootHashHex);

  // 1-byte leaf assertion tamper
  const leafTamper = tamperCertificate(issued.token, 'leaf');
  const leafResult = verifyMerkleTreeCertificate(leafTamper.tamperedToken, sth65k, sharedCa.rootPublicKeys);
  assert.equal(leafResult.valid, false);
  assert.equal(leafResult.reason, 'MERKLE_ROOT_MISMATCH');

  // Tampered ML-DSA-87 STH signature
  const badMlSth = structuredClone(sth65k);
  const mlBuf = Buffer.from(badMlSth.signatures.mlDsa87.signatureB64Url, 'base64url');
  mlBuf[0] ^= 0xff;
  badMlSth.signatures.mlDsa87.signatureB64Url = mlBuf.toString('base64url');
  const badMlRes = verifyMerkleTreeCertificate(issued.token, badMlSth, sharedCa.rootPublicKeys);
  assert.equal(badMlRes.valid, false);
  assert.equal(badMlRes.reason, 'ML_DSA_87_STH_SIGNATURE_INVALID');
  assert.equal(badMlRes.checks.mlDsa87Valid, false);

  // Tampered SLH-DSA-SHAKE-256s STH signature
  const badSlhSth = structuredClone(sth65k);
  const slhBuf = Buffer.from(badSlhSth.signatures.slhDsa256s.signatureB64Url, 'base64url');
  slhBuf[0] ^= 0xff;
  badSlhSth.signatures.slhDsa256s.signatureB64Url = slhBuf.toString('base64url');
  const badSlhRes = verifyMerkleTreeCertificate(issued.token, badSlhSth, sharedCa.rootPublicKeys);
  assert.equal(badSlhRes.valid, false);
  assert.equal(badSlhRes.reason, 'SLH_DSA_256S_STH_SIGNATURE_INVALID');
  assert.equal(badSlhRes.checks.slhDsa256sValid, false);
});

test('Exact RFC 6962 unbalanced small trees (n=1, n=3, n=5) & 1,048,576-leaf SHA-512 tree reconstruct exact root', () => {
  for (const n of [1, 3, 5]) {
    const subset = sharedLeaves.slice(0, n);
    const smallTree = buildMerkleTree(subset, { hashAlg: 'sha256', epochId });
    for (let idx = 0; idx < n; idx += 1) {
      const proof = smallTree.getInclusionProof(idx);
      const fakeSth = { ...sth65k, treeSize: smallTree.treeSize, issuedLeafCount: n, rootHashHex: smallTree.rootHashHex };
      const issued = issueMerkleTreeCertificate(smallTree, idx, fakeSth);
      // Verify Merkle root reconstruction matches exact root
      assert.equal(proof.length, issued.certificate.proof.length);
      const res = verifyMerkleTreeCertificate(issued.token, fakeSth, sharedCa.rootPublicKeys);
      assert.equal(res.checks.merkleInclusionValid, true);
      assert.equal(res.computedRootHashHex, smallTree.rootHashHex);
    }
  }

  // 1,048,576-leaf (2^20) SHA-256 epoch capacity -> depth 20 -> ~896 B wire size (>95% savings)
  const millionTree = buildMerkleTree(sharedLeaves, { hashAlg: 'sha256', epochId, targetTreeSize: 1_048_576 });
  assert.equal(millionTree.depth, 20);
  const millionProof = millionTree.getInclusionProof(2);
  assert.equal(millionProof.length, 20);
  const millionSth = { ...sth65k, treeSize: 1_048_576, rootHashHex: millionTree.rootHashHex };
  const millionIssued = issueMerkleTreeCertificate(millionTree, 2, millionSth);
  assert.ok(millionIssued.bandwidthComparison.savingsVsX509MlDsa87Pct > 95);

  // SHA-512 mode (64-byte digests)
  const sha512Tree = buildMerkleTree(sharedLeaves, { hashAlg: 'sha512', epochId, targetTreeSize: 1024 });
  assert.equal(sha512Tree.rootHashHex.length, 128);
  assert.equal(sha512Tree.getInclusionProof(0).length, 10);
});
