#!/usr/bin/env node
/* SYZYGY_W87_LICENSE_PLG_HOOK */
import {
  resolveSyzygyLicense as __syzResolveLic,
  verifySyzygyLicenseOffline as __syzVerifyLic,
  formatCiAttestationBadge as __syzFmtBadge,
  emitProUpgradeCta as __syzEmitCta,
} from './_syzygyLicenseClient.mjs';
try {
  const __syzArgv = process.argv.slice(2);
  const __syzJson = __syzArgv.includes('--json') || __syzArgv.includes('--sarif') || __syzArgv.some((a) => a.startsWith('--format=json') || a.startsWith('--format=sarif'));
  const __syzQuiet = __syzArgv.includes('--quiet') || process.env.SYZYGY_QUIET === '1';
  const __syzLic = __syzResolveLic(__syzArgv, process.env);
  if (__syzLic.present && __syzLic.certificate) {
    const __syzV = __syzVerifyLic(__syzLic.certificate, { crlObj: __syzLic.crl, env: process.env });
    const __syzBadge = __syzFmtBadge(__syzV);
    if (__syzBadge && !__syzJson && !__syzQuiet) process.stderr.write(`${__syzBadge}\n`);
  }
  process.on('exit', (code) => {
    try {
      __syzEmitCta({ pkgSlug: 'mtc-ca', starterSkuId: 'syz-pqc-radar-mtc-starter-mo', cliffSlug: 'cnsa2-cra-nis2-jan1', quiet: __syzQuiet, jsonMode: __syzJson, exitCode: typeof code === 'number' ? code : 0 });
    } catch {}
  });
} catch {}
/* END_SYZYGY_W87_LICENSE_PLG_HOOK */
/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * @syzygy-pqc/mtc-ca CLI — IETF draft-ietf-plants-merkle-tree-certs-09 Private CA
 * Commands:
 *   mtc-ca selftest                                     Run full Dual-PQC STH + inclusion proof + tamper rejection test
 *   mtc-ca issue --domain <cn> [--san a,b] [--tree-size 65536] [--hash sha256|sha512] [--out bundle.json]
 *   mtc-ca verify <bundle.json> [--tamper-sibling] [--tamper-leaf]
 */

import fs from 'node:fs';
import path from 'node:path';
import {
  MTC_SPEC_VERSION,
  PACKAGE_VERSION,
  buildMerkleTree,
  createCaIdentity,
  issueMerkleTreeCertificate,
  normalizeLeafAssertion,
  signTreeHead,
  tamperCertificate,
  verifyMerkleTreeCertificate,
} from '../src/index.mjs';

const args = process.argv.slice(2);
const cmd = args[0] || '--help';

function readFlag(name, fallback = null) {
  const idx = args.indexOf(name);
  if (idx === -1 || idx + 1 >= args.length) return fallback;
  return args[idx + 1];
}

function hasFlag(name) {
  return args.includes(name);
}

if (cmd === '-v' || cmd === '--version') {
  console.log(PACKAGE_VERSION);
  process.exit(0);
}

if (cmd === 'selftest') {
  const epochId = `epoch-${new Date().toISOString().slice(0, 10)}-selftest`;
  console.log(`=== @syzygy-pqc/mtc-ca v${PACKAGE_VERSION} (${MTC_SPEC_VERSION}) Selftest ===`);
  console.log('[1/5] Generating Dual-PQC Root CA Identity (FIPS 204 ML-DSA-87 + FIPS 205 SLH-DSA-SHAKE-256s)...');
  const ca = createCaIdentity({ trustAnchorName: 'SYZYGY MTC Selftest Root CA' });

  console.log('[2/5] Building domain-separated RFC 6962 / IETF MTC batch tree (65,536 leaf epoch, depth=16)...');
  const domains = [
    'api.syzygy-pqc.com',
    'edge.payments-eu.example',
    'acme.nordic-bank.example',
    'tls.cloud-mesh.example',
    'id.benelux-fintech.example',
    'vault.clearing-house.example',
    'cdn.sovereign-web.example',
    'mail.enterprise-pki.example',
  ];
  const leaves = domains.map((d) =>
    normalizeLeafAssertion({
      subjectCn: d,
      sanDns: [d, `www.${d}`],
      epochId,
    }),
  );
  const tree = buildMerkleTree(leaves, { hashAlg: 'sha256', epochId, targetTreeSize: 65536 });

  console.log('[3/5] Signing Merkle Tree Root (Landmark / STH) with BOTH ML-DSA-87 (4,627 B) + SLH-DSA-SHAKE-256s (29,792 B)...');
  const sth = signTreeHead(tree, ca, { windowHours: 24 });

  console.log('[4/5] Issuing compact MerkleTreeCertificate (syz-mtc1.*) & running offline verification...');
  const issued = issueMerkleTreeCertificate(tree, 0, sth);
  const validRes = verifyMerkleTreeCertificate(issued.token, sth, ca.rootPublicKeys);

  console.log('[5/5] Testing 1-byte sibling hash tamper & 1-byte leaf assertion tamper rejection...');
  const tamperedSib = tamperCertificate(issued.token, 'sibling', 0);
  const sibReject = verifyMerkleTreeCertificate(tamperedSib.tamperedToken, sth, ca.rootPublicKeys);

  const tamperedLeaf = tamperCertificate(issued.token, 'leaf');
  const leafReject = verifyMerkleTreeCertificate(tamperedLeaf.tamperedToken, sth, ca.rootPublicKeys);

  const bw = issued.bandwidthComparison;
  console.log('');
  console.log('--- TLS 1.3 Handshake Byte Savings ---');
  console.log(`  IETF MTC Wire Size (N=${tree.treeSize.toLocaleString('en-US')}, depth=${bw.proofDepth}): ${bw.mtcTlsWireBytes} B`);
  console.log(`  Classical ECDSA P-256 3-cert X.509 chain:      ${bw.classicalEcdsaP256ChainBytes} B`);
  console.log(`  Raw FIPS 204 ML-DSA-87 3-cert X.509 chain:     ${bw.rawMlDsa87X509ChainBytes} B`);
  console.log(`  Dual-PQC (ML-DSA-87 + SLH-DSA-256s) X.509:     ${bw.dualPqcX509ChainBytes} B`);
  console.log(`  Savings vs Raw ML-DSA-87 X.509:                -${bw.savingsVsX509MlDsa87Bytes} B (${bw.savingsVsX509MlDsa87Pct}% smaller!)`);
  console.log(`  Savings vs Dual-PQC X.509:                     -${bw.savingsVsDualPqcX509Bytes} B (${bw.savingsVsDualPqcX509Pct}% smaller!)`);
  console.log(`  Fits single TCP Initial CWND (14,600 B):       ${bw.fitsSingleTcpInitCwnd ? 'YES' : 'NO'}`);
  console.log('');

  if (
    validRes.valid &&
    validRes.checks.mlDsa87Valid &&
    validRes.checks.slhDsa256sValid &&
    validRes.checks.merkleInclusionValid &&
    !sibReject.valid &&
    sibReject.reason === 'MERKLE_ROOT_MISMATCH' &&
    !leafReject.valid &&
    leafReject.reason === 'MERKLE_ROOT_MISMATCH' &&
    bw.savingsVsX509MlDsa87Pct > 95
  ) {
    console.log(
      `[PASS] @syzygy-pqc/mtc-ca v${PACKAGE_VERSION} selftest PASSED ` +
        `(Dual-PQC STH verified in ${validRes.verifyMs}ms, 1-byte sibling & leaf tampers rejected, ${bw.savingsVsX509MlDsa87Pct}% TLS size savings).`,
    );
    process.exit(0);
  }

  console.error('[FAIL] @syzygy-pqc/mtc-ca selftest FAILED:', { validRes, sibReject, leafReject, bw });
  process.exit(1);
}

if (cmd === 'issue') {
  const domain = readFlag('--domain', readFlag('-d', 'api.example.com'));
  const sanRaw = readFlag('--san', '');
  const sanDns = sanRaw
    ? sanRaw
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean)
    : [domain];
  const treeSize = Number(readFlag('--tree-size', '65536')) || 65536;
  const hashAlg = readFlag('--hash', 'sha256');
  const outPath = readFlag('--out', null);
  const epochId = `epoch-${new Date().toISOString().slice(0, 10)}-001`;

  const ca = createCaIdentity({ trustAnchorName: 'SYZYGY CLI MTC Private Root CA' });
  const leaves = [
    normalizeLeafAssertion({ subjectCn: domain, sanDns, epochId }),
    normalizeLeafAssertion({ subjectCn: `ocsp-free.${domain}`, epochId }),
  ];
  const tree = buildMerkleTree(leaves, { hashAlg, epochId, targetTreeSize: treeSize });
  const sth = signTreeHead(tree, ca, { windowHours: 24 });
  const issued = issueMerkleTreeCertificate(tree, 0, sth);

  const bundle = {
    spec: MTC_SPEC_VERSION,
    packageVersion: PACKAGE_VERSION,
    token: issued.token,
    certificate: issued.certificate,
    signedTreeHead: sth,
    rootPublicKeys: ca.rootPublicKeys,
    bandwidthComparison: issued.bandwidthComparison,
  };

  const json = JSON.stringify(bundle, null, 2);
  if (outPath) {
    const resolved = path.resolve(outPath);
    fs.writeFileSync(resolved, json, 'utf8');
    console.log(
      `[ISSUED] ${domain} -> ${resolved} (${issued.bandwidthComparison.mtcTlsWireBytes} B TLS wire size, ` +
        `${issued.bandwidthComparison.savingsVsX509MlDsa87Pct}% smaller than raw ML-DSA-87 X.509)`,
    );
  } else {
    console.log(json);
  }
  process.exit(0);
}

if (cmd === 'verify') {
  const filePath = args[1];
  if (!filePath || filePath.startsWith('--')) {
    console.error('Usage: mtc-ca verify <bundle.json> [--tamper-sibling] [--tamper-leaf]');
    process.exit(1);
  }
  const raw = fs.readFileSync(path.resolve(filePath), 'utf8');
  const bundle = JSON.parse(raw);
  let targetCert = bundle.token || bundle.certificate;
  let tamperInfo = null;
  if (hasFlag('--tamper-sibling')) {
    tamperInfo = tamperCertificate(targetCert, 'sibling', 0);
    targetCert = tamperInfo.tamperedToken;
  } else if (hasFlag('--tamper-leaf')) {
    tamperInfo = tamperCertificate(targetCert, 'leaf');
    targetCert = tamperInfo.tamperedToken;
  }
  const result = verifyMerkleTreeCertificate(targetCert, bundle.signedTreeHead, bundle.rootPublicKeys);
  console.log(JSON.stringify({ tamperInfo, verification: result }, null, 2));
  process.exit(result.valid ? 0 : 1);
}

console.log(`@syzygy-pqc/mtc-ca v${PACKAGE_VERSION} (${MTC_SPEC_VERSION}, Apache-2.0)

Usage:
  mtc-ca selftest                                           Run Dual-PQC STH + Merkle proof + tamper rejection test
  mtc-ca issue --domain <cn> [--san a,b] [--tree-size N]    Issue compact syz-mtc1.* certificate + Dual-PQC STH bundle
               [--hash sha256|sha512] [--out bundle.json]
  mtc-ca verify <bundle.json> [--tamper-sibling|--tamper-leaf]  Offline verify Dual-PQC STH + Merkle inclusion proof
  mtc-ca --version                                          Print package version
`);
