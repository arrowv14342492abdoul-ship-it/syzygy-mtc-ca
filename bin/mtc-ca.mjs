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
 * @syzygy-pqc/mtc-ca v1.1.0 CLI — IETF draft-ietf-plants-merkle-tree-certs-09 Private CA
 * Commands:
 *   mtc-ca selftest [--json] [--sarif] [--cbom]
 *   mtc-ca issue --domain <cn> [--san a,b] [--tree-size 65536] [--hash sha256|sha512] [--out bundle.json]
 *   mtc-ca verify <bundle.json> [--domain <expected>] [--tamper-sibling] [--tamper-leaf] [--json] [--sarif] [--cbom]
 */

import fs from 'node:fs';
import path from 'node:path';
import {
  MTC_SPEC_VERSION,
  PACKAGE_VERSION,
  buildMerkleTree,
  buildMtcCbom,
  buildMtcSarif,
  createCaIdentity,
  encodeMerkleTreeCertificate,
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

try {
  if (cmd === 'selftest') {
    const epochId = `epoch-${new Date().toISOString().slice(0, 10)}-selftest`;
    const ca = createCaIdentity({ trustAnchorName: 'SYZYGY MTC Selftest Root CA' });
    const domains = [
      'api.syzygy-pqc.eu',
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
    const sth = signTreeHead(tree, ca, { windowHours: 24 });
    const issued = issueMerkleTreeCertificate(tree, 0, sth);
    const validRes = verifyMerkleTreeCertificate(issued.mtcBinBytes, sth, ca.rootPublicKeys, {
      expectedDomain: 'api.syzygy-pqc.eu',
    });

    const tamperedSib = tamperCertificate(issued.token, 'sibling', 0);
    const sibReject = verifyMerkleTreeCertificate(tamperedSib.tamperedToken, sth, ca.rootPublicKeys);
    const tamperedLeaf = tamperCertificate(issued.token, 'leaf');
    const leafReject = verifyMerkleTreeCertificate(tamperedLeaf.tamperedToken, sth, ca.rootPublicKeys);

    // P0 regression check: mutated leafIndex/landmarkId MUST be rejected
    const forgedIndex = encodeMerkleTreeCertificate({ ...issued.certificate, leafIndex: 999999, landmarkId: 'FORGED' });
    const indexReject = verifyMerkleTreeCertificate(forgedIndex, sth, ca.rootPublicKeys);

    const bw = issued.bandwidthComparison;
    const passed =
      validRes.valid &&
      validRes.checks.mlDsa87Valid &&
      validRes.checks.slhDsa256sValid &&
      validRes.checks.merkleInclusionValid &&
      validRes.checks.hostnameValid &&
      !sibReject.valid &&
      !leafReject.valid &&
      !indexReject.valid &&
      bw.savingsVsX509MlDsa87Pct > 95;

    if (hasFlag('--sarif')) {
      console.log(JSON.stringify(buildMtcSarif(validRes, 'selftest.mtc-bin'), null, 2));
      process.exit(passed ? 0 : 1);
    }
    if (hasFlag('--cbom')) {
      console.log(JSON.stringify(buildMtcCbom(), null, 2));
      process.exit(0);
    }
    if (hasFlag('--json')) {
      console.log(
        JSON.stringify(
          {
            ok: passed,
            version: PACKAGE_VERSION,
            spec: MTC_SPEC_VERSION,
            mtcBinWireBytes: bw.mtcBinWireBytes,
            encodedJsonTokenBytes: bw.encodedTokenBytes,
            savingsVsX509MlDsa87Pct: bw.savingsVsX509MlDsa87Pct,
            jsonSavingsVsX509MlDsa87Pct: bw.jsonSavingsVsX509MlDsa87Pct,
            verifyMs: validRes.verifyMs,
            forgedIndexRejected: !indexReject.valid,
            forgedIndexReason: indexReject.reason,
          },
          null,
          2,
        ),
      );
      process.exit(passed ? 0 : 1);
    }

    console.log(`=== @syzygy-pqc/mtc-ca v${PACKAGE_VERSION} (${MTC_SPEC_VERSION}) Selftest ===`);
    console.log(`  Compact Binary Wire Format (mtc-bin, N=65,536, depth=16): ${bw.mtcBinWireBytes} B (${bw.savingsVsX509MlDsa87Pct}% smaller than 18,400 B ML-DSA-87 X.509)`);
    console.log(`  Base64URL-JSON Token (syz-mtc1.*):                        ${bw.encodedTokenBytes} B (${bw.jsonSavingsVsX509MlDsa87Pct}% smaller than 18,400 B ML-DSA-87 X.509)`);
    console.log(`  Dual-PQC STH + Deterministic Merkle Verify:               ${validRes.valid ? 'PASS' : 'FAIL'} (${validRes.verifyMs}ms)`);
    console.log(`  Forged leafIndex/landmarkId Rejection (P0 Guard):         ${!indexReject.valid ? 'PASS' : 'FAIL'} (${indexReject.reason})`);
    if (passed) {
      console.log(`[PASS] @syzygy-pqc/mtc-ca v${PACKAGE_VERSION} selftest PASSED.`);
      process.exit(0);
    }
    console.error('[FAIL] @syzygy-pqc/mtc-ca selftest FAILED');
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
      mtcBinBase64: issued.mtcBinBase64,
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
        `[ISSUED] ${domain} -> ${resolved} (mtc-bin ${issued.bandwidthComparison.mtcBinWireBytes} B / syz-mtc1 JSON ${issued.bandwidthComparison.encodedTokenBytes} B)`,
      );
    } else {
      console.log(json);
    }
    process.exit(0);
  }

  if (cmd === 'verify') {
    const filePath = args[1];
    if (!filePath || filePath.startsWith('--')) {
      console.error('Usage: mtc-ca verify <bundle.json> [--domain <expected>] [--tamper-sibling] [--tamper-leaf] [--json] [--sarif] [--cbom]');
      process.exit(2);
    }
    const resolved = path.resolve(filePath);
    if (!fs.existsSync(resolved)) {
      console.error(`Error: bundle file not found: ${resolved}`);
      process.exit(2);
    }
    let bundle;
    try {
      bundle = JSON.parse(fs.readFileSync(resolved, 'utf8'));
    } catch (parseErr) {
      console.error(`Error: invalid JSON in ${resolved}: ${parseErr instanceof Error ? parseErr.message : String(parseErr)}`);
      process.exit(2);
    }

    let targetCert = bundle.token || bundle.certificate || (bundle.mtcBinBase64 ? Buffer.from(bundle.mtcBinBase64, 'base64') : null);
    let tamperInfo = null;
    if (hasFlag('--tamper-sibling')) {
      tamperInfo = tamperCertificate(targetCert, 'sibling', 0);
      targetCert = tamperInfo.tamperedToken;
    } else if (hasFlag('--tamper-leaf')) {
      tamperInfo = tamperCertificate(targetCert, 'leaf');
      targetCert = tamperInfo.tamperedToken;
    }
    const expectedDomain = readFlag('--domain', null);
    const result = verifyMerkleTreeCertificate(targetCert, bundle.signedTreeHead, bundle.rootPublicKeys, {
      expectedDomain: expectedDomain || undefined,
    });
    if (hasFlag('--sarif')) {
      console.log(JSON.stringify(buildMtcSarif(result, filePath), null, 2));
    } else if (hasFlag('--cbom')) {
      console.log(JSON.stringify(buildMtcCbom(), null, 2));
    } else {
      console.log(JSON.stringify({ tamperInfo, verification: result }, null, 2));
    }
    process.exit(result.valid ? 0 : 1);
  }

  console.log(`@syzygy-pqc/mtc-ca v${PACKAGE_VERSION} (${MTC_SPEC_VERSION}, Apache-2.0)

Usage:
  mtc-ca selftest [--json] [--sarif] [--cbom]
  mtc-ca issue --domain <cn> [--san a,b] [--tree-size N] [--hash sha256|sha512] [--out bundle.json]
  mtc-ca verify <bundle.json> [--domain <expected>] [--tamper-sibling|--tamper-leaf] [--json] [--sarif] [--cbom]
  mtc-ca --version
`);
} catch (err) {
  console.error(`Error: ${err instanceof Error ? err.message : String(err)}`);
  process.exit(2);
}
