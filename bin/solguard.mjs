#!/usr/bin/env node
import { inspectAddress } from '../src/rpcInspector.mjs';
import { scanDirectory, toSarif } from '../src/anchorScanner.mjs';

const args = process.argv.slice(2);
const cmd = args[0];
const target = args[1];
const asJson = args.includes('--json');
const asSarif = args.includes('--sarif');
const clusterIdx = args.indexOf('--cluster');
const cluster = clusterIdx !== -1 ? args[clusterIdx + 1] : 'mainnet';

function usage() {
  console.log(`SolGuard v0.2.0 — Defensive Solana On-Chain & Anchor Security CLI

Usage:
  solguard inspect <SOLANA_ADDRESS> [--cluster mainnet|devnet] [--json]
  solguard scan <ANCHOR_PROJECT_DIR> [--json | --sarif]`);
}

async function main() {
  if (!cmd || !target || cmd === '--help' || cmd === '-h') {
    usage();
    process.exit(0);
  }

  if (cmd === 'inspect') {
    const result = await inspectAddress(target, cluster);
    if (asJson) {
      console.log(JSON.stringify(result, null, 2));
      return;
    }
    console.log(`\n=== SolGuard On-Chain Inspection (${result.cluster}) ===`);
    console.log(`Address:    ${result.address}`);
    console.log(`Type:       ${result.kind}`);
    console.log(`Safety Score: ${result.score}/100 (Risk: ${result.riskLevel})`);
    if (result.metadata.tokenStandard) {
      console.log(`Standard:   ${result.metadata.tokenStandard} | Decimals: ${result.metadata.decimals}`);
    }
    if (result.metadata.upgradeAuthority !== undefined) {
      console.log(`Upgrade Authority: ${result.metadata.upgradeAuthority || 'NONE (Immutable)'}`);
    }
    console.log('\nFindings:');
    for (const f of result.findings) {
      console.log(`  [${f.severity}] ${f.id}: ${f.message}`);
    }
    return;
  }

  if (cmd === 'scan') {
    const result = scanDirectory(target);
    if (asSarif) {
      console.log(JSON.stringify(toSarif(result), null, 2));
      return;
    }
    if (asJson) {
      console.log(JSON.stringify(result, null, 2));
      return;
    }
    console.log(`\n=== SolGuard Anchor Rust Scan (v0.2 Cross-File) ===`);
    console.log(`Directory: ${result.root}`);
    console.log(`Rust Files Scanned: ${result.filesScanned} | Findings: ${result.findings.length}\n`);
    for (const f of result.findings) {
      console.log(`[${f.severity}] ${f.id} (${f.file}:${f.line}) — ${f.title}`);
      console.log(`  Code: ${f.snippet}`);
      console.log(`  Fix:  ${f.fix}\n`);
    }
    return;
  }

  usage();
  process.exit(1);
}

main().catch((err) => {
  console.error('SolGuard Error:', err.message);
  process.exit(1);
});
