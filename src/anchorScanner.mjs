import fs from 'node:fs';
import path from 'node:path';

const SKIP_DIRS = new Set(['target', 'node_modules', '.git', 'dist', 'build']);

const RULES = [
  {
    id: 'SG-001',
    severity: 'HIGH',
    title: 'Unchecked AccountInfo / UncheckedAccount without /// CHECK comment',
    check(lines, i) {
      if (!/\b(AccountInfo|UncheckedAccount)\s*</.test(lines[i])) return false;
      const prev = lines.slice(Math.max(0, i - 3), i).join('\n');
      return !/\/\/\/\s*CHECK:/i.test(prev);
    },
    fix: 'Use typed Anchor Account<T> / Signer<\'info>, or validate owner/key explicitly and document with /// CHECK:.',
  },
  {
    id: 'SG-002',
    severity: 'HIGH',
    title: 'init_if_needed re-initialization risk',
    check(lines, i) {
      return /\binit_if_needed\b/.test(lines[i]);
    },
    fix: 'Guard against re-initialization attacks by checking an explicit initialized flag or using separate init vs update instructions.',
  },
  {
    id: 'SG-003',
    severity: 'HIGH',
    title: 'Non-canonical PDA derivation via create_program_address',
    check(lines, i) {
      return /\bcreate_program_address\s*\(/.test(lines[i]);
    },
    fix: 'Derive canonical bump with Pubkey::find_program_address or Anchor seeds + bump constraints.',
  },
  {
    id: 'SG-004',
    severity: 'HIGH',
    title: 'Unvalidated ctx.remaining_accounts usage',
    check(lines, i, repoCtx) {
      if (!/\bremaining_accounts\b/.test(lines[i])) return false;
      const nearby = lines.slice(Math.max(0, i - 4), Math.min(lines.length, i + 10)).join('\n');
      const hasLocalCheck = /require_keys_eq!|\.owner\s*==|\.key\(\)\s*==|try_deserialize/.test(nearby);
      return !hasLocalCheck && !repoCtx.hasRemainingAccountValidator;
    },
    fix: 'Explicitly verify owner, key, discriminator, and signer/writable flags for every remaining_account.',
  },
  {
    id: 'SG-005',
    severity: 'HIGH',
    title: 'Raw CPI invoke / invoke_signed without program ID check',
    check(lines, i, repoCtx) {
      if (!/\binvoke(_signed)?\s*\(/.test(lines[i])) return false;
      const nearby = lines.slice(Math.max(0, i - 10), Math.min(lines.length, i + 3)).join('\n');
      const hasIdCheck = /require_keys_eq!|program_id\s*==|spl_token|system_program::ID/.test(nearby);
      return !hasIdCheck && !repoCtx.hasCpiProgramGuard;
    },
    fix: 'Verify the target program ID against an expected constant before invoking CPI to prevent arbitrary CPI spoofing.',
  },
  {
    id: 'SG-006',
    severity: 'MEDIUM',
    title: 'Unchecked arithmetic on balance/amount/lamport state',
    check(lines, i) {
      return /\b(amount|balance|lamports|shares|supply|margin|debt|fee|reward)\w*\s*(\+=|-=|\*=)/.test(lines[i]);
    },
    fix: 'Use checked_add(), checked_sub(), checked_mul() (or saturating_*) to prevent overflow/underflow.',
  },
  {
    id: 'SG-007',
    severity: 'MEDIUM',
    title: 'Legacy SPL token::transfer instead of transfer_checked',
    check(lines, i) {
      return /\btoken::transfer\s*\(/.test(lines[i]);
    },
    fix: 'Use token_interface::transfer_checked for Token-2022 compatibility, decimal verification, and transfer-fee safety.',
  },
  {
    id: 'SG-008',
    severity: 'MEDIUM',
    title: 'Predictable on-chain randomness using Clock',
    check(lines, i) {
      return /\b(unix_timestamp|slot)\b/.test(lines[i]) && /%/.test(lines[i]);
    },
    fix: 'Use a verifiable randomness oracle (e.g. Switchboard VRF / Orao) instead of Clock modulo.',
  },
  {
    id: 'SG-009',
    severity: 'LOW',
    title: 'unwrap() in Rust program code (DoS / panic risk)',
    check(lines, i) {
      return /\.unwrap\(\)/.test(lines[i]) && !/^\s*\/\//.test(lines[i]);
    },
    fix: 'Replace .unwrap() with proper Anchor error handling (.ok_or(ErrorCode::...)?) to avoid unexpected panics.',
  },
];

export function buildRepoContext(filesMap) {
  const all = Object.values(filesMap).join('\n');
  return {
    hasRemainingAccountValidator: /fn\s+validate_remaining_accounts\b/.test(all),
    hasCpiProgramGuard: /fn\s+verify_cpi_program\b/.test(all),
    totalFiles: Object.keys(filesMap).length,
  };
}

export function scanRustSource(filePath, content, repoCtx = {}) {
  const lines = content.split(/\r?\n/);
  const findings = [];
  for (let i = 0; i < lines.length; i++) {
    for (const rule of RULES) {
      if (rule.check(lines, i, repoCtx)) {
        findings.push({
          id: rule.id,
          severity: rule.severity,
          title: rule.title,
          file: filePath,
          line: i + 1,
          snippet: lines[i].trim().slice(0, 120),
          fix: rule.fix,
        });
      }
    }
  }
  return findings;
}

export function scanDirectory(targetDir) {
  const root = path.resolve(targetDir);
  const filesMap = {};

  function walk(dir) {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      if (SKIP_DIRS.has(entry.name)) continue;
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        walk(full);
      } else if (entry.name.endsWith('.rs')) {
        const rel = path.relative(root, full);
        filesMap[rel] = fs.readFileSync(full, 'utf8');
      }
    }
  }

  walk(root);
  const repoCtx = buildRepoContext(filesMap);
  const findings = [];
  for (const [rel, content] of Object.entries(filesMap)) {
    findings.push(...scanRustSource(rel, content, repoCtx));
  }
  return { root, filesScanned: repoCtx.totalFiles, findings };
}

export function toSarif(scanResult) {
  const sevMap = { CRITICAL: 'error', HIGH: 'error', MEDIUM: 'warning', LOW: 'note' };
  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'SolGuard',
            version: '0.2.0',
            informationUri: 'https://github.com/ramraneabhimanyu-hub/solguard',
            rules: RULES.map((r) => ({
              id: r.id,
              shortDescription: { text: r.title },
              help: { text: r.fix },
            })),
          },
        },
        results: scanResult.findings.map((f) => ({
          ruleId: f.id,
          level: sevMap[f.severity] || 'warning',
          message: { text: `${f.title} — ${f.fix}` },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: f.file.replace(/\\/g, '/') },
                region: { startLine: f.line },
              },
            },
          ],
        })),
      },
    ],
  };
}
