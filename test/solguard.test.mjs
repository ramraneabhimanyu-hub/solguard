import test from 'node:test';
import assert from 'node:assert/strict';
import { analyzeAccountInfo } from '../src/rpcInspector.mjs';
import { scanRustSource, buildRepoContext, toSarif } from '../src/anchorScanner.mjs';

test('analyzeAccountInfo flags upgradeable Solana program as HIGH risk', () => {
  const prog = {
    owner: 'BPFLoaderUpgradeab1e11111111111111111111111',
    executable: true,
    lamports: 1_000_000,
    data: { parsed: { type: 'program', info: { programData: 'ProgData111' } } },
  };
  const progData = {
    data: { parsed: { info: { authority: 'AdminEOA111', slot: 12345 } } },
  };
  const res = analyzeAccountInfo('Prog111', prog, progData);
  assert.equal(res.kind, 'SOLANA_PROGRAM');
  assert.equal(res.findings[0].severity, 'HIGH');
  assert.ok(res.score < 100);
});

test('analyzeAccountInfo flags Token-2022 PermanentDelegate as CRITICAL', () => {
  const mint = {
    owner: 'TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb',
    executable: false,
    lamports: 2_000_000,
    data: {
      parsed: {
        type: 'mint',
        info: {
          decimals: 6,
          supply: '1000000',
          mintAuthority: 'MintAuth111',
          freezeAuthority: null,
          extensions: [{ extension: 'permanentDelegate', state: { delegate: 'Del111' } }],
        },
      },
    },
  };
  const res = analyzeAccountInfo('Mint111', mint);
  assert.equal(res.kind, 'TOKEN_2022_MINT');
  assert.ok(res.findings.some((f) => f.id === 'T22-001' && f.severity === 'CRITICAL'));
  assert.equal(res.riskLevel, 'CRITICAL');
});

test('scanRustSource catches Anchor bugs', () => {
  const sample = `
    pub struct Vault<'info> {
      pub raw_acc: AccountInfo<'info>,
      #[account(init_if_needed, payer = user, space = 8 + 32)]
      pub state: Account<'info, State>,
    }
    pub fn deposit(ctx: Context<Vault>, amount: u64) -> Result<()> {
      let pda = Pubkey::create_program_address(&[b"v"], ctx.program_id).unwrap();
      ctx.accounts.state.balance += amount;
      token::transfer(cpi_ctx, amount)?;
      Ok(())
    }
  `;
  const findings = scanRustSource('programs/vault/src/lib.rs', sample);
  const ids = new Set(findings.map((f) => f.id));
  assert.ok(ids.has('SG-001'));
  assert.ok(ids.has('SG-002'));
  assert.ok(ids.has('SG-003'));
  assert.ok(ids.has('SG-006'));
  assert.ok(ids.has('SG-007'));
  assert.ok(ids.has('SG-009'));
});

test('cross-file repo context suppresses remaining_accounts FP when validator exists', () => {
  const repoCtx = buildRepoContext({
    'src/checks.rs': 'pub fn validate_remaining_accounts(accs: &[AccountInfo]) -> Result<()> { Ok(()) }',
    'src/lib.rs': 'pub fn run(ctx: Context<Run>) -> Result<()> { let r = ctx.remaining_accounts; Ok(()) }',
  });
  const findings = scanRustSource('src/lib.rs', 'let r = ctx.remaining_accounts;', repoCtx);
  assert.equal(findings.some((f) => f.id === 'SG-004'), false);
});

test('toSarif outputs valid SARIF 2.1.0 structure', () => {
  const sarif = toSarif({
    root: '.',
    filesScanned: 1,
    findings: [{ id: 'SG-001', severity: 'HIGH', title: 'Test', file: 'src/lib.rs', line: 5, fix: 'Fix it' }],
  });
  assert.equal(sarif.version, '2.1.0');
  assert.equal(sarif.runs[0].results[0].ruleId, 'SG-001');
  assert.equal(sarif.runs[0].results[0].level, 'error');
});
