const RPC_URLS = {
  mainnet: 'https://api.mainnet-beta.solana.com',
  devnet: 'https://api.devnet.solana.com',
  testnet: 'https://api.testnet.solana.com',
};

const BPF_UPGRADEABLE = 'BPFLoaderUpgradeab1e11111111111111111111111';
const SPL_TOKEN = 'TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA';
const TOKEN_2022 = 'TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb';

async function rpcCall(rpcUrl, method, params) {
  const res = await fetch(rpcUrl, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
  });
  if (!res.ok) throw new Error(`Solana RPC HTTP ${res.status}`);
  const json = await res.json();
  if (json.error) throw new Error(`Solana RPC Error: ${json.error.message}`);
  return json.result;
}

/**
 * Pure defensive risk analyzer for parsed Solana account data (testable offline).
 */
export function analyzeAccountInfo(address, account, programDataAccount = null) {
  if (!account) {
    return {
      address,
      kind: 'NOT_FOUND',
      score: 0,
      riskLevel: 'UNKNOWN',
      findings: [{ id: 'RPC-000', severity: 'INFO', message: 'Account not found on this cluster.' }],
      metadata: {},
    };
  }

  const findings = [];
  let score = 100;
  const owner = account.owner;
  const parsed = account.data?.parsed;
  const metadata = {
    owner,
    executable: Boolean(account.executable),
    lamports: account.lamports,
    solBalance: Number((account.lamports / 1e9).toFixed(6)),
  };

  // 1. Upgradeable Solana Program Check
  if (owner === BPF_UPGRADEABLE && parsed?.type === 'program') {
    const programDataAddr = parsed.info?.programData;
    metadata.programData = programDataAddr;
    const pdInfo = programDataAccount?.data?.parsed?.info;
    const authority = pdInfo?.authority ?? null;
    metadata.upgradeAuthority = authority;
    metadata.lastDeploySlot = pdInfo?.slot ?? null;

    if (authority) {
      score -= 35;
      findings.push({
        id: 'CHAIN-001',
        severity: 'HIGH',
        message: `Program is UPGRADEABLE by authority ${authority}. Verify this is a multisig (e.g. Squads) with timelock, not a single EOA.`,
      });
    } else {
      findings.push({
        id: 'CHAIN-001',
        severity: 'PASS',
        message: 'Program upgrade authority is revoked (Immutable).',
      });
    }
    return finalize(address, 'SOLANA_PROGRAM', score, findings, metadata);
  }

  // 2. SPL Token / Token-2022 Mint Check
  if ((owner === SPL_TOKEN || owner === TOKEN_2022) && parsed?.type === 'mint') {
    const info = parsed.info || {};
    const isToken2022 = owner === TOKEN_2022;
    metadata.tokenStandard = isToken2022 ? 'Token-2022' : 'SPL-Token';
    metadata.decimals = info.decimals;
    metadata.supply = info.supply;
    metadata.mintAuthority = info.mintAuthority ?? null;
    metadata.freezeAuthority = info.freezeAuthority ?? null;

    if (info.mintAuthority) {
      score -= 25;
      findings.push({
        id: 'TOKEN-001',
        severity: 'HIGH',
        message: `Active Mint Authority (${info.mintAuthority}) can mint unlimited supply.`,
      });
    } else {
      findings.push({ id: 'TOKEN-001', severity: 'PASS', message: 'Mint Authority revoked (fixed supply).' });
    }

    if (info.freezeAuthority) {
      score -= 20;
      findings.push({
        id: 'TOKEN-002',
        severity: 'MEDIUM',
        message: `Active Freeze Authority (${info.freezeAuthority}) can freeze user token accounts.`,
      });
    } else {
      findings.push({ id: 'TOKEN-002', severity: 'PASS', message: 'Freeze Authority revoked.' });
    }

    // Token-2022 Extensions Audit
    const extensions = Array.isArray(info.extensions) ? info.extensions : [];
    metadata.extensions = extensions.map((e) => e.extension);
    for (const ext of extensions) {
      if (ext.extension === 'permanentDelegate') {
        score -= 40;
        findings.push({
          id: 'T22-001',
          severity: 'CRITICAL',
          message: `Token-2022 PermanentDelegate enabled (${ext.state?.delegate || 'unknown'}) — delegate can transfer/burn tokens from ANY holder account.`,
        });
      } else if (ext.extension === 'transferHook') {
        score -= 15;
        findings.push({
          id: 'T22-002',
          severity: 'MEDIUM',
          message: `Token-2022 TransferHook enabled (program: ${ext.state?.programId || 'unknown'}) — external program executes on every transfer; verify CPI & DoS safety.`,
        });
      } else if (ext.extension === 'transferFeeConfig') {
        score -= 10;
        findings.push({
          id: 'T22-003',
          severity: 'LOW',
          message: 'Token-2022 TransferFeeConfig enabled — integrating DeFi protocols must use transfer_checked and account for net received balance.',
        });
      }
    }

    return finalize(address, isToken2022 ? 'TOKEN_2022_MINT' : 'SPL_TOKEN_MINT', score, findings, metadata);
  }

  findings.push({
    id: 'CHAIN-000',
    severity: 'INFO',
    message: `Standard account owned by ${owner} (executable=${metadata.executable}).`,
  });
  return finalize(address, 'ACCOUNT', score, findings, metadata);
}

function finalize(address, kind, rawScore, findings, metadata) {
  const score = Math.max(0, Math.min(100, rawScore));
  const hasCritical = findings.some((f) => f.severity === 'CRITICAL');
  const riskLevel = hasCritical || score < 35 ? 'CRITICAL' : score < 60 ? 'HIGH' : score < 85 ? 'MEDIUM' : 'LOW';
  return { address, kind, score, riskLevel, findings, metadata };
}

export async function inspectAddress(address, cluster = 'mainnet', customRpc = null) {
  const rpcUrl = customRpc || RPC_URLS[cluster] || RPC_URLS.mainnet;
  const res = await rpcCall(rpcUrl, 'getAccountInfo', [address, { encoding: 'jsonParsed' }]);
  const account = res?.value || null;
  let programDataAccount = null;

  if (account?.owner === BPF_UPGRADEABLE && account?.data?.parsed?.type === 'program') {
    const pdAddr = account.data.parsed.info?.programData;
    if (pdAddr) {
      const pdRes = await rpcCall(rpcUrl, 'getAccountInfo', [pdAddr, { encoding: 'jsonParsed' }]);
      programDataAccount = pdRes?.value || null;
    }
  }

  return { cluster, rpcUrl, ...analyzeAccountInfo(address, account, programDataAccount) };
}

