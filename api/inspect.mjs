import { inspectAddress } from '../src/rpcInspector.mjs';

const MAINNET_RPCS = [
  'https://solana-rpc.publicnode.com',
  'https://solana.drpc.org',
  'https://api.mainnet-beta.solana.com',
];
const CACHE = new Map();
const TTL_MS = 60_000;
const origFetch = globalThis.fetch.bind(globalThis);

globalThis.fetch = async (url, opts) => {
  if (typeof url === 'string' && url.includes('api.mainnet-beta.solana.com')) {
    return Promise.any(
      MAINNET_RPCS.map(async (rpc) => {
        const res = await origFetch(rpc, { ...opts, signal: AbortSignal.timeout(6000) });
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        const text = await res.text();
        const json = JSON.parse(text);
        if (json.error) throw new Error(json.error.message || 'RPC error');
        return new Response(text, { status: 200, headers: { 'Content-Type': 'application/json' } });
      })
    );
  }
  return origFetch(url, opts);
};

export default async function handler(req, res) {
  if (req.method !== 'POST') return res.status(405).json({ error: 'Method not allowed' });
  try {
    const body = typeof req.body === 'string' ? JSON.parse(req.body) : (req.body || {});
    const { address, cluster = 'mainnet' } = body;
    if (!address || typeof address !== 'string') return res.status(400).json({ error: 'Missing Solana address' });
    const key = `${cluster}:${address.trim()}`;
    const hit = CACHE.get(key);
    if (hit && Date.now() - hit.ts < TTL_MS) return res.status(200).json({ ...hit.data, cached: true });
    const result = await inspectAddress(address.trim(), cluster);
    CACHE.set(key, { ts: Date.now(), data: result });
    return res.status(200).json(result);
  } catch (err) {
    const msg = err.name === 'AggregateError' ? 'All Solana RPC endpoints busy/rate-limited — please retry.' : err.message;
    return res.status(500).json({ error: msg });
  }
}