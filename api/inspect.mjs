import { inspectAddress } from '../src/rpcInspector.mjs';

export default async function handler(req, res) {
  if (req.method !== 'POST') return res.status(405).json({ error: 'Method not allowed' });
  try {
    const body = typeof req.body === 'string' ? JSON.parse(req.body) : (req.body || {});
    const { address, cluster = 'mainnet' } = body;
    if (!address || typeof address !== 'string') return res.status(400).json({ error: 'Missing Solana address' });
    const result = await inspectAddress(address.trim(), cluster);
    return res.status(200).json(result);
  } catch (err) {
    return res.status(500).json({ error: err.message });
  }
}