import { scanRustSource } from '../src/anchorScanner.mjs';

export default async function handler(req, res) {
  if (req.method !== 'POST') return res.status(405).json({ error: 'Method not allowed' });
  try {
    const body = typeof req.body === 'string' ? JSON.parse(req.body) : (req.body || {});
    const { code, filename = 'programs/app/src/lib.rs' } = body;
    if (!code || typeof code !== 'string') return res.status(400).json({ error: 'Missing Rust code' });
    const findings = scanRustSource(filename, code);
    return res.status(200).json({ filename, findings });
  } catch (err) {
    return res.status(500).json({ error: err.message });
  }
}