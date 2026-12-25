import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { inspectAddress } from '../src/rpcInspector.mjs';
import { scanRustSource } from '../src/anchorScanner.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PORT = Number(process.env.PORT || 3777);
const HTML = fs.readFileSync(path.join(__dirname, 'index.html'), 'utf8');

function readBody(req) {
  return new Promise((resolve, reject) => {
    let data = '';
    req.on('data', (c) => { data += c; if (data.length > 500_000) reject(new Error('Body too large')); });
    req.on('end', () => resolve(data));
    req.on('error', reject);
  });
}

function sendJson(res, status, obj) {
  res.writeHead(status, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify(obj));
}

const server = http.createServer(async (req, res) => {
  try {
    if (req.method === 'GET' && req.url === '/') {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      return res.end(HTML);
    }
    if (req.method === 'POST' && req.url === '/api/inspect') {
      const { address, cluster = 'mainnet' } = JSON.parse(await readBody(req));
      if (!address || typeof address !== 'string') return sendJson(res, 400, { error: 'Missing Solana address' });
      const result = await inspectAddress(address.trim(), cluster);
      return sendJson(res, 200, result);
    }
    if (req.method === 'POST' && req.url === '/api/scan') {
      const { code, filename = 'programs/app/src/lib.rs' } = JSON.parse(await readBody(req));
      if (!code || typeof code !== 'string') return sendJson(res, 400, { error: 'Missing Rust code' });
      const findings = scanRustSource(filename, code);
      return sendJson(res, 200, { filename, findings });
    }
    sendJson(res, 404, { error: 'Not found' });
  } catch (err) {
    sendJson(res, 500, { error: err.message });
  }
});

server.listen(PORT, () => {
  console.log(`SolGuard v0.3 Web Dashboard running at http://localhost:${PORT}`);
});
