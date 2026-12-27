import { createServer } from 'node:http';
import { readFile } from 'node:fs/promises';
import { extname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { CURATED_INCIDENTS, verifyPatchedCode } from './src/analyzer.mjs';
import { NEBIUS_BASE_URL, NEBIUS_MODELS, runPatchProofPipeline } from './src/nebius-client.mjs';

const ROOT = resolve(fileURLToPath(new URL('.', import.meta.url)));
const PUBLIC_DIR = join(ROOT, 'public');
const PORT = Number(process.env.PORT || 3188);

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.mjs': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
};

function sendJson(res, status, data) {
  const body = JSON.stringify(data, null, 2);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
  });
  res.end(body);
}

async function readBody(req) {
  const chunks = [];
  let bytes = 0;
  for await (const ch of req) {
    bytes += ch.length;
    if (bytes > 512 * 1024) throw new Error('Payload too large');
    chunks.push(ch);
  }
  const raw = Buffer.concat(chunks).toString('utf8').trim();
  return raw ? JSON.parse(raw) : {};
}

export function createPatchProofServer() {
  return createServer(async (req, res) => {
    const url = new URL(req.url || '/', `http://${req.headers.host || '127.0.0.1'}`);

    if (url.pathname === '/health' && req.method === 'GET') {
      return sendJson(res, 200, {
        ok: true,
        service: 'patchproof-nebius-ai',
        nebiusEndpoint: NEBIUS_BASE_URL,
        models: NEBIUS_MODELS,
        hasServerNebiusKey: Boolean(process.env.NEBIUS_API_KEY),
        hasServerTavilyKey: Boolean(process.env.TAVILY_API_KEY),
      });
    }

    if (url.pathname === '/api/incidents' && req.method === 'GET') {
      return sendJson(res, 200, { ok: true, incidents: CURATED_INCIDENTS });
    }

    if (url.pathname === '/api/analyze' && req.method === 'POST') {
      try {
        const body = await readBody(req);
        const result = await runPatchProofPipeline(body);
        return sendJson(res, result.ok ? 200 : 400, result);
      } catch (err) {
        return sendJson(res, 500, { ok: false, error: err?.message || String(err) });
      }
    }

    if (url.pathname === '/api/verify-patch' && req.method === 'POST') {
      try {
        const body = await readBody(req);
        const result = verifyPatchedCode(body.originalCode, body.patchedCode, body.incidentId || '');
        return sendJson(res, 200, result);
      } catch (err) {
        return sendJson(res, 400, { ok: false, error: err?.message || String(err) });
      }
    }

    // Serve static frontend files cleanly (prevent path traversal)
    const rel = url.pathname === '/' ? 'index.html' : url.pathname.replace(/^\/+/, '');
    const target = resolve(PUBLIC_DIR, rel);
    if (!target.startsWith(PUBLIC_DIR)) {
      return sendJson(res, 403, { error: 'Forbidden' });
    }
    try {
      const buf = await readFile(target);
      res.writeHead(200, { 'Content-Type': MIME[extname(target)] || 'application/octet-stream' });
      res.end(buf);
    } catch {
      res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.end('Not found');
    }
  });
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const srv = createPatchProofServer();
  srv.listen(PORT, '127.0.0.1', () => {
    console.log(`PatchProof listening on http://127.0.0.1:${PORT}`);
  });
}
