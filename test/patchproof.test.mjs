import test from 'node:test';
import assert from 'node:assert/strict';
import { CURATED_INCIDENTS, scanCodeStatic, verifyPatchedCode } from '../src/analyzer.mjs';
import { runPatchProofPipeline } from '../src/nebius-client.mjs';
import { createPatchProofServer } from '../server.mjs';

test('static analyzer flags all 4 curated production security incidents', () => {
  for (const inc of CURATED_INCIDENTS) {
    const scan = scanCodeStatic(inc.code);
    assert.ok(scan.findingCount >= 1, `Expected >=1 finding on ${inc.id}`);
    assert.ok(scan.riskScore >= 24, `Expected elevated riskScore on ${inc.id}`);
  }
});

test('all 4 curated hardened patches clear 100% of static & exploit invariants', () => {
  for (const inc of CURATED_INCIDENTS) {
    const res = verifyPatchedCode(inc.code, inc.patchedCode, inc.id);
    assert.equal(res.verdict, 'APPROVED_VERIFIED', `Expected APPROVED_VERIFIED on ${inc.id}`);
    assert.equal(res.after.findingCount, 0, `Expected 0 post-patch findings on ${inc.id}`);
    assert.equal(res.passedCount, res.totalAssertions);
  }
});

test('3-stage Nebius Token Factory pipeline returns verified diff & cost telemetry', async () => {
  const out = await runPatchProofPipeline({ incidentId: 'inc-ssrf-webhook' });
  assert.equal(out.ok, true);
  assert.equal(out.verification.verdict, 'APPROVED_VERIFIED');
  assert.equal(out.stages.length, 3);
  assert.match(out.wirePayload.endpoint, /api\.tokenfactory\.nebius\.com\/v1\/chat\/completions/);
  assert.ok(out.economics.savingsPct >= 80);
});

test('HTTP server exposes /health, /api/incidents, and /api/analyze cleanly', async () => {
  const srv = createPatchProofServer();
  await new Promise(r => srv.listen(0, '127.0.0.1', r));
  const { port } = srv.address();
  try {
    const h = await fetch(`http://127.0.0.1:${port}/health`).then(r => r.json());
    assert.equal(h.ok, true);
    assert.equal(h.service, 'patchproof-nebius-ai');

    const a = await fetch(`http://127.0.0.1:${port}/api/analyze`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ incidentId: 'inc-agent-cmdi' }),
    }).then(r => r.json());
    assert.equal(a.ok, true);
    assert.equal(a.verification.verdict, 'APPROVED_VERIFIED');
  } finally {
    await new Promise(r => srv.close(r));
  }
});
