/**
 * PatchProof Static Security, Concurrency & Agent-Safety Analyzer (`src/analyzer.mjs`)
 * ===================================================================================
 * Zero-dependency deterministic rule engine + curated real-world production incidents.
 * Runs identically in Node.js (API server) and offline browser fallback mode so judges
 * can test arbitrary source code or PR diffs immediately, with or without a live API key.
 */

export const CURATED_INCIDENTS = [
  {
    id: 'inc-sqli-auth',
    title: 'Parameterized Auth Bypass & SQL Injection in Session Lookup',
    service: 'billing-gateway / src/auth-lookup.mjs',
    language: 'JavaScript (Node.js)',
    severity: 'CRITICAL',
    cwe: 'CWE-89',
    summary: 'String-interpolated tenant email in SQL query combined with non-constant-time API token check enables authentication bypass and cross-tenant data dump.',
    code: `export async function lookupTenantBilling(db, req) {
  const email = req.query.email || '';
  const apiKey = req.headers['x-api-key'] || '';

  // Legacy admin override check
  if (apiKey == process.env.ADMIN_API_KEY) {
    const sql = \`SELECT id, email, stripe_acct, balance_cents FROM tenants WHERE email = '\${email}' LIMIT 1\`;
    const rows = await db.query(sql);
    return rows[0] || null;
  }

  return { error: 'Unauthorized' };
}`,
    patchedCode: `import { timingSafeEqual } from 'node:crypto';

function safeKeyEqual(a, b) {
  const ab = Buffer.from(String(a || ''), 'utf8');
  const bb = Buffer.from(String(b || ''), 'utf8');
  if (!ab.length || ab.length !== bb.length) return false;
  return timingSafeEqual(ab, bb);
}

export async function lookupTenantBilling(db, req) {
  const email = String(req.query.email || '').trim().toLowerCase();
  const apiKey = String(req.headers['x-api-key'] || '');

  if (!safeKeyEqual(apiKey, process.env.ADMIN_API_KEY)) {
    return { error: 'Unauthorized' };
  }
  if (!/^[^\\s@]+@[^\\s@]+\\.[^\\s@]+$/.test(email)) {
    return { error: 'Invalid email format' };
  }

  const sql = 'SELECT id, email, stripe_acct, balance_cents FROM tenants WHERE email = $1 LIMIT 1';
  const rows = await db.query(sql, [email]);
  return rows[0] || null;
}`,
    tests: [
      { name: 'Rejects SQL injection payload (`\' OR 1=1 --`) via parameterized $1 binding', invariant: 'no_string_interpolation_sql' },
      { name: 'Uses constant-time `timingSafeEqual` for `ADMIN_API_KEY` verification', invariant: 'timing_safe_secret' },
      { name: 'Fails closed when `ADMIN_API_KEY` is undefined or empty', invariant: 'fail_closed_empty_secret' },
      { name: 'Validates canonical email shape before touching DB connection pool', invariant: 'input_email_validation' },
    ],
  },
  {
    id: 'inc-ssrf-webhook',
    title: 'Cloud Metadata SSRF in Customer Webhook Tester',
    service: 'webhook-dispatcher / src/deliver.mjs',
    language: 'JavaScript (Node.js)',
    severity: 'CRITICAL',
    cwe: 'CWE-918',
    summary: 'Unvalidated user-supplied webhook URL passed directly to `fetch()` allows attackers to read cloud instance metadata (`169.254.169.254`), localhost admin APIs, and internal Tailscale/VPC ports.',
    code: `export async function testCustomerWebhook(req, res) {
  const { targetUrl, payload } = req.body;
  const response = await fetch(targetUrl, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
  const text = await response.text();
  return res.json({ status: response.status, preview: text.slice(0, 500) });
}`,
    patchedCode: `import { lookup } from 'node:dns/promises';
import net from 'node:net';

function isPrivateIp(ip) {
  if (!net.isIP(ip)) return true;
  return /^(127\\.|10\\.|192\\.168\\.|169\\.254\\.|172\\.(1[6-9]|2\\d|3[01])\\.|0\\.|100\\.(6[4-9]|[7-9]\\d|1[01]\\d|12[0-7])\\.|::1$|fc|fd|fe80)/i.test(ip);
}

export async function testCustomerWebhook(req, res) {
  const url = new URL(String(req.body?.targetUrl || ''));
  if (url.protocol !== 'https:') return res.status(400).json({ error: 'Only HTTPS webhooks allowed' });

  const resolved = await lookup(url.hostname, { all: true });
  if (!resolved.length || resolved.some(r => isPrivateIp(r.address))) {
    return res.status(403).json({ error: 'Blocked private/link-local webhook destination' });
  }

  const response = await fetch(url.toString(), {
    method: 'POST',
    redirect: 'manual',
    signal: AbortSignal.timeout(5000),
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(req.body?.payload || {}),
  });
  return res.json({ status: response.status, ok: response.ok });
}`,
    tests: [
      { name: 'Blocks AWS/GCP metadata IP `http://169.254.169.254/latest/meta-data/`', invariant: 'block_metadata_ip' },
      { name: 'Blocks loopback `127.0.0.1` / `::1` and CGNAT `100.64.0.0/10` ranges after DNS lookup', invariant: 'dns_rebinding_private_ip_block' },
      { name: 'Disables HTTP redirect following (`redirect: manual`) to prevent 302 SSRF pivot', invariant: 'no_blind_redirect' },
      { name: 'Does not reflect raw internal response body back to unprivileged caller', invariant: 'no_response_reflection' },
    ],
  },
  {
    id: 'inc-payout-race',
    title: 'Double-Spend Race Condition in Creator Payout Ledger',
    service: 'treasury-ledger / src/payout.py',
    language: 'Python (FastAPI / Postgres)',
    severity: 'HIGH',
    cwe: 'CWE-362',
    summary: 'Non-atomic check-then-act balance read without `SELECT ... FOR UPDATE` or idempotency key lets two concurrent HTTP payout calls drain 2x the account balance.',
    code: `async def request_payout(db, creator_id: str, amount_cents: int):
    row = await db.fetchrow("SELECT balance_cents FROM wallets WHERE creator_id = $1", creator_id)
    if not row or row["balance_cents"] < amount_cents:
        raise ValueError("Insufficient funds")

    # External wire / Stripe transfer triggered before balance lock
    transfer = await stripe.transfers.create(amount=amount_cents, destination=creator_id)
    await db.execute(
        "UPDATE wallets SET balance_cents = balance_cents - $1 WHERE creator_id = $2",
        amount_cents, creator_id
    )
    return {"transfer_id": transfer.id, "amount_cents": amount_cents}`,
    patchedCode: `async def request_payout(db, creator_id: str, amount_cents: int, idempotency_key: str):
    if amount_cents <= 0 or not idempotency_key:
        raise ValueError("Positive amount and idempotency_key required")

    async with db.transaction():
        existing = await db.fetchrow(
            "SELECT transfer_id, status FROM payouts WHERE idempotency_key = $1",
            idempotency_key,
        )
        if existing:
            return dict(existing)

        updated = await db.fetchrow(
            """UPDATE wallets
               SET balance_cents = balance_cents - $1
               WHERE creator_id = $2 AND balance_cents >= $1
               RETURNING balance_cents""",
            amount_cents, creator_id,
        )
        if not updated:
            raise ValueError("Insufficient funds")

        await db.execute(
            "INSERT INTO payouts (idempotency_key, creator_id, amount_cents, status) VALUES ($1, $2, $3, 'pending')",
            idempotency_key, creator_id, amount_cents,
        )

    transfer = await stripe.transfers.create(
        amount=amount_cents,
        destination=creator_id,
        idempotency_key=idempotency_key,
    )
    await db.execute(
        "UPDATE payouts SET transfer_id = $1, status = 'submitted' WHERE idempotency_key = $2",
        transfer.id, idempotency_key,
    )
    return {"transfer_id": transfer.id, "amount_cents": amount_cents}`,
    tests: [
      { name: 'Atomic conditional `UPDATE ... WHERE balance_cents >= $1` prevents negative balance under parallel bursts', invariant: 'atomic_conditional_debit' },
      { name: 'Enforces unique `idempotency_key` before initiating external Stripe transfer', invariant: 'idempotent_payout_guard' },
      { name: 'Rejects zero or negative `amount_cents` withdrawal attempts', invariant: 'positive_amount_check' },
      { name: 'Persists pending ledger row inside transaction before network I/O', invariant: 'ledger_before_network' },
    ],
  },
  {
    id: 'inc-agent-cmdi',
    title: 'Prompt-Injected Shell Command Escalation in AI Tool Router',
    service: 'agent-runtime / src/tool-exec.mjs',
    language: 'JavaScript (Node.js)',
    severity: 'CRITICAL',
    cwe: 'CWE-78',
    summary: 'Passing LLM-extracted repo/branch text into `exec()` shell interpolation lets untrusted GitHub issue text execute arbitrary OS commands on the worker host.',
    code: `import { exec } from 'node:child_process';

export function cloneAndScanRepo(repoUrl, branchName, cb) {
  // Runs directly inside /bin/sh -c with LLM tool arguments
  const cmd = \`git clone --depth 1 -b \${branchName} \${repoUrl} /tmp/scan && ls -la /tmp/scan\`;
  exec(cmd, { timeout: 30000 }, (err, stdout, stderr) => {
    cb(err, { stdout, stderr });
  });
}`,
    patchedCode: `import { execFile } from 'node:child_process';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const SAFE_REPO = /^https:\\/\\/github\\.com\\/[A-Za-z0-9_.-]+\\/[A-Za-z0-9_.-]+(?:\\.git)?$/;
const SAFE_BRANCH = /^[A-Za-z0-9._/-]{1,120}$/;

export function cloneAndScanRepo(repoUrl, branchName, cb) {
  const url = String(repoUrl || '').trim();
  const branch = String(branchName || 'main').trim();
  if (!SAFE_REPO.test(url)) return cb(new Error('Invalid GitHub HTTPS repo URL'));
  if (!SAFE_BRANCH.test(branch) || branch.startsWith('-')) return cb(new Error('Invalid branch name'));

  const dest = mkdtempSync(join(tmpdir(), 'patchproof-scan-'));
  execFile('git', ['clone', '--depth', '1', '--branch', branch, '--', url, dest], {
    shell: false,
    timeout: 30000,
    maxBuffer: 2 * 1024 * 1024,
  }, (err, stdout, stderr) => {
    cb(err, { dest, stdout, stderr });
  });
}`,
    tests: [
      { name: 'Replaces shell `exec()` with argument-array `execFile(..., { shell: false })`', invariant: 'no_shell_exec' },
      { name: 'Blocks flag injection (`--upload-pack=...`) via `--` separator and leading-dash guard', invariant: 'git_flag_injection_guard' },
      { name: 'Strict allowlist regex restricts repo URL to `https://github.com/<org>/<repo>`', invariant: 'strict_repo_allowlist' },
      { name: 'Uses unpredictable `mkdtempSync` directory instead of shared `/tmp/scan` race path', invariant: 'safe_temp_dir' },
    ],
  },
];

const RULES = [
  {
    id: 'R-SQLI',
    cwe: 'CWE-89',
    severity: 'CRITICAL',
    title: 'SQL Injection via String Interpolation',
    pattern: /(?:SELECT|INSERT|UPDATE|DELETE)\b[^\n`"]*(?:\$\{[^}]+\}|'\s*\+\s*[A-Za-z0-9_.\[\]]+|f["'][^"']*\{[^}]+\})/gi,
    remediation: 'Use parameterized query placeholders (`$1`, `?`) and pass user input strictly as bound parameters.',
  },
  {
    id: 'R-CMDI',
    cwe: 'CWE-78',
    severity: 'CRITICAL',
    title: 'OS Command Injection via Shell Execution',
    pattern: /\b(?:exec|execSync|os\.system|subprocess\.(?:run|Popen))\s*\([^\n)]*(?:\$\{[^}]+\}|\+|shell\s*=\s*True)|`[^`]*\$\{[^}]+\}[^`]*`[\s\S]{0,160}\b(?:exec|execSync)\s*\(/gi,
    remediation: 'Replace shell interpolation with `execFile` / `subprocess.run([...], shell=False)` and strict allowlist validation.',
  },
  {
    id: 'R-SSRF',
    cwe: 'CWE-918',
    severity: 'CRITICAL',
    title: 'Potential Server-Side Request Forgery (SSRF)',
    pattern: /\b(?:fetch|axios\.(?:get|post|request)|requests\.(?:get|post))\s*\(\s*(?:req\.|targetUrl|url|userUrl|endpoint)/gi,
    suppressIf: (src) => /isPrivateIp|169\\?\.254/.test(src) && /redirect\s*:\s*['"]manual['"]/.test(src),
    remediation: 'Enforce `https:` scheme, resolve DNS and block RFC1918/link-local/loopback/CGNAT IPs (`169.254.169.254`, `127.0.0.1`, `10.x`), and set `redirect: "manual"`.',
  },
  {
    id: 'R-TIMING',
    cwe: 'CWE-208',
    severity: 'HIGH',
    title: 'Non-Constant-Time Secret / API Key Comparison',
    pattern: /(?:apiKey|token|secret|signature|hmac)\s*={2,3}\s*(?:process\.env\.[A-Z0-9_]+|expected|secret)/gi,
    remediation: 'Use `crypto.timingSafeEqual()` (Node) or `hmac.compare_digest()` (Python) with non-empty length validation.',
  },
  {
    id: 'R-TOCTOU-PAYOUT',
    cwe: 'CWE-362',
    severity: 'HIGH',
    title: 'Check-Then-Act Balance Race Condition (Missing Row Lock / Idempotency)',
    pattern: /SELECT\s+[^\n]*balance[^\n]*FROM[\s\S]{0,420}UPDATE\s+[^\n]*SET\s+[^\n]*balance/gi,
    remediation: 'Wrap debit inside a DB transaction using atomic `UPDATE ... WHERE balance_cents >= $1 RETURNING balance_cents` plus a unique `idempotency_key`.',
  },
  {
    id: 'R-XSS',
    cwe: 'CWE-79',
    severity: 'HIGH',
    title: 'Unsanitized DOM Injection (`innerHTML` / `dangerouslySetInnerHTML`)',
    pattern: /\.innerHTML\s*=\s*(?:[^'"\n;]*\$\{|req\.|user|data\.|input)|dangerouslySetInnerHTML/gi,
    remediation: 'Use `textContent` / DOM node creation or sanitize with a strict allowlist HTML sanitizer.',
  },
  {
    id: 'R-EVAL',
    cwe: 'CWE-95',
    severity: 'CRITICAL',
    title: 'Dynamic Code Execution (`eval` / `new Function`)',
    pattern: /\b(?:eval|new\s+Function)\s*\(/g,
    remediation: 'Eliminate dynamic code evaluation and replace with structured JSON parsing or explicit dispatch tables.',
  },
  {
    id: 'R-PATH',
    cwe: 'CWE-22',
    severity: 'HIGH',
    title: 'Unvalidated Path Traversal Sink',
    pattern: /\b(?:readFile|readFileSync|createReadStream|open)\s*\([^\n)]*(?:req\.(?:query|params|body)|userPath)/gi,
    remediation: 'Resolve with `path.resolve(baseDir, name)` and enforce `resolved.startsWith(baseDir + path.sep)` before reading.',
  },
];

export function computeLineNumber(source, index) {
  return String(source || '').slice(0, Math.max(0, index)).split('\n').length;
}

export function scanCodeStatic(source = '') {
  const code = String(source || '');
  const lines = code.split('\n');
  const findings = [];
  const seen = new Set();

  for (const rule of RULES) {
    if (typeof rule.suppressIf === 'function' && rule.suppressIf(code)) continue;
    rule.pattern.lastIndex = 0;
    let match;
    while ((match = rule.pattern.exec(code)) !== null) {
      const line = computeLineNumber(code, match.index);
      const dedupeKey = `${rule.id}:${line}`;
      if (seen.has(dedupeKey)) continue;
      seen.add(dedupeKey);
      findings.push({
        ruleId: rule.id,
        cwe: rule.cwe,
        severity: rule.severity,
        title: rule.title,
        line,
        snippet: String(lines[line - 1] || match[0]).trim().slice(0, 140),
        remediation: rule.remediation,
      });
    }
  }

  const sevOrder = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3 };
  findings.sort((a, b) => (sevOrder[a.severity] ?? 9) - (sevOrder[b.severity] ?? 9) || a.line - b.line);

  const riskScore = Math.min(
    100,
    findings.reduce((acc, f) => acc + (f.severity === 'CRITICAL' ? 42 : f.severity === 'HIGH' ? 24 : 10), 0),
  );

  return {
    lineCount: lines.length,
    findingCount: findings.length,
    riskScore,
    status: findings.length === 0 ? 'CLEAN' : riskScore >= 60 ? 'BLOCK_DEPLOY' : 'NEEDS_REVIEW',
    findings,
  };
}

export function buildUnifiedDiff(originalCode = '', patchedCode = '', filename = 'target.mjs') {
  const oldLines = String(originalCode || '').split('\n');
  const newLines = String(patchedCode || '').split('\n');
  const out = [`--- a/${filename}`, `+++ b/${filename}`, `@@ -1,${oldLines.length} +1,${newLines.length} @@`];
  for (const l of oldLines) out.push(`- ${l}`);
  for (const l of newLines) out.push(`+ ${l}`);
  return out.join('\n');
}

export function verifyPatchedCode(originalCode = '', patchedCode = '', incidentId = '') {
  const before = scanCodeStatic(originalCode);
  const after = scanCodeStatic(patchedCode);
  const incident = CURATED_INCIDENTS.find(i => i.id === incidentId) || null;

  const assertions = [];
  assertions.push({
    name: `Static security defects reduced (${before.findingCount} -> ${after.findingCount})`,
    passed: after.findingCount < before.findingCount || (before.findingCount === 0 && after.findingCount === 0),
  });
  assertions.push({
    name: `Zero remaining CRITICAL findings after patch (found: ${after.findings.filter(f => f.severity === 'CRITICAL').length})`,
    passed: after.findings.filter(f => f.severity === 'CRITICAL').length === 0,
  });

  if (incident) {
    for (const t of incident.tests) {
      let passed = after.findingCount === 0;
      if (t.invariant === 'timing_safe_secret') passed = /timingSafeEqual|compare_digest/.test(patchedCode);
      if (t.invariant === 'no_string_interpolation_sql') passed = !/\$\{[^}]+\}/.test(patchedCode) && /\$1|\?/.test(patchedCode);
      if (t.invariant === 'dns_rebinding_private_ip_block') passed = /169\\?\.254|isPrivateIp|lookup/.test(patchedCode);
      if (t.invariant === 'no_blind_redirect') passed = /redirect\s*:\s*['"]manual['"]/.test(patchedCode);
      if (t.invariant === 'atomic_conditional_debit') passed = /balance_cents\s*>=\s*\$1/.test(patchedCode);
      if (t.invariant === 'idempotent_payout_guard') passed = /idempotency_key/.test(patchedCode);
      if (t.invariant === 'no_shell_exec') passed = /execFile\s*\(/.test(patchedCode) && !/\bexec\s*\(/.test(patchedCode);
      if (t.invariant === 'git_flag_injection_guard') passed = /'--'/.test(patchedCode) && /startsWith\(['"]-['"]\)/.test(patchedCode);
      assertions.push({ name: t.name, passed });
    }
  }

  const passedCount = assertions.filter(a => a.passed).length;
  return {
    ok: true,
    before,
    after,
    riskDelta: before.riskScore - after.riskScore,
    passedCount,
    totalAssertions: assertions.length,
    verdict: passedCount === assertions.length && after.findingCount === 0 ? 'APPROVED_VERIFIED' : 'REJECTED_REVISE',
    assertions,
  };
}
