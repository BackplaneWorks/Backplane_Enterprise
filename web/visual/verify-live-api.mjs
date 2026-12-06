#!/usr/bin/env node
// REAL integrated E2E browser verification against compiled Rust `bp-ent-api` + Postgres 18.
// Zero mocks, zero sandbox mode (VITE_ENABLE_SANDBOX=0).
// Proves: catalog + matrix load -> save (PUT) -> full browser reload -> SQL-filtered audit search
// -> bulk dryRun diff preview + apply (POST) -> reset (DELETE) -> reload!

import { createHash, randomBytes } from 'node:crypto';
import { spawn, spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const webRoot = resolve(here, '..');
const out = join(here, 'out-permissions');
mkdirSync(out, { recursive: true });

const PSQL = process.env.PSQL_BIN || '/tmp/bp-compute-postgres/engine/usr/lib/postgresql/18/bin/psql';
const PG_ADMIN = process.env.BP_TEST_ADMIN_DATABASE_URL || 'postgres://h@127.0.0.1:5467/postgres';
const API_BIN =
  process.env.BP_ENT_API_BIN ||
  '/home/h/Documents/Backplane/backplane-enterprise/.backplane/worktrees/ent-per-user-perms/target/debug/bp-ent-api';
const CHROME =
  process.env.CHROME_BIN ||
  ['/usr/bin/google-chrome', '/usr/bin/chromium', '/usr/bin/chromium-browser'].find((p) => existsSync(p));

if (!existsSync(PSQL)) throw new Error(`psql not found at ${PSQL}`);
if (!existsSync(API_BIN)) throw new Error(`bp-ent-api binary not found at ${API_BIN}`);
if (!CHROME) throw new Error('Chrome not found');

// 1. Build production bundle with SANDBOX DISABLED
const distLive = join(here, '.dist-live');
const build = spawnSync('npx', ['vite', 'build', '--outDir', distLive, '--emptyOutDir', '--logLevel', 'warn'], {
  cwd: webRoot,
  stdio: 'inherit',
  env: { ...process.env, VITE_ENABLE_SANDBOX: '0' },
});
if (build.status !== 0) process.exit(build.status ?? 1);

function psql(dbUrl, sql) {
  const r = spawnSync(PSQL, [dbUrl, '-v', 'ON_ERROR_STOP=1', '-tA', '-c', sql], {
    encoding: 'utf8',
    env: { ...process.env, LD_LIBRARY_PATH: '/tmp/bp-compute-postgres/engine/usr/lib/x86_64-linux-gnu' },
  });
  if (r.status !== 0) {
    throw new Error(`psql failed: ${r.stderr || r.stdout}`);
  }
  return r.stdout.trim();
}

const dbName = `bpe_ux_e2e_${Date.now()}`;
const dbAdminUrl = `postgres://h@127.0.0.1:5467/${dbName}`;
const appPass = 'bp_app_live_e2e';
const dbAppUrl = `postgres://bp_app:${appPass}@127.0.0.1:5467/${dbName}`;
const kekHex = `local-v1:${randomBytes(32).toString('base64')}`;
const port = 18940 + (process.pid % 500);
const origin = `http://127.0.0.1:${port}`;

psql(PG_ADMIN, `CREATE DATABASE "${dbName}"`);
console.log(`Created throwaway Postgres DB: ${dbName}`);

let apiProc;
let chrome;
let ws;
const profile = mkdtempSync(join(tmpdir(), 'bp-live-e2e-'));

try {
  // 2. Run real Rust migrations
  const mig = spawnSync(API_BIN, ['migrate'], {
    encoding: 'utf8',
    env: { ...process.env, DATABASE_ADMIN_URL: dbAdminUrl, BP_APP_DB_PASSWORD: appPass },
  });
  if (mig.status !== 0) throw new Error(`migrate failed: ${mig.stderr || mig.stdout}`);

  // 3. Create tenant + org admin via real CLI
  const tc = spawnSync(
    API_BIN,
    ['tenant', 'create', '--name', 'AeroWorks Live', '--slug', 'aeroworks', '--admin-email', 'maya.chen@aeroworks.example'],
    {
      encoding: 'utf8',
      env: {
        ...process.env,
        DATABASE_URL: dbAppUrl,
        DATABASE_ADMIN_URL: dbAdminUrl,
        BP_PUBLIC_ORIGIN: origin,
        BP_INSECURE_COOKIES: '1',
        BP_KEK: kekHex,
      },
    },
  );
  if (tc.status !== 0) throw new Error(`tenant create failed: ${tc.stderr || tc.stdout}`);

  // Activate Maya, add Liam (engineer) and CI Release Bot (bot_only), and mint a real session cookie
  const tenantId = psql(dbAdminUrl, `SELECT id FROM tenants WHERE slug = 'aeroworks'`);
  const mayaId = psql(dbAdminUrl, `UPDATE users SET status = 'active', name = 'Maya Chen' WHERE email = 'maya.chen@aeroworks.example' RETURNING id`).split('\n')[0].trim();
  psql(
    dbAdminUrl,
    `INSERT INTO users (id, tenant_id, email, name, role, seat_tier, status) VALUES
      (gen_random_uuid(), '${tenantId}', 'liam.ortiz@aeroworks.example', 'Liam Ortiz', 'engineer', 'enterprise_full', 'active'),
      (gen_random_uuid(), '${tenantId}', 'release-bot@aeroworks.example', 'CI Release Bot', 'engineer', 'bot_only', 'active')`,
  );

  const tenantHex = tenantId.replace(/-/g, '');
  const secret = randomBytes(24).toString('base64url');
  const sessionToken = `bpe_s_${tenantHex}_${secret}`;
  const tokenHashHex = createHash('sha256').update(sessionToken).digest('hex');
  psql(
    dbAdminUrl,
    `INSERT INTO auth_tokens (id, tenant_id, user_id, kind, name, token_hash, scopes, expires_at)
     VALUES (gen_random_uuid(), '${tenantId}', '${mayaId}', 's', 'live-e2e-browser', decode('${tokenHashHex}', 'hex'), ARRAY['*'], now() + interval '1 day')`,
  );

  // 4. Start real Rust bp-ent-api serving our built web bundle
  apiProc = spawn(API_BIN, ['serve'], {
    stdio: ['ignore', 'pipe', 'pipe'],
    env: {
      ...process.env,
      DATABASE_URL: dbAppUrl,
      BP_BIND: `127.0.0.1:${port}`,
      BP_LISTEN: `127.0.0.1:${port}`,
      BP_RELAY_DISABLED: '1',
      BP_PUBLIC_ORIGIN: origin,
      BP_KEK: kekHex,
      BP_WEB_DIR: distLive,
      BP_INSECURE_COOKIES: '1',
      BP_LOG_FORMAT: 'text',
    },
  });
  let apiLogs = '';
  apiProc.stderr.on('data', (d) => (apiLogs += d.toString()));
  apiProc.stdout.on('data', (d) => (apiLogs += d.toString()));

  // Wait for /healthz
  let healthy = false;
  for (let i = 0; i < 40; i++) {
    try {
      const r = await fetch(`${origin}/healthz`);
      if (r.ok) {
        healthy = true;
        break;
      }
    } catch {}
    await new Promise((r) => setTimeout(r, 150));
  }
  if (!healthy) {
    throw new Error(`bp-ent-api did not become healthy at ${origin}\n${apiLogs}`);
  }
  console.log(`Live Rust bp-ent-api listening at ${origin}`);

  // 5. Launch headless Chrome with real session cookie
  chrome = spawn(
    CHROME,
    [
      '--headless=new',
      '--remote-debugging-port=0',
      `--user-data-dir=${profile}`,
      '--no-first-run',
      '--no-default-browser-check',
      '--disable-gpu',
      '--hide-scrollbars',
      '--disable-extensions',
      ...(process.env.CI ? ['--no-sandbox'] : []),
      'about:blank',
    ],
    { stdio: ['ignore', 'ignore', 'pipe'], env: { ...process.env, DISPLAY: '' } },
  );

  const wsUrl = await new Promise((ok, fail) => {
    let buf = '';
    const t = setTimeout(() => fail(new Error('Chrome did not start')), 20000);
    chrome.stderr.on('data', (d) => {
      buf += d;
      const m = buf.match(/DevTools listening on (ws:\/\/\S+)/);
      if (m) {
        clearTimeout(t);
        ok(m[1]);
      }
    });
  });

  ws = new WebSocket(wsUrl);
  await new Promise((ok, fail) => {
    ws.onopen = ok;
    ws.onerror = fail;
  });
  let seq = 0;
  const pending = new Map();
  const pageErrors = [];
  ws.onmessage = (ev) => {
    const msg = JSON.parse(ev.data);
    if (msg.id && pending.has(msg.id)) {
      const { ok, fail } = pending.get(msg.id);
      pending.delete(msg.id);
      msg.error ? fail(new Error(msg.error.message)) : ok(msg.result);
    } else if (msg.method === 'Runtime.exceptionThrown') {
      pageErrors.push(`Exception: ${msg.params.exceptionDetails?.text}`);
    } else if (msg.method === 'Console.messageAdded' && msg.params.message?.level === 'error') {
      pageErrors.push(`Console error: ${msg.params.message.text}`);
    }
  };
  const send = (method, params = {}, sid) =>
    new Promise((ok, fail) => {
      const id = ++seq;
      pending.set(id, { ok, fail });
      ws.send(JSON.stringify({ id, method, params, sessionId: sid }));
    });
  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

  const { targetId } = await send('Target.createTarget', { url: 'about:blank' });
  const { sessionId } = await send('Target.attachToTarget', { targetId, flatten: true });
  await send('Page.enable', {}, sessionId);
  await send('Network.enable', {}, sessionId);
  await send('Runtime.enable', {}, sessionId);
  await send('Console.enable', {}, sessionId);
  await send('Emulation.setDeviceMetricsOverride', { width: 1440, height: 900, deviceScaleFactor: 2, mobile: false }, sessionId);

  // Set real browser session cookie (bpe_session on HTTP)
  await send('Network.setCookie', {
    name: 'bpe_session',
    value: sessionToken,
    url: origin,
    httpOnly: true,
    sameSite: 'Lax',
  }, sessionId);

  const evalJs = async (expr) => {
    const res = await send('Runtime.evaluate', { expression: expr, awaitPromise: true, returnByValue: true }, sessionId);
    if (res.exceptionDetails) throw new Error(`JS eval failed: ${res.exceptionDetails.text}`);
    return res.result?.value;
  };

  const waitForText = async (needle, timeoutMs = 8000) => {
    const start = Date.now();
    while (Date.now() - start < timeoutMs) {
      const has = await evalJs(`(document.body && document.body.innerText || '').toLowerCase().includes(${JSON.stringify(needle.toLowerCase())})`);
      if (has) return;
      await sleep(150);
    }
    const txt = await evalJs(`document.body.innerText || ''`);
    const meStatus = await fetch(`${origin}/v1/me`, { headers: { Cookie: `bpe_session=${sessionToken}` } }).then(async (r) => `${r.status} ${await r.text()}`);
    throw new Error(`Timed out waiting for text: "${needle}"\n/v1/me -> ${meStatus}\npageText -> ${txt.slice(0, 300)}\napiLogs -> ${apiLogs.slice(-400)}`);
  };

  const clickText = async (sel, text) => {
    const ok = await evalJs(`(() => {
      const el = [...document.querySelectorAll(${JSON.stringify(sel)})].find((e) => (e.textContent || '').trim().includes(${JSON.stringify(text)}));
      if (!el) return false;
      el.scrollIntoView({ block: 'center' });
      el.click();
      return true;
    })()`);
    if (!ok) throw new Error(`Could not click ${sel} with "${text}"`);
    await sleep(250);
  };

  // Navigate to live portal -> Admin -> Permissions
  await send('Page.navigate', { url: `${origin}/#/admin/permissions` }, sessionId);
  await waitForText('AeroWorks Live');
  await waitForText('Liam Ortiz');
  const isSandbox = await evalJs(`(document.body.innerText || '').includes('Sandbox preview')`);
  if (isSandbox) throw new Error('Expected LIVE mode, got sandbox banner!');
  console.log('PASS 1: Live portal loaded from real Rust bp-ent-api + Postgres (zero sandbox)');

  // Select Liam Ortiz & toggle audit.read -> Allow, tools.shell.exec -> Deny (matching by exact capability ID)
  await clickText('.perm-user-btn', 'Liam Ortiz');
  await evalJs(`(() => {
    const setCap = (id, label) => {
      const row = [...document.querySelectorAll('.perm-cap-row')].find((r) => r.querySelector('.perm-cap-key')?.textContent?.trim() === id);
      if (!row) throw new Error('missing cap row ' + id);
      const btn = [...row.querySelectorAll('.perm-tri-seg button')].find((b) => b.textContent.trim() === label);
      if (!btn) throw new Error('missing btn ' + label + ' for ' + id);
      btn.click();
    };
    setCap('audit.read', 'Allow');
    setCap('tools.shell.exec', 'Deny');
  })()`);
  await sleep(200);
  await clickText('.perm-unsaved-bar button', 'Review & Save');
  await waitForText('Update Liam Ortiz');
  await evalJs(`(() => {
    const inp = document.querySelector('.modal input');
    const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set;
    setter.call(inp, 'Live Postgres E2E trace');
    inp.dispatchEvent(new Event('input', { bubbles: true }));
  })()`);
  await sleep(100);
  await clickText('.modal button', 'Apply');
  await waitForText('for Liam Ortiz');
  console.log('PASS 2: Saved 2 overrides via real PUT /v1/admin/users/:id/permissions');

  // Full browser reload -> verify persistence from Postgres!
  await send('Page.reload', { ignoreCache: true }, sessionId);
  await waitForText('AeroWorks Live');
  await waitForText('Liam Ortiz');
  await clickText('.perm-user-btn', 'Liam Ortiz');
  await clickText('.perm-cap-toolbar button', 'Overridden');
  await waitForText('audit.read');
  await waitForText('tools.shell.exec');
  // Capture real live-Postgres screenshot!
  const { data: livePng } = await send('Page.captureScreenshot', { format: 'png' }, sessionId);
  const liveShotPath = join(out, '10-live-postgres-verified-dark.png');
  writeFileSync(liveShotPath, Buffer.from(livePng, 'base64'));
  console.log(`PASS 3: Full reload persisted both overrides from Postgres! Captured ${liveShotPath}`);

  // SQL-filtered Change History search against real GET /v1/admin/audit?q=...
  await clickText('button[role="tab"]', 'Change History');
  await evalJs(`(() => {
    const inp = document.querySelector('input[aria-label="Search permission history"]');
    const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set;
    setter.call(inp, 'Live Postgres E2E trace');
    inp.dispatchEvent(new Event('input', { bubbles: true }));
  })()`);
  await waitForText('Live Postgres E2E trace');
  console.log('PASS 4: Real SQL-filtered GET /v1/admin/audit?q=... returned the saved audit entry!');

  // Bulk dry-run diff preview -> apply via real POST /v1/admin/permissions/bulk
  await clickText('button[role="tab"]', 'Org Matrix');
  await waitForText('Organization permission matrix');
  await evalJs(`(() => {
    const cb = document.querySelector('input[aria-label="Select Liam Ortiz"]');
    cb.click();
  })()`);
  await sleep(150);
  await clickText('.perm-bulk-pill button', 'Bulk Edit');
  await evalJs(`(() => {
    const capSel = document.querySelector('select[aria-label="Bulk capability"]');
    const decSel = document.querySelector('select[aria-label="Bulk capability decision"]');
    const setter = Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, 'value').set;
    setter.call(capSel, 'secrets.manage');
    capSel.dispatchEvent(new Event('change', { bubbles: true }));
    setter.call(decSel, 'allow');
    decSel.dispatchEvent(new Event('change', { bubbles: true }));
  })()`);
  await sleep(150);
  await clickText('button', 'Preview Changes');
  await waitForText('Confirm Bulk Update (1 members)');
  await waitForText('Sensitive privilege escalation');
  await clickText('.modal button', 'Apply 1 change');
  await waitForText('Applied bulk permission update to 1 members');
  console.log('PASS 5: Real POST /v1/admin/permissions/bulk dryRun:true -> Diff Modal -> dryRun:false succeeded!');

  // Reset via real DELETE /v1/admin/users/:id/permissions -> reload -> verify 0 overrides
  await clickText('button[role="tab"]', 'Per-User Editor');
  await clickText('.perm-user-btn', 'Liam Ortiz');
  await clickText('button', 'Reset to Role Default');
  await waitForText('Reset Liam Ortiz to Engineer defaults');
  await send('Page.reload', { ignoreCache: true }, sessionId);
  await waitForText('AeroWorks Live');
  await clickText('.perm-user-btn', 'Liam Ortiz');
  await clickText('.perm-cap-toolbar button', 'Overridden');
  await waitForText('No capabilities match this filter');
  console.log('PASS 6: Real DELETE /v1/admin/users/:id/permissions + reload confirmed 0 overrides!');

  if (pageErrors.length > 0) {
    throw new Error(`Browser console/runtime errors during live E2E:\n${pageErrors.join('\n')}`);
  }
  console.log('ALL 6 LIVE RUST + POSTGRES 18 BROWSER E2E CHECKS PASSED WITH ZERO ERRORS!');
} finally {
  if (ws) ws.close();
  if (chrome) chrome.kill();
  if (apiProc) apiProc.kill();
  rmSync(profile, { recursive: true, force: true });
  try {
    psql(PG_ADMIN, `SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = '${dbName}'; DROP DATABASE IF EXISTS "${dbName}";`);
  } catch {}
}
