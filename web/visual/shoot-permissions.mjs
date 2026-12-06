#!/usr/bin/env node
// Headless Chrome screenshot capture for Admin -> Per-User Permissions & Governance.
// Verifies zero console errors, zero uncaught exceptions, and zero horizontal overflow.

import { spawn, spawnSync } from 'node:child_process';
import { createServer } from 'node:http';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, extname, join, normalize, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const webRoot = resolve(here, '..');
const dist = join(here, '.dist-permissions');
const out = join(here, 'out-permissions');

const CHROME =
  process.env.CHROME_BIN ||
  ['/usr/bin/google-chrome', '/usr/bin/chromium', '/usr/bin/chromium-browser'].find((p) => existsSync(p));
if (!CHROME) {
  console.error('No Chrome/Chromium found; set CHROME_BIN.');
  process.exit(2);
}

// Build sandbox-enabled bundle
const build = spawnSync('npx', ['vite', 'build', '--outDir', dist, '--emptyOutDir', '--logLevel', 'warn'], {
  cwd: webRoot,
  stdio: 'inherit',
  env: { ...process.env, VITE_ENABLE_SANDBOX: '1' },
});
if (build.status !== 0) process.exit(build.status ?? 1);

mkdirSync(out, { recursive: true });

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.json': 'application/json',
  '.woff2': 'font/woff2',
};

const server = createServer((req, res) => {
  const path = decodeURIComponent((req.url || '/').split('?')[0]);
  if (path.startsWith('/v1/')) {
    res.writeHead(401, { 'content-type': 'application/json' });
    res.end('{"error":{"code":"unauthenticated","message":"Sign in required"}}');
    return;
  }
  let file = normalize(join(dist, path));
  if (!file.startsWith(dist) || !existsSync(file) || path.endsWith('/')) file = join(dist, 'index.html');
  res.writeHead(200, { 'content-type': MIME[extname(file)] || 'application/octet-stream' });
  res.end(readFileSync(file));
});
await new Promise((ok) => server.listen(0, '127.0.0.1', ok));
const base = `http://127.0.0.1:${server.address().port}`;

const profile = mkdtempSync(join(tmpdir(), 'bp-ent-perm-vis-'));
const chrome = spawn(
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
    '--disable-background-networking',
    ...(process.env.CI ? ['--no-sandbox'] : []),
    'about:blank',
  ],
  { stdio: ['ignore', 'ignore', 'pipe'], env: { ...process.env, DISPLAY: '' } },
);

const wsUrl = await new Promise((ok, fail) => {
  let buf = '';
  const timer = setTimeout(() => fail(new Error('Chrome did not start')), 20000);
  chrome.stderr.on('data', (d) => {
    buf += d;
    const m = buf.match(/DevTools listening on (ws:\/\/\S+)/);
    if (m) {
      clearTimeout(timer);
      ok(m[1]);
    }
  });
});

const ws = new WebSocket(wsUrl);
await new Promise((ok, fail) => {
  ws.onopen = ok;
  ws.onerror = fail;
});

let seq = 0;
const pending = new Map();
const errors = [];
ws.onmessage = (ev) => {
  const msg = JSON.parse(ev.data);
  if (msg.id && pending.has(msg.id)) {
    const { ok, fail } = pending.get(msg.id);
    pending.delete(msg.id);
    msg.error ? fail(new Error(msg.error.message)) : ok(msg.result);
  } else if (msg.method === 'Runtime.exceptionThrown') {
    errors.push(`Uncaught exception: ${JSON.stringify(msg.params.exceptionDetails?.text)}`);
  } else if (msg.method === 'Console.messageAdded' && msg.params.message?.level === 'error') {
    const txt = msg.params.message.text || '';
    if (!txt.includes('401')) errors.push(`Console error: ${txt}`);
  }
};

const send = (method, params = {}, sessionId) =>
  new Promise((ok, fail) => {
    const id = ++seq;
    pending.set(id, { ok, fail });
    ws.send(JSON.stringify({ id, method, params, sessionId }));
  });
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

const { targetId } = await send('Target.createTarget', { url: base });
const { sessionId } = await send('Target.attachToTarget', { targetId, flatten: true });
await send('Page.enable', {}, sessionId);
await send('Runtime.enable', {}, sessionId);
await send('Console.enable', {}, sessionId);

async function evalJs(expression) {
  const res = await send('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true }, sessionId);
  if (res.exceptionDetails) {
    throw new Error(`JS error: ${res.exceptionDetails.text}`);
  }
  return res.result?.value;
}

async function setViewport(width, height, mobile = false) {
  await send(
    'Emulation.setDeviceMetricsOverride',
    { width, height, deviceScaleFactor: 2, mobile },
    sessionId,
  );
  await sleep(150);
}

async function setTheme(theme) {
  await evalJs(`
    localStorage.setItem('bp.theme', ${JSON.stringify(theme)});
    document.documentElement.classList.toggle('light', ${theme === 'light'});
  `);
  await sleep(120);
}

async function clickByText(selector, text) {
  const ok = await evalJs(`(() => {
    const els = [...document.querySelectorAll(${JSON.stringify(selector)})];
    const el = els.find((e) => (e.textContent || '').trim().includes(${JSON.stringify(text)}));
    if (!el) return false;
    el.scrollIntoView({ block: 'center', inline: 'nearest' });
    el.click();
    return true;
  })()`);
  if (!ok) throw new Error(`Could not find ${selector} containing "${text}"`);
  await sleep(220);
}

async function clickAria(ariaLabel) {
  const ok = await evalJs(`(() => {
    const el = document.querySelector('[aria-label=' + JSON.stringify(${JSON.stringify(ariaLabel)}) + ']');
    if (!el) return false;
    el.scrollIntoView({ block: 'center', inline: 'nearest' });
    el.click();
    return true;
  })()`);
  if (!ok) throw new Error(`Could not find aria-label="${ariaLabel}"`);
  await sleep(220);
}

async function snap(filename, fullPage = false) {
  await sleep(200);
  const overflow = await evalJs(`(() => {
    const sw = document.documentElement.scrollWidth;
    const iw = window.innerWidth;
    const boat = /\\bboat\\b/i.test(document.body.innerText || '');
    return { sw, iw, overflow: sw > iw + 1, boat };
  })()`);
  if (overflow.overflow) {
    errors.push(`${filename}: horizontal overflow (scrollWidth=${overflow.sw} > innerWidth=${overflow.iw})`);
  }
  if (overflow.boat) {
    errors.push(`${filename}: detected forbidden "Boat" branding in rendered text!`);
  }
  const { data } = await send(
    'Page.captureScreenshot',
    { format: 'png', captureBeyondViewport: fullPage },
    sessionId,
  );
  const filePath = join(out, filename);
  writeFileSync(filePath, Buffer.from(data, 'base64'));
  console.log(`CAPTURED ${filePath} (overflow=${overflow.overflow}, boat=${overflow.boat})`);
}

try {
  await setViewport(1440, 900, false);
  await setTheme('dark');
  await sleep(500);

  // Enter sandbox as Org Admin and go to Admin -> Permissions
  await clickByText('button', 'Enter as Org Admin');
  await sleep(300);
  await clickByText('button[role="tab"]', 'Permissions');
  await sleep(300);

  // 1. Mixed-state Per-User Editor (Liam Ortiz: Inherited + Overridden + Org Hard-Deny blocked Allow)
  // Filter to Overridden capabilities so the mixed states + blocked Allow are crystal-clear above the fold
  await clickByText('.perm-cap-toolbar button', 'Overridden');
  await snap('01-user-editor-mixed-dark.png');

  // Switch back to All capabilities for full view
  await clickByText('.perm-cap-toolbar button', 'All');

  // 2. Effective Permission Inspector ("Why?") on blocked Allow override (files:external_share)
  await clickAria('Explain External file & artifact share');
  await snap('02-effective-inspector-blocked-dark.png');
  await clickByText('.modal button', 'Close');

  // 3. Preview as User mode on Liam Ortiz (showing denied tools:shell banner)
  await clickByText('button', 'Preview as User');
  await snap('03-preview-as-user-dark.png');
  await clickByText('button', 'Exit Preview');

  // 4. Bot-Only Tier ($5/mo) on CI Release Bot showing Seat-Tier blocked Allow override
  await clickByText('.perm-user-btn', 'CI Release Bot');
  await clickByText('.perm-cap-toolbar button', 'Overridden');
  await snap('04-bot-tier-blocked-dark.png');
  await clickByText('.perm-cap-toolbar button', 'All');

  // 5. Sensitive Diff Preview Modal (stage secrets.manage -> Allow on Liam Ortiz)
  await clickByText('.perm-user-btn', 'Liam Ortiz');
  await evalJs(`(() => {
    const grp = document.querySelector('[aria-label="Manage org secrets permission"]');
    const btn = [...grp.querySelectorAll('button')].find((b) => b.textContent.trim() === 'Allow');
    btn.click();
  })()`);
  await sleep(200);
  await clickByText('.perm-unsaved-bar button', 'Review & Save');
  await snap('05-diff-modal-sensitive-dark.png');
  await clickByText('.modal button', 'Apply 1 change');
  await sleep(250);
  // Dismiss toast so subsequent captures are unobstructed
  await evalJs(`(() => { const d = [...document.querySelectorAll('button')].find((b) => b.textContent.trim() === 'Dismiss'); if (d) d.click(); })()`);
  await sleep(150);

  // 6. Org Matrix + Multi-Select Bulk Edit with distinct B⊘ legend & wrapped headers
  await clickByText('button[role="tab"]', 'Org Matrix');
  await sleep(200);
  await evalJs(`(() => {
    const boxes = [...document.querySelectorAll('.perm-matrix-tbl tbody input[type="checkbox"]')];
    if (boxes[1]) boxes[1].click();
    if (boxes[4]) boxes[4].click();
  })()`);
  await sleep(200);
  await clickByText('.perm-bulk-pill button', 'Bulk Edit');
  const matrixCheck = await evalJs(`(() => {
    const panel = document.querySelector('.perm-matrix-panel');
    const wrap = document.querySelector('.perm-matrix-wrap');
    if (!panel || !wrap) return { ok: false };
    const pr = panel.getBoundingClientRect();
    const wr = wrap.getBoundingClientRect();
    return {
      ok: wr.right <= pr.right + 1 && pr.right <= window.innerWidth + 1,
      panelRight: Math.round(pr.right),
      wrapRight: Math.round(wr.right),
      scrollW: wrap.scrollWidth,
      clientW: wrap.clientWidth,
    };
  })()`);
  if (!matrixCheck.ok) {
    errors.push('06-org-matrix-bulk-dark.png: matrix table escaped card border: ' + JSON.stringify(matrixCheck));
  }
  await snap('06-org-matrix-bulk-dark.png');

  // 6c. Org Matrix scrolled all the way to the right end (contained inside card border)
  await evalJs(`(() => {
    const wrap = document.querySelector('.perm-matrix-wrap');
    if (wrap) wrap.scrollLeft = wrap.scrollWidth;
  })()`);
  await sleep(200);
  await snap('06c-org-matrix-scrolled-right-dark.png');
  await evalJs(`(() => {
    const wrap = document.querySelector('.perm-matrix-wrap');
    if (wrap) wrap.scrollLeft = 0;
  })()`);
  await sleep(150);

  // 6b. Bulk Edit Server Dry-Run Diff Preview Modal
  await evalJs(`(() => {
    const sel = document.querySelector('select[aria-label="Bulk capability decision"]');
    if (sel) {
      const setter = Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, 'value').set;
      setter.call(sel, 'allow');
      sel.dispatchEvent(new Event('change', { bubbles: true }));
    }
  })()`);
  await sleep(150);
  await clickByText('button', 'Preview Changes');
  await snap('06b-bulk-dryrun-diff-modal-dark.png');
  await clickByText('.modal button', 'Cancel');
  await sleep(150);

  // 7. Searchable Permission Change Audit History (Light theme verification!)
  await clickByText('.perm-bulk-pill button', 'Clear');
  await setTheme('light');
  await clickByText('button[role="tab"]', 'Change History');
  await snap('07-audit-history-light.png');

  // 8. Narrow / Mobile Viewport (390x844, Dark theme) with LONG identity & zero clipped text
  await setTheme('dark');
  await setViewport(390, 844, true);
  await clickByText('button[role="tab"]', 'Per-User Editor');
  await clickByText('.perm-user-btn', 'Alexandria Montgomery-Vance');
  await clickByText('.perm-cap-toolbar button', 'Overridden');
  await evalJs(`(() => { const h = document.querySelector('.perm-detail'); if (h) h.scrollIntoView({ block: 'start' }); })()`);
  await sleep(200);
  await snap('08-mobile-narrow-long-identity-390.png');

  // 9. Long-identity Effective Permission Inspector dialog on narrow 390px viewport
  await clickAria('Explain External file & artifact share');
  await snap('09-inspector-long-identity-390.png');
} finally {
  ws.close();
  chrome.kill();
  server.close();
  rmSync(profile, { recursive: true, force: true });
}

if (errors.length > 0) {
  console.error('VISUAL GATE ERRORS:\n' + errors.join('\n'));
  process.exit(1);
}
console.log('ALL 8 PERMISSION SCREENSHOTS PASSED WITH ZERO ERRORS & ZERO OVERFLOW!');
