#!/usr/bin/env node
// Headless screenshot sweep of the portal: every tab × role × theme × viewport.
// No dependencies: builds the sandbox bundle, serves it from this process, and
// drives a headless Chrome over the DevTools protocol (Node's own WebSocket).
// It never touches a display, a backend or the network.
//
//   node visual/shoot.mjs                 full sweep into visual/out/
//   node visual/shoot.mjs --quick         org_admin only, 1440 wide
//   node visual/shoot.mjs --no-build      reuse visual/.dist
//
// Exit code 1 when a page logged a console error, threw, or scrolls sideways.

import { spawn, spawnSync } from 'node:child_process';
import { createServer } from 'node:http';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, extname, join, normalize, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const webRoot = resolve(here, '..');
const dist = join(here, '.dist');
const out = join(here, 'out');
const args = new Set(process.argv.slice(2));
const quick = args.has('--quick');

const CHROME =
  process.env.CHROME_BIN ||
  ['/usr/bin/google-chrome', '/usr/bin/chromium', '/usr/bin/chromium-browser'].find((p) => existsSync(p));
if (!CHROME) {
  console.error('No Chrome/Chromium found; set CHROME_BIN.');
  process.exit(2);
}

const VIEWPORTS = quick
  ? [{ name: '1440', w: 1440, h: 900 }]
  : [
      { name: '1440', w: 1440, h: 900 },
      { name: '768', w: 768, h: 1024 },
      { name: '390', w: 390, h: 844, mobile: true },
    ];
const THEMES = ['dark', 'light'];
const ADMIN = ['sso', 'permissions', 'llm', 'mcp', 'gates', 'bridges', 'billing', 'audit'].map((s) => `admin/${s}`);
const WORKSPACE = ['machines', 'bots', 'mcp', 'vault', 'settings', 'account'].map((s) => `workspace/${s}`);
// The sandbox button label on the sign-in page, and the routes worth a picture for that role.
const ROLES = [
  { role: 'org_admin', button: 'Enter as Org Admin', routes: ['overview', 'codev', 'librarian', 'purchasing', ...WORKSPACE, ...ADMIN] },
  { role: 'engineer', button: 'Enter as Engineer', routes: ['overview', 'codev', 'workspace/bots', 'workspace/vault'] },
  { role: 'librarian', button: 'Enter as Librarian', routes: ['overview', 'librarian'] },
  { role: 'purchasing', button: 'Enter as Purchasing', routes: ['overview', 'purchasing', 'workspace/vault'] },
  { role: 'external_reviewer', button: 'Enter as CM / Reviewer', routes: ['overview', 'codev'] },
].slice(0, quick ? 1 : undefined);
// Open states worth a picture: the route, a name, and the buttons to press first.
const OPEN_STATES = {
  org_admin: [
    { route: 'admin/sso', name: 'admin-sso-forms', press: ['Add provider', 'Invite member'] },
    { route: 'codev', name: 'codev-new-board', press: ['New board'] },
    { route: 'workspace/bots', name: 'workspace-bot-form', press: ['Publish bot'] },
    { route: 'workspace/vault', name: 'workspace-vault-open', press: ['Add org secret', 'Reveal'] },
    { route: 'workspace/settings', name: 'workspace-settings-open', press: ['View', 'Edit baseline'] },
    { route: 'workspace/machines', name: 'workspace-machines-open', press: ['Details', 'Phone'] },
    { route: 'workspace/account', name: 'workspace-token-form', press: ['New access token', 'Only selected scopes'] },
  ],
};
const EXTRA_ROUTES = (process.env.VISUAL_ROUTES || '').split(',').filter(Boolean);

// ---- build ---------------------------------------------------------------
if (!args.has('--no-build') || !existsSync(join(dist, 'index.html'))) {
  const r = spawnSync('npx', ['vite', 'build', '--outDir', dist, '--emptyOutDir', '--logLevel', 'warn'], {
    cwd: webRoot,
    stdio: 'inherit',
    env: { ...process.env, VITE_ENABLE_SANDBOX: '1' },
  });
  if (r.status !== 0) process.exit(r.status ?? 1);
}

// ---- static server (the API answers 401: nobody is signed in) -------------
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

// ---- chrome ---------------------------------------------------------------
const profile = mkdtempSync(join(tmpdir(), 'bp-ent-visual-'));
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
    // Hosted CI runners restrict unprivileged user namespaces, which Chrome's sandbox needs.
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
const listeners = new Set();
ws.onmessage = (ev) => {
  const msg = JSON.parse(ev.data);
  if (msg.id && pending.has(msg.id)) {
    const { ok, fail } = pending.get(msg.id);
    pending.delete(msg.id);
    msg.error ? fail(new Error(msg.error.message)) : ok(msg.result);
  } else if (msg.method) {
    for (const l of listeners) l(msg);
  }
};
const send = (method, params = {}, sessionId) =>
  new Promise((ok, fail) => {
    const id = ++seq;
    pending.set(id, { ok, fail });
    ws.send(JSON.stringify({ id, method, params, sessionId }));
  });
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

const problems = [];
const shots = [];

async function withPage(fn) {
  const { targetId } = await send('Target.createTarget', { url: 'about:blank' });
  const { sessionId } = await send('Target.attachToTarget', { targetId, flatten: true });
  const cdp = (m, p) => send(m, p, sessionId);
  const log = [];
  const listener = (msg) => {
    if (msg.sessionId !== sessionId) return;
    if (msg.method === 'Runtime.exceptionThrown') {
      log.push(`exception: ${msg.params.exceptionDetails.exception?.description || msg.params.exceptionDetails.text}`);
    } else if (msg.method === 'Runtime.consoleAPICalled' && ['error', 'warning'].includes(msg.params.type)) {
      log.push(`console.${msg.params.type}: ${msg.params.args.map((a) => a.value ?? a.description ?? '').join(' ')}`);
    } else if (msg.method === 'Log.entryAdded' && msg.params.entry.level === 'error') {
      // The signed-out session probe answers 401 by design.
      if (!/\/v1\//.test(msg.params.entry.url || '')) log.push(`log: ${msg.params.entry.text} ${msg.params.entry.url || ''}`);
    }
  };
  listeners.add(listener);
  await cdp('Page.enable');
  await cdp('Runtime.enable');
  await cdp('Log.enable');
  try {
    await fn(cdp, log);
  } finally {
    listeners.delete(listener);
    await send('Target.closeTarget', { targetId });
  }
}

const evaluate = async (cdp, expression) => {
  const r = await cdp('Runtime.evaluate', { expression, returnByValue: true, awaitPromise: true });
  if (r.exceptionDetails) throw new Error(r.exceptionDetails.exception?.description || r.exceptionDetails.text);
  return r.result.value;
};

async function waitFor(cdp, expression, what) {
  for (let i = 0; i < 100; i++) {
    if (await evaluate(cdp, expression)) return;
    await sleep(50);
  }
  throw new Error(`timed out waiting for ${what}`);
}

async function snap(cdp, log, name, vp) {
  await sleep(120);
  // Sideways scroll and clipped controls are layout bugs at any width.
  const metrics = await evaluate(
    cdp,
    `(() => {
      const de = document.documentElement;
      const wide = [...document.querySelectorAll('body *')].filter((el) => {
        const r = el.getBoundingClientRect();
        if (r.width === 0 || r.right <= de.clientWidth + 1) return false;
        for (let p = el.parentElement; p; p = p.parentElement) {
          const o = getComputedStyle(p).overflowX;
          if (o === 'auto' || o === 'scroll' || o === 'hidden') return false;
        }
        return true;
      }).slice(0, 4).map((el) => el.tagName.toLowerCase() + '.' + String(el.className).split(' ').join('.'));
      const sideways = de.scrollWidth > de.clientWidth + 1;
      // When the page itself scrolls, name what is wider than it: the first few elements, outermost first.
      const culprits = sideways
        ? [...document.querySelectorAll('body *')]
            .filter((el) => el.scrollWidth > de.clientWidth + 1 || el.getBoundingClientRect().width > de.clientWidth + 1)
            .slice(0, 5)
            .map((el) => el.tagName.toLowerCase() + '.' + String(el.className).split(' ').join('.') + '(' + Math.round(el.getBoundingClientRect().width) + ')')
        : [];
      return { sideways, scrollWidth: de.scrollWidth, wide: sideways ? culprits : wide };
    })()`,
  );
  if (metrics.sideways) problems.push(`${name}: page scrolls sideways (${metrics.scrollWidth}px > ${vp.w}px) ${metrics.wide.join(', ')}`);
  else if (metrics.wide.length) problems.push(`${name}: overflows the viewport: ${metrics.wide.join(', ')}`);
  const { data } = await cdp('Page.captureScreenshot', { format: 'png', captureBeyondViewport: false });
  const file = join(out, `${name}.png`);
  writeFileSync(file, Buffer.from(data, 'base64'));
  shots.push(file);
  for (const line of log.splice(0)) problems.push(`${name}: ${line}`);
}

rmSync(out, { recursive: true, force: true });
mkdirSync(out, { recursive: true });

try {
  for (const theme of THEMES) {
    for (const vp of VIEWPORTS) {
      await withPage(async (cdp, log) => {
        await cdp('Emulation.setDeviceMetricsOverride', {
          width: vp.w,
          height: vp.h,
          deviceScaleFactor: 1,
          mobile: Boolean(vp.mobile),
        });
        await cdp('Emulation.setEmulatedMedia', { features: [{ name: 'prefers-color-scheme', value: theme }] });
        for (const { role, button, routes } of ROLES) {
          await cdp('Page.navigate', { url: `${base}/` });
          await waitFor(cdp, `!!document.querySelector('.login')`, 'the sign-in page');
          if (role === ROLES[0].role) await snap(cdp, log, `${theme}-${vp.name}-login`, vp);
          const clicked = await evaluate(
            cdp,
            `(() => { const b = [...document.querySelectorAll('button')].find((x) => x.textContent.includes(${JSON.stringify(button)})); if (b) b.click(); return !!b; })()`,
          );
          if (!clicked) {
            problems.push(`${theme}-${vp.name}: no "${button}" on the sign-in page`);
            continue;
          }
          await waitFor(cdp, `!document.querySelector('.login')`, `the ${role} portal`);
          for (const route of [...routes, ...EXTRA_ROUTES]) {
            await evaluate(cdp, `location.hash = '#/${route}'`);
            await sleep(150);
            await evaluate(cdp, `window.scrollTo(0, 0)`);
            await snap(cdp, log, `${theme}-${vp.name}-${role}-${route.replace('/', '-')}`, vp);
          }
          for (const state of OPEN_STATES[role] ?? []) {
            await evaluate(cdp, `location.hash = '#/${state.route}'`);
            await sleep(150);
            for (const label of state.press) {
              const pressed = await evaluate(
                cdp,
                `(() => { const b = [...document.querySelectorAll('button')].find((x) => x.textContent.trim() === ${JSON.stringify(label)}); if (b) b.click(); return !!b; })()`,
              );
              if (!pressed) problems.push(`${theme}-${vp.name}-${role}-${state.name}: no "${label}" button`);
              await sleep(60);
            }
            await evaluate(cdp, `window.scrollTo(0, 0)`);
            await snap(cdp, log, `${theme}-${vp.name}-${role}-${state.name}`, vp);
          }
        }
      });
    }
  }
} finally {
  ws.close();
  chrome.kill('SIGTERM');
  server.close();
  await sleep(300);
  rmSync(profile, { recursive: true, force: true });
}

writeFileSync(join(out, 'report.txt'), problems.length ? problems.join('\n') + '\n' : 'clean\n');
console.log(`${shots.length} screenshots in ${out}`);
if (problems.length) {
  console.log(`${problems.length} problem(s):`);
  for (const p of problems) console.log(`  ${p}`);
  process.exit(1);
}
console.log('no console errors, no sideways scroll');
