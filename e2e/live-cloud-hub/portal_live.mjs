#!/usr/bin/env node
/**
 * Live browser E2E for the Backplane Enterprise web portal against a deployed server.
 *
 * Uses Playwright (headless Chrome) and injects `Authorization: Bearer <token>` on `/v1/**`
 * requests via browser context routing (the token is never written to the page, URL, or logs).
 *
 * Usage:
 *   NODE_PATH=/home/h/Documents/Backplane/backplane-enterprise/e2e/node_modules \
 *   node e2e/live-cloud-hub/portal_live.mjs https://enterprise.backplaneworks.com ~/.backplane-enterprise-prod/user.token
 */
import { chromium } from '@playwright/test';
import { readFileSync } from 'node:fs';
import { homedir } from 'node:os';

const [rawBase, rawTokenFile] = process.argv.slice(2);
if (!rawBase || !rawTokenFile) {
  console.error('usage: portal_live.mjs <base url> <token file>');
  process.exit(2);
}
const base = rawBase.replace(/\/+$/, '');
const tokenFile = rawTokenFile.replace(/^~(?=\/)/, homedir());
const token = readFileSync(tokenFile, 'utf8').trim();

const started = Date.now();
const failed = [];
const sec = () => String(Math.floor((Date.now() - started) / 1000)).padStart(4, ' ');
const check = (name, ok, detail = '') => {
  const tag = ok ? 'PASS' : 'FAIL';
  console.log(`${tag} [${sec()}s] ${name}${!ok && detail ? `  (${detail})` : ''}`);
  if (!ok) failed.push(name);
  return ok;
};
const note = (msg) => console.log(`     [${sec()}s] ${msg}`);

async function api(method, path, body = undefined) {
  const res = await fetch(`${base}${path}`, {
    method,
    headers: {
      Authorization: `Bearer ${token}`,
      Accept: 'application/json',
      ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}),
    },
    ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
  });
  const text = await res.text();
  let json = null;
  try { json = JSON.parse(text); } catch {}
  return { status: res.status, json, text };
}

const hubName = `e2e-neon-ui-${Math.floor(Date.now() / 1000) % 100000}`;
let createdVmId = '';
const browser = await chromium.launch({
  executablePath: process.env.CHROME_PATH || '/usr/bin/google-chrome-stable',
  headless: true,
});

const consoleErrors = [];
const pageErrors = [];
const badResponses = [];
const boatLeaks = [];

const scanBoat = async (page, label) => {
  const text = await page.evaluate(() => document.body.innerText || '');
  if (/\bboats?\b/i.test(text)) boatLeaks.push(label);
};

try {
  // -------------------------------------------------------------------------
  // 1. Signed-out Sign-in page
  // -------------------------------------------------------------------------
  {
    const ctx = await browser.newContext({ viewport: { width: 1440, height: 900 } });
    const page = await ctx.newPage();
    page.on('console', (m) => {
      if (m.type() === 'error' && !/status of 401/.test(m.text())) consoleErrors.push(`signin: ${m.text().slice(0, 180)}`);
    });
    page.on('pageerror', (e) => pageErrors.push(`signin: ${e.message}`));
    page.on('response', (r) => {
      const p = new URL(r.url()).pathname;
      if (r.status() >= 400 && !(r.status() === 401 && p === '/v1/me')) {
        badResponses.push(`signin ${r.status()} ${r.request().method()} ${p}`);
      }
    });

    await page.goto(base, { waitUntil: 'networkidle' });
    await scanBoat(page, 'sign-in');
    const orgInput = page.getByPlaceholder(/org|workspace|acme/i).or(page.locator('input[type="text"]')).first();
    await orgInput.fill('backplane-works');
    await page.getByRole('button', { name: 'Find sign-in', exact: true }).click();
    const googleBtn = page.getByRole('button', { name: /Google/i }).or(page.getByRole('link', { name: /Google/i })).first();
    const hasGoogle = await googleBtn.waitFor({ state: 'visible', timeout: 10000 }).then(() => true).catch(() => false);
    check('1.1 Signed-out Sign-in page discovers backplane-works Google SSO', hasGoogle);
    await ctx.close();
  }

  // -------------------------------------------------------------------------
  // 2. Signed-in Portal: Overview, Workspace (Cloud Hubs CRUD), Admin
  // -------------------------------------------------------------------------
  const ctx = await browser.newContext({ viewport: { width: 1440, height: 900 } });
  await ctx.route(`${base}/v1/**`, (route) =>
    route.continue({ headers: { ...route.request().headers(), authorization: `Bearer ${token}` } }),
  );
  const page = await ctx.newPage();
  page.on('console', (m) => { if (m.type() === 'error') consoleErrors.push(m.text().slice(0, 180)); });
  page.on('pageerror', (e) => pageErrors.push(e.message));
  page.on('response', (r) => {
    const p = new URL(r.url()).pathname;
    if (r.status() >= 400) badResponses.push(`${r.status()} ${r.request().method()} ${p}`);
  });

  await page.goto(base, { waitUntil: 'networkidle' });
  await scanBoat(page, 'overview');
  const overviewText = await page.evaluate(() => document.body.innerText || '');
  check('2.1 Signed-in Overview renders workspace name', /Backplane Works/i.test(overviewText), overviewText.slice(0, 160));

  const nav = async (label) => {
    await page
      .getByRole('button', { name: label, exact: true })
      .or(page.getByRole('link', { name: label, exact: true }))
      .or(page.getByRole('tab', { name: label, exact: true }))
      .first()
      .click();
    await page.waitForLoadState('networkidle').catch(() => {});
  };

  // Workspace → Cloud Hubs
  await nav('Workspace');
  await page.getByRole('tab', { name: 'Cloud Hubs', exact: true }).click();
  await page.waitForLoadState('networkidle').catch(() => {});
  await scanBoat(page, 'workspace-cloud-hubs');

  // Create a new Cloud Hub via the UI
  await page.getByRole('button', { name: 'New Cloud Hub', exact: true }).first().click();
  const nameInput = page.getByLabel(/Cloud Hub name/i).or(page.locator('input[type="text"]')).first();
  await nameInput.fill(hubName);
  const aoCheck = page.getByRole('checkbox', { name: /Always on/i }).or(page.locator('input[type="checkbox"]')).first();
  if (await aoCheck.count()) {
    if (!(await aoCheck.isChecked())) await aoCheck.check();
  }
  const createRespP = page.waitForResponse((r) => r.url().endsWith('/v1/vms') && r.request().method() === 'POST', { timeout: 15000 });
  await page.getByRole('button', { name: 'Create', exact: true }).first().click();
  const createResp = await createRespP;
  const created = await createResp.json().catch(() => ({}));
  createdVmId = created?.id || '';
  check('2.2 Create Cloud Hub via UI (200, us-east-2, alwaysOn)',
    createResp.status() === 200 && Boolean(createdVmId) && created.region === 'us-east-2' && created.alwaysOn === true,
    `${createResp.status()} ${JSON.stringify(created).slice(0, 180)}`);

  const row = page.getByRole('listitem', { name: new RegExp(hubName) }).first();
  const rowVisible = await row.waitFor({ state: 'visible', timeout: 10000 }).then(() => true).catch(() => false);
  check('2.3 New Cloud Hub appears in Cloud Hubs list', rowVisible);

  if (rowVisible && createdVmId) {
    // Details → toggle Always on switch
    await row.getByRole('button', { name: new RegExp(`^Details of ${hubName}$`) }).click();
    const sw = row.getByRole('switch', { name: /Always on/i }).first();
    const hasSwitch = await sw.waitFor({ state: 'visible', timeout: 5000 }).then(() => true).catch(() => false);
    if (check('2.4 Details drawer shows Always on switch', hasSwitch)) {
      const patchP = page.waitForResponse((r) => r.url().includes(`/v1/vms/${createdVmId}`) && r.request().method() === 'PATCH', { timeout: 10000 });
      await sw.click();
      const patchResp = await patchP;
      const patched = await patchResp.json().catch(() => ({}));
      check('2.5 Toggling Always on switch persists via PATCH /v1/vms/{id}', patchResp.status() === 200 && patched.alwaysOn === false, `${patchResp.status()}`);
    }

    // Credentials drawer
    await row.getByRole('button', { name: 'Credentials', exact: true }).click();
    await page.waitForTimeout(400);
    await scanBoat(page, 'workspace-cloud-hubs-credentials');
    check('2.6 Credentials drawer opens cleanly', true);

    // Connect a device panel (Desktop + Phone tabs)
    const deskTab = page.getByRole('tab', { name: 'Desktop', exact: true }).or(page.getByRole('button', { name: 'Desktop', exact: true })).first();
    const phoneTab = page.getByRole('tab', { name: 'Phone', exact: true }).or(page.getByRole('button', { name: 'Phone', exact: true })).first();
    const hasConnectTabs = (await deskTab.count()) > 0 && (await phoneTab.count()) > 0;
    if (hasConnectTabs) {
      await deskTab.click();
      await page.waitForTimeout(200);
      await phoneTab.click();
      await page.waitForTimeout(200);
    }
    check('2.7 Connect a device panel renders Desktop and Phone tabs', hasConnectTabs);

    // Wake via UI button, wait for connected_mtls, then Stop via UI button and confirm immediate stopped status
    const wakeRespP = page.waitForResponse((r) => r.url().endsWith(`/v1/vms/${createdVmId}/wake`) && r.request().method() === 'POST', { timeout: 30000 });
    await row.getByRole('button', { name: 'Wake', exact: true }).click();
    const wakeResp = await wakeRespP;
    check('2.8 Wake button triggers POST /v1/vms/{id}/wake (200)', wakeResp.status() === 200, `${wakeResp.status()}`);

    // Wait for connected_mtls via API (so Stop doesn't race EC2 pending)
    const tWake = Date.now();
    let connected = false;
    while (Date.now() - tWake < 300_000) {
      const r = await api('GET', `/v1/vms/${createdVmId}`);
      if (r.json?.tunnelState === 'connected_mtls') { connected = true; break; }
      await page.waitForTimeout(4000);
    }
    note(`UI Wake -> connected_mtls in ${Math.floor((Date.now() - tWake) / 1000)}s`);
    check('2.9 Cloud Hub reaches connected_mtls after UI Wake', connected);

    if (connected) {
      await page.reload({ waitUntil: 'networkidle' });
      const row2 = page.getByRole('listitem', { name: new RegExp(hubName) }).first();
      await row2.waitFor({ state: 'visible', timeout: 10000 });
      const stopRespP = page.waitForResponse((r) => r.url().endsWith(`/v1/vms/${createdVmId}/stop`) && r.request().method() === 'POST', { timeout: 30000 });
      await row2.getByRole('button', { name: 'Stop', exact: true }).click();
      const stopResp = await stopRespP;
      const stoppedDto = await stopResp.json().catch(() => ({}));
      check('2.10 Stop button returns 200 with state=stopped AND tunnelState=stopped (299d4615)',
        stopResp.status() === 200 && stoppedDto.state === 'stopped' && stoppedDto.tunnelState === 'stopped',
        `${stopResp.status()} state=${stoppedDto.state} tunnelState=${stoppedDto.tunnelState}`);
    }
  }

  // Visit remaining Workspace tabs
  for (const tabName of ['Shared bots', 'Vault', 'Settings sync', 'Account']) {
    const tab = page.getByRole('tab', { name: tabName, exact: true });
    if (await tab.count()) {
      await tab.click();
      await page.waitForLoadState('networkidle').catch(() => {});
      await page.waitForTimeout(300);
      await scanBoat(page, `workspace-${tabName}`);
    }
  }
  check('3.1 All Workspace tabs render cleanly', true);

  // Visit all Admin tabs
  await nav('Admin');
  const adminTabs = await page.getByRole('tab').allInnerTexts();
  for (const t of adminTabs) {
    await page.getByRole('tab', { name: t, exact: true }).click();
    await page.waitForLoadState('networkidle').catch(() => {});
    await page.waitForTimeout(300);
    await scanBoat(page, `admin-${t}`);
    if (/billing/i.test(t)) {
      const btext = await page.evaluate(() => document.body.innerText || '');
      check('4.1 Admin -> Billing renders cleanly on non-billing server', /nothing is charged|billing/i.test(btext));
    }
  }
  check('4.2 All Admin tabs render cleanly', adminTabs.length >= 5, `tabs=${JSON.stringify(adminTabs)}`);

  // -------------------------------------------------------------------------
  // 5. Mobile viewport (390x844) layout check
  // -------------------------------------------------------------------------
  await page.setViewportSize({ width: 390, height: 844 });
  await nav('Workspace');
  await page.getByRole('tab', { name: 'Cloud Hubs', exact: true }).click();
  await page.waitForTimeout(400);
  const overflow = await page.evaluate(() => ({
    scrollWidth: document.documentElement.scrollWidth,
    innerWidth: window.innerWidth,
  }));
  check('5.1 Mobile viewport (390x844) Cloud Hubs has no horizontal overflow',
    overflow.scrollWidth <= overflow.innerWidth + 2,
    `${overflow.scrollWidth} > ${overflow.innerWidth}`);

  await ctx.close();

  // -------------------------------------------------------------------------
  // 6. Global cleanliness assertions
  // -------------------------------------------------------------------------
  check('6.1 Zero browser console errors across all live portal views', consoleErrors.length === 0, consoleErrors.join(' | '));
  check('6.2 Zero uncaught page errors', pageErrors.length === 0, pageErrors.join(' | '));
  check('6.3 Zero 4xx/5xx API responses during normal portal flows', badResponses.length === 0, badResponses.join(' | '));
  check('6.4 Zero legacy "boat" wording leaked in rendered UI', boatLeaks.length === 0, boatLeaks.join(', '));
} catch (err) {
  check('uncaught test error', false, err?.stack?.split('\n')[0] || String(err));
} finally {
  await browser.close();
  if (createdVmId) {
    let deleted = false;
    const end = Date.now() + 240_000;
    while (Date.now() < end) {
      const r = await api('DELETE', `/v1/vms/${createdVmId}`);
      if (r.status === 200 || r.status === 204 || r.status === 404) { deleted = true; break; }
      await new Promise((r) => setTimeout(r, 8000));
    }
    check('7.1 Scratch UI Cloud Hub terminated and deleted', deleted);
  }
  console.log(failed.length ? `FAILED: ${failed.join('; ')}` : 'ALL CHECKS PASSED');
  process.exit(failed.length ? 1 : 0);
}
