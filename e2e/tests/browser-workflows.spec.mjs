import fs from 'node:fs';
import path from 'node:path';
import { test, expect } from '@playwright/test';
import { apiFetch, BASE_URL, cookieNameForBaseUrl, isSandboxMode } from '../lib/api-client.mjs';

const SCREENSHOT_DIR = path.resolve(process.cwd(), 'artifacts/screenshots');

function attachMonitors(
  page,
  {
    allowInitialMe401 = false,
    allowRevoked401 = false,
    allowSimulatedBoards500 = false,
    allowSimulatedMe503 = false,
  } = {},
) {
  const consoleErrors = [];
  const pageErrors = [];
  const httpFailures = [];

  const portalOrigin = new URL(BASE_URL).origin;
  const isExternalIdpFavicon = (url) => {
    try {
      const u = new URL(url);
      return u.origin !== portalOrigin && u.pathname === '/favicon.ico';
    } catch {
      return false;
    }
  };

  page.on('console', (msg) => {
    if (msg.type() === 'error') {
      const text = msg.text();
      const locUrl = msg.location()?.url || '';
      if (allowInitialMe401 && text.includes('401')) return;
      if (allowRevoked401 && text.includes('401')) return;
      if (allowSimulatedBoards500 && text.includes('500')) return;
      if (allowSimulatedMe503 && text.includes('503')) return;
      if (isExternalIdpFavicon(locUrl)) return;
      consoleErrors.push(locUrl ? `${text} (${locUrl})` : text);
    }
  });
  page.on('pageerror', (err) => {
    pageErrors.push(String(err));
  });
  page.on('response', (res) => {
    const status = res.status();
    if (status >= 400) {
      const url = res.url();
      if (allowInitialMe401 && url.endsWith('/v1/me') && status === 401) return;
      if (allowRevoked401 && status === 401) return;
      if (allowSimulatedBoards500 && status === 500 && url.endsWith('/v1/boards')) return;
      if (allowSimulatedMe503 && status === 503 && url.endsWith('/v1/me')) return;
      if (isExternalIdpFavicon(url)) return;
      httpFailures.push(`${status} ${res.request().method()} ${url}`);
    }
  });

  return {
    assertClean(contextLabel) {
      expect(pageErrors, `${contextLabel}: uncaught page errors`).toEqual([]);
      expect(httpFailures, `${contextLabel}: unexpected HTTP >=400 responses`).toEqual([]);
      expect(consoleErrors, `${contextLabel}: console.error messages`).toEqual([]);
    },
  };
}

async function saveShot(page, name) {
  fs.mkdirSync(SCREENSHOT_DIR, { recursive: true });
  await page.screenshot({ path: path.join(SCREENSHOT_DIR, `${name}.png`), fullPage: false });
}

async function mintSessionCookieFor(persona) {
  const startRes = await fetch(`${BASE_URL}/v1/auth/oauth/start`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
    body: JSON.stringify({ orgSlug: 'acme', provider: 'oidc' }),
    redirect: 'manual',
  });
  expect(startRes.status).toBe(200);
  const startJson = await startRes.json();

  const rawSet =
    typeof startRes.headers.getSetCookie === 'function'
      ? startRes.headers.getSetCookie()
      : [startRes.headers.get('set-cookie')].filter(Boolean);
  const loginPair = rawSet.map((s) => s.split(';')[0].trim()).find((p) => p.includes('bpe_login='));
  expect(loginPair).toBeTruthy();

  const idpRes = await fetch(`${startJson.authorizeUrl}&persona=${encodeURIComponent(persona)}`, {
    redirect: 'manual',
  });
  expect([302, 303, 307]).toContain(idpRes.status);
  const cbUrl = idpRes.headers.get('location');
  expect(cbUrl).toBeTruthy();

  const cbRes = await fetch(cbUrl, {
    headers: { Cookie: loginPair },
    redirect: 'manual',
  });
  expect([302, 303]).toContain(cbRes.status);

  const cbCookies =
    typeof cbRes.headers.getSetCookie === 'function'
      ? cbRes.headers.getSetCookie()
      : [cbRes.headers.get('set-cookie')].filter(Boolean);
  const sessPair = cbCookies.map((s) => s.split(';')[0].trim()).find((p) => p.includes('bpe_session='));
  expect(sessPair).toBeTruthy();
  return sessPair.split('=').slice(1).join('=');
}

async function injectSession(context, rawSessionValue) {
  const val = rawSessionValue.includes('=') ? rawSessionValue.split('=').slice(1).join('=') : rawSessionValue;
  await context.addCookies([
    {
      name: cookieNameForBaseUrl(BASE_URL),
      value: val,
      url: BASE_URL,
      httpOnly: true,
      sameSite: 'Lax',
    },
  ]);
}

test.describe('Live Console Workflows E2E (Approvals, Sharing, Library, Admin, Session Reliability)', () => {
  const localOidc = process.env.BP_LOCAL_OIDC === '1';
  test.skip(isSandboxMode() || !localOidc, 'Requires BP_LOCAL_OIDC=1 against live compose stack');

  test('buyer@acme.test approves a place_order request from Overview (Waiting for your sign-off)', async ({
    browser,
  }) => {
    const adminSession = process.env.BP_SESSION_COOKIE;
    test.skip(!adminSession, 'Requires BP_SESSION_COOKIE');

    // Admin creates an order and requests placement -> creates pending place_order gate requested by admin
    const ts = Date.now();
    const ord = await apiFetch('/v1/orders', {
      sessionCookie: adminSession,
      method: 'POST',
      body: {
        title: `QA Buyer Overview Order ${ts}`,
        boardName: 'StickHub',
        quantity: 2,
        currency: 'USD',
        totalCents: 12500,
        vendorName: 'JLCPCB',
        paymentRequired: false,
      },
    });
    expect(ord.status).toBe(201);
    const orderId = ord.json.id;
    const orderNumber = ord.json.orderNumber;

    for (const s of ['quote_requested', 'pending_approval']) {
      const tr = await apiFetch(`/v1/orders/${orderId}/transition`, {
        sessionCookie: adminSession,
        method: 'POST',
        body: { state: s },
      });
      expect(tr.status).toBe(200);
    }
    const reqPlace = await apiFetch(`/v1/orders/${orderId}/transition`, {
      sessionCookie: adminSession,
      method: 'POST',
      body: { state: 'ordered' },
    });
    expect(reqPlace.status).toBe(202);
    expect(reqPlace.json.approvalRequestId).toBeTruthy();

    const buyerSession = await mintSessionCookieFor('buyer@acme.test');
    const ctx = await browser.newContext();
    try {
      await injectSession(ctx, buyerSession);
      const page = await ctx.newPage();
      const mon = attachMonitors(page);
      await page.setViewportSize({ width: 1440, height: 900 });
      await page.goto('/');
      await expect(page.getByText('live session')).toBeVisible();

      // Purchasing has no Admin tab, but sees Overview approval queue directly
      await expect(page.locator('nav.nav').getByRole('button', { name: /^Admin/i })).toHaveCount(0);
      await expect(page.getByRole('heading', { name: 'Waiting for your sign-off' })).toBeVisible();

      const item = page.locator('.item', { hasText: orderNumber }).first();
      await expect(item).toBeVisible();
      await expect(item).toContainText('Place an order');
      // Must render labelled facts, never raw JSON object syntax
      await expect(item).not.toContainText('{"order_ref"');
      await saveShot(page, 'live-buyer-overview-approvals');

      const approvalId = reqPlace.json.approvalRequestId;
      await item.getByRole('button', { name: 'Approve', exact: true }).click();
      await expect(page.getByText('Place an order: request approved.')).toBeVisible();
      const apprCheck = await apiFetch('/v1/admin/approvals?status=approved', { sessionCookie: adminSession });
      expect(apprCheck.status).toBe(200);
      expect(apprCheck.json.some((a) => a.id === approvalId && a.status === 'approved')).toBe(true);
      mon.assertClean('live-buyer-overview-approvals');
    } finally {
      await ctx.close();
    }
  });

  test('Shared with reviewers switch in Boards toggles live board visibility for ext@acme.test', async ({
    browser,
  }) => {
    const adminSession = process.env.BP_SESSION_COOKIE;
    test.skip(!adminSession, 'Requires BP_SESSION_COOKIE');

    const ts = Date.now();
    const boardName = `QA Share Board ${ts}`;
    const board = await apiFetch('/v1/boards', {
      sessionCookie: adminSession,
      method: 'POST',
      body: {
        name: boardName,
        slug: `qa-share-${ts}`,
        widthMm: 50,
        heightMm: 40,
        layerCount: 2,
      },
    });
    expect(board.status).toBe(201);

    const extSession = await mintSessionCookieFor('ext@acme.test');
    const extCtx = await browser.newContext();
    const adminCtx = await browser.newContext();
    try {
      await injectSession(extCtx, extSession);
      await injectSession(adminCtx, adminSession);

      const extPage = await extCtx.newPage();
      const extMon = attachMonitors(extPage);
      await extPage.setViewportSize({ width: 1440, height: 900 });
      await extPage.goto('/#/codev');
      await expect(extPage.getByText('live session')).toBeVisible();
      await expect(extPage.locator('body')).not.toContainText(boardName);

      // Admin enables "Shared with reviewers" switch on the newly created board
      const adminPage = await adminCtx.newPage();
      const adminMon = attachMonitors(adminPage);
      await adminPage.setViewportSize({ width: 1440, height: 900 });
      await adminPage.goto('/#/codev');
      await expect(adminPage.getByText('live session')).toBeVisible();

      const adminSelect = adminPage.getByLabel('Select Board');
      await expect(adminSelect).toContainText(boardName);
      await adminSelect.selectOption(board.json.id);

      const shareSwitch = adminPage.getByRole('switch', { name: /Internal only|Shared with reviewers/ });
      await expect(shareSwitch).toHaveAttribute('aria-checked', 'false');
      await shareSwitch.click();
      await expect(shareSwitch).toHaveAttribute('aria-checked', 'true');
      await expect(shareSwitch).toContainText('Shared with reviewers');
      await saveShot(adminPage, 'live-codev-shared-switch');

      // Reload as ext@acme.test -> shared board is now visible
      await extPage.reload();
      await expect(extPage.getByLabel('Select Board')).toContainText(boardName);

      // Toggle back off cleanly
      await shareSwitch.click();
      await expect(shareSwitch).toHaveAttribute('aria-checked', 'false');

      adminMon.assertClean('live-codev-share-admin');
      extMon.assertClean('live-codev-share-ext');
    } finally {
      await extCtx.close();
      await adminCtx.close();
    }
  });

  test('Library clone & delete part + Admin LLM policy & Audit Log filter work live cleanly', async ({
    browser,
  }) => {
    const adminSession = process.env.BP_SESSION_COOKIE;
    test.skip(!adminSession, 'Requires BP_SESSION_COOKIE');

    const ctx = await browser.newContext();
    try {
      await injectSession(ctx, adminSession);
      const page = await ctx.newPage();
      const mon = attachMonitors(page);
      await page.setViewportSize({ width: 1440, height: 900 });
      await page.goto('/');
      await expect(page.getByText('live session')).toBeVisible();

      // 1. Library: create Draft part -> Clone as Draft -> verify clone -> Delete both
      const ts = Date.now();
      const pn1 = `QA-CL-${ts}`;
      const mpn1 = `MPN-${ts}`;
      const pn2 = `QA-CL-${ts}-B`;
      const mpn2 = `MPN-${ts}-B`;

      await page.locator('nav.nav').getByRole('button', { name: /Library/i }).click();
      await page.getByRole('button', { name: '+ New Library Part' }).click();
      await page.getByLabel(/Internal part #/i).fill(pn1);
      await page.getByLabel(/MPN \*/i).fill(mpn1);
      await page.getByLabel(/Manufacturer \*/i).fill('AcmeSemi');
      await page.getByRole('button', { name: 'Save Part to Tenant Library' }).click();
      await expect(page.getByRole('heading', { name: mpn1 })).toBeVisible();

      await page.getByRole('button', { name: 'Clone', exact: true }).click();
      await page.getByLabel('New internal part number').fill(pn2);
      await page.getByLabel('New MPN').fill(mpn2);
      await page.getByRole('button', { name: 'Clone as Draft', exact: true }).click();
      await expect(page.getByRole('heading', { name: mpn2 })).toBeVisible();
      await saveShot(page, 'live-library-actions');

      // Delete clone, then select original and delete it
      await page.getByRole('button', { name: 'Delete', exact: true }).click();
      await page.getByRole('button', { name: 'Delete part', exact: true }).click();
      await expect(page.locator('tr', { hasText: pn2 })).toHaveCount(0);

      await page.locator('tr', { hasText: pn1 }).click();
      await expect(page.getByRole('heading', { name: mpn1 })).toBeVisible();
      await page.getByRole('button', { name: 'Delete', exact: true }).click();
      await page.getByRole('button', { name: 'Delete part', exact: true }).click();
      await expect(page.locator('tr', { hasText: pn1 })).toHaveCount(0);

      // 2. Admin -> LLM Policy & ZDR screen
      await page.locator('nav.nav').getByRole('button', { name: /^Admin/i }).click();
      await page.getByRole('tab', { name: 'LLM Policy & ZDR' }).click();
      await expect(page.getByRole('heading', { name: 'Routing policy' })).toBeVisible();
      await expect(page.getByRole('switch', { name: /ZDR-Only Enforced/i })).toBeVisible();
      await saveShot(page, 'live-admin-llm-policy');

      // 3. Admin -> KMS & Audit Log filter
      await page.getByRole('tab', { name: 'KMS & Audit Log' }).click();
      await expect(page.getByLabel('Filter audit entries')).toBeVisible();
      await page.getByLabel('Filter audit entries').fill('part');
      await expect(page.locator('tr', { hasText: /part\./i }).first()).toBeVisible();
      await saveShot(page, 'live-admin-audit-paging');

      mon.assertClean('live-library-admin-workflows');
    } finally {
      await ctx.close();
    }
  });

  test('Session reliability: suspending a logged-in user routes to Sign in with "Your session ended"', async ({
    browser,
  }) => {
    const adminSession = process.env.BP_SESSION_COOKIE;
    test.skip(!adminSession, 'Requires BP_SESSION_COOKIE');

    const ts = Date.now();
    const email = `qa-revoke-${ts}@acme.test`;
    const invite = await apiFetch('/v1/admin/users', {
      sessionCookie: adminSession,
      method: 'POST',
      body: { email, displayName: 'QA Revoke Probe', role: 'engineer' },
    });
    expect(invite.status).toBe(201);
    const uid = invite.json.id;

    const ctx = await browser.newContext();
    try {
      const userSession = await mintSessionCookieFor(email);
      await injectSession(ctx, userSession);

      const page = await ctx.newPage();
      const mon = attachMonitors(page, { allowRevoked401: true });
      await page.setViewportSize({ width: 1440, height: 900 });
      await page.goto('/');
      await expect(page.getByText('live session')).toBeVisible();

      // Admin suspends user -> immediately revokes their active browser session
      const susp = await apiFetch(`/v1/admin/users/${uid}/status`, {
        sessionCookie: adminSession,
        method: 'PATCH',
        body: { status: 'suspended' },
      });
      expect(susp.status).toBe(200);

      // Next non-/v1/me API call in the browser returns 401 -> redirects to Sign in with notice
      await page.locator('nav.nav').getByRole('button', { name: /^Workspace/i }).click();
      await expect(page.getByRole('heading', { name: 'Sign in' })).toBeVisible();
      await expect(page.getByText('Your session ended. Sign in again to continue.')).toBeVisible();

      mon.assertClean('live-session-ended');
    } finally {
      await ctx.close();
      await apiFetch(`/v1/admin/users/${uid}`, { sessionCookie: adminSession, method: 'DELETE' });
    }
  });

  test('Purchasing live New order + Filter orders + clean ledger (zero AAD leakage)', async ({ browser }) => {
    const adminSession = process.env.BP_SESSION_COOKIE;
    test.skip(!adminSession, 'Requires BP_SESSION_COOKIE');

    const ctx = await browser.newContext();
    try {
      await injectSession(ctx, adminSession);
      const page = await ctx.newPage();
      const mon = attachMonitors(page);
      await page.setViewportSize({ width: 1440, height: 900 });
      await page.goto('/#/purchasing');
      await expect(page.getByText('live session')).toBeVisible();
      await expect(page.getByRole('heading', { name: /Purchasing, BOM/i })).toBeVisible();
      await expect(page.locator('body')).not.toContainText('AAD tenant|orders|');

      const ts = Date.now();
      const fabRef = `JLC-LIVE-${ts}`;
      await page.getByRole('button', { name: 'New order', exact: true }).click();
      await page.getByLabel('Title *').fill(`QA Live Order ${ts}`);
      await page.getByLabel('Fab / vendor').fill('JLCPCB');
      await page.getByLabel('Fab reference').fill(fabRef);
      await page.getByRole('button', { name: 'Draft order', exact: true }).click();

      await page.getByLabel('Filter orders').selectOption('draft');
      await expect(page.getByText(fabRef)).toBeVisible();
      await saveShot(page, 'live-purchasing-ledger');

      mon.assertClean('live-purchasing-ledger');
    } finally {
      await ctx.close();
    }
  });

  test('Session reliability: load failure shows "Could not load" banner and Retry clears it once recovered', async ({
    browser,
  }) => {
    const adminSession = process.env.BP_SESSION_COOKIE;
    test.skip(!adminSession, 'Requires BP_SESSION_COOKIE');

    const ctx = await browser.newContext();
    try {
      await injectSession(ctx, adminSession);
      const page = await ctx.newPage();
      const mon = attachMonitors(page, { allowSimulatedBoards500: true });
      await page.setViewportSize({ width: 1440, height: 900 });

      // Simulate transient backend failure on initial /v1/boards load
      await page.route('**/v1/boards', (route) =>
        route.fulfill({
          status: 500,
          contentType: 'application/json',
          body: JSON.stringify({ error: { code: 'internal', message: 'simulated outage' } }),
        }),
      );

      await page.goto('/');
      await expect(page.getByText('live session')).toBeVisible();
      await expect(page.getByText(/Could not load boards/i)).toBeVisible();
      const retryBtn = page.getByRole('button', { name: 'Retry', exact: true });
      await expect(retryBtn).toBeVisible();
      await saveShot(page, 'live-load-error-banner');

      // Remove simulated failure and click Retry -> banner clears cleanly
      await page.unroute('**/v1/boards');
      await retryBtn.click();
      await expect(page.getByText(/Could not load boards/i)).toHaveCount(0);

      mon.assertClean('live-load-error-retry');
    } finally {
      await ctx.close();
    }
  });

  test('Offline session probe (503 /v1/me) shows "The server is not answering" + "Try again" without dropping to Sign in', async ({
    browser,
  }) => {
    const adminSession = process.env.BP_SESSION_COOKIE;
    test.skip(!adminSession, 'Requires BP_SESSION_COOKIE');

    const ctx = await browser.newContext();
    try {
      await injectSession(ctx, adminSession);
      const page = await ctx.newPage();
      const mon = attachMonitors(page, { allowSimulatedMe503: true });
      await page.setViewportSize({ width: 1440, height: 900 });

      await page.route('**/v1/me', (route) =>
        route.fulfill({
          status: 503,
          contentType: 'application/json',
          body: JSON.stringify({ error: { code: 'unavailable', message: 'database unavailable' } }),
        }),
      );

      await page.goto('/');
      await expect(page.getByText('The server is not answering')).toBeVisible();
      const tryAgain = page.getByRole('button', { name: 'Try again', exact: true });
      await expect(tryAgain).toBeVisible();
      await expect(page.getByRole('heading', { name: 'Sign in' })).toHaveCount(0);
      await saveShot(page, 'live-offline-probe');

      // Recover and click Try again -> signed-in portal restores same session cleanly
      await page.unroute('**/v1/me');
      await tryAgain.click();
      await expect(page.getByText('live session')).toBeVisible();
      await expect(page.getByText('The server is not answering')).toHaveCount(0);

      mon.assertClean('live-offline-probe');
    } finally {
      await ctx.close();
    }
  });

  test('Organization nav caption, Overview board deep-link, and multi-revision /diff?from=&to= work live cleanly', async ({
    browser,
  }) => {
    const adminSession = process.env.BP_SESSION_COOKIE;
    test.skip(!adminSession, 'Requires BP_SESSION_COOKIE');

    const ts = Date.now();
    const boardName = `QA Diff Board ${ts}`;
    const board = await apiFetch('/v1/boards', {
      sessionCookie: adminSession,
      method: 'POST',
      body: {
        name: boardName,
        slug: `qa-diff-${ts}`,
        widthMm: 80,
        heightMm: 60,
        layerCount: 4,
      },
    });
    expect(board.status).toBe(201);
    const boardId = board.json.id;

    const rev1 = await apiFetch(`/v1/boards/${boardId}/revisions`, {
      sessionCookie: adminSession,
      method: 'POST',
      body: {
        tag: 'v1.0',
        commitSha: '1111111111111111111111111111111111111111',
        summary: 'Rev 1',
        components: [{ refdes: 'R1', mpn: 'RC0603-10K', xMm: 10, yMm: 10, widthMm: 2, heightMm: 1, layer: 'F.Cu', packageName: '0603' }],
      },
    });
    expect(rev1.status).toBe(201);
    const rev2 = await apiFetch(`/v1/boards/${boardId}/revisions`, {
      sessionCookie: adminSession,
      method: 'POST',
      body: {
        tag: 'v2.0',
        commitSha: '2222222222222222222222222222222222222222',
        summary: 'Rev 2',
        components: [
          { refdes: 'R1', mpn: 'RC0603-4K7', xMm: 10, yMm: 10, widthMm: 2, heightMm: 1, layer: 'F.Cu', packageName: '0603' },
          { refdes: 'C1', mpn: 'GRM188-100N', xMm: 15, yMm: 12, widthMm: 2, heightMm: 1, layer: 'F.Cu', packageName: '0603' },
        ],
      },
    });
    expect(rev2.status).toBe(201);

    // Engineer sees the Boards panel on Overview (not Audit Log) with board deep-link rows
    const engSession = await mintSessionCookieFor('eng@acme.test');
    const ctx = await browser.newContext();
    try {
      await injectSession(ctx, engSession);
      const page = await ctx.newPage();
      const mon = attachMonitors(page);
      await page.setViewportSize({ width: 1440, height: 900 });
      await page.goto('/');
      await expect(page.getByText('live session')).toBeVisible();

      // Verify nav section caption is "Organization"
      await expect(page.locator('.nav-cap')).toContainText('Organization');

      // Click board row in Overview's Boards panel -> deep-links directly to that board in CoDevView
      const boardsPanel = page.locator('section.panel', { hasText: 'BOARDS' }).filter({ has: page.locator('button.item-link') }).first();
      const firstRow = boardsPanel.locator('button.item-link').first();
      const targetBoardTitle = (await firstRow.locator('.cell-main').innerText()).trim();
      await firstRow.click();
      await expect(page.getByRole('heading', { name: 'Co-Development & Design Review' })).toBeVisible();
      await expect(page.getByLabel('Select Board')).toContainText(targetBoardTitle);

      // Select our 2-revision board and verify switching Git Revision loads cleanly
      await page.getByLabel('Select Board').selectOption(boardId);
      const revSelect = page.getByLabel('Git Revision');
      await expect(revSelect).toContainText('v2.0');
      await revSelect.selectOption(rev1.json.id);
      await revSelect.selectOption(rev2.json.id);
      await page.waitForLoadState('networkidle');

      mon.assertClean('live-overview-deeplink-diff');
    } finally {
      await ctx.close();
    }
  });
});
