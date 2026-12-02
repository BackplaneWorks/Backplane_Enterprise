import fs from 'node:fs';
import path from 'node:path';
import { test, expect } from '@playwright/test';
import {
  apiFetch,
  BASE_URL,
  cookieNameForBaseUrl,
  getOrMintSessionCookie,
  isSandboxMode,
} from '../lib/api-client.mjs';

const SCREENSHOT_DIR = path.resolve(process.cwd(), 'artifacts/screenshots');

function attachMonitors(page) {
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

async function injectSession(context, rawSessionValue) {
  const val = rawSessionValue.includes('=')
    ? rawSessionValue.split('=').slice(1).join('=')
    : rawSessionValue;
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

async function assertNoHorizontalOverflow(page, label) {
  const metrics = await page.evaluate(() => ({
    scrollWidth: document.documentElement.scrollWidth,
    innerWidth: window.innerWidth,
  }));
  expect(
    metrics.scrollWidth,
    `${label}: horizontal overflow (scrollWidth=${metrics.scrollWidth}, innerWidth=${metrics.innerWidth})`,
  ).toBeLessThanOrEqual(metrics.innerWidth + 1);
}

test.describe('Live RBAC Matrix, ECO Four-Eyes & Dark-Theme Full-App Audit (Zero AWS)', () => {
  const localOidc = process.env.BP_LOCAL_OIDC === '1';
  test.skip(isSandboxMode() || !localOidc, 'Requires BP_LOCAL_OIDC=1 against live compose stack');

  test('lib@acme.test RBAC + modify_released_part 202 gate -> Overview Reject with reason', async ({
    browser,
  }) => {
    const adminSession = process.env.BP_SESSION_COOKIE;
    test.skip(!adminSession, 'Requires BP_SESSION_COOKIE');

    const ts = Date.now();
    const cat = await apiFetch('/v1/librarian/categories', {
      sessionCookie: adminSession,
      method: 'POST',
      body: { name: `QA-Gate-${ts}`, description: 'Released part gate verification' },
    });
    expect(cat.status).toBe(201);

    const partNumber = `BP-REL-QA-${ts}`;
    const mpn = `MPN-REL-QA-${ts}`;
    const part = await apiFetch('/v1/librarian/parts', {
      sessionCookie: adminSession,
      method: 'POST',
      body: {
        partNumber,
        mpn,
        manufacturer: 'Texas Instruments',
        category: cat.json.name,
        value: '3.3V LDO',
      },
    });
    expect(part.status).toBe(201);
    const partId = part.json.id;

    for (const lifecycle of ['In Review', 'Released']) {
      const tr = await apiFetch(`/v1/librarian/parts/${partId}/lifecycle`, {
        sessionCookie: adminSession,
        method: 'POST',
        body: { lifecycle },
      });
      expect(tr.status).toBe(200);
      expect(tr.json.lifecycle).toBe(lifecycle);
    }

    // Attempting to delete a Released part trips the modify_released_part gate (202 PendingApproval)
    const gateRes = await apiFetch(`/v1/librarian/parts/${partId}`, {
      sessionCookie: adminSession,
      method: 'DELETE',
    });
    expect(gateRes.status).toBe(202);
    expect(gateRes.json?.status).toBe('pending_approval');
    const requestId = gateRes.json?.requestId;
    expect(requestId).toBeTruthy();

    // Released part must remain intact while waiting for sign-off
    const stillThere = await apiFetch(`/v1/librarian/parts/${partId}`, {
      sessionCookie: adminSession,
    });
    expect(stillThere.status).toBe(200);

    const libSession = await getOrMintSessionCookie('lib@acme.test');
    const ctx = await browser.newContext();
    try {
      await injectSession(ctx, libSession);
      const page = await ctx.newPage();
      const mon = attachMonitors(page);
      await page.setViewportSize({ width: 1440, height: 900 });
      await page.goto('/');
      await expect(page.getByText('live session')).toBeVisible();

      // Librarian nav RBAC: Library visible, Orders & Admin hidden
      const nav = page.locator('nav.nav');
      await expect(nav.getByRole('button', { name: /^Library/i })).toBeVisible();
      await expect(nav.getByRole('button', { name: /^Orders/i })).toHaveCount(0);
      await expect(nav.getByRole('button', { name: /^Admin/i })).toHaveCount(0);

      await expect(page.getByRole('heading', { name: 'Waiting for your sign-off' })).toBeVisible();
      let item = page.locator('.item', { hasText: partNumber }).filter({ hasText: 'Change a released part' }).first();
      if ((await item.count()) === 0) {
        item = page.locator('.item', { hasText: mpn }).filter({ hasText: 'Change a released part' }).first();
      }
      await expect(item).toBeVisible();
      await expect(item).toContainText('Change a released part');

      await item.getByRole('button', { name: 'Reject', exact: true }).click();
      await page.getByLabel('Reason for rejecting').fill('Keep released component in BOM');
      await saveShot(page, 'live-librarian-overview-reject');
      await page.getByRole('button', { name: 'Reject request', exact: true }).click();

      await expect(page.getByText('Change a released part: request rejected.')).toBeVisible();

      const rejectedList = await apiFetch('/v1/admin/approvals?status=rejected', {
        sessionCookie: adminSession,
      });
      expect(rejectedList.status).toBe(200);
      expect(
        rejectedList.json.some((a) => a.id === requestId && a.status === 'rejected'),
      ).toBe(true);

      mon.assertClean('live-librarian-overview-reject');
    } finally {
      await ctx.close();
    }
  });

  test('ECO four-eyes in browser (eng@acme.test submits -> own Approve/Reject disabled -> admin approves) + 8-char commit SHA', async ({
    browser,
  }) => {
    const adminSession = process.env.BP_SESSION_COOKIE;
    test.skip(!adminSession, 'Requires BP_SESSION_COOKIE');

    const ts = Date.now();
    const boardName = `QA ECO Board ${ts}`;
    const board = await apiFetch('/v1/boards', {
      sessionCookie: adminSession,
      method: 'POST',
      body: {
        name: boardName,
        slug: `qa-eco-${ts}`,
        widthMm: 60,
        heightMm: 45,
        layerCount: 4,
      },
    });
    expect(board.status).toBe(201);
    const boardId = board.json.id;

    const fullSha = 'abcdef1234567890abcdef1234567890abcdef12';
    const shortSha = 'abcdef12';
    const rev = await apiFetch(`/v1/boards/${boardId}/revisions`, {
      sessionCookie: adminSession,
      method: 'POST',
      body: {
        tag: 'v1.0',
        commitSha: fullSha,
        summary: 'Initial ECO test revision',
      },
    });
    expect(rev.status).toBe(201);

    const engSession = await getOrMintSessionCookie('eng@acme.test');
    const engCtx = await browser.newContext();
    const adminCtx = await browser.newContext();
    const ecoTitle = `QA Four-Eyes ECO ${ts}`;

    try {
      // 1. Engineer opens ECO and submits for review -> own Approve/Reject buttons disabled
      await injectSession(engCtx, engSession);
      const engPage = await engCtx.newPage();
      const engMon = attachMonitors(engPage);
      await engPage.setViewportSize({ width: 1440, height: 900 });
      await engPage.goto('/#/codev');
      await expect(engPage.getByText('live session')).toBeVisible();

      await engPage.getByLabel('Select Board').selectOption(boardId);
      await expect(engPage.locator('body')).toContainText(shortSha);
      await expect(engPage.locator('body')).not.toContainText(fullSha);

      await engPage.getByPlaceholder('New ECO title...').fill(ecoTitle);
      await engPage.getByPlaceholder('Engineering rationale...').fill('Verify four-eyes ECO enforcement');
      await engPage.getByRole('button', { name: 'Open ECO', exact: true }).click();
      await expect(engPage.getByText(/opened for engineering review/i)).toBeVisible();

      const engEcoItem = engPage.locator('.item', { hasText: ecoTitle }).first();
      await expect(engEcoItem).toBeVisible();
      await engEcoItem.getByRole('button', { name: 'Submit for review', exact: true }).click();
      await expect(engEcoItem).toContainText('in review');

      await expect(engEcoItem.getByRole('button', { name: 'Approve', exact: true })).toBeDisabled();
      await expect(engEcoItem.getByRole('button', { name: 'Reject', exact: true })).toBeDisabled();
      await expect(engEcoItem.getByText('waiting for another reviewer')).toBeVisible();
      engMon.assertClean('live-codev-eco-engineer');

      // 2. Admin reviews the same board -> Approve button enabled -> ECO becomes approved
      await injectSession(adminCtx, adminSession);
      const adminPage = await adminCtx.newPage();
      const adminMon = attachMonitors(adminPage);
      await adminPage.setViewportSize({ width: 1440, height: 900 });
      await adminPage.goto('/#/codev');
      await expect(adminPage.getByText('live session')).toBeVisible();

      await adminPage.getByLabel('Select Board').selectOption(boardId);
      const adminEcoItem = adminPage.locator('.item', { hasText: ecoTitle }).first();
      await expect(adminEcoItem).toBeVisible();
      const approveBtn = adminEcoItem.getByRole('button', { name: 'Approve', exact: true });
      await expect(approveBtn).toBeEnabled();
      await approveBtn.click();

      await expect(adminEcoItem).toContainText('approved');
      await saveShot(adminPage, 'live-codev-eco-approved');
      adminMon.assertClean('live-codev-eco-admin');
    } finally {
      await engCtx.close();
      await adminCtx.close();
    }
  });

  test('Dark-theme full-app visual sweep across all 6 tabs at 1440px and mobile 390px overflow check', async ({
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

      const darkBtn = page.getByRole('group', { name: 'Theme' }).getByRole('button', { name: 'Dark', exact: true });
      await darkBtn.click();
      await expect(darkBtn).toHaveAttribute('aria-pressed', 'true');
      const isLight = await page.evaluate(() => document.documentElement.classList.contains('light'));
      expect(isLight).toBe(false);

      const nav = page.locator('nav.nav');
      const tabs = [
        { buttonName: /^Overview/i, heading: null, shot: 'live-dark-overview' },
        { buttonName: /^Boards & Review/i, heading: /^Boards & Review$/i, shot: 'live-dark-boards' },
        { buttonName: /^Library/i, heading: /^Part Library$/i, shot: 'live-dark-library' },
        { buttonName: /^Orders/i, heading: /^Orders & BOM$/i, shot: 'live-dark-orders' },
        { buttonName: /^Workspace/i, heading: /^Workspace$/i, shot: null },
        { buttonName: /^Admin/i, heading: /^Admin$/i, shot: 'live-dark-admin' },
      ];

      for (const tab of tabs) {
        await nav.getByRole('button', { name: tab.buttonName }).click();
        if (tab.heading) {
          await expect(page.getByRole('heading', { name: tab.heading })).toBeVisible();
        }
        await page.waitForLoadState('networkidle');
        await assertNoHorizontalOverflow(page, `dark-1440-${tab.shot || 'workspace'}`);
        if (tab.shot) {
          await saveShot(page, tab.shot);
        }
      }

      // Mobile 390px overflow check on Overview and Boards & Review
      await page.setViewportSize({ width: 390, height: 844 });
      await nav.getByRole('button', { name: /^Overview/i }).click();
      await page.waitForLoadState('networkidle');
      await assertNoHorizontalOverflow(page, 'dark-390-overview');

      await nav.getByRole('button', { name: /^Boards & Review/i }).click();
      await page.waitForLoadState('networkidle');
      await assertNoHorizontalOverflow(page, 'dark-390-boards');

      mon.assertClean('live-dark-6tab-visual-sweep');
    } finally {
      await ctx.close();
    }
  });

  test('Admin sub-tabs interactive & visual audit: Cloud Hubs, Approvals edit/restore, Bridges, and Billing', async ({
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
      await page.goto('/#/admin');
      await expect(page.getByText('live session')).toBeVisible();
      await expect(page.getByRole('heading', { name: 'Admin' })).toBeVisible();

      // 1. Cloud Hubs: the old Admin fleet tab is the Workspace list now
      await page.goto('/#/admin/vms');
      await expect(page.getByRole('tab', { name: 'Cloud Hubs', exact: true })).toHaveAttribute('aria-selected', 'true');
      await expect(page.getByRole('heading', { name: 'Cloud Hubs', exact: true })).toBeVisible();
      await assertNoHorizontalOverflow(page, 'admin-remote-vms');
      await saveShot(page, 'live-admin-remote-vms');
      await page.goto('/#/admin');
      await expect(page.getByRole('heading', { name: 'Admin' })).toBeVisible();

      // 2. Approval Gates sub-tab + live threshold edit & restore
      await page.getByRole('tab', { name: 'Approvals', exact: true }).click();
      await expect(page.getByRole('heading', { name: 'Human approval gates' })).toBeVisible();
      await expect(page.getByRole('heading', { name: 'Approval queue' })).toBeVisible();

      const budgetItem = page.locator('.item', { hasText: 'Spend over the LLM budget' }).first();
      await expect(budgetItem).toBeVisible();
      await budgetItem.getByRole('button', { name: 'Edit', exact: true }).click();
      await budgetItem.locator('input[inputmode="decimal"]').fill('250');
      await budgetItem.getByRole('button', { name: 'Save gate', exact: true }).click();
      await expect(page.getByText('Spend over the LLM budget: gate updated.')).toBeVisible();
      await expect(budgetItem).toContainText('over $250.00');
      await saveShot(page, 'live-admin-approval-gates');

      // Restore empty threshold
      await budgetItem.getByRole('button', { name: 'Edit', exact: true }).click();
      await budgetItem.locator('input[inputmode="decimal"]').fill('');
      await budgetItem.getByRole('button', { name: 'Save gate', exact: true }).click();
      await expect(page.getByText('Spend over the LLM budget: gate updated.')).toBeVisible();

      // 3. External Bridges sub-tab
      await page.getByRole('tab', { name: 'Bridges', exact: true }).click();
      await expect(page.getByRole('heading', { name: 'New bridge' })).toBeVisible();
      await assertNoHorizontalOverflow(page, 'admin-bridges');
      await saveShot(page, 'live-admin-bridges');

      // 4. Mail & Stripe Billing sub-tab
      await page.getByRole('tab', { name: 'Billing', exact: true }).click();
      // A server with Stripe offers the portal; one that does not bill says so instead.
      await expect(
        page.getByRole('button', { name: 'Open Stripe Billing Portal' }).or(page.getByText('nothing is charged')),
      ).toBeVisible();
      await assertNoHorizontalOverflow(page, 'admin-billing');
      await saveShot(page, 'live-admin-billing');

      mon.assertClean('live-admin-subtabs-audit');
    } finally {
      await ctx.close();
    }
  });

  test('Admin SSO & RBAC Live credentials panel (fc86d1e) marks current session "in use" and revokes a member API token -> 401', async ({
    browser,
  }) => {
    const adminSession = process.env.BP_SESSION_COOKIE;
    test.skip(!adminSession, 'Requires BP_SESSION_COOKIE');

    const engSession = await getOrMintSessionCookie('eng@acme.test');
    const ts = Date.now();
    const tokenName = `qa-ui-cred-${ts}`;
    const mint = await apiFetch('/v1/me/tokens', {
      sessionCookie: engSession,
      method: 'POST',
      body: { name: tokenName, scopes: ['boards:read'] },
    });
    expect(mint.status).toBe(201);
    const scopedToken = mint.json?.token;
    const tokenId = mint.json?.tokenId;
    expect(scopedToken).toBeTruthy();
    expect(tokenId).toBeTruthy();

    const preCheck = await apiFetch('/v1/me', { token: scopedToken });
    expect(preCheck.status).toBe(200);

    const ctx = await browser.newContext();
    try {
      await injectSession(ctx, adminSession);
      const page = await ctx.newPage();
      const mon = attachMonitors(page);
      await page.setViewportSize({ width: 1440, height: 900 });
      await page.goto('/#/admin');
      await expect(page.getByText('live session')).toBeVisible();

      await page.getByRole('tab', { name: 'Members & SSO', exact: true }).click();
      await expect(page.getByRole('heading', { name: 'Live credentials' })).toBeVisible();

      const filter = page.getByLabel('Filter credentials');
      await expect(filter).toBeVisible();

      // Current session row shows "in use" and cannot be self-revoked
      await filter.selectOption('session');
      for (let i = 0; i < 10; i += 1) {
        if ((await page.locator('tr', { hasText: 'this session' }).count()) > 0) break;
        const showMore = page.getByRole('button', { name: 'Show more', exact: true });
        if ((await showMore.count()) === 0) break;
        await showMore.click();
      }
      const selfRow = page.locator('tr', { hasText: 'this session' }).first();
      await expect(selfRow).toBeVisible();
      await expect(selfRow).toContainText('in use');
      await expect(selfRow.getByRole('button', { name: /Revoke/i })).toHaveCount(0);

      // Filter to API tokens, capture Live credentials panel, and revoke eng@acme.test's token in UI
      await filter.selectOption('user_token');
      const tokenRow = page.locator('tr', { hasText: tokenName }).first();
      await expect(tokenRow).toBeVisible();
      await assertNoHorizontalOverflow(page, 'admin-live-credentials');
      await saveShot(page, 'live-admin-credentials');

      await tokenRow.getByRole('button', { name: /Revoke/i }).click();
      await tokenRow.getByRole('button', { name: 'End it', exact: true }).click();
      await expect(page.getByText('API token of eng@acme.test ended. It stops working at once.')).toBeVisible();
      await expect(page.locator('tr', { hasText: tokenName })).toHaveCount(0);

      // Revoked token must immediately fail with 401
      const postCheck = await apiFetch('/v1/me', { token: scopedToken });
      expect(postCheck.status).toBe(401);

      mon.assertClean('live-admin-credentials-revoke');
    } finally {
      await ctx.close();
      await apiFetch(`/v1/admin/tokens/${tokenId}`, {
        sessionCookie: adminSession,
        method: 'DELETE',
      });
    }
  });
});
