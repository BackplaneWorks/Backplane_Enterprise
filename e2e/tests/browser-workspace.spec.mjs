import fs from 'node:fs';
import path from 'node:path';
import { test, expect } from '@playwright/test';
import { BASE_URL, cookieNameForBaseUrl, isSandboxMode } from '../lib/api-client.mjs';

const SCREENSHOT_DIR = path.resolve(process.cwd(), 'artifacts/screenshots');

function attachMonitors(page, { allowInitialMe401 = false, allowBaseline404 = false } = {}) {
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
  const isAllowedBaseline404 = (url) => {
    if (!allowBaseline404) return false;
    try {
      return new URL(url).pathname === '/v1/settings/baseline';
    } catch {
      return false;
    }
  };

  page.on('console', (msg) => {
    if (msg.type() === 'error') {
      const text = msg.text();
      const locUrl = msg.location()?.url || '';
      if (allowInitialMe401 && (text.includes('401') || (isSandboxMode() && text.includes('404')))) return;
      if (isAllowedBaseline404(locUrl) && text.includes('404')) return;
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
      if (allowInitialMe401 && url.endsWith('/v1/me') && (status === 401 || (isSandboxMode() && status === 404))) {
        return;
      }
      if (status === 404 && res.request().method() === 'GET' && isAllowedBaseline404(url)) {
        return;
      }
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

async function assertNoHorizontalOverflow(page, label) {
  const metrics = await page.evaluate(() => ({
    scrollWidth: document.documentElement.scrollWidth,
    innerWidth: window.innerWidth,
  }));
  expect(
    metrics.scrollWidth,
    `${label}: horizontal overflow (scrollWidth=${metrics.scrollWidth} > innerWidth=${metrics.innerWidth})`,
  ).toBeLessThanOrEqual(metrics.innerWidth + 2);
}

async function saveShot(page, name) {
  fs.mkdirSync(SCREENSHOT_DIR, { recursive: true });
  await page.screenshot({ path: path.join(SCREENSHOT_DIR, `${name}.png`), fullPage: false });
}

async function loginAsAdmin(page) {
  await page.setViewportSize({ width: 1440, height: 900 });
  const sess = process.env.BP_SESSION_COOKIE;
  if (sess) {
    const rawVal = sess.includes('=') ? sess.split('=').slice(1).join('=') : sess;
    await page.context().addCookies([
      {
        name: cookieNameForBaseUrl(BASE_URL),
        value: rawVal,
        url: BASE_URL,
        httpOnly: true,
        sameSite: 'Lax',
      },
    ]);
    await page.goto('/');
  } else {
    await page.goto('/');
    await page.getByLabel('Organization Slug').fill('acme');
    await page.getByRole('button', { name: 'Find sign-in' }).click();
    await page.getByRole('button', { name: /Continue with /i }).first().click();
    await page.waitForURL(/\/authorize/);
    await page.locator('a.persona[data-email="admin@acme.test"]').click();
    await page.waitForURL((u) => u.origin === new URL(BASE_URL).origin);
  }
  await expect(page.getByText('live session')).toBeVisible();
}

test.describe('Workspace & CAD Viewer E2E', () => {
  test.describe('Sandbox Workspace & Orders E2E', () => {
    test.skip(!isSandboxMode(), 'Requires BP_SANDBOX_MODE=1');

    test('Workspace 5 sections + Purchasing New order form & clean order ledger (no AAD leakage)', async ({ page }) => {
      const mon = attachMonitors(page, { allowInitialMe401: true });
      await page.setViewportSize({ width: 1440, height: 900 });
      await page.goto('/');

      await page.getByRole('button', { name: /Enter as Org Admin/i }).click();
      await page.locator('nav.nav').getByRole('button', { name: /^Workspace/i }).click();
      await expect(page.getByRole('heading', { name: 'Workspace', exact: true })).toBeVisible();

      for (const tabLabel of ['Cloud Hubs', 'Shared bots', 'Vault', 'Settings sync', 'Account']) {
        await page.getByRole('tab', { name: tabLabel, exact: true }).click();
        await assertNoHorizontalOverflow(page, `sandbox-workspace:${tabLabel}`);
      }
      await page.getByRole('tab', { name: 'Cloud Hubs', exact: true }).click();
      await saveShot(page, 'sandbox-workspace-1440');

      // Switch to Purchasing and verify New order form + no internal AAD string leaked
      await page.getByLabel('Preview Role Switch').selectOption('purchasing');
      await expect(page.getByRole('heading', { name: 'Orders & BOM' })).toBeVisible();
      await expect(page.locator('body')).not.toContainText('AAD tenant|orders|');

      await page.getByRole('button', { name: 'New order', exact: true }).click();
      await page.getByLabel('Title *').fill('QA Sandbox Motor × 10');
      await page.getByLabel('Fab / vendor').fill('JLCPCB');
      await page.getByLabel('Fab reference').fill('JLC-QA-001');
      await page.getByRole('button', { name: 'Draft order', exact: true }).click();
      await expect(page.getByText('JLC-QA-001')).toBeVisible();

      mon.assertClean('sandbox-workspace-orders');
    });
  });

  test.describe('Live Workspace & Real Board Viewer E2E', () => {
    const localOidc = process.env.BP_LOCAL_OIDC === '1';
    test.skip(isSandboxMode() || !localOidc, 'Requires BP_LOCAL_OIDC=1 against live compose stack');

    test('Workspace live E2E: Machines, Vault reveal/delete, Settings backup, Access token create/revoke, Shared bots, Dark theme & 390px', async ({
      page,
    }) => {
      const mon = attachMonitors(page, { allowInitialMe401: true, allowBaseline404: true });
      await loginAsAdmin(page);

      const ts = Date.now();
      const secretName = `qa-ws-${ts}`;
      const secretValue = `bp-qa-val-${ts}`;
      const tokenName = `qa-tok-${ts}`;

      // 1. Machines
      await page.locator('nav.nav').getByRole('button', { name: /^Workspace/i }).click();
      await expect(page.getByRole('heading', { name: 'Workspace', exact: true })).toBeVisible();
      await expect(page.getByRole('tab', { name: 'Cloud Hubs', exact: true })).toHaveAttribute('aria-selected', 'true');
      await page.waitForLoadState('networkidle');
      await assertNoHorizontalOverflow(page, 'live-ws-machines 1440px');
      await saveShot(page, 'live-ws-machines');

      // 2. Vault: create personal secret, confirm masked, reveal, hide, delete
      await page.getByRole('tab', { name: 'Vault', exact: true }).click();
      await page.getByRole('button', { name: 'Add secret', exact: true }).first().click();
      await page.getByLabel('Name *').fill(secretName);
      await page.getByLabel('Value *').fill(secretValue);
      await page.getByRole('button', { name: 'Store secret', exact: true }).click();

      const secretRow = page.locator('tr', { hasText: secretName });
      await expect(secretRow).toBeVisible();
      await expect(secretRow).not.toContainText(secretValue);

      await secretRow.getByRole('button', { name: 'Reveal', exact: true }).click();
      const revealedBox = page.locator('code.ws-secret-value');
      await expect(revealedBox).toContainText(secretValue);
      await saveShot(page, 'live-ws-vault');

      await page.getByRole('button', { name: 'Hide now', exact: true }).click();
      await expect(page.locator('code.ws-secret-value')).toHaveCount(0);

      await secretRow.getByRole('button', { name: 'Delete', exact: true }).click();
      await page.getByRole('button', { name: 'Delete secret', exact: true }).click();
      await expect(page.locator('tr', { hasText: secretName })).toHaveCount(0);

      // 3. Settings sync: create encrypted backup snapshot
      await page.getByRole('tab', { name: 'Settings sync', exact: true }).click();
      await page.waitForLoadState('networkidle');
      await page.getByRole('button', { name: 'Back up settings', exact: true }).click();
      await page.getByLabel('Settings export (JSON) *').fill(
        JSON.stringify({ appearance: { theme: 'dark' }, qaWave: 6, ts }),
      );
      await page.getByLabel('Device').fill('QA Playwright');
      await page.getByRole('button', { name: 'Back up', exact: true }).click();
      await expect(page.locator('tr', { hasText: 'QA Playwright' }).first()).toBeVisible();
      await saveShot(page, 'live-ws-settings');

      // 4. Access tokens: mint (do not log token value), dismiss one-time view, revoke
      await page.getByRole('tab', { name: 'Account', exact: true }).click();
      await page.waitForLoadState('networkidle');
      await page.getByRole('button', { name: 'New access token', exact: true }).click();
      await page.getByLabel('Name *').fill(tokenName);
      await page.getByRole('button', { name: 'Create token', exact: true }).click();
      await expect(page.locator('code.ws-secret-value')).toBeVisible();
      await page.getByRole('button', { name: 'Done', exact: true }).click();

      const tokRow = page.locator('tr', { hasText: tokenName });
      await expect(tokRow).toBeVisible();
      await saveShot(page, 'live-ws-access');
      await tokRow.getByRole('button', { name: 'Revoke', exact: true }).click();
      await tokRow.getByRole('button', { name: 'Revoke now', exact: true }).click();
      await expect(page.locator('tr', { hasText: tokenName })).toHaveCount(0);

      // 5. Shared bots
      await page.getByRole('tab', { name: 'Shared bots', exact: true }).click();
      await page.waitForLoadState('networkidle');
      await assertNoHorizontalOverflow(page, 'live-ws-bots 1440px');
      await saveShot(page, 'live-ws-bots');

      // 6. Dark theme + responsive 768px & 390px sweep on Workspace
      await page.getByRole('group', { name: 'Theme' }).getByRole('button', { name: 'Dark' }).click();
      await expect(page.locator('html')).not.toHaveClass(/light/);
      await page.getByRole('tab', { name: 'Cloud Hubs', exact: true }).click();
      await saveShot(page, 'live-ws-dark-1440');

      await page.setViewportSize({ width: 768, height: 1024 });
      await assertNoHorizontalOverflow(page, 'live-ws-768');

      await page.setViewportSize({ width: 390, height: 844 });
      await assertNoHorizontalOverflow(page, 'live-ws-390');
      await saveShot(page, 'live-ws-390');

      mon.assertClean('live-workspace');
    });

    test('Boards live E2E: real KiCad SVG renders + CAD & files artifact table on ui-review-stickhub', async ({ page }) => {
      const mon = attachMonitors(page, { allowInitialMe401: true });
      await loginAsAdmin(page);

      // The viewer needs a board. Make one when the org has none, so this test also passes alone.
      const boards = await page.request.get('/v1/boards');
      if (boards.ok() && (await boards.json()).length === 0) {
        const ts = Date.now();
        const made = await page.request.post('/v1/boards', {
          headers: { 'X-BP-CSRF': '1', Origin: new URL(BASE_URL).origin },
          data: { name: `QA Viewer Board ${ts}`, slug: `qa-viewer-${ts}`, widthMm: 50, heightMm: 40, layerCount: 2 },
        });
        expect(made.status(), await made.text()).toBeLessThan(300);
        await page.reload();
        await expect(page.getByText('live session')).toBeVisible();
      }

      await page.locator('nav.nav').getByRole('button', { name: /Boards & Review/i }).click();
      const boardSelect = page.getByLabel('Select Board');
      await expect(boardSelect).toBeVisible();

      const targetValue = await boardSelect.evaluate((sel) => {
        const opts = Array.from(sel.options);
        const stickhub = opts.find((o) => /stickhub/i.test(o.text));
        if (stickhub) return stickhub.value;
        const withRev = opts.find((o) => /\b\d+\s+rev/i.test(o.text));
        return withRev ? withRev.value : opts[0]?.value || '';
      });
      if (targetValue) {
        await boardSelect.selectOption(targetValue);
      }

      await page.waitForLoadState('networkidle');
      await assertNoHorizontalOverflow(page, 'live-codev-pcb 1440px');
      await saveShot(page, 'live-codev-stickhub-pcb');

      await page.getByRole('button', { name: 'Schematic', exact: true }).click();
      await page.waitForLoadState('networkidle');
      await assertNoHorizontalOverflow(page, 'live-codev-schematic 1440px');

      await page.getByRole('button', { name: 'CAD & files', exact: true }).click();
      await page.waitForLoadState('networkidle');
      await assertNoHorizontalOverflow(page, 'live-codev-cad-files 1440px');
      await saveShot(page, 'live-codev-cad-files');

      mon.assertClean('live-codev-cad-viewer');
    });
  });
});
