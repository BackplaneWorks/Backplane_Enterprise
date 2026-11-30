import fs from 'node:fs';
import path from 'node:path';
import { test, expect } from '@playwright/test';
import { BASE_URL, cookieNameForBaseUrl, isSandboxMode } from '../lib/api-client.mjs';

const SCREENSHOT_DIR = path.resolve(process.cwd(), 'artifacts/screenshots');

function attachMonitors(page, { allowInitialMe401 = false } = {}) {
  const consoleErrors = [];
  const pageErrors = [];
  const httpFailures = [];

  page.on('console', (msg) => {
    if (msg.type() === 'error') {
      const text = msg.text();
      if (allowInitialMe401 && (text.includes('401') || (isSandboxMode() && text.includes('404')))) return;
      consoleErrors.push(text);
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
      httpFailures.push(`${status} ${res.request().method()} ${url}`);
    }
  });

  return {
    assertClean(contextLabel) {
      expect(pageErrors, `${contextLabel}: uncaught page errors`).toEqual([]);
      expect(consoleErrors, `${contextLabel}: console.error messages`).toEqual([]);
      expect(httpFailures, `${contextLabel}: unexpected HTTP >=400 responses`).toEqual([]);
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

test.describe('Browser E2E & Responsive Sweep', () => {
  test('Login screen renders cleanly, handles error query banners, and has zero console errors', async ({ page }) => {
    const mon = attachMonitors(page, { allowInitialMe401: true });
    await page.goto('/?error=not_allowed');

    await expect(page.getByRole('heading', { name: 'Sign in' })).toBeVisible();
    await expect(page.getByRole('alert')).toContainText('not authorized');
    await expect(page.getByRole('button', { name: /Google Workspace/i })).toBeVisible();
    await expect(page.getByRole('button', { name: /Microsoft 365/i })).toBeVisible();

    await saveShot(page, 'login-desktop');
    await assertNoHorizontalOverflow(page, 'login 1440px');
    mon.assertClean('login');
  });

  test.describe('Sandbox Role & Workflow Sweep', () => {
    test.skip(!isSandboxMode(), 'Sandbox sweep runs when BP_SANDBOX_MODE=1');

    test('Org Admin full workflow, all 7 admin sub-tabs, hash routing, and responsive viewports', async ({ page }) => {
      const mon = attachMonitors(page, { allowInitialMe401: true });
      await page.setViewportSize({ width: 1440, height: 900 });
      await page.goto('/');

      await page.getByRole('button', { name: /Enter as Org Admin/i }).click();
      await expect(page.getByRole('heading', { name: 'Enterprise Admin Console' })).toBeVisible();
      await expect(page.getByText(/DEMO DATA — Sandbox preview active/i)).toBeVisible();

      const adminTabs = [
        'LLM Policy & ZDR',
        'SSO & RBAC',
        'Boat VMs',
        'Approval Gates',
        'External Bridges',
        'Mail & Stripe Billing',
        'KMS & Audit Log',
      ];
      for (const tabLabel of adminTabs) {
        await page.getByRole('tab', { name: tabLabel }).click();
        await assertNoHorizontalOverflow(page, `admin:${tabLabel} 1440px`);
      }

      // Interactive admin actions
      await page.getByRole('tab', { name: 'LLM Policy & ZDR' }).click();
      const zdrSwitch = page.getByRole('switch', { name: /ZDR-Only Enforced/i });
      await zdrSwitch.click();
      await expect(zdrSwitch).toHaveAttribute('aria-checked', 'true');

      await page.getByRole('tab', { name: 'Boat VMs' }).click();
      const wakeBtn = page.getByRole('button', { name: 'Wake VM' }).first();
      if (await wakeBtn.isVisible()) {
        await wakeBtn.click();
      }

      await page.getByRole('tab', { name: 'KMS & Audit Log' }).click();
      await page.getByRole('button', { name: 'Verify Chain' }).click();
      await expect(page.getByText(/chain verified/i)).toBeVisible();
      await page.getByRole('button', { name: 'Rotate Tenant DEK' }).click();
      await expect(page.getByText(/Tenant DEK rotated/i)).toBeVisible();

      // Theme switcher (Light & Dark parity)
      const themeGroup = page.getByRole('group', { name: 'Theme' });
      await expect(themeGroup).toBeVisible();
      await themeGroup.getByRole('button', { name: 'Light' }).click();
      await expect(page.locator('html')).toHaveClass(/light/);
      await assertNoHorizontalOverflow(page, 'admin:light 1440px');
      await themeGroup.getByRole('button', { name: 'Dark' }).click();
      await expect(page.locator('html')).not.toHaveClass(/light/);

      // Top-level tabs sweep
      for (const navLabel of ['Overview', 'Boards & Review', 'Library', 'Orders']) {
        await page.locator('nav.nav').getByRole('button', { name: new RegExp(navLabel, 'i') }).click();
        await assertNoHorizontalOverflow(page, `nav:${navLabel} 1440px`);
      }

      // Responsive viewports (tablet & mobile)
      for (const [vpName, size] of [
        ['tablet-768', { width: 768, height: 1024 }],
        ['mobile-390', { width: 390, height: 844 }],
      ]) {
        await page.setViewportSize(size);
        await page.locator('nav.nav').getByRole('button', { name: /Overview/i }).click();
        await assertNoHorizontalOverflow(page, `overview ${vpName}`);
        await saveShot(page, `sandbox-overview-${vpName}`);
      }

      // Sign out cleanly returns to LoginView (uses topbar Sign out button at narrow viewport)
      await page.locator('button:visible', { hasText: /^Sign out$/i }).click();
      await expect(page.getByRole('heading', { name: 'Sign in' })).toBeVisible();
      mon.assertClean('sandbox-admin');
    });

    test('Engineer Co-Dev, Librarian, Purchasing, and External Reviewer RBAC & interactive flows', async ({ page }) => {
      const mon = attachMonitors(page, { allowInitialMe401: true });
      await page.setViewportSize({ width: 1440, height: 900 });
      await page.goto('/');

      // Engineer: Co-Dev
      await page.getByRole('button', { name: /Enter as Engineer/i }).click();
      await expect(page.getByRole('heading', { name: 'Co-Development & Design Review' })).toBeVisible();
      await expect(page.locator('nav.nav').getByRole('button', { name: /^Admin/i })).toHaveCount(0);

      await page.getByRole('button', { name: 'Schematic' }).click();
      await page.getByRole('button', { name: '3D Iso' }).click();
      await page.getByRole('button', { name: 'PCB Layout' }).click();

      await page.getByPlaceholder('New ECO title...').fill('E2E Power Rail ECO');
      await page.getByPlaceholder('Engineering rationale...').fill('Improve thermal relief');
      await page.getByRole('button', { name: 'Open ECO' }).click();
      await expect(page.getByText('E2E Power Rail ECO')).toBeVisible();

      // Switch to Librarian via preview switcher
      await page.getByLabel('Preview Role Switch').selectOption('librarian');
      await expect(page.getByRole('heading', { name: /Web Librarian/i })).toBeVisible();
      await page.getByRole('button', { name: '+ New Library Part' }).click();
      await page.getByPlaceholder('RP2350A').fill('TPS62827');
      await page.getByPlaceholder('Raspberry Pi').fill('TI');
      await page.getByRole('button', { name: 'Save Part to Tenant Library' }).click();
      await expect(page.getByRole('heading', { name: 'TPS62827' })).toBeVisible();

      await page.getByRole('button', { name: 'Generate .kicad_httplib' }).click();
      await expect(page.getByRole('dialog', { name: 'KiCad HTTP Library Setup' })).toBeVisible();
      await page.getByRole('button', { name: 'Mint Scoped Bearer Token' }).click();
      await page.keyboard.press('Escape');
      await expect(page.getByRole('dialog', { name: 'KiCad HTTP Library Setup' })).toHaveCount(0);

      // Switch to Purchasing
      await page.getByLabel('Preview Role Switch').selectOption('purchasing');
      await expect(page.getByRole('heading', { name: /Purchasing, BOM/i })).toBeVisible();
      const altBtn = page.getByRole('button', { name: /1 Alternate\(s\)/i }).first();
      if (await altBtn.isVisible()) {
        await altBtn.click();
        await page.getByRole('button', { name: 'Swap into BOM' }).first().click();
      }

      // Switch to External Reviewer: Admin, Library, Orders tabs must all be hidden
      await page.getByLabel('Preview Role Switch').selectOption('external_reviewer');
      const nav = page.locator('nav.nav');
      await expect(nav.getByRole('button', { name: /Library/i })).toHaveCount(0);
      await expect(nav.getByRole('button', { name: /Orders/i })).toHaveCount(0);
      await expect(nav.getByRole('button', { name: /^Admin/i })).toHaveCount(0);

      mon.assertClean('sandbox-roles');
    });
  });

  test.describe('Live Authenticated Portal Sweep', () => {
    const sess = process.env.BP_SESSION_COOKIE;
    test.skip(isSandboxMode() || !sess, 'Live portal browser test requires BP_SESSION_COOKIE');

    test('authenticated live portal renders every accessible tab with zero console/network errors', async ({ context, page }) => {
      const rawVal = sess.includes('=') ? sess.split('=').slice(1).join('=') : sess;
      const cookieName = cookieNameForBaseUrl(BASE_URL);
      await context.addCookies([
        {
          name: cookieName,
          value: rawVal,
          url: BASE_URL,
          httpOnly: true,
          sameSite: 'Lax',
        },
      ]);

      const mon = attachMonitors(page);
      await page.setViewportSize({ width: 1440, height: 900 });
      await page.goto('/');

      // Should land inside authenticated AppShell without DEMO DATA banner
      await expect(page.locator('nav.nav')).toBeVisible();
      await expect(page.getByText(/DEMO DATA — Sandbox preview active/i)).toHaveCount(0);
      await expect(page.getByText('live session')).toBeVisible();

      const navButtons = page.locator('nav.nav button.nav-item');
      const count = await navButtons.count();
      for (let i = 0; i < count; i++) {
        const btn = navButtons.nth(i);
        const label = (await btn.innerText()).trim();
        await btn.click();
        await page.waitForLoadState('networkidle');
        await assertNoHorizontalOverflow(page, `live-tab:${label}`);
        await saveShot(page, `live-tab-${i}`);
      }

      mon.assertClean('live-portal');
    });
  });
});
