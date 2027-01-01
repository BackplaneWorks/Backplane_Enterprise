import fs from 'node:fs';
import path from 'node:path';
import { test, expect } from '@playwright/test';
import { BASE_URL, apiFetch, cookieNameForBaseUrl, getOrMintSessionCookie, isSandboxMode } from '../lib/api-client.mjs';

// Remote workspaces (Cloud Hubs) and shared bots, driven the way a person drives them:
// through the portal, against the real API. Every step that changes something is then
// checked on the server, so a button wired to nothing cannot pass.

const SCREENSHOT_DIR = path.resolve(process.cwd(), 'artifacts/screenshots');
const isLive = !isSandboxMode() && process.env.BP_LOCAL_OIDC === '1';

async function saveShot(page, name) {
  fs.mkdirSync(SCREENSHOT_DIR, { recursive: true });
  await page.screenshot({ path: path.join(SCREENSHOT_DIR, `${name}.png`), fullPage: true });
}

/** Fails the test on an uncaught page error or an API answer the portal did not expect. */
function attachMonitors(page) {
  const pageErrors = [];
  const httpFailures = [];
  page.on('pageerror', (err) => pageErrors.push(String(err)));
  page.on('response', (res) => {
    if (res.status() < 400) return;
    const url = new URL(res.url());
    if (url.origin !== new URL(BASE_URL).origin) return;
    // An org with no settings baseline answers 404 by design.
    if (res.status() === 404 && url.pathname === '/v1/settings/baseline') return;
    httpFailures.push(`${res.status()} ${res.request().method()} ${url.pathname}`);
  });
  return {
    assertClean(label) {
      expect(pageErrors, `${label}: uncaught page errors`).toEqual([]);
      expect(httpFailures, `${label}: unexpected HTTP >=400 responses`).toEqual([]);
    },
  };
}

async function signIn(page, persona) {
  const session = await getOrMintSessionCookie(persona);
  await page.context().addCookies([
    { name: cookieNameForBaseUrl(BASE_URL), value: session, url: BASE_URL, httpOnly: true, sameSite: 'Lax' },
  ]);
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.goto('/');
  await expect(page.getByText('live session')).toBeVisible();
  return session;
}

async function openWorkspaceTab(page, tab) {
  await page.locator('nav.nav').getByRole('button', { name: /^Workspace/i }).click();
  await expect(page.getByRole('heading', { name: 'Workspace', exact: true })).toBeVisible();
  await page.getByRole('tab', { name: tab, exact: true }).click();
  await expect(page.getByRole('tab', { name: tab, exact: true })).toHaveAttribute('aria-selected', 'true');
}

async function listVms(session) {
  const res = await apiFetch('/v1/vms', { sessionCookie: session });
  expect(res.status).toBe(200);
  return res.json;
}

async function listBots(session) {
  const res = await apiFetch('/v1/bots', { sessionCookie: session });
  expect(res.status).toBe(200);
  return res.json;
}

test.describe('Remote workspaces & bots in the portal (live)', () => {
  test.skip(!isLive, 'Requires the live local stack (BP_LOCAL_OIDC=1)');

  test('admin creates a Cloud Hub, sets always-on, mints an enrollment token, deletes it', async ({ page }) => {
    const mon = attachMonitors(page);
    const session = await signIn(page, 'admin@acme.test');
    const hubName = `e2e-hub-${Date.now().toString(36)}`;

    await openWorkspaceTab(page, 'Cloud Hubs');
    await page.getByRole('button', { name: 'New Cloud Hub', exact: true }).first().click();
    await page.getByLabel('Cloud Hub name').fill(hubName);
    await page.getByRole('button', { name: 'Create', exact: true }).click();

    const hubs = page.getByRole('list', { name: 'Cloud Hubs' });
    const row = hubs.getByRole('listitem', { name: hubName, exact: true });
    await expect(row).toBeVisible();
    await expect(row).toContainText('stopped');

    // The server has it, and it is its maker's.
    const created = (await listVms(session)).find((vm) => vm.name === hubName);
    expect(created, 'created hub is on the server').toBeTruthy();
    expect(created.assignedUserEmail).toBe('admin@acme.test');
    expect(created.alwaysOn ?? false).toBe(false);

    // It is still there after a reload: the row came from the server, not from local state.
    await page.reload();
    await openWorkspaceTab(page, 'Cloud Hubs');
    await expect(row).toBeVisible();

    // Details: the id shown is the server's.
    await row.getByRole('button', { name: `Details of ${hubName}` }).click();
    await expect(row).toContainText(created.id);

    // Always on.
    const alwaysOn = row.getByRole('switch', { name: 'Always on' });
    await expect(alwaysOn).toHaveAttribute('aria-checked', 'false');
    await alwaysOn.click();
    await expect(alwaysOn).toHaveAttribute('aria-checked', 'true');
    await expect
      .poll(async () => (await listVms(session)).find((vm) => vm.id === created.id)?.alwaysOn)
      .toBe(true);

    // A hub the server does not launch itself is enrolled with a one-time token.
    if (!created.managed) {
      await row.getByRole('button', { name: 'Enroll', exact: true }).click();
      const token = row.locator('code.ws-secret-value');
      await expect(token).toBeVisible();
      expect((await token.innerText()).trim().length).toBeGreaterThan(20);
      await row.getByRole('button', { name: 'Done', exact: true }).click();
      await expect(row.locator('code.ws-secret-value')).toHaveCount(0);
    }
    await saveShot(page, 'remote-hub-details');

    // Delete asks first, and Cancel keeps the hub.
    await row.getByRole('button', { name: `Delete ${hubName}` }).click();
    const confirm = row.getByRole('alertdialog', { name: `Confirm deletion of ${hubName}` });
    await expect(confirm).toBeVisible();
    await confirm.getByRole('button', { name: 'Cancel', exact: true }).click();
    await expect(row).toBeVisible();
    expect((await listVms(session)).some((vm) => vm.id === created.id)).toBe(true);

    await row.getByRole('button', { name: `Delete ${hubName}` }).click();
    await row.getByRole('button', { name: 'Delete Cloud Hub', exact: true }).click();
    await expect(row).toHaveCount(0);
    expect((await listVms(session)).some((vm) => vm.id === created.id)).toBe(false);

    mon.assertClean('cloud-hub-lifecycle');
  });

  test('admin publishes a shared bot, disables and re-activates it, reads its grants, removes it', async ({ page }) => {
    const mon = attachMonitors(page);
    const session = await signIn(page, 'admin@acme.test');
    const stamp = Date.now().toString(36);
    const botName = `E2E Bot ${stamp}`;
    const handle = `e2e-bot-${stamp}`;

    await openWorkspaceTab(page, 'Shared bots');
    await page.getByRole('button', { name: 'Publish bot', exact: true }).first().click();
    await page.getByLabel('Name *').fill(botName);
    await page.getByLabel('Handle *').fill(handle);
    await page.getByLabel('What it does').fill('Checks a board before release');
    await page.getByLabel('Model *').fill('claude-fable-5-2');
    await page.locator('form').getByRole('button', { name: 'Publish bot', exact: true }).click();

    const row = page.locator('tr', { hasText: `@${handle}` });
    await expect(row).toBeVisible();
    await expect(row).toContainText('active');

    const created = (await listBots(session)).find((bot) => bot.handle === handle);
    expect(created, 'published bot is on the server').toBeTruthy();
    expect(created.status).toBe('active');

    await page.reload();
    await openWorkspaceTab(page, 'Shared bots');
    await expect(row).toBeVisible();

    await row.getByRole('button', { name: 'Disable', exact: true }).click();
    await expect(row).toContainText('disabled');
    await expect
      .poll(async () => (await listBots(session)).find((bot) => bot.id === created.id)?.status)
      .toBe('disabled');

    await row.getByRole('button', { name: 'Activate', exact: true }).click();
    await expect(row.getByRole('button', { name: 'Disable', exact: true })).toBeVisible();
    await expect
      .poll(async () => (await listBots(session)).find((bot) => bot.id === created.id)?.status)
      .toBe('active');

    // Grants: a new bot has none, and the portal says so rather than showing an error.
    await row.getByRole('button', { name: /^Grants/ }).click();
    await expect(row.getByRole('button', { name: 'Grants (0)', exact: true })).toBeVisible();
    await saveShot(page, 'remote-bot-grants');

    await row.getByRole('button', { name: 'Remove', exact: true }).click();
    await row.getByRole('button', { name: 'Cancel', exact: true }).click();
    expect((await listBots(session)).some((bot) => bot.id === created.id)).toBe(true);

    await row.getByRole('button', { name: 'Remove', exact: true }).click();
    await row.getByRole('button', { name: 'Remove for everyone', exact: true }).click();
    await expect(row).toHaveCount(0);
    expect((await listBots(session)).some((bot) => bot.id === created.id)).toBe(false);

    mon.assertClean('shared-bot-lifecycle');
  });

  test('an engineer sees the hub assigned to them but cannot create hubs or publish bots', async ({ page }) => {
    const admin = await getOrMintSessionCookie('admin@acme.test');
    const stamp = Date.now().toString(36);
    const others = `e2e-admin-hub-${stamp}`;
    const handle = `e2e-shared-${stamp}`;

    // The admin makes a hub of their own and publishes a bot for everyone.
    const hub = await apiFetch('/v1/vms', { method: 'POST', sessionCookie: admin, body: { name: others } });
    expect(hub.status, hub.text).toBeLessThan(300);
    // ...and one for the engineer.
    const engineer = await getOrMintSessionCookie('eng@acme.test');
    const me = await apiFetch('/v1/me', { sessionCookie: engineer });
    const engineerId = me.json.userId ?? me.json.id;
    const mine = `e2e-eng-hub-${stamp}`;
    const assigned = await apiFetch('/v1/vms', {
      method: 'POST',
      sessionCookie: admin,
      body: { name: mine, assignedUserId: engineerId },
    });
    expect(assigned.status, assigned.text).toBeLessThan(300);
    const bot = await apiFetch('/v1/bots', {
      method: 'POST',
      sessionCookie: admin,
      body: {
        handle,
        name: `Shared ${stamp}`,
        description: '',
        provider: 'anthropic',
        model: 'claude-fable-5-2',
        instructions: '',
        tools: [],
        mcpServers: [],
        secretNames: [],
        allowedRoles: [],
      },
    });
    expect(bot.status, bot.text).toBeLessThan(300);

    try {
      const mon = attachMonitors(page);
      const session = await signIn(page, 'eng@acme.test');

      await openWorkspaceTab(page, 'Cloud Hubs');
      await expect(page.getByRole('button', { name: 'New Cloud Hub', exact: true })).toHaveCount(0);
      // What the portal lists is exactly what the server lets this person see.
      const visible = await listVms(session);
      expect(visible.map((vm) => vm.name)).toContain(mine);
      expect(visible.map((vm) => vm.name)).not.toContain(others);
      for (const vm of visible) {
        await expect(page.getByRole('listitem', { name: vm.name, exact: true })).toBeVisible();
      }
      await expect(page.getByRole('listitem', { name: others, exact: true })).toHaveCount(0);
      await expect(page.getByRole('button', { name: /^Delete /i })).toHaveCount(0);

      // The server agrees: the portal is not the only thing saying no.
      const refused = await apiFetch('/v1/vms', { method: 'POST', sessionCookie: session, body: { name: `nope-${stamp}` } });
      expect(refused.status).toBe(403);
      const refusedDelete = await apiFetch(`/v1/vms/${hub.json.id}`, { method: 'DELETE', sessionCookie: session });
      expect([403, 404]).toContain(refusedDelete.status);

      await openWorkspaceTab(page, 'Shared bots');
      const row = page.locator('tr', { hasText: `@${handle}` });
      await expect(row).toBeVisible();
      await expect(page.getByRole('button', { name: 'Publish bot', exact: true })).toHaveCount(0);
      await expect(row.getByRole('button', { name: 'Remove', exact: true })).toHaveCount(0);
      await expect(row.getByRole('button', { name: 'Edit', exact: true })).toHaveCount(0);
      await saveShot(page, 'remote-engineer-bots');

      mon.assertClean('engineer-remote-permissions');
    } finally {
      await apiFetch(`/v1/bots/${bot.json.id}`, { method: 'DELETE', sessionCookie: admin });
      await apiFetch(`/v1/vms/${hub.json.id}`, { method: 'DELETE', sessionCookie: admin });
      await apiFetch(`/v1/vms/${assigned.json.id}`, { method: 'DELETE', sessionCookie: admin });
    }
  });
});
