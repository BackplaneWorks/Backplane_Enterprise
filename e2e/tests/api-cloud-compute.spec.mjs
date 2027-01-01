import { test, expect } from '@playwright/test';
import { apiFetch, BASE_URL, cookieNameForBaseUrl } from '../lib/api-client.mjs';

const endpoint = '/v1/cloud-compute';
const owner = { sessionCookie: process.env.BP_SESSION_COOKIE };
const reviewer = { token: process.env.BP_REVIEWER_TOKEN };

const command = (auth, body, path = endpoint) =>
  apiFetch(path, { ...auth, method: 'POST', body });

test.describe('Cloud compute with the native local provisioner', () => {
  test.skip(process.env.BP_COMPUTE_FIXTURE !== '1', 'Run npm run test:native-compute with a disposable Postgres cluster');
  test.beforeAll(() => {
    expect(BASE_URL).toMatch(/^http:\/\/127\.0\.0\.1:\d+$/);
    for (const key of ['BP_SESSION_COOKIE', 'BP_ENGINEER_TOKEN', 'BP_TENANT_B_TOKEN', 'BP_REVIEWER_TOKEN']) {
      expect(Boolean(process.env[key]), key).toBe(true);
    }
  });

  test('access follows the role, tenant and individual assignment', async () => {
    expect((await apiFetch(endpoint)).status).toBe(401);
    expect((await apiFetch(endpoint, reviewer)).status).toBe(403);
    const status = await apiFetch(endpoint, owner);
    expect(status.status).toBe(200);
    const body = { revision: status.json.workspace.revision, action: 'sleep' };
    expect((await command(reviewer, body)).status).toBe(403);
    expect((await command(reviewer, body, endpoint + '/export')).status).toBe(403);
    for (const token of [process.env.BP_ENGINEER_TOKEN, process.env.BP_TENANT_B_TOKEN]) {
      const other = await apiFetch(endpoint, { token });
      expect(other.status).toBe(200);
      expect(other.json).toEqual({ home: null, workspace: null });
      expect((await command({ token }, body)).status).toBe(404);
    }
  });

  // Each mode starts with a fresh sleeping workspace. Only one test can wake it.
  if (process.env.BP_COMPUTE_BROWSER === '1') {
    test('portal validates the spend cap and displays a free restore after wake', async ({ page }) => {
      await page.context().addCookies([{
        name: cookieNameForBaseUrl(), value: owner.sessionCookie, url: BASE_URL, httpOnly: true,
      }]);
      await page.goto('/');
      await page.locator('nav.nav').getByRole('button', { name: /^Workspace/i }).click();
      const compute = page.getByRole('region', { name: 'Cloud compute' });
      await expect(compute.getByRole('status')).toHaveText('Asleep');
      await expect(compute.getByText('50 credits', { exact: true })).toBeVisible();
      const wake = compute.getByRole('button', { name: 'Wake workspace' });
      await wake.click();
      const cap = compute.getByLabel('Spend cap (credits)');
      const confirm = compute.getByRole('button', { name: 'Confirm wake' });
      await cap.fill('51');
      await expect(confirm).toBeDisabled();
      await cap.fill('10');
      await expect(confirm).toBeEnabled();
      const response = page.waitForResponse(res =>
        res.url() === BASE_URL + endpoint && res.request().method() === 'POST');
      await confirm.click();
      expect((await response).status()).toBe(200);
      await expect(compute.getByRole('status')).toHaveText('Restoring');
      await expect(compute.getByText(/0 credits while restoring/)).toBeVisible();
      await expect(compute.getByText('40 credits', { exact: true })).toBeVisible();
      await expect(wake).toHaveCount(0);
      const status = await apiFetch(endpoint, owner);
      expect(status.json.workspace).toMatchObject({
        phase: 'restoring', billing: 'free', capCredits: 10, remainingCredits: 10,
        viewerBalanceCredits: 40,
      });
    });
    return;
  }

  test('wake reserves the cap once and stays free until guest readiness', async () => {
    const initial = await apiFetch(endpoint, owner);
    expect(initial.status).toBe(200);
    expect(initial.headers.get('cache-control')).toBe('no-store');
    expect(initial.json.home).toEqual({ online: false, lease: 'standby', arch: 'arm64' });
    expect(initial.json.workspace).toMatchObject({
      phase: 'asleep', billing: 'free', viewerBalanceCredits: 50,
      canWake: true, canSleep: false, canHandoff: false, canExport: false,
      capCredits: null, currentSponsor: null,
    });
    const { revision } = initial.json.workspace;
    const wake = { action: 'wake', revision, capCredits: 10 };
    expect((await command({ ...owner, csrf: false }, wake)).status).toBe(403);
    expect((await command(owner, { ...wake, capCredits: 0 })).status).toBe(422);
    expect((await command(owner, { ...wake, capCredits: 51 })).status).toBe(409);
    expect((await command(owner, { revision }, endpoint + '/export')).status).toBe(409);
    expect((await apiFetch(endpoint, owner)).json.workspace).toEqual(initial.json.workspace);

    const started = await command(owner, wake);
    expect(started.status).toBe(200);
    expect(started.headers.get('cache-control')).toBe('no-store');
    const workspace = started.json.workspace;
    expect(workspace.revision).not.toBe(revision);
    expect(workspace).toMatchObject({
      phase: 'restoring', billing: 'free', capCredits: 10, remainingCredits: 10,
      viewerBalanceCredits: 40, currentSponsor: { id: expect.any(String) },
      canWake: false, canHandoff: false, canExport: false,
    });
    expect((await command(owner, wake)).status).toBe(409);
    expect((await command(owner, {
      action: 'handoff', revision: workspace.revision,
      sponsorId: workspace.currentSponsor.id, capCredits: 5,
    })).status).toBe(409);
    const refreshed = await apiFetch(endpoint, owner);
    expect(refreshed.json.workspace).toEqual(workspace);
  });
});
