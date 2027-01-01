import { execFile, spawn } from 'node:child_process';
import { once } from 'node:events';
import { mkdtemp, rm, stat } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';
import crypto from 'node:crypto';
import { test, expect } from '@playwright/test';
import { apiFetch, BASE_URL, isSandboxMode } from '../lib/api-client.mjs';

// Keep one-time login callbacks out of Playwright artifacts.
test.use({ trace: 'off', screenshot: 'off' });

function makePkce() {
  const verifier = crypto.randomBytes(32).toString('base64url');
  const challenge = crypto.createHash('sha256').update(verifier).digest('base64url');
  expect(challenge).toHaveLength(43);
  return { verifier, challenge };
}

function extractLoginCookie(res) {
  const rawList =
    typeof res.headers.getSetCookie === 'function'
      ? res.headers.getSetCookie()
      : [res.headers.get('set-cookie')].filter(Boolean);
  for (const entry of rawList) {
    const pair = entry.split(';')[0]?.trim();
    if (pair && (pair.startsWith('bpe_login=') || pair.startsWith('__Host-bpe_login='))) {
      return pair;
    }
  }
  return null;
}

async function runDesktopOidcFlow({ persona, desktopRedirect, desktopChallenge }) {
  const startRes = await fetch(`${BASE_URL}/v1/auth/oauth/start`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
    body: JSON.stringify({
      orgSlug: 'acme',
      provider: 'oidc',
      desktopRedirect,
      desktopChallenge,
    }),
    redirect: 'manual',
  });
  expect(startRes.status).toBe(200);
  const startJson = await startRes.json();
  expect(startJson.authorizeUrl).toBeTruthy();

  const loginCookie = extractLoginCookie(startRes);
  expect(loginCookie).toBeTruthy();

  // Local HTTPS OIDC IdP authorizes the selected persona and redirects back to /v1/auth/callback
  const idpRes = await fetch(`${startJson.authorizeUrl}&persona=${encodeURIComponent(persona)}`, {
    redirect: 'manual',
  });
  expect([302, 303, 307]).toContain(idpRes.status);
  const cbUrl = idpRes.headers.get('location');
  expect(cbUrl).toBeTruthy();

  // Control-plane callback exchanges IdP auth code, sets one-time desktop code, and redirects to loopback
  const cbRes = await fetch(cbUrl, {
    headers: { Cookie: loginCookie },
    redirect: 'manual',
  });
  expect([302, 303]).toContain(cbRes.status);
  const location = cbRes.headers.get('location') || '';
  expect(location.startsWith(desktopRedirect)).toBe(true);
  const parsed = new URL(location);
  const code = parsed.searchParams.get('code');
  expect(code).toBeTruthy();
  return { code, location };
}

test.describe('Desktop OAuth PKCE, Audit Pagination, Approval Scoping & Settings Conflict (Zero AWS)', () => {
  test.skip(isSandboxMode(), 'API tests run against live control plane');

  test('Desktop OAuth+PKCE wrong-verifier burn, token exchange, replay 401, and logout revocation', async () => {
    test.skip(process.env.BP_LOCAL_OIDC !== '1', 'Requires BP_LOCAL_OIDC=1');

    const desktopRedirect = 'http://127.0.0.1:49152/callback';

    // Flow #1: wrong codeVerifier burns the one-time desktop code immediately
    const pkce1 = makePkce();
    const flow1 = await runDesktopOidcFlow({
      persona: 'eng@acme.test',
      desktopRedirect,
      desktopChallenge: pkce1.challenge,
    });

    const wrongExchange = await apiFetch('/v1/auth/desktop/token', {
      method: 'POST',
      body: {
        code: flow1.code,
        codeVerifier: 'wrong-verifier-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
        deviceName: 'QA Wrong Client',
      },
    });
    expect(wrongExchange.status).toBe(401);

    const burnedRetry = await apiFetch('/v1/auth/desktop/token', {
      method: 'POST',
      body: {
        code: flow1.code,
        codeVerifier: pkce1.verifier,
        deviceName: 'QA Burned Retry',
      },
    });
    expect(burnedRetry.status).toBe(401);

    // Flow #2: valid exchange issues UserToken; code replay is rejected; logout revokes UserToken
    const pkce2 = makePkce();
    const flow2 = await runDesktopOidcFlow({
      persona: 'eng@acme.test',
      desktopRedirect,
      desktopChallenge: pkce2.challenge,
    });

    const exchange = await apiFetch('/v1/auth/desktop/token', {
      method: 'POST',
      body: {
        code: flow2.code,
        codeVerifier: pkce2.verifier,
        deviceName: 'QA Desktop Hub',
      },
    });
    expect(exchange.status).toBe(200);
    expect(exchange.json?.token).toBeTruthy();
    expect(exchange.json?.tokenId).toBeTruthy();
    const desktopToken = exchange.json.token;

    const replay = await apiFetch('/v1/auth/desktop/token', {
      method: 'POST',
      body: {
        code: flow2.code,
        codeVerifier: pkce2.verifier,
        deviceName: 'QA Replay',
      },
    });
    expect(replay.status).toBe(401);

    const me = await apiFetch('/v1/me', { token: desktopToken });
    expect(me.status).toBe(200);
    expect(me.json.email).toBe('eng@acme.test');
    expect(me.json.role).toBe('engineer');

    const out = await apiFetch('/v1/auth/logout', { method: 'POST', token: desktopToken });
    expect(out.status).toBe(204);

    const afterLogout = await apiFetch('/v1/me', { token: desktopToken });
    expect(afterLogout.status).toBe(401);
  });

  test('Audit log cursor pagination (?before=&limit=) links hashes continuously across pages and passes /verify', async () => {
    const token = process.env.BP_ADMIN_TOKEN;
    test.skip(!token, 'No BP_ADMIN_TOKEN provided');

    const p1 = await apiFetch('/v1/admin/audit?limit=5', { token });
    expect(p1.status).toBe(200);
    expect(Array.isArray(p1.json)).toBe(true);
    expect(p1.json.length).toBeGreaterThanOrEqual(2);

    for (let i = 1; i < p1.json.length; i += 1) {
      expect(p1.json[i - 1].seq).toBeGreaterThan(p1.json[i].seq);
      expect(p1.json[i - 1].prevHash).toBe(p1.json[i].entryHash);
    }

    if (p1.json.length === 5) {
      const oldestPage1 = p1.json[p1.json.length - 1];
      const p2 = await apiFetch(`/v1/admin/audit?before=${oldestPage1.seq}&limit=5`, { token });
      expect(p2.status).toBe(200);
      expect(Array.isArray(p2.json)).toBe(true);
      if (p2.json.length > 0) {
        const p1Seqs = new Set(p1.json.map((e) => e.seq));
        for (const entry of p2.json) {
          expect(p1Seqs.has(entry.seq)).toBe(false);
          expect(entry.seq).toBeLessThan(oldestPage1.seq);
        }
        // Page boundary hash continuity: oldest on page 1 must chain to newest on page 2
        expect(oldestPage1.prevHash).toBe(p2.json[0].entryHash);
        for (let i = 1; i < p2.json.length; i += 1) {
          expect(p2.json[i - 1].seq).toBeGreaterThan(p2.json[i].seq);
          expect(p2.json[i - 1].prevHash).toBe(p2.json[i].entryHash);
        }
      }
    }

    const verify = await apiFetch('/v1/admin/audit/verify', { token });
    expect(verify.status).toBe(200);
    expect(verify.json?.ok).toBe(true);
  });

  test('Cross-role approval queue filters by gate approver role and blocks unauthorized decisions', async () => {
    const sess = process.env.BP_SESSION_COOKIE;
    const purchasing = process.env.BP_PURCHASING_TOKEN;
    const librarian = process.env.BP_LIBRARIAN_TOKEN;
    const engineer = process.env.BP_ENGINEER_TOKEN;
    const reviewer = process.env.BP_REVIEWER_TOKEN;
    test.skip(!sess || !purchasing || !librarian, 'Requires BP_SESSION_COOKIE and role tokens');

    // Creating a bot with an external HTTPS MCP triggers enable_external_mcp gate (default: org_admin only)
    const bot = await apiFetch('/v1/bots', {
      sessionCookie: sess,
      method: 'POST',
      body: {
        handle: `qa-gate-${Date.now().toString(36)}`,
        name: 'QA MCP Gate Bot',
        provider: 'anthropic',
        model: 'claude-sonnet-4',
        mcpServers: ['https://mcp.qa-approval.example/sse'],
      },
    });
    expect([200, 201]).toContain(bot.status);
    expect(bot.json?.status).toBe('pending_approval');
    const approvalId = bot.json.approvalId;
    expect(approvalId).toBeTruthy();

    try {
      // Requester org_admin sees it in pending queue, with canDecide=false due to four-eyes rule
      const adminQueue = await apiFetch('/v1/admin/approvals?status=pending', { sessionCookie: sess });
      expect(adminQueue.status).toBe(200);
      const item = adminQueue.json.find((a) => a.id === approvalId);
      expect(item).toBeTruthy();
      expect(item.gateKind).toBe('enable_external_mcp');
      expect(item.canDecide).toBe(false);

      // Purchasing and Librarian can view /v1/admin/approvals for their own gates, but must NOT see enable_external_mcp
      for (const [roleName, tok] of [
        ['purchasing', purchasing],
        ['librarian', librarian],
      ]) {
        const q = await apiFetch('/v1/admin/approvals?status=pending', { token: tok });
        expect(q.status, `${roleName} list approvals`).toBe(200);
        expect(q.json.some((a) => a.id === approvalId), `${roleName} must not see ${item.gateKind}`).toBe(false);
      }

      // Non-approver roles cannot decide enable_external_mcp (even with knowledge of approvalId)
      for (const tok of [purchasing, librarian, engineer, reviewer].filter(Boolean)) {
        const decide = await apiFetch(`/v1/admin/approvals/${approvalId}/decide`, {
          method: 'POST',
          token: tok,
          body: { decision: 'approved' },
        });
        expect(decide.status).toBe(403);
      }
    } finally {
      await apiFetch(`/v1/bots/${bot.json.id}`, { sessionCookie: sess, method: 'DELETE' });
    }
  });

  test('Settings sync rejects stale baseSha on concurrent update with 409 Conflict and keeps audit chain valid', async () => {
    const token = process.env.BP_ADMIN_TOKEN;
    test.skip(!token, 'No BP_ADMIN_TOKEN provided');

    const ts = Date.now();
    const s1 = await apiFetch('/v1/settings/snapshots', {
      method: 'POST',
      token,
      body: {
        settings: { qaConcurrency: 1, ts },
        deviceLabel: 'qa-node-a',
      },
    });
    expect([200, 201]).toContain(s1.status);
    const sha1 = s1.json?.snapshot?.sha256;
    expect(sha1).toBeTruthy();

    const s2 = await apiFetch('/v1/settings/snapshots', {
      method: 'POST',
      token,
      body: {
        settings: { qaConcurrency: 2, ts },
        deviceLabel: 'qa-node-a',
        baseSha: sha1,
      },
    });
    expect([200, 201]).toContain(s2.status);
    expect(s2.json?.snapshot?.sha256).not.toBe(sha1);

    // Concurrent client still holding sha1 gets 409 Conflict JSON envelope
    const stale = await apiFetch('/v1/settings/snapshots', {
      method: 'POST',
      token,
      body: {
        settings: { qaConcurrency: 3, ts },
        deviceLabel: 'qa-node-b',
        baseSha: sha1,
      },
    });
    expect(stale.status).toBe(409);
    expect(stale.json?.error?.code).toBeTruthy();

    const verify = await apiFetch('/v1/admin/audit/verify', { token });
    expect(verify.status).toBe(200);
    expect(verify.json?.ok).toBe(true);
  });

  test('Wave 9 suspended-user desktop code is burned on 401 and cannot be replayed after reactivation', async () => {
    const adminSession = process.env.BP_SESSION_COOKIE;
    test.skip(process.env.BP_LOCAL_OIDC !== '1' || !adminSession, 'Requires BP_LOCAL_OIDC=1 and BP_SESSION_COOKIE');

    const ts = Date.now();
    const email = `qa-desk-susp-${ts}@acme.test`;
    const invite = await apiFetch('/v1/admin/users', {
      sessionCookie: adminSession,
      method: 'POST',
      body: { email, displayName: 'QA Desktop Suspend Probe', role: 'engineer' },
    });
    expect(invite.status).toBe(201);
    const userId = invite.json.id;

    try {
      const pkce = makePkce();
      const flow = await runDesktopOidcFlow({
        persona: email,
        desktopRedirect: 'http://127.0.0.1:49153/callback',
        desktopChallenge: pkce.challenge,
      });

      const suspendRes = await apiFetch(`/v1/admin/users/${userId}/status`, {
        sessionCookie: adminSession,
        method: 'PATCH',
        body: { status: 'suspended' },
      });
      expect(suspendRes.status).toBe(200);

      // Valid verifier for suspended user returns 401 AND burns the single-use code
      const suspendedExchange = await apiFetch('/v1/auth/desktop/token', {
        method: 'POST',
        body: {
          code: flow.code,
          codeVerifier: pkce.verifier,
          deviceName: 'QA Suspended Desktop',
        },
      });
      expect(suspendedExchange.status).toBe(401);

      const reactivateRes = await apiFetch(`/v1/admin/users/${userId}/status`, {
        sessionCookie: adminSession,
        method: 'PATCH',
        body: { status: 'active' },
      });
      expect(reactivateRes.status).toBe(200);

      // Replaying the burned code after reactivation must still fail with 401
      const replayAfterReactivate = await apiFetch('/v1/auth/desktop/token', {
        method: 'POST',
        body: {
          code: flow.code,
          codeVerifier: pkce.verifier,
          deviceName: 'QA Reactivated Replay',
        },
      });
      expect(replayAfterReactivate.status).toBe(401);
    } finally {
      await apiFetch(`/v1/admin/users/${userId}`, { sessionCookie: adminSession, method: 'DELETE' });
    }
  });
});

test.describe('Native Enterprise CLI', () => {
  const relay = process.env.BP_RELAY_BIN;
  test.skip(!relay || isSandboxMode() || process.env.BP_LOCAL_OIDC !== '1',
    'Requires the local OIDC runner and a built bp-ent-relay');

  test('browser login discovers an assigned hub, observes deletion and signs out', async ({ page }) => {
    expect(new URL(BASE_URL).hostname).toBe('127.0.0.1');
    const sessionCookie = process.env.BP_SESSION_COOKIE;
    expect(Boolean(sessionCookie)).toBe(true);
    const home = await mkdtemp(path.join(tmpdir(), 'relay-cli-'));
    const options = { env: { HOME: home, BACKPLANE_HOME: home, PATH: process.env.PATH }, timeout: 30000 };
    const run = async (command) => (await promisify(execFile)(relay, [command], options)).stdout;
    let login;
    let vmId;
    try {
      expect(await run('status')).toContain('Not signed in');
      login = spawn(relay, ['login', '--url', BASE_URL, '--org', 'acme', '--no-browser'], options);
      let prompt = '';
      login.stderr.setEncoding('utf8').on('data', chunk => { prompt += chunk; });
      const closed = once(login, 'close');
      const link = () => prompt.split('\n').slice(0, -1).map(s => s.trim()).find(s => s.startsWith(`${BASE_URL}/v1/auth/oauth/start?`));
      await expect.poll(() => Boolean(link()), { message: 'CLI should print the org sign-in URL' }).toBe(true);
      await page.goto(link());
      await page.locator('a.persona[data-email="eng@acme.test"]').click();
      await expect(page.getByRole('heading', { name: "You're signed in" })).toBeVisible();
      expect((await closed)[0]).toBe(0);
      const file = await stat(path.join(home, 'secrets', 'enterprise.json'));
      expect(file.mode & 0o777).toBe(0o600);

      const engineer = await apiFetch('/v1/me', { token: process.env.BP_ENGINEER_TOKEN });
      expect(engineer.status).toBe(200);
      expect(engineer.json.userId).toBeTruthy();
      const name = `cli-${crypto.randomUUID()}`;
      const created = await apiFetch('/v1/vms', {
        method: 'POST', sessionCookie, body: { name, assignedUserId: engineer.json.userId },
      });
      expect(created.status).toBe(200);
      vmId = created.json.id;
      expect(vmId).toBeTruthy();
      const pairing = await apiFetch(`/v1/vms/${vmId}/pairing`, {
        method: 'POST', token: process.env.BP_ENGINEER_TOKEN,
      });
      expect(pairing.status, 'Pairing requires a running hub').toBe(409);
      const status = await run('status');
      expect(status).toContain('eng@acme.test');
      expect(status).toContain(`Remote hub ${name}: stopped`);
      const removed = await apiFetch(`/v1/vms/${vmId}`, { method: 'DELETE', sessionCookie });
      expect(removed.status).toBe(200);
      expect(removed.json).toMatchObject({ deleted: true, id: vmId });
      vmId = undefined;
      expect(await run('status')).not.toContain(name);
      expect(await run('logout')).toContain('revoked and forgotten');
      expect(await run('status')).toContain('Not signed in');
    } finally {
      if (login?.exitCode === null) login.kill();
      await rm(home, { recursive: true, force: true });
      if (vmId) await apiFetch(`/v1/vms/${vmId}`, { method: 'DELETE', sessionCookie });
    }
  });
});
