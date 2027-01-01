import { test, expect } from '@playwright/test';
import { apiFetch, isSandboxMode, liveAuthOpts } from '../lib/api-client.mjs';

test.describe('Workspace API E2E: Settings Sync, Secrets Vault & Shared Org Bots', () => {
  test.skip(isSandboxMode(), 'Workspace API suite runs against live control plane');

  test('Settings backup/restore/sync: ETag 304, baseSha 409, credential filter 422, restore', async () => {
    const auth = liveAuthOpts();
    test.skip(!auth, 'Set BP_ADMIN_TOKEN or BP_SESSION_COOKIE');

    const sync = await apiFetch('/v1/settings/sync', auth);
    expect(sync.status).toBe(200);

    // Credential rejection (422)
    const badCred = await apiFetch('/v1/settings/snapshots', {
      ...auth,
      method: 'POST',
      body: {
        settings: { anthropic: { apiKey: 'sk-ant-live-leaked-12345' } },
        deviceLabel: 'qa-workstation',
      },
    });
    expect(badCred.status).toBe(422);

    // Pointer keys (apiKeyName) are allowed
    const tag = `qa-${Date.now()}`;
    const snap1 = await apiFetch('/v1/settings/snapshots', {
      ...auth,
      method: 'POST',
      body: {
        settings: {
          theme: 'dark',
          editor: { fontSize: 13, tag },
          anthropic: { apiKeyName: 'anthropic_org_key' },
        },
        deviceLabel: 'qa-laptop-1',
        clientVersion: '2.0.0-qa',
        note: 'Initial E2E snapshot',
        pinned: false,
      },
    });
    expect(snap1.status).toBe(201);
    expect(snap1.json.created).toBe(true);
    const id1 = snap1.json.snapshot.id;
    const sha1 = snap1.json.snapshot.sha256;

    // Identical content returns 200 created:false
    const dup = await apiFetch('/v1/settings/snapshots', {
      ...auth,
      method: 'POST',
      body: {
        settings: {
          anthropic: { apiKeyName: 'anthropic_org_key' },
          editor: { tag, fontSize: 13 },
          theme: 'dark',
        },
        deviceLabel: 'qa-laptop-2',
      },
    });
    expect(dup.status).toBe(200);
    expect(dup.json.created).toBe(false);

    // Conditional latest with ETag -> 304 Not Modified
    const latest = await apiFetch('/v1/settings/snapshots/latest', auth);
    expect(latest.status).toBe(200);
    const etag = latest.headers.get('etag');
    expect(etag).toBeTruthy();

    const notMod = await apiFetch('/v1/settings/snapshots/latest', {
      ...auth,
      headers: { 'If-None-Match': etag },
    });
    expect(notMod.status).toBe(304);

    // Push snapshot 2 with matching baseSha -> 201
    const snap2 = await apiFetch('/v1/settings/snapshots', {
      ...auth,
      method: 'POST',
      body: {
        settings: { theme: 'light', editor: { fontSize: 14, tag }, anthropic: { apiKeyName: 'anthropic_org_key' } },
        deviceLabel: 'qa-laptop-1',
        baseSha: sha1,
      },
    });
    expect(snap2.status).toBe(201);
    const id2 = snap2.json.snapshot.id;

    // Stale baseSha (sha1) now fails with 409 Conflict
    const stale = await apiFetch('/v1/settings/snapshots', {
      ...auth,
      method: 'POST',
      body: {
        settings: { theme: 'system', editor: { fontSize: 15, tag } },
        deviceLabel: 'qa-stale-laptop',
        baseSha: sha1,
      },
    });
    expect(stale.status).toBe(409);

    // Restore snap1 -> new head snapshot with restoredFrom = id1
    const restored = await apiFetch(`/v1/settings/snapshots/${id1}/restore`, {
      ...auth,
      method: 'POST',
    });
    expect([200, 201]).toContain(restored.status);
    expect(restored.json.restoredFrom).toBe(id1);

    // Pin/unpin & cleanup
    const patched = await apiFetch(`/v1/settings/snapshots/${id2}`, {
      ...auth,
      method: 'PATCH',
      body: { pinned: true, note: 'pinned-qa' },
    });
    expect(patched.status).toBe(200);
    expect(patched.json.pinned).toBe(true);

    for (const sid of [restored.json.id, id2, id1]) {
      const del = await apiFetch(`/v1/settings/snapshots/${sid}`, { ...auth, method: 'DELETE' });
      expect([200, 204, 404]).toContain(del.status);
    }
  });

  test('Org settings baseline & effective merge require browser session on writes', async () => {
    const token = process.env.BP_ADMIN_TOKEN;
    const sess = process.env.BP_SESSION_COOKIE;
    if (token) {
      const denied = await apiFetch('/v1/settings/baseline', {
        token,
        method: 'PUT',
        body: { settings: { telemetry: false }, lockedKeys: ['telemetry'], note: 'token-probe' },
      });
      expect(denied.status).toBe(403);
    }
    test.skip(!sess, 'BP_SESSION_COOKIE required for org baseline write/merge test');

    const put = await apiFetch('/v1/settings/baseline', {
      sessionCookie: sess,
      method: 'PUT',
      body: {
        settings: { security: { zdrOnly: true }, theme: 'dark' },
        lockedKeys: ['security.zdrOnly'],
        note: 'QA baseline',
      },
    });
    expect(put.status).toBe(200);
    expect(put.json.lockedKeys).toContain('security.zdrOnly');

    const eff = await apiFetch('/v1/settings/effective', { sessionCookie: sess });
    expect(eff.status).toBe(200);
    expect(eff.json.settings.security.zdrOnly).toBe(true);
    expect(eff.json.lockedKeys).toContain('security.zdrOnly');

    const del = await apiFetch('/v1/settings/baseline', {
      sessionCookie: sess,
      method: 'DELETE',
    });
    expect(del.status).toBe(204);
  });

  test('Secrets Vault: write-only list/get, audited reveal/resolve, no plaintext in audit log', async () => {
    const auth = liveAuthOpts();
    test.skip(!auth, 'Set BP_ADMIN_TOKEN or BP_SESSION_COOKIE');

    const secretName = `qa_personal_${Date.now()}`;
    const secretVal = `bp-qa-secret-value-${Date.now()}-xyz`;

    const created = await apiFetch('/v1/vault/secrets', {
      ...auth,
      method: 'POST',
      body: {
        scope: 'user',
        name: secretName,
        value: secretVal,
        description: 'E2E personal secret',
      },
    });
    expect(created.status).toBe(201);
    const id = created.json.id;
    expect(created.json.value).toBeUndefined();
    expect(created.json.valueLength).toBe(secretVal.length);

    // List and GET never expose plaintext value
    const list = await apiFetch('/v1/vault/secrets', auth);
    expect(list.status).toBe(200);
    expect(JSON.stringify(list.json)).not.toContain(secretVal);

    const getOne = await apiFetch(`/v1/vault/secrets/${id}`, auth);
    expect(getOne.status).toBe(200);
    expect(getOne.json.value).toBeUndefined();

    // Rotate value -> bumps version
    const rotatedVal = `${secretVal}-v2`;
    const rotated = await apiFetch(`/v1/vault/secrets/${id}`, {
      ...auth,
      method: 'PATCH',
      body: { value: rotatedVal },
    });
    expect(rotated.status).toBe(200);
    expect(rotated.json.version).toBe(2);

    // Reveal returns rotated plaintext
    const revealed = await apiFetch(`/v1/vault/secrets/${id}/reveal`, {
      ...auth,
      method: 'POST',
    });
    expect(revealed.status).toBe(200);
    expect(revealed.json.value).toBe(rotatedVal);

    // Resolve resolves accessible names and reports unknown names in missing
    const resolved = await apiFetch('/v1/vault/resolve', {
      ...auth,
      method: 'POST',
      body: { names: [secretName, 'nonexistent_qa_secret_404'] },
    });
    expect(resolved.status).toBe(200);
    expect(resolved.json.secrets.some((s) => s.name === secretName && s.value === rotatedVal)).toBe(true);
    expect(resolved.json.missing).toContain('nonexistent_qa_secret_404');

    // Audit log recorded vault.secret_revealed and NEVER leaked the plaintext secret
    const audit = await apiFetch('/v1/admin/audit?limit=30', auth);
    if (audit.status === 200) {
      expect(audit.json.some((e) => e.action === 'vault.secret_revealed' && e.target === `vault_secret:${id}`)).toBe(true);
      expect(JSON.stringify(audit.json)).not.toContain(rotatedVal);
      expect(JSON.stringify(audit.json)).not.toContain(secretVal);
    }

    const del = await apiFetch(`/v1/vault/secrets/${id}`, { ...auth, method: 'DELETE' });
    expect(del.status).toBe(204);
  });

  test('Vault isolation & Shared Org Bots governance (LLM policy, HTTPS MCP, approval gate)', async () => {
    const token = process.env.BP_ADMIN_TOKEN;
    const sess = process.env.BP_SESSION_COOKIE;

    if (token) {
      // Non-session API token cannot create org secrets or bots
      const orgSecDenied = await apiFetch('/v1/vault/secrets', {
        token,
        method: 'POST',
        body: { scope: 'org', name: `qa_org_${Date.now()}`, value: 'val', allowedRoles: ['engineer'] },
      });
      expect(orgSecDenied.status).toBe(403);

      const botDenied = await apiFetch('/v1/bots', {
        token,
        method: 'POST',
        body: { handle: `qa-bot-${Date.now()}`, name: 'QA Bot', provider: 'anthropic', model: 'claude-sonnet-4' },
      });
      expect(botDenied.status).toBe(403);
    }

    test.skip(!sess, 'BP_SESSION_COOKIE required for org vault & bot governance tests');

    // DeviceToken (KiCad httplib token) is forbidden from /v1/vault/* and /v1/bots
    const me = await apiFetch('/v1/me', { sessionCookie: sess });
    const minted = await apiFetch(`/v1/httplib/${me.json.tenantSlug}/tokens`, {
      sessionCookie: sess,
      method: 'POST',
      body: { label: 'qa-vault-probe' },
    });
    expect(minted.status).toBe(201);
    const devTok = minted.json.token;

    try {
      const devVault = await apiFetch('/v1/vault/secrets', { token: devTok });
      expect(devVault.status).toBe(403);
      const devBots = await apiFetch('/v1/bots', { token: devTok });
      expect(devBots.status).toBe(403);
    } finally {
      await apiFetch(`/v1/httplib/${me.json.tenantSlug}/tokens/${minted.json.tokenId}`, {
        sessionCookie: sess,
        method: 'DELETE',
      });
    }

    // Bots: policy-denied provider -> 422
    const suffix = Date.now().toString().slice(-6);
    const badProvider = await apiFetch('/v1/bots', {
      sessionCookie: sess,
      method: 'POST',
      body: {
        handle: `qa-bad-${suffix}`,
        name: 'Bad Policy Bot',
        provider: 'self_hosted',
        model: 'local-llama',
      },
    });
    expect(badProvider.status).toBe(422);

    // Bots: plain http MCP URL or query string -> 422
    const badMcp = await apiFetch('/v1/bots', {
      sessionCookie: sess,
      method: 'POST',
      body: {
        handle: `qa-mcp-bad-${suffix}`,
        name: 'Bad MCP Bot',
        provider: 'anthropic',
        model: 'claude-sonnet-4',
        mcpServers: ['http://insecure.example.com/mcp'],
      },
    });
    expect(badMcp.status).toBe(422);

    // Bots: valid bot with instructions (list omits instructions, GET includes them)
    const bot = await apiFetch('/v1/bots', {
      sessionCookie: sess,
      method: 'POST',
      body: {
        handle: `qa-bot-${suffix}`,
        name: 'QA Layout Reviewer',
        description: 'Checks DRC and decoupling',
        provider: 'anthropic',
        model: 'claude-sonnet-4',
        instructions: 'Check differential pair skew and 0402 cap placement.',
        tools: ['kicad', 'codev'],
        allowedRoles: ['engineer'],
      },
    });
    expect(bot.status).toBe(201);
    const botId = bot.json.id;
    expect(bot.json.status).toBe('active');
    expect(bot.json.instructions).toContain('differential pair');

    const listBots = await apiFetch('/v1/bots', { sessionCookie: sess });
    expect(listBots.status).toBe(200);
    const listed = listBots.json.find((b) => b.id === botId);
    expect(listed).toBeTruthy();
    expect(listed.instructions).toBeUndefined();

    // GET single bot returns full instructions; PATCH bumps revision
    const gotBot = await apiFetch(`/v1/bots/${botId}`, { sessionCookie: sess });
    expect(gotBot.status).toBe(200);
    expect(gotBot.json.instructions).toContain('differential pair');

    const patchedBot = await apiFetch(`/v1/bots/${botId}`, {
      sessionCookie: sess,
      method: 'PATCH',
      body: { description: 'Checks DRC, skew, and decoupling' },
    });
    expect(patchedBot.status).toBe(200);
    expect(patchedBot.json.revision).toBeGreaterThan(bot.json.revision);
    expect(patchedBot.json.description).toBe('Checks DRC, skew, and decoupling');

    // Bot grants endpoint returns a list (empty for a fresh bot)
    const grants = await apiFetch(`/v1/bots/${botId}/grants`, { sessionCookie: sess });
    expect(grants.status).toBe(200);
    expect(Array.isArray(grants.json)).toBe(true);

    const dis = await apiFetch(`/v1/bots/${botId}/disable`, { sessionCookie: sess, method: 'POST' });
    expect(dis.status).toBe(200);
    expect(dis.json.status).toBe('disabled');

    const act = await apiFetch(`/v1/bots/${botId}/activate`, { sessionCookie: sess, method: 'POST' });
    expect(act.status).toBe(200);
    expect(act.json.status).toBe('active');

    // External MCP server triggers approval gate (pending_approval) unless allowExternalMcp=true
    const mcpBot = await apiFetch('/v1/bots', {
      sessionCookie: sess,
      method: 'POST',
      body: {
        handle: `qa-mcp-${suffix}`,
        name: 'QA MCP Bot',
        provider: 'anthropic',
        model: 'claude-sonnet-4',
        mcpServers: ['https://mcp.example.com/kicad'],
      },
    });
    expect(mcpBot.status).toBe(201);
    expect(['pending_approval', 'active']).toContain(mcpBot.json.status);

    const delBot = await apiFetch(`/v1/bots/${botId}`, { sessionCookie: sess, method: 'DELETE' });
    expect([200, 204]).toContain(delBot.status);
    const goneBot = await apiFetch(`/v1/bots/${botId}`, { sessionCookie: sess });
    expect(goneBot.status).toBe(404);

    await apiFetch(`/v1/bots/${mcpBot.json.id}`, { sessionCookie: sess, method: 'DELETE' });
  });

  test('Remote Workspaces / Cloud Hubs API lifecycle: create, duplicate-name 409, alwaysOn, vault credential handoff, delete', async () => {
    const auth = liveAuthOpts();
    test.skip(!auth, 'Set BP_ADMIN_TOKEN or BP_SESSION_COOKIE');

    const me = await apiFetch('/v1/me', auth);
    expect(me.status).toBe(200);

    const suffix = Date.now().toString().slice(-6);
    const hubName = `qa-hub-${suffix}`;
    let vmId = null;
    let secretId = null;

    try {
      const created = await apiFetch('/v1/vms', {
        ...auth,
        method: 'POST',
        body: { name: hubName, assignedUserId: me.json.userId, alwaysOn: false },
      });
      // Billing gate may refuse VM creation in unlicensed/zero-minute setups; skip cleanly if 402.
      test.skip(created.status === 402, 'Tenant billing/minute cap does not allow Cloud Hub creation');
      expect([200, 201]).toContain(created.status);
      vmId = created.json.id;
      expect(created.json.name).toBe(hubName);
      expect(created.json.tunnelState).toBe('stopped');
      expect(created.json.alwaysOn).toBe(false);

      // Duplicate name for the same owner is rejected with 409 Conflict
      const dup = await apiFetch('/v1/vms', {
        ...auth,
        method: 'POST',
        body: { name: hubName, assignedUserId: me.json.userId },
      });
      expect(dup.status).toBe(409);

      // GET /v1/vms and GET /v1/vms/{id}
      const list = await apiFetch('/v1/vms', auth);
      expect(list.status).toBe(200);
      expect(list.json.some((v) => v.id === vmId)).toBe(true);

      const getOne = await apiFetch(`/v1/vms/${vmId}`, auth);
      expect(getOne.status).toBe(200);
      expect(getOne.json.id).toBe(vmId);

      // Toggle alwaysOn via PATCH /v1/vms/{id}
      const patchOn = await apiFetch(`/v1/vms/${vmId}`, {
        ...auth,
        method: 'PATCH',
        body: { alwaysOn: true },
      });
      expect(patchOn.status).toBe(200);
      expect(patchOn.json.alwaysOn).toBe(true);

      const patchOff = await apiFetch(`/v1/vms/${vmId}`, {
        ...auth,
        method: 'PATCH',
        body: { alwaysOn: false },
      });
      expect(patchOff.status).toBe(200);
      expect(patchOff.json.alwaysOn).toBe(false);

      // Vault credential handoff to Cloud Hub (never leaks plaintext)
      const secName = `qa_hub_cred_${suffix}`;
      const secVal = `bp-hub-secret-${suffix}-xyz`;
      const sec = await apiFetch('/v1/vault/secrets', {
        ...auth,
        method: 'POST',
        body: { scope: 'user', name: secName, value: secVal, description: 'QA hub handoff test' },
      });
      expect(sec.status).toBe(201);
      secretId = sec.json.id;

      const grant = await apiFetch(`/v1/vms/${vmId}/secrets/${secretId}`, {
        ...auth,
        method: 'PUT',
      });
      expect([200, 201, 204]).toContain(grant.status);

      const creds = await apiFetch(`/v1/vms/${vmId}/secrets`, auth);
      expect(creds.status).toBe(200);
      expect(JSON.stringify(creds.json)).not.toContain(secVal);
      const entry = creds.json.find((c) => c.secretId === secretId);
      expect(entry).toBeTruthy();
      expect(entry.status).toBe('pending');
      expect(entry.envName).toBeTruthy();

      const revoke = await apiFetch(`/v1/vms/${vmId}/secrets/${secretId}`, {
        ...auth,
        method: 'DELETE',
      });
      expect([200, 204]).toContain(revoke.status);

      const credsAfter = await apiFetch(`/v1/vms/${vmId}/secrets`, auth);
      expect(credsAfter.status).toBe(200);
      expect(credsAfter.json.some((c) => c.secretId === secretId)).toBe(false);

      // Delete Cloud Hub -> returns { deleted: true, id } and removes it from active list
      const del = await apiFetch(`/v1/vms/${vmId}`, { ...auth, method: 'DELETE' });
      expect(del.status).toBe(200);
      expect(del.json.deleted).toBe(true);
      expect(del.json.id).toBe(vmId);
      vmId = null;

      const listAfter = await apiFetch('/v1/vms', auth);
      expect(listAfter.status).toBe(200);
      expect(listAfter.json.some((v) => v.id === created.json.id)).toBe(false);
    } finally {
      if (vmId) {
        await apiFetch(`/v1/vms/${vmId}`, { ...auth, method: 'DELETE' }).catch(() => {});
      }
      if (secretId) {
        await apiFetch(`/v1/vault/secrets/${secretId}`, { ...auth, method: 'DELETE' }).catch(() => {});
      }
    }
  });
});
