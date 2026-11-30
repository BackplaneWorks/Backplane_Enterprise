import { test, expect } from '@playwright/test';
import { apiFetch, isSandboxMode, liveAuthOpts } from '../lib/api-client.mjs';

test.describe('API Functional E2E Workflows (Zero AWS)', () => {
  test.skip(isSandboxMode(), 'API functional suite runs against live control plane');

  test('principal, policy, and LLM authorization checks', async () => {
    const auth = liveAuthOpts();
    test.skip(!auth, 'Set BP_ADMIN_TOKEN or BP_SESSION_COOKIE');

    const me = await apiFetch('/v1/me', auth);
    expect(me.status).toBe(200);
    expect(me.json.tenantId).toBeTruthy();
    expect(Array.isArray(me.json.permissions)).toBe(true);

    const policy = await apiFetch('/v1/policy', auth);
    expect(policy.status).toBe(200);
    expect(policy.json.llmPolicy).toBeTruthy();
    expect(policy.json.approvalGates).toBeTruthy();

    const denied = await apiFetch('/v1/llm/authorize', {
      ...auth,
      method: 'POST',
      body: { provider: 'self_hosted', model: 'llama-local' },
    });
    expect(denied.status).toBe(200);
    expect(denied.json.decision).toBe('deny');
  });

  test('Co-Dev lifecycle: board, revision, pin comment resolve/reopen, ECO create & transition', async () => {
    const auth = liveAuthOpts();
    test.skip(!auth, 'Set BP_ADMIN_TOKEN or BP_SESSION_COOKIE');

    const suffix = Date.now();
    const createdBoard = await apiFetch('/v1/boards', {
      ...auth,
      method: 'POST',
      body: {
        name: `QA Test Board ${suffix}`,
        slug: `qa-board-${suffix}`,
        description: 'Automated E2E verification board',
        widthMm: 100,
        heightMm: 80,
        layerCount: 4,
      },
    });
    expect(createdBoard.status).toBe(201);
    const boardId = createdBoard.json.id;

    const rev1 = await apiFetch(`/v1/boards/${boardId}/revisions`, {
      ...auth,
      method: 'POST',
      body: {
        tag: 'v1.0.0',
        commitSha: '1111111111111111111111111111111111111111',
        summary: 'Initial E2E revision',
        bom: [
          {
            mpn: 'STM32H743VIT6',
            manufacturer: 'STMicroelectronics',
            value: 'MCU',
            footprint: 'LQFP-100',
            quantity: 1,
            refdes: ['U1'],
          },
        ],
        components: [
          {
            refdes: 'U1',
            mpn: 'STM32H743VIT6',
            xMm: 42.5,
            yMm: 35.0,
            widthMm: 14,
            heightMm: 14,
            layer: 'F.Cu',
            packageName: 'LQFP-100',
          },
        ],
      },
    });
    expect(rev1.status).toBe(201);
    const revId = rev1.json.id;

    const comment = await apiFetch(`/v1/boards/${boardId}/comments`, {
      ...auth,
      method: 'POST',
      body: {
        revisionId: revId,
        layer: 'F.Cu',
        xMm: 42.5,
        yMm: 35.0,
        refdes: 'U1',
        body: 'Verify decoupling capacitor distance to VDD pins.',
      },
    });
    expect(comment.status).toBe(201);
    const commentId = comment.json.id;

    const resolved = await apiFetch(`/v1/boards/${boardId}/comments/${commentId}/resolve`, {
      ...auth,
      method: 'POST',
    });
    expect(resolved.status).toBe(200);
    expect(resolved.json.resolved).toBe(true);

    const reopened = await apiFetch(`/v1/boards/${boardId}/comments/${commentId}/reopen`, {
      ...auth,
      method: 'POST',
    });
    expect(reopened.status).toBe(200);
    expect(reopened.json.resolved).toBe(false);

    const eco = await apiFetch(`/v1/boards/${boardId}/ecos`, {
      ...auth,
      method: 'POST',
      body: {
        title: `QA ECO ${suffix}`,
        rationale: 'Verify ECO workflow end-to-end',
        revisionId: revId,
      },
    });
    expect(eco.status).toBe(201);
    const ecoId = eco.json.id;

    const ecoReview = await apiFetch(`/v1/boards/${boardId}/ecos/${ecoId}/transition`, {
      ...auth,
      method: 'POST',
      body: { status: 'in_review' },
    });
    expect(ecoReview.status).toBe(200);
    expect(ecoReview.json.status).toBe('in_review');

    const fullBoard = await apiFetch(`/v1/boards/${boardId}`, auth);
    expect(fullBoard.status).toBe(200);
    expect(fullBoard.json.revisions.length).toBe(1);
    expect(fullBoard.json.comments.length).toBe(1);
    expect(fullBoard.json.ecos.length).toBe(1);

    // SolidCraft (.sc) and STEP CAD artifact roundtrip (PR #1 migration 0501)
    const scPayload = JSON.stringify({ solidcraft: '0.50.0', part: 'enclosure', rev: 'v1.0.0' });
    const putSc = await apiFetch(
      `/v1/boards/${boardId}/revisions/${revId}/artifacts/solidcraft?name=enclosure.sc`,
      { ...auth, method: 'PUT', headers: { 'Content-Type': 'application/octet-stream' }, body: scPayload },
    );
    expect(putSc.status).toBe(200);
    expect(putSc.json.kind).toBe('solidcraft');

    const stepPayload = 'ISO-10303-21;\nHEADER;\nENDSEC;\nDATA;\nENDSEC;\nEND-ISO-10303-21;\n';
    const putStep = await apiFetch(
      `/v1/boards/${boardId}/revisions/${revId}/artifacts/model_step?name=enclosure.step`,
      { ...auth, method: 'PUT', headers: { 'Content-Type': 'application/octet-stream' }, body: stepPayload },
    );
    expect(putStep.status).toBe(200);

    const artifacts = await apiFetch(`/v1/boards/${boardId}/revisions/${revId}/artifacts`, auth);
    expect(artifacts.status).toBe(200);
    expect(artifacts.json.some((a) => a.kind === 'solidcraft' && a.name === 'enclosure.sc')).toBe(true);
    expect(artifacts.json.some((a) => a.kind === 'model_step' && a.name === 'enclosure.step')).toBe(true);

    const getSc = await apiFetch(
      `/v1/boards/${boardId}/revisions/${revId}/artifacts/solidcraft?name=enclosure.sc`,
      auth,
    );
    expect(getSc.status).toBe(200);
    expect(getSc.text).toBe(scPayload);
  });

  test('Librarian & KiCad kicad_httplib v1 lifecycle + scoped device token mint/use/revoke', async () => {
    const auth = liveAuthOpts();
    test.skip(!auth, 'Set BP_ADMIN_TOKEN or BP_SESSION_COOKIE');

    const me = await apiFetch('/v1/me', auth);
    const slug = me.json.tenantSlug;
    const suffix = Date.now();

    const cat = await apiFetch('/v1/librarian/categories', {
      ...auth,
      method: 'POST',
      body: { name: `QA-Passives-${suffix}`, description: 'E2E test category' },
    });
    expect(cat.status).toBe(201);

    const part = await apiFetch('/v1/librarian/parts', {
      ...auth,
      method: 'POST',
      body: {
        partNumber: `BP-QA-${suffix}`,
        mpn: `RC0603FR-0710KL-${suffix}`,
        manufacturer: 'Yageo',
        category: cat.json.name,
        value: '10k 1%',
        packageName: 'CHIP-2',
        preferredByFab: true,
        fabStockQty: 50000,
        unitPriceUsd: 0.01,
        datasheetUrl: 'https://www.yageo.com/upload/media/product/productsearch/datasheet/rchip/PYu-RC_Group_51_RoHS_L_12.pdf',
        description: '10k 0603 resistor for E2E verification',
        ipcSpec: {
          family: 'CHIP',
          pinCount: 2,
          pitchMm: 1.6,
          bodyWidthMm: 1.6,
          bodyLengthMm: 0.8,
          padWidthMm: 0.9,
          padLengthMm: 0.9,
        },
      },
    });
    expect(part.status).toBe(201);
    const partId = part.json.id;

    // Draft -> In Review -> Released
    const r1 = await apiFetch(`/v1/librarian/parts/${partId}/lifecycle`, {
      ...auth,
      method: 'POST',
      body: { lifecycle: 'In Review' },
    });
    expect(r1.status).toBe(200);
    const r2 = await apiFetch(`/v1/librarian/parts/${partId}/lifecycle`, {
      ...auth,
      method: 'POST',
      body: { lifecycle: 'Released' },
    });
    expect(r2.status).toBe(200);
    expect(r2.json.lifecycle).toBe('Released');

    // Mint scoped KiCad httplib device token
    const minted = await apiFetch(`/v1/httplib/${slug}/tokens`, {
      ...auth,
      method: 'POST',
      body: { label: `qa-kicad-${suffix}` },
    });
    expect(minted.status).toBe(201);
    const devToken = minted.json.token;
    const tokenId = minted.json.tokenId;
    expect(devToken).toBeTruthy();

    // Device token works on kicad_httplib endpoints
    const catsJson = await apiFetch(`/v1/httplib/${slug}/categories.json`, { token: devToken });
    expect(catsJson.status).toBe(200);
    expect(Array.isArray(catsJson.json)).toBe(true);
    expect(catsJson.json.some((c) => c.id === cat.json.id)).toBe(true);

    const catParts = await apiFetch(`/v1/httplib/${slug}/parts/category/${cat.json.id}.json`, {
      token: devToken,
    });
    expect(catParts.status).toBe(200);
    expect(catParts.json.some((p) => p.id === partId)).toBe(true);

    const detail = await apiFetch(`/v1/httplib/${slug}/parts/${partId}.json`, { token: devToken });
    expect(detail.status).toBe(200);
    expect(detail.json.id).toBe(partId);

    // Device token must NOT be allowed to access admin or mint further tokens
    const devForbidden = await apiFetch('/v1/admin/users', { token: devToken });
    expect(devForbidden.status).toBe(403);

    // Revoke device token and verify immediate invalidation
    const rev = await apiFetch(`/v1/httplib/${slug}/tokens/${tokenId}`, {
      ...auth,
      method: 'DELETE',
    });
    expect(rev.status).toBe(204);

    const afterRevoke = await apiFetch(`/v1/httplib/${slug}/categories.json`, { token: devToken });
    expect(afterRevoke.status).toBe(401);
  });

  test('Orders, encrypted BOM, Boat VM lifecycle, Push, Bridges, and Audit Chain', async () => {
    const auth = liveAuthOpts();
    test.skip(!auth, 'Set BP_ADMIN_TOKEN or BP_SESSION_COOKIE');

    const suffix = Date.now();
    const boardKey = `qa-bom-${suffix}`;
    const putBom = await apiFetch(`/v1/orders/bom/${boardKey}`, {
      ...auth,
      method: 'PUT',
      body: [
        {
          refdes: ['U1'],
          qtyPerBoard: 1,
          mpn: 'LM1117IMPX-3.3',
          manufacturer: 'TI',
          description: '3.3V LDO',
          lifecycle: 'Released',
          unitPriceUsd: 0.45,
          fabStockQty: 5000,
          alternates: [
            {
              mpn: 'AMS1117-3.3',
              manufacturer: 'AMS',
              unitPriceUsd: 0.12,
              fabStockQty: 90000,
              dropInCompatible: true,
              notes: 'Drop-in',
            },
          ],
        },
      ],
    });
    expect(putBom.status).toBe(200);
    expect(putBom.json.length).toBe(1);
    const lineId = putBom.json[0].id;

    const swapped = await apiFetch(`/v1/orders/bom/lines/${lineId}/swap`, {
      ...auth,
      method: 'POST',
      body: { mpn: 'AMS1117-3.3' },
    });
    expect(swapped.status).toBe(200);
    expect(swapped.json.mpn).toBe('AMS1117-3.3');

    const order = await apiFetch('/v1/orders', {
      ...auth,
      method: 'POST',
      body: {
        title: `QA Order ${suffix}`,
        boardName: boardKey,
        quantity: 10,
        currency: 'USD',
        totalCents: 12500,
        vendorName: 'ProtoFab',
        fabReference: `FAB-${suffix}`,
      },
    });
    expect(order.status).toBe(201);
    expect(order.json.envelopeKeyVersion).toBeGreaterThan(0);

    // Boat VMs + relay health
    const relayHealth = await apiFetch('/v1/relay/health');
    expect(relayHealth.status).toBe(200);
    expect(relayHealth.json.status).toBe('ok');

    const vm = await apiFetch('/v1/vms', {
      ...auth,
      method: 'POST',
      body: { name: `qa-boat-${suffix}`, region: 'local', kicadVersion: '10.99' },
    });
    expect([200, 201]).toContain(vm.status);
    const vmId = vm.json.id;

    const enroll = await apiFetch(`/v1/vms/${vmId}/enroll`, { ...auth, method: 'POST' });
    expect([200, 201]).toContain(enroll.status);
    expect(enroll.json.enrollmentToken).toBeTruthy();

    const delVm = await apiFetch(`/v1/vms/${vmId}`, { ...auth, method: 'DELETE' });
    expect([200, 204]).toContain(delVm.status);

    // Push status + device register/list/delete (and send if mock APNs is active)
    const pushStatus = await apiFetch('/v1/push/status', auth);
    expect(pushStatus.status).toBe(200);
    const hexSuffix = suffix.toString(16).padStart(16, '0');
    const apnsToken = `${hexSuffix}${'a1b2c3d4e5f60718'.repeat(3)}`; // 64 hex chars
    const devReg = await apiFetch('/v1/push/devices', {
      ...auth,
      method: 'POST',
      body: {
        token: apnsToken,
        platform: 'ios',
        bundle: 'com.backplane.enterprise.qa',
        env: 'sandbox',
        kind: 'alert',
        deviceName: 'QA iPhone',
      },
    });
    expect([200, 201]).toContain(devReg.status);
    const devId = devReg.json.id;

    const devList = await apiFetch('/v1/push/devices', auth);
    expect(devList.status).toBe(200);
    expect(devList.json.some((d) => d.id === devId)).toBe(true);

    if (pushStatus.json.configured) {
      const sendRes = await apiFetch('/v1/push/send', {
        ...auth,
        method: 'POST',
        body: {
          pushType: 'alert',
          payload: { aps: { alert: { title: 'QA Ping', body: 'Local mock APNs E2E' } } },
        },
      });
      expect(sendRes.status).toBe(200);
      expect(sendRes.json.sent).toBeGreaterThanOrEqual(1);

      const mockApns = process.env.BP_MOCK_APNS_URL;
      if (mockApns) {
        const pushes = await apiFetch('/_mock/pushes', { baseUrl: mockApns });
        expect(pushes.status).toBe(200);
        expect(pushes.json.pushes.some((p) => p.payload?.aps?.alert?.title === 'QA Ping')).toBe(true);

        // Queue 410 Unregistered and verify automatic dead-device retirement
        const q410 = await apiFetch('/_mock/next-status', {
          baseUrl: mockApns,
          method: 'POST',
          body: { status: 410, reason: 'Unregistered' },
        });
        expect(q410.status).toBe(200);

        const deadRes = await apiFetch('/v1/push/send', {
          ...auth,
          method: 'POST',
          body: {
            pushType: 'alert',
            payload: { aps: { alert: { title: 'QA Retire Probe', body: '410 test' } } },
          },
        });
        expect(deadRes.status).toBe(200);
        expect(deadRes.json.retired).toBeGreaterThanOrEqual(1);

        const afterPrune = await apiFetch('/v1/push/devices', auth);
        expect(afterPrune.status).toBe(200);
        expect(afterPrune.json.some((d) => d.id === devId)).toBe(false);
      } else {
        const devDel = await apiFetch(`/v1/push/devices/${devId}`, { ...auth, method: 'DELETE' });
        expect(devDel.status).toBe(204);
      }
    } else {
      const devDel = await apiFetch(`/v1/push/devices/${devId}`, { ...auth, method: 'DELETE' });
      expect(devDel.status).toBe(204);
    }

    // Bridges CRUD
    const bridge = await apiFetch('/v1/bridges', {
      ...auth,
      method: 'POST',
      body: {
        name: `QA Webhook ${suffix}`,
        kind: 'webhook',
        direction: 'inbound',
        subscribedEvents: ['room.post'],
        rateLimitRpm: 60,
        peerEnabled: true,
        peerScopes: ['boards:read'],
      },
    });
    expect(bridge.status).toBe(201);
    const bridgeId = bridge.json.bridge.id;

    const rotatedBridge = await apiFetch(`/v1/bridges/${bridgeId}/rotate-secret`, {
      ...auth,
      method: 'POST',
    });
    expect(rotatedBridge.status).toBe(200);
    expect(rotatedBridge.json.secretHint).toBeTruthy();

    const delBridge = await apiFetch(`/v1/bridges/${bridgeId}`, { ...auth, method: 'DELETE' });
    expect(delBridge.status).toBe(204);

    // Audit chain verification
    const verify = await apiFetch('/v1/admin/audit/verify', auth);
    expect(verify.status).toBe(200);
    expect(verify.json.ok).toBe(true);
    expect(verify.json.entries).toBeGreaterThan(0);
  });

  test('Interactive session: DEK rotation preserves existing encrypted orders + user API token mint/revoke', async () => {
    const sess = process.env.BP_SESSION_COOKIE;
    test.skip(!sess, 'BP_SESSION_COOKIE required for interactive session tests');

    const tok = await apiFetch('/v1/me/tokens', {
      sessionCookie: sess,
      method: 'POST',
      body: { name: `qa-ephemeral-${Date.now()}`, ttlDays: 7 },
    });
    expect(tok.status).toBe(201);
    const rawToken = tok.json.token;
    const tokenId = tok.json.tokenId;

    const meViaTok = await apiFetch('/v1/me', { token: rawToken });
    expect(meViaTok.status).toBe(200);

    const revTok = await apiFetch(`/v1/me/tokens/${tokenId}`, {
      sessionCookie: sess,
      method: 'DELETE',
    });
    expect(revTok.status).toBe(204);

    const afterRev = await apiFetch('/v1/me', { token: rawToken });
    expect(afterRev.status).toBe(401);

    const keysBefore = await apiFetch('/v1/admin/keys', { sessionCookie: sess });
    expect(keysBefore.status).toBe(200);
    const rotated = await apiFetch('/v1/admin/keys/rotate', {
      sessionCookie: sess,
      method: 'POST',
    });
    expect(rotated.status).toBe(200);
    expect(rotated.json.activeVersion).toBeGreaterThan(keysBefore.json.activeVersion);

    // Existing orders still decrypt under historical DEK version
    const orders = await apiFetch('/v1/orders', { sessionCookie: sess });
    expect(orders.status).toBe(200);
  });

  test('Workspace endpoints (settings sync, secrets vault, shared org bots) when mounted', async () => {
    const auth = liveAuthOpts();
    test.skip(!auth, 'Set BP_ADMIN_TOKEN or BP_SESSION_COOKIE');

    const probe = await apiFetch('/v1/vault/secrets', auth);
    test.skip(probe.status === 404, 'bp-ent-workspace routes not yet mounted on live server');
    expect(probe.status).toBe(200);

    const botProbe = await apiFetch('/v1/bots', auth);
    expect(botProbe.status).toBe(200);

    const snapProbe = await apiFetch('/v1/settings/snapshots', auth);
    expect(snapProbe.status).toBe(200);
  });

  test('Live Boat VM mTLS tunnel verification (BP_BOAT_VM_ID)', async () => {
    const auth = liveAuthOpts();
    const vmId = process.env.BP_BOAT_VM_ID;
    test.skip(!auth || !vmId, 'Requires auth + BP_BOAT_VM_ID');

    const res = await apiFetch(`/v1/vms/${encodeURIComponent(vmId)}`, auth);
    expect(res.status).toBe(200);
    expect(res.json.id).toBe(vmId);
    expect(res.json.tunnelState).toBe('connected_mtls');
  });
});
