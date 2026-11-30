import fs from 'node:fs';
import path from 'node:path';
import { test, expect } from '@playwright/test';
import { apiFetch, isSandboxMode, liveAuthOpts } from '../lib/api-client.mjs';

const MANIFEST_PATH = path.resolve(process.cwd(), 'artifacts/persist-manifest.json');

test.describe('Container Restart Persistence Verification', () => {
  const phase = process.env.BP_PERSIST_PHASE || 'skip';
  test.skip(isSandboxMode() || (phase !== 'seed' && phase !== 'verify'), 'Set BP_PERSIST_PHASE=seed or verify');

  test('seed persistent tenant records before compose restart', async () => {
    test.skip(phase !== 'seed', 'Not in seed phase');
    const auth = liveAuthOpts();
    test.skip(!auth, 'Set BP_ADMIN_TOKEN or BP_SESSION_COOKIE');

    const tag = `persist-${Date.now()}`;
    const board = await apiFetch('/v1/boards', {
      ...auth,
      method: 'POST',
      body: { name: `Persist Board ${tag}`, slug: tag, widthMm: 80, heightMm: 60, layerCount: 4 },
    });
    expect(board.status).toBe(201);

    const cat = await apiFetch('/v1/librarian/categories', {
      ...auth,
      method: 'POST',
      body: { name: `Persist-Cat-${tag}`, description: 'Persistence check' },
    });
    expect(cat.status).toBe(201);

    const part = await apiFetch('/v1/librarian/parts', {
      ...auth,
      method: 'POST',
      body: {
        partNumber: `BP-PERSIST-${tag}`,
        mpn: `MPN-${tag}`,
        manufacturer: 'Backplane QA',
        category: cat.json.name,
        value: '1uF',
        packageName: 'CHIP-2',
      },
    });
    expect(part.status).toBe(201);

    const order = await apiFetch('/v1/orders', {
      ...auth,
      method: 'POST',
      body: {
        title: `Persist Order ${tag}`,
        boardName: tag,
        quantity: 5,
        currency: 'USD',
        totalCents: 9900,
        vendorName: 'LocalFab',
        fabReference: `PF-${tag}`,
      },
    });
    expect(order.status).toBe(201);

    const snap = await apiFetch('/v1/settings/snapshots', {
      ...auth,
      method: 'POST',
      body: {
        settings: { persistTag: tag, theme: 'dark' },
        deviceLabel: 'persist-qa-node',
        note: 'Restart persistence check',
      },
    });
    expect([200, 201]).toContain(snap.status);

    const secretVal = `persist-secret-${tag}`;
    const secret = await apiFetch('/v1/vault/secrets', {
      ...auth,
      method: 'POST',
      body: {
        scope: 'user',
        name: `persist_${tag}`,
        value: secretVal,
        description: 'Restart persistence secret',
      },
    });
    expect(secret.status).toBe(201);

    fs.mkdirSync(path.dirname(MANIFEST_PATH), { recursive: true });
    fs.writeFileSync(
      MANIFEST_PATH,
      JSON.stringify(
        {
          createdAt: new Date().toISOString(),
          tag,
          boardId: board.json.id,
          partId: part.json.id,
          orderId: order.json.id,
          snapshotId: snap.json.snapshot.id,
          secretId: secret.json.id,
          secretName: `persist_${tag}`,
        },
        null,
        2,
      ),
    );
  });

  test('verify records, encrypted order/settings/vault decryption, and audit chain after restart', async () => {
    test.skip(phase !== 'verify', 'Not in verify phase');
    const auth = liveAuthOpts();
    test.skip(!auth, 'Set BP_ADMIN_TOKEN or BP_SESSION_COOKIE');
    expect(fs.existsSync(MANIFEST_PATH), 'Run test:persistence:seed first').toBe(true);

    const manifest = JSON.parse(fs.readFileSync(MANIFEST_PATH, 'utf8'));

    const board = await apiFetch(`/v1/boards/${manifest.boardId}`, auth);
    expect(board.status).toBe(200);
    expect(board.json.slug).toBe(manifest.tag);

    const part = await apiFetch(`/v1/librarian/parts/${manifest.partId}`, auth);
    expect(part.status).toBe(200);
    expect(part.json.mpn).toBe(`MPN-${manifest.tag}`);

    const order = await apiFetch(`/v1/orders/${manifest.orderId}`, auth);
    expect(order.status).toBe(200);
    expect(order.json.title).toBe(`Persist Order ${manifest.tag}`);
    expect(order.json.totalCents).toBe(9900);

    if (manifest.snapshotId) {
      const snap = await apiFetch(`/v1/settings/snapshots/${manifest.snapshotId}`, auth);
      expect(snap.status).toBe(200);
      expect(snap.json.settings.persistTag).toBe(manifest.tag);
    }

    if (manifest.secretId) {
      const rev = await apiFetch(`/v1/vault/secrets/${manifest.secretId}/reveal`, {
        ...auth,
        method: 'POST',
      });
      expect(rev.status).toBe(200);
      expect(rev.json.value).toBe(`persist-secret-${manifest.tag}`);
    }

    const verify = await apiFetch('/v1/admin/audit/verify', auth);
    expect(verify.status).toBe(200);
    expect(verify.json.ok).toBe(true);
  });
});
