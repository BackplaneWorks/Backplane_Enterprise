import { test, expect } from '@playwright/test';
import { apiFetch, BASE_URL, isSandboxMode, liveAuthOpts } from '../lib/api-client.mjs';

test.describe('API Security, Headers, Auth, CSRF, Tenant Isolation & RBAC', () => {
  test.skip(isSandboxMode(), 'API security suite runs against live control plane');

  test('healthz, readyz, and unknown /v1/* JSON 404 + security headers', async () => {
    const hz = await apiFetch('/healthz');
    expect(hz.status).toBe(200);
    expect(hz.text.trim()).toBe('ok');

    const rz = await apiFetch('/readyz');
    expect(rz.status).toBe(200);
    expect(rz.json?.status).toBe('ready');

    const notFound = await apiFetch('/v1/nonexistent-e2e-probe');
    expect(notFound.status).toBe(404);
    expect(notFound.json).toBeTruthy();
    expect(notFound.headers.get('cache-control')).toContain('no-store');
    expect(notFound.headers.get('content-security-policy')).toContain("default-src 'none'");
    expect(notFound.headers.get('content-security-policy')).toContain("frame-ancestors 'none'");
    expect(notFound.headers.get('x-content-type-options')).toBe('nosniff');
    expect(notFound.headers.get('x-frame-options')).toBe('DENY');
    expect(notFound.headers.get('referrer-policy')).toBe('no-referrer');
    expect(notFound.headers.get('cross-origin-opener-policy')).toBe('same-origin');
    expect(notFound.headers.get('strict-transport-security')).toContain('max-age=');
  });

  test('portal HTML enforces strict CSP without unsafe-inline scripts', async () => {
    const res = await apiFetch('/', { headers: { Accept: 'text/html' } });
    expect(res.status).toBe(200);
    const csp = res.headers.get('content-security-policy') || '';
    expect(csp).toContain("default-src 'self'");
    expect(csp).toContain("script-src 'self'");
    expect(csp).not.toContain('unsafe-inline');
    expect(csp).toContain("object-src 'none'");
    expect(csp).toContain("frame-ancestors 'none'");
  });

  test('unauthenticated requests to protected endpoints are rejected with 401', async () => {
    const protectedGets = [
      '/v1/me',
      '/v1/me/tokens',
      '/v1/policy',
      '/v1/boards',
      '/v1/librarian/parts',
      '/v1/orders',
      '/v1/vms',
      '/v1/admin/users',
      '/v1/admin/audit',
      '/v1/admin/keys',
      '/v1/bridges',
      '/v1/push/status',
      '/v1/push/devices',
      '/v1/settings/sync',
      '/v1/settings/snapshots',
      '/v1/vault/secrets',
      '/v1/bots',
    ];
    for (const p of protectedGets) {
      const res = await apiFetch(p);
      expect(res.status, `GET ${p} without auth`).toBe(401);
    }

    const protectedPosts = [
      '/v1/boards',
      '/v1/librarian/parts',
      '/v1/orders',
      '/v1/vms',
      '/v1/push/devices',
      '/v1/admin/keys/rotate',
    ];
    for (const p of protectedPosts) {
      const res = await apiFetch(p, { method: 'POST', body: {} });
      expect(res.status, `POST ${p} without auth`).toBe(401);
    }
  });

  test('session cookie enforces CSRF header + Origin and rejects token-kind swap', async () => {
    const sess = process.env.BP_SESSION_COOKIE;
    test.skip(!sess, 'BP_SESSION_COOKIE not set');

    // Valid GET with session cookie works
    const me = await apiFetch('/v1/me', { sessionCookie: sess });
    expect(me.status).toBe(200);
    expect(me.json?.authKind).toBe('session');

    // Session token presented as Bearer must be rejected
    const rawVal = sess.includes('=') ? sess.split('=').slice(1).join('=') : sess;
    const asBearer = await apiFetch('/v1/me', { token: rawVal });
    expect(asBearer.status).toBe(401);

    // Mutating POST without X-BP-CSRF must fail
    const noCsrf = await apiFetch('/v1/boards', {
      method: 'POST',
      sessionCookie: sess,
      csrf: false,
      body: { name: 'csrf-probe', slug: 'csrf-probe' },
    });
    expect([401, 403]).toContain(noCsrf.status);

    // Mutating POST with foreign Origin must fail
    const badOrigin = await apiFetch('/v1/boards', {
      method: 'POST',
      sessionCookie: sess,
      csrf: true,
      origin: 'https://evil.example',
      body: { name: 'csrf-probe', slug: 'csrf-probe' },
    });
    expect([401, 403]).toContain(badOrigin.status);

    // Mutating POST with look-alike Origin must fail
    const lookalikeOrigin = await apiFetch('/v1/boards', {
      method: 'POST',
      sessionCookie: sess,
      csrf: true,
      origin: `${new URL(BASE_URL).origin}.evil.test`,
      body: { name: 'csrf-probe', slug: 'csrf-probe' },
    });
    expect([401, 403]).toContain(lookalikeOrigin.status);
  });

  test('API user token cannot be used as session cookie or for interactive-only admin writes', async () => {
    const token = process.env.BP_ADMIN_TOKEN;
    test.skip(!token, 'BP_ADMIN_TOKEN not set');

    const me = await apiFetch('/v1/me', { token });
    expect(me.status).toBe(200);
    expect(me.json?.authKind).toBe('user_token');

    // API token presented as session cookie must be rejected
    const asCookie = await apiFetch('/v1/me', { sessionCookie: token });
    expect(asCookie.status).toBe(401);

    // Interactive-only admin endpoints must reject non-session tokens with 403
    const rotate = await apiFetch('/v1/admin/keys/rotate', { method: 'POST', token });
    expect(rotate.status).toBe(403);

    const createTok = await apiFetch('/v1/me/tokens', {
      method: 'POST',
      token,
      body: { name: 'nested-probe' },
    });
    expect(createTok.status).toBe(403);
  });

  test('multi-tenant isolation prevents cross-tenant reads and httplib slug access', async () => {
    const authA = liveAuthOpts();
    const tokenB = process.env.BP_TENANT_B_TOKEN;
    test.skip(!authA || !tokenB, 'Requires primary auth + BP_TENANT_B_TOKEN');

    const meA = await apiFetch('/v1/me', authA);
    const meB = await apiFetch('/v1/me', { token: tokenB });
    expect(meA.status).toBe(200);
    expect(meB.status).toBe(200);
    expect(meA.json.tenantId).not.toBe(meB.json.tenantId);

    const slug = `iso-${Date.now()}`;
    const boardA = await apiFetch('/v1/boards', {
      ...authA,
      method: 'POST',
      body: { name: `Isolation Board ${slug}`, slug, widthMm: 50, heightMm: 50, layerCount: 2 },
    });
    expect(boardA.status).toBe(201);
    const boardId = boardA.json.id;

    // Tenant B cannot see Tenant A's board in list or by direct ID
    const listB = await apiFetch('/v1/boards', { token: tokenB });
    expect(listB.status).toBe(200);
    expect(listB.json.some((b) => b.id === boardId)).toBe(false);

    const getB = await apiFetch(`/v1/boards/${boardId}`, { token: tokenB });
    expect(getB.status).toBe(404);

    // Tenant B cannot access Tenant A's httplib slug
    const libCross = await apiFetch(`/v1/httplib/${meA.json.tenantSlug}/categories.json`, {
      token: tokenB,
    });
    expect([403, 404]).toContain(libCross.status);
  });

  test('RBAC boundaries enforce least privilege across non-admin role tokens', async () => {
    const roles = [
      { env: 'BP_ENGINEER_TOKEN', role: 'engineer', allow: ['/v1/boards', '/v1/librarian/parts'], deny: ['/v1/admin/users', '/v1/admin/audit', '/v1/admin/keys', '/v1/bridges'] },
      { env: 'BP_LIBRARIAN_TOKEN', role: 'librarian', allow: ['/v1/boards', '/v1/librarian/parts'], deny: ['/v1/orders', '/v1/admin/users', '/v1/admin/audit'] },
      { env: 'BP_PURCHASING_TOKEN', role: 'purchasing', allow: ['/v1/orders', '/v1/boards', '/v1/librarian/parts'], deny: ['/v1/vms', '/v1/admin/users', '/v1/admin/audit'] },
      { env: 'BP_REVIEWER_TOKEN', role: 'external_reviewer', allow: ['/v1/boards'], deny: ['/v1/librarian/parts', '/v1/orders', '/v1/vms', '/v1/admin/users', '/v1/admin/audit', '/v1/vault/secrets', '/v1/bots'] },
    ];

    const present = roles.filter((r) => Boolean(process.env[r.env]));
    test.skip(present.length === 0, 'No non-admin role tokens provided');

    for (const r of present) {
      const token = process.env[r.env];
      const me = await apiFetch('/v1/me', { token });
      expect(me.status).toBe(200);
      expect(me.json.role).toBe(r.role);

      for (const path of r.allow) {
        const res = await apiFetch(path, { token });
        expect(res.status, `${r.role} GET ${path}`).toBe(200);
      }
      for (const path of r.deny) {
        const res = await apiFetch(path, { token });
        expect(res.status, `${r.role} GET ${path}`).toBe(403);
      }
    }
  });

  test('GET /v1/me exposes accurate canViewApprovals flag across all 5 roles', async () => {
    const matrix = [
      { env: 'BP_ADMIN_TOKEN', role: 'org_admin', expected: true },
      { env: 'BP_LIBRARIAN_TOKEN', role: 'librarian', expected: true },
      { env: 'BP_PURCHASING_TOKEN', role: 'purchasing', expected: true },
      { env: 'BP_ENGINEER_TOKEN', role: 'engineer', expected: false },
      { env: 'BP_REVIEWER_TOKEN', role: 'external_reviewer', expected: false },
    ];
    const present = matrix.filter((m) => Boolean(process.env[m.env]));
    test.skip(present.length === 0, 'No role tokens provided');

    for (const item of present) {
      const token = process.env[item.env];
      const me = await apiFetch('/v1/me', { token });
      expect(me.status).toBe(200);
      expect(me.json.role).toBe(item.role);
      expect(me.json.canViewApprovals).toBe(item.expected);

      const appr = await apiFetch('/v1/admin/approvals', { token });
      if (item.expected) {
        expect(appr.status, `${item.role} /v1/admin/approvals`).toBe(200);
      } else {
        expect(appr.status, `${item.role} /v1/admin/approvals`).toBe(403);
      }
    }
  });

  test('Axum 4xx rejections (422, 400, 415, 405) return normalized JSON error envelopes', async () => {
    const token = process.env.BP_ADMIN_TOKEN;
    test.skip(!token, 'No BP_ADMIN_TOKEN provided');

    // 422 missing required serde field -> must return JSON { error: { code, message } }
    const missingField = await apiFetch('/v1/librarian/parts', {
      method: 'POST',
      token,
      body: {},
    });
    expect(missingField.status).toBe(422);
    expect(missingField.headers.get('content-type') || '').toContain('application/json');
    expect(missingField.json?.error?.code).toBeTruthy();
    expect(missingField.json?.error?.message).toMatch(/partNumber/i);

    // 400 malformed JSON body -> JSON error envelope
    const malformed = await apiFetch('/v1/librarian/parts', {
      method: 'POST',
      token,
      headers: { 'Content-Type': 'application/json' },
      body: '{invalid',
    });
    expect(malformed.status).toBe(400);
    expect(malformed.headers.get('content-type') || '').toContain('application/json');
    expect(malformed.json?.error?.code).toBeTruthy();
    expect(typeof malformed.json?.error?.message).toBe('string');

    // 415 wrong content-type -> JSON error envelope
    const wrongType = await apiFetch('/v1/librarian/parts', {
      method: 'POST',
      token,
      headers: { 'Content-Type': 'text/plain' },
      body: 'hello',
    });
    expect(wrongType.status).toBe(415);
    expect(wrongType.headers.get('content-type') || '').toContain('application/json');
    expect(wrongType.json?.error?.code).toBeTruthy();

    // 405 method not allowed -> JSON error envelope
    const methodNotAllowed = await apiFetch('/v1/me', {
      method: 'PUT',
      token,
    });
    expect(methodNotAllowed.status).toBe(405);
    expect(methodNotAllowed.headers.get('content-type') || '').toContain('application/json');
    expect(methodNotAllowed.json?.error?.code).toBeTruthy();
  });
});
