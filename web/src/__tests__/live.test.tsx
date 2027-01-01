import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { App } from '../App';

// A live session: `/v1/me` answers, and every other read is recorded so the
// tests can say exactly which endpoints a role's page load touches.
interface Write {
  method: string;
  path: string;
  body: unknown;
}

function serve(
  me: Record<string, unknown>,
  routes: Record<string, unknown> = {},
  writes: Write[] = [],
  answer: (w: Write) => unknown = () => ({}),
) {
  const seen: string[] = [];
  vi.stubGlobal(
    'fetch',
    vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const path = String(input).split('?')[0];
      const method = init?.method ?? 'GET';
      if (method !== 'GET') {
        const write = { method, path, body: init?.body ? JSON.parse(String(init.body)) : undefined };
        writes.push(write);
        expect((init?.headers as Record<string, string>)['X-BP-CSRF']).toBe('1');
        return { ok: true, status: 200, statusText: 'OK', json: async () => answer(write) };
      }
      seen.push(path);
      const body = path === '/v1/me' ? me : routes[path];
      if (body === undefined) {
        return {
          ok: false,
          status: 403,
          statusText: 'Forbidden',
          json: async () => ({ error: { code: 'forbidden', message: 'Forbidden' } }),
        };
      }
      return { ok: true, status: 200, statusText: 'OK', json: async () => body };
    }),
  );
  return seen;
}

const base = {
  tenantId: '8a4e9b20-0000-4000-8000-000000000001',
  tenantSlug: 'aeroworks',
  tenantName: 'AeroWorks Avionics',
  userId: '11111111-0000-4000-8000-000000000001',
  email: 'pat@aeroworks.example',
  displayName: 'Pat Doe',
  authKind: 'session',
};

describe('live session', () => {
  afterEach(() => {
    vi.unstubAllGlobals();
    window.history.replaceState(null, '', '/');
  });

  it('asks only for what an external reviewer may read', async () => {
    const seen = serve(
      { ...base, role: 'external_reviewer', permissions: ['boards:read', 'boards:comment'] },
      { '/v1/boards': [] },
    );
    render(<App />);
    await waitFor(() => expect(screen.getByText('live session')).toBeInTheDocument());
    expect([...seen].sort()).toEqual(['/v1/boards', '/v1/me']);
  });

  it('loads the admin resources for an org admin, and nothing twice', async () => {
    const seen = serve({
      ...base,
      role: 'org_admin',
      permissions: [
        'parts:read', 'parts:write', 'parts:release', 'boards:read', 'boards:comment', 'boards:write',
        'orders:read', 'orders:write', 'orders:approve', 'mail:manage', 'billing:manage',
        'vm:use', 'vm:manage', 'llm:use', 'admin:manage', 'audit:read',
      ],
    });
    render(<App />);
    await waitFor(() => expect(screen.getByText('live session')).toBeInTheDocument());
    expect(seen).toContain('/v1/admin/users');
    expect(seen).toContain('/v1/admin/audit');
    expect(seen).toContain('/v1/billing/summary');
    expect(seen).toContain('/v1/mail/connectors');
    expect(new Set(seen).size).toBe(seen.length);
  });

  it('shows a part that has no IPC-7351 spec instead of crashing', async () => {
    serve(
      { ...base, role: 'librarian', permissions: ['parts:read', 'parts:write', 'parts:release'] },
      {
        '/v1/librarian/parts': [
          {
            // The API's shape for a part created without land-pattern dimensions: no `ipcSpec` key.
            id: '22222222-0000-4000-8000-000000000001',
            partNumber: 'AW-000123',
            mpn: 'TPS54302DDCR',
            manufacturer: 'Texas Instruments',
            category: 'Power',
            categoryId: '33333333-0000-4000-8000-000000000001',
            value: '3A buck',
            packageName: 'SOT-23-6',
            lifecycle: 'Draft',
            preferredByFab: false,
            fabStockQty: 0,
            unitPriceUsd: 0.42,
            datasheetUrl: '',
            description: '3A buck converter',
            symbolRef: 'Regulator_Switching:TPS54302',
            footprintRef: 'Package_TO_SOT_SMD:SOT-23-6',
            excludeFromBom: false,
            excludeFromBoard: false,
            attributes: {},
            whereUsed: [],
            updatedAt: '2026-11-29T10:00:00Z',
          },
        ],
      },
    );
    window.history.replaceState(null, '', '/#/librarian');
    render(<App />);
    await waitFor(() => expect(screen.getAllByText('TPS54302DDCR').length).toBeGreaterThan(0));
    fireEvent.click(screen.getAllByText('TPS54302DDCR')[0]);
    await waitFor(() => expect(screen.getByText('No IPC-7351 spec on this part')).toBeInTheDocument());
  });

  it('turns the mailbox return path into the orders route and a notice', async () => {
    serve(
      { ...base, role: 'purchasing', permissions: ['orders:read', 'orders:write', 'orders:approve', 'mail:manage'] },
      { '/v1/orders': [], '/v1/mail/connectors': [], '/v1/mail/events': [], '/v1/admin/approvals': [] },
    );
    window.history.replaceState(null, '', '/purchasing?mail=connected');
    render(<App />);
    await waitFor(() => {
      expect(screen.getByText(/Mailbox connected/)).toBeInTheDocument();
      expect(window.location.pathname).toBe('/');
      expect(window.location.search).toBe('');
      expect(window.location.hash).toBe('#/purchasing');
    });
  });

  const ADMIN = {
    ...base,
    role: 'org_admin',
    permissions: [
      'parts:read', 'parts:write', 'parts:release', 'boards:read', 'boards:comment', 'boards:write',
      'orders:read', 'orders:write', 'orders:approve', 'mail:manage', 'billing:manage',
      'vm:use', 'vm:manage', 'llm:use', 'admin:manage', 'audit:read',
    ],
  };

  it('invites a member and adds an identity provider with the fields the API validates', async () => {
    const writes: Write[] = [];
    serve(ADMIN, { '/v1/admin/users': [], '/v1/admin/idp': [] }, writes, (w) =>
      w.path === '/v1/admin/invitations'
        ? { id: 'inv-1', userId: 'u-2', email: 'sam@aeroworks.example', role: 'librarian', status: 'pending', acceptUrl: 'https://bp.example/invite?token=t', emailSent: true }
        : { id: 'i-1', provider: 'google', displayName: 'Google Workspace', domain: 'aeroworks.example', enabled: true, enforcedSso: true, redirectUri: 'https://bp.example/v1/auth/oauth/callback' },
    );
    window.history.replaceState(null, '', '/#/admin/sso');
    render(<App />);
    await waitFor(() => expect(screen.getByText('No members')).toBeInTheDocument());

    fireEvent.click(screen.getByText('Invite member'));
    fireEvent.change(screen.getByPlaceholderText('name@example.com'), { target: { value: ' Sam@AeroWorks.example ' } });
    fireEvent.change(screen.getByLabelText('Invite role'), { target: { value: 'librarian' } });
    fireEvent.click(screen.getByText('Send invite'));
    await waitFor(() => expect(screen.getByText('sam@aeroworks.example')).toBeInTheDocument());
    expect(writes[0]).toEqual({
      method: 'POST',
      path: '/v1/admin/invitations',
      body: { email: 'sam@aeroworks.example', role: 'librarian' },
    });

    fireEvent.click(screen.getAllByText('Add provider')[0]);
    fireEvent.change(screen.getByPlaceholderText('example.com'), { target: { value: 'aeroworks.example' } });
    fireEvent.change(screen.getByLabelText('Client ID *'), { target: { value: 'cid' } });
    fireEvent.change(screen.getByLabelText(/Client secret/), { target: { value: 's3cret' } });
    const submit = screen.getAllByText('Add provider').find((el) => (el as HTMLButtonElement).type === 'submit');
    fireEvent.click(submit!);
    await waitFor(() => expect(screen.getByText('https://bp.example/v1/auth/oauth/callback')).toBeInTheDocument());
    expect(writes[1].path).toBe('/v1/admin/idp');
    expect(writes[1].body).toEqual({
      provider: 'google',
      displayName: 'Google Workspace',
      enabled: true,
      allowedDomains: [],
      autoProvision: false,
      defaultRole: 'engineer',
      directoryId: 'aeroworks.example',
      clientId: 'cid',
      clientSecret: 's3cret',
    });
    // The secret does not linger in the page once sent.
    expect(document.body.innerHTML).not.toContain('s3cret');
  });

  it('creates a board, and keeps the author from approving their own ECO', async () => {
    const writes: Write[] = [];
    const eco = { id: 'e-1', code: 'ECO-1', title: 'Add TVS', rationale: 'ESD', status: 'in_review', createdBy: base.email, createdAt: '2026-11-29T10:00:00Z' };
    const board = { id: 'b-1', name: 'Aether', slug: 'aether', widthMm: 100, heightMm: 80, layerCount: 4, revisions: [], components: [], comments: [], diffs: [], ecos: [eco] };
    serve(ADMIN, { '/v1/boards': [board] }, writes, (w) =>
      w.path === '/v1/boards'
        ? { ...board, id: 'b-2', name: 'Motor controller', slug: 'motor-controller', ecos: [] }
        : { ...eco, status: 'draft' },
    );
    window.history.replaceState(null, '', '/#/codev');
    render(<App />);
    await waitFor(() => expect(screen.getByText('ECO-1')).toBeInTheDocument());

    expect(screen.getByText('Approve')).toBeDisabled();
    expect(screen.getByText('Reject')).toBeDisabled();
    fireEvent.click(screen.getByText('Back to draft'));
    await waitFor(() => expect(screen.getByText('Submit for review')).toBeInTheDocument());
    expect(writes[0]).toEqual({ method: 'POST', path: '/v1/boards/b-1/ecos/e-1/transition', body: { status: 'draft' } });

    fireEvent.click(screen.getByText('New board'));
    fireEvent.change(screen.getByPlaceholderText('Motor controller rev C'), { target: { value: 'Motor controller' } });
    fireEvent.click(screen.getByText('Create board'));
    await waitFor(() => expect(screen.getByText(/Motor controller created/)).toBeInTheDocument());
    expect(writes[1].body).toEqual({ name: 'Motor controller', slug: 'motor-controller', description: '', widthMm: 100, heightMm: 80, layerCount: 4 });
  });

  it('creates a part with only what the librarian entered: no invented stock, price or number', async () => {
    const writes: Write[] = [];
    serve(
      { ...base, role: 'librarian', permissions: ['parts:read', 'parts:write', 'parts:release'] },
      { '/v1/librarian/parts': [] },
      writes,
      (w) => ({ ...(w.body as object), id: 'p-9', whereUsed: [], updatedAt: '2026-11-30T00:00:00Z' }),
    );
    window.history.replaceState(null, '', '/#/librarian');
    render(<App />);
    await waitFor(() => expect(screen.getByText('The library is empty')).toBeInTheDocument());
    fireEvent.click(screen.getAllByText('+ New Library Part')[0]);
    fireEvent.change(screen.getByPlaceholderText('RP2350A'), { target: { value: 'STM32G431CBT6' } });
    fireEvent.change(screen.getByPlaceholderText('Raspberry Pi'), { target: { value: 'STMicroelectronics' } });
    fireEvent.click(screen.getByText('Save Part to Tenant Library'));
    await waitFor(() => expect(writes.length).toBe(1));
    const body = writes[0].body as Record<string, unknown>;
    expect(body.partNumber).toBe('PN-0001');
    expect(body.preferredByFab).toBe(false);
    expect(body.fabStockQty).toBe(0);
    expect(body.unitPriceUsd).toBe(0);
    expect(body.datasheetUrl).toBe('');
  });

  it('drafts an order and moves it only along the steps the server allows', async () => {
    const writes: Write[] = [];
    const order = {
      id: 'o-1', orderNumber: 'BP-TEST1', boardName: 'Aether', quantity: 25, totalCents: 12500, state: 'draft',
      fabReference: 'Q-77', envelopeKeyVersion: 2, aadBinding: 'x', approvalRequired: true, paymentState: 'not_required',
      updatedAt: '2026-11-30T00:00:00Z',
    };
    serve(
      { ...base, role: 'purchasing', canViewApprovals: true, permissions: ['orders:read', 'orders:write', 'orders:approve', 'mail:manage', 'boards:read'] },
      { '/v1/orders': [], '/v1/boards': [], '/v1/mail/connectors': [], '/v1/mail/events': [], '/v1/admin/approvals': [] },
      writes,
      (w) => (w.path === '/v1/orders' ? order : { ...order, state: (w.body as { state: string }).state }),
    );
    window.history.replaceState(null, '', '/#/purchasing');
    render(<App />);
    await waitFor(() => expect(screen.getByText('No orders yet')).toBeInTheDocument());

    fireEvent.click(screen.getByText('New order'));
    fireEvent.change(screen.getByPlaceholderText('Motor controller rev C × 25'), { target: { value: 'Aether pilot build' } });
    fireEvent.change(screen.getByPlaceholderText('from the quote'), { target: { value: '125' } });
    fireEvent.click(screen.getByText('Draft order'));
    await waitFor(() => expect(screen.getByText('BP-TEST1')).toBeInTheDocument());
    expect(writes[0].body).toMatchObject({ title: 'Aether pilot build', quantity: 25, currency: 'USD', totalCents: 12500, paymentRequired: false });
    expect(writes[0].body).not.toHaveProperty('customerEmail');

    // A draft offers the next steps, never placement.
    expect(screen.queryByText('Approve & Place PO')).toBeNull();
    expect(screen.queryByText('Pay via Stripe Checkout')).toBeNull();
    fireEvent.click(screen.getByText('Send for approval'));
    await waitFor(() => expect(screen.getByText('Approve & Place PO')).toBeInTheDocument());
    expect(writes[1]).toEqual({ method: 'POST', path: '/v1/orders/o-1/transition', body: { state: 'pending_approval' } });
  });

  it('pages back through the audit log, filters it and shows an entry\u2019s details', async () => {
    const entry = (seq: number, action = 'part.created') => ({
      seq, timestamp: '2026-11-30T06:00:00Z', actorEmail: seq % 2 ? 'eng@acme.test' : 'admin@acme.test', action,
      target: `part:${seq}`, details: seq === 200 ? { lifecycle: 'Released' } : {}, prevHash: 'a'.repeat(64), entryHash: 'b'.repeat(64),
    });
    const newest = Array.from({ length: 100 }, (_, i) => entry(200 - i));
    const urls: string[] = [];
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL) => {
        const url = String(input);
        urls.push(url);
        const ok = (body: unknown) => ({ ok: true, status: 200, statusText: 'OK', json: async () => body });
        if (url === '/v1/me') return ok(ADMIN);
        if (url === '/v1/admin/audit') return ok(newest);
        if (url === '/v1/admin/audit?before=101&limit=100') return ok([entry(100, 'user.invited'), entry(99)]);
        if (url === '/v1/admin/llm-policy') return ok({ providers: [], zdrRequired: false, allowExternalMcp: false, monthlyBudgetCents: null });
        if (url === '/v1/admin/approval-gates') return ok({ gates: [] });
        return ok([]);
      }),
    );
    window.history.replaceState(null, '', '/#/admin/audit');
    render(<App />);
    await waitFor(() => expect(screen.getByText(/100 loaded/)).toBeInTheDocument());

    fireEvent.click(screen.getByText('#200'));
    expect(screen.getByText(/"lifecycle": "Released"/)).toBeInTheDocument();

    fireEvent.click(screen.getByText('Load 100 older'));
    await waitFor(() => expect(screen.getByText(/102 loaded/)).toBeInTheDocument());
    expect(urls).toContain('/v1/admin/audit?before=101&limit=100');
    // A short page means the start of the log: nothing more to load.
    expect(screen.queryByText('Load 100 older')).toBeNull();

    fireEvent.change(screen.getByLabelText('Filter audit entries'), { target: { value: 'invited' } });
    expect(screen.getByText(/1 of 102 loaded/)).toBeInTheDocument();
    expect(screen.getByText('#100')).toBeInTheDocument();
    expect(screen.queryByText('#199')).toBeNull();
  });

  it('edits, clones and deletes a part; a Released part\u2019s change waits for approval', async () => {
    const part = {
      id: 'p-1', partNumber: 'IC-0001', mpn: 'STM32G431CBT6', manufacturer: 'ST', category: 'MCU', value: 'M4',
      packageName: 'LQFP-48', lifecycle: 'Released', preferredByFab: false, fabStockQty: 0, unitPriceUsd: 4.2,
      datasheetUrl: '', description: 'MCU', attributes: {}, whereUsed: [], updatedAt: '2026-11-29T10:00:00Z',
    };
    const calls: Array<{ method: string; path: string; body: unknown }> = [];
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const path = String(input);
        const method = init?.method ?? 'GET';
        const reply = (status: number, body: unknown) => ({ ok: status < 400, status, statusText: 'x', json: async () => body });
        if (method === 'GET') {
          if (path === '/v1/me') return reply(200, { ...base, role: 'librarian', permissions: ['parts:read', 'parts:write', 'parts:release'] });
          if (path === '/v1/librarian/parts') return reply(200, [part]);
          return reply(200, []);
        }
        calls.push({ method, path, body: init?.body ? JSON.parse(String(init.body)) : undefined });
        if (method === 'PUT') return reply(202, { status: 'pending_approval', requestId: 'ap-9' });
        if (method === 'POST') return reply(201, { ...part, id: 'p-2', partNumber: 'IC-0002', lifecycle: 'Draft' });
        return reply(204, undefined);
      }),
    );
    window.history.replaceState(null, '', '/#/librarian');
    render(<App />);
    await screen.findByText('Edit');

    fireEvent.click(screen.getByText('Edit'));
    fireEvent.change(screen.getByDisplayValue('4.2'), { target: { value: '3.9' } });
    fireEvent.click(screen.getByText('Save part'));
    await waitFor(() => expect(screen.getByText(/waits for an approver before it takes effect/)).toBeInTheDocument());
    expect(calls[0]).toEqual({ method: 'PUT', path: '/v1/librarian/parts/p-1', body: { value: 'M4', description: 'MCU', unitPriceUsd: 3.9, datasheetUrl: '' } });
    // Not applied locally: the price on screen is still the stored one.
    expect(screen.getByText('$4.20')).toBeInTheDocument();

    fireEvent.click(screen.getByText('Clone'));
    fireEvent.change(screen.getByLabelText('New internal part number'), { target: { value: 'IC-0002' } });
    fireEvent.click(screen.getByText('Clone as Draft'));
    await waitFor(() => expect(screen.getByText(/IC-0002 created from IC-0001/)).toBeInTheDocument());
    expect(calls[1]).toEqual({ method: 'POST', path: '/v1/librarian/parts/p-1/clone', body: { partNumber: 'IC-0002' } });

    fireEvent.click(screen.getByText('Delete'));
    fireEvent.click(screen.getByText('Delete part'));
    await waitFor(() => expect(calls.length).toBe(3));
    expect(calls[2]).toMatchObject({ method: 'DELETE', path: '/v1/librarian/parts/p-2' });
  });

  it('lists the organization\u2019s live credentials and revokes one after a second confirmation', async () => {
    const creds = [
      { id: 't-1', userId: 'u-1', kind: 'session', name: 'browser session', scopes: ['*'], createdAt: '2026-11-30T06:00:00Z', expiresAt: '2026-11-30T18:00:00Z', lastUsedAt: '2026-11-30T07:00:00Z', current: true },
      { id: 't-2', userId: 'u-2', kind: 'user_token', name: 'ci-export', scopes: ['boards:read'], createdAt: '2026-11-29T06:00:00Z', expiresAt: '2026-12-29T06:00:00Z', lastUsedAt: null, current: false },
    ];
    const writes: Write[] = [];
    serve(
      ADMIN,
      {
        '/v1/admin/users': [
          { id: 'u-1', email: 'pat@aeroworks.example', displayName: 'Pat', role: 'org_admin', status: 'active', lastLoginAt: null },
          { id: 'u-2', email: 'sam@aeroworks.example', displayName: 'Sam', role: 'engineer', status: 'active', lastLoginAt: null },
        ],
        '/v1/admin/idp': [],
        '/v1/admin/tokens': creds,
      },
      writes,
    );
    window.history.replaceState(null, '', '/#/admin/sso');
    render(<App />);
    expect(await screen.findByText('ci-export')).toBeInTheDocument();
    // The credential this page is using cannot be revoked from under itself.
    expect(screen.getByText('in use')).toBeInTheDocument();
    expect(screen.getAllByText('Revoke').length).toBe(1);

    fireEvent.click(screen.getByText('Revoke'));
    expect(writes.length).toBe(0);
    fireEvent.click(screen.getByText('End it'));
    await waitFor(() => expect(writes.length).toBe(1));
    expect(writes[0]).toMatchObject({ method: 'DELETE', path: '/v1/admin/tokens/t-2' });
    await waitFor(() => expect(screen.queryByText('ci-export')).toBeNull());
  });
});
