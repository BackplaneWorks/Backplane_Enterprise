import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { App } from '../App';

const base = {
  tenantId: '8a4e9b20-0000-4000-8000-000000000001',
  tenantSlug: 'acme',
  tenantName: 'Acme Hardware',
  userId: '11111111-0000-4000-8000-000000000001',
  email: 'buyer@acme.test',
  displayName: 'Buyer',
  authKind: 'session',
};

const request = {
  id: 'ap-1',
  gateKind: 'place_order',
  subject: 'order:o-1',
  summary: { orderRef: 'BP-TEST1', totalCents: 125000, vendor: 'Fab One' },
  status: 'pending',
  requestedByEmail: 'eng@acme.test',
  requestedVia: 'token',
  canDecide: true,
  createdAt: '2026-11-30T06:00:00Z',
  expiresAt: '2026-12-03T06:00:00Z',
};

type Write = { method: string; path: string; body: unknown };

function serve(me: Record<string, unknown>, routes: Record<string, unknown>, writes: Write[] = [], answer: (w: Write) => unknown = () => ({})) {
  const seen: string[] = [];
  vi.stubGlobal(
    'fetch',
    vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const path = String(input);
      const method = init?.method ?? 'GET';
      const ok = (body: unknown) => ({ ok: true, status: 200, statusText: 'OK', json: async () => body });
      if (method !== 'GET') {
        const w = { method, path, body: init?.body ? JSON.parse(String(init.body)) : undefined };
        writes.push(w);
        return ok(answer(w));
      }
      seen.push(path);
      if (path === '/v1/me') return ok(me);
      if (path in routes) return ok(routes[path]);
      return { ok: false, status: 403, statusText: 'Forbidden', json: async () => ({ error: { code: 'forbidden', message: 'Forbidden' } }) };
    }),
  );
  return seen;
}

describe('approvals', () => {
  afterEach(() => {
    vi.unstubAllGlobals();
    window.history.replaceState(null, '', '/');
  });

  it('lets an approver who is not an admin decide from Overview, in plain words', async () => {
    const writes: Write[] = [];
    const routes: Record<string, unknown> = { '/v1/orders': [], '/v1/mail/connectors': [], '/v1/mail/events': [], '/v1/admin/approvals': [request] };
    serve(
      { ...base, role: 'purchasing', canViewApprovals: true, permissions: ['orders:read', 'orders:write', 'orders:approve', 'mail:manage'] },
      routes,
      writes,
      () => {
        // Once decided the request leaves the pending queue, as on the server.
        routes['/v1/admin/approvals'] = [];
        return { ...request, status: 'rejected' };
      },
    );
    render(<App />);
    const panel = (await screen.findByText('Waiting for your sign-off')).closest('section')!;
    const q = within(panel);
    // No Admin tab for this role: the queue has to be reachable here.
    expect(screen.queryByRole('button', { name: /^Admin/ })).toBeNull();
    expect(q.getByText('Place an order')).toBeInTheDocument();
    expect(q.getByText('$1,250.00')).toBeInTheDocument();
    expect(q.getByText('BP-TEST1')).toBeInTheDocument();
    expect(panel.textContent).not.toContain('{"');
    expect(q.getByText(/requested by eng@acme.test through an agent/)).toBeInTheDocument();

    fireEvent.click(q.getByText('Reject'));
    fireEvent.change(q.getByLabelText('Reason for rejecting'), { target: { value: 'Quote expired' } });
    fireEvent.click(q.getByText('Reject request'));
    await waitFor(() => expect(writes.length).toBe(1));
    expect(writes[0].path).toBe('/v1/admin/approvals/ap-1/decide');
    expect(writes[0].body).toMatchObject({ reason: 'Quote expired' });
    // Decided: the notice says so and the request leaves the sign-off panel.
    await waitFor(() => expect(screen.getByText('Place an order: request rejected.')).toBeInTheDocument());
    expect(screen.queryByText('Waiting for your sign-off')).toBeNull();
  });

  it('does not ask for the queue when /v1/me says the caller cannot see it', async () => {
    const seen = serve(
      { ...base, role: 'purchasing', canViewApprovals: false, permissions: ['orders:read', 'orders:write', 'orders:approve', 'mail:manage'] },
      { '/v1/orders': [], '/v1/mail/connectors': [], '/v1/mail/events': [] },
    );
    render(<App />);
    await waitFor(() => expect(screen.getByText('live session')).toBeInTheDocument());
    expect(seen).not.toContain('/v1/admin/approvals');
  });

  it('edits a gate: approver roles and threshold go up as one PATCH, and the answer replaces the list', async () => {
    const writes: Write[] = [];
    const gate = { id: 'place_order', kind: 'place_order', description: 'Placing a purchase order', enabled: true, thresholdCents: null, approvers: ['org_admin', 'purchasing'], agentsOnly: false };
    serve(
      {
        ...base, role: 'org_admin', email: 'admin@acme.test', canViewApprovals: true,
        permissions: ['admin:manage', 'audit:read', 'orders:read', 'orders:approve'],
      },
      {
        '/v1/admin/approval-gates': { gates: [gate], allowSelfApproval: false, ttlHours: 72 },
        '/v1/admin/approvals': [{ ...request, canDecide: false }],
        '/v1/admin/users': [], '/v1/admin/idp': [], '/v1/admin/audit': [], '/v1/orders': [],
        '/v1/admin/llm-policy': { providers: [], zdrRequired: false, allowExternalMcp: false, monthlyBudgetCents: null },
        '/v1/admin/keys': { activeVersion: 1, provider: 'local_kek', kekId: 'local:v1', wrappedDekFingerprint: 'ab', lastRotatedAt: null },
        '/v1/bridges': [],
      },
      writes,
      () => ({ gates: [{ ...gate, thresholdCents: 50000, approvers: ['org_admin'] }], allowSelfApproval: false, ttlHours: 72 }),
    );
    window.history.replaceState(null, '', '/#/admin/gates');
    render(<App />);
    await screen.findByText('approved by Org Admin or Purchasing');
    // Four eyes: a request the caller may not decide has its buttons off.
    expect(screen.getByText('Approve')).toBeDisabled();

    fireEvent.click(screen.getByText('Edit'));
    fireEvent.click(screen.getByLabelText('Purchasing'));
    fireEvent.change(screen.getByPlaceholderText('always ask'), { target: { value: '500' } });
    fireEvent.click(screen.getByText('Save gate'));
    await waitFor(() => expect(writes.length).toBe(1));
    expect(writes[0]).toEqual({
      method: 'PATCH',
      path: '/v1/admin/approval-gates/place_order',
      body: { approvers: ['org_admin'], thresholdCents: 50000, agentsOnly: false },
    });
    await screen.findByText('approved by Org Admin · over $500.00');
  });
});
