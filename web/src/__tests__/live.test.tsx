import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { App } from '../App';

// A live session: `/v1/me` answers, and every other read is recorded so the
// tests can say exactly which endpoints a role's page load touches.
function serve(me: Record<string, unknown>, routes: Record<string, unknown> = {}) {
  const seen: string[] = [];
  vi.stubGlobal(
    'fetch',
    vi.fn(async (input: RequestInfo | URL) => {
      const path = String(input).split('?')[0];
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
            lifecycle: 'draft',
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
    await waitFor(() => expect(screen.getByText(/Mailbox connected/)).toBeInTheDocument());
    expect(window.location.pathname).toBe('/');
    expect(window.location.search).toBe('');
    expect(window.location.hash).toBe('#/purchasing');
  });
});
