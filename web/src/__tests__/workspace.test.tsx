import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { App } from '../App';
import { grantableScopes, permissionScope } from '../lib/rbac';

interface Write {
  method: string;
  path: string;
  body: unknown;
}

/** A live session with a recording fetch: reads come from `routes`, writes are answered by `answer`. */
function serve(me: Record<string, unknown>, routes: Record<string, unknown>, answer: (w: Write) => unknown = () => ({})) {
  const seen: string[] = [];
  const writes: Write[] = [];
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
          status: 404,
          statusText: 'Not Found',
          json: async () => ({ error: { code: 'not_found', message: 'not found' } }),
        };
      }
      return { ok: true, status: 200, statusText: 'OK', json: async () => body };
    }),
  );
  return { seen, writes };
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

const ENGINEER = [
  'parts_read', 'parts_write', 'boards_read', 'boards_comment', 'boards_write',
  'orders_read', 'orders_write', 'vm_use', 'llm_use', 'secrets_read',
];
const ADMIN = [
  ...ENGINEER, 'parts_release', 'orders_approve', 'mail_manage', 'billing_manage',
  'vm_manage', 'admin_manage', 'audit_read', 'secrets_manage', 'bots_manage',
];

const secret = (over: Record<string, unknown>) => ({
  id: 's-1',
  scope: 'org',
  name: 'distributor-api-key',
  description: 'Stock lookups',
  allowedRoles: ['engineer'],
  version: 2,
  valueLength: 24,
  createdAt: '2026-11-01T10:00:00Z',
  updatedAt: '2026-11-02T10:00:00Z',
  revealCount: 3,
  canManage: false,
  ...over,
});

async function openWorkspace(section: string) {
  window.history.replaceState(null, '', `/#/workspace/${section}`);
  render(<App />);
  await waitFor(() => expect(screen.getByRole('heading', { name: 'Workspace' })).toBeInTheDocument());
}

describe('workspace', () => {
  afterEach(() => {
    vi.unstubAllGlobals();
    vi.unstubAllEnvs();
    vi.useRealTimers();
    window.history.replaceState(null, '', '/');
  });

  it('maps permissions to token scopes', () => {
    expect(permissionScope('PartsRead')).toBe('parts:read');
    expect(permissionScope('SecretsManage')).toBe('secrets:manage');
    expect(grantableScopes({ ...base, role: 'engineer', scopes: ['*'], permissions: ['secrets_read', 'llm_use'] } as never)).toEqual([
      'llm:use',
      'secrets:read',
    ]);
    // No server list (sandbox): the role table answers, and guests get no vault scope.
    expect(grantableScopes({ ...base, role: 'external_reviewer', scopes: ['*'] } as never)).toEqual([
      'boards:comment',
      'boards:read',
    ]);
  });

  it('gives a guest no Workspace tab, even when the address asks for it', async () => {
    serve({ ...base, role: 'external_reviewer', permissions: ['boards_read', 'boards_comment'] }, { '/v1/boards': [] });
    window.history.replaceState(null, '', '/#/workspace/vault');
    render(<App />);
    await waitFor(() => expect(screen.getByText('live session')).toBeInTheDocument());
    expect(screen.queryByRole('button', { name: /Workspace/ })).not.toBeInTheDocument();
    expect(screen.queryByText('Agents, Machines & Secrets')).not.toBeInTheDocument();
  });

  it('shows an engineer the secrets shared with them, read-only, and reveals on request', async () => {
    const { seen, writes } = serve(
      { ...base, role: 'engineer', permissions: ENGINEER },
      { '/v1/vault/secrets': [secret({})] },
      (w) =>
        w.path === '/v1/vault/secrets/s-1/reveal'
          ? { id: 's-1', scope: 'org', name: 'distributor-api-key', version: 2, value: 'live-value-7781' }
          : {},
    );
    await openWorkspace('vault');
    await waitFor(() => expect(screen.getByText('distributor-api-key')).toBeInTheDocument());
    expect(seen).toContain('/v1/vault/secrets');

    // Not a manager: no way to add, rotate, share or delete an org secret.
    expect(screen.queryByRole('button', { name: 'Add org secret' })).not.toBeInTheDocument();
    for (const label of ['Rotate', 'Access', 'Delete']) {
      expect(screen.queryByRole('button', { name: label })).not.toBeInTheDocument();
    }
    // The list never carries a value.
    expect(screen.queryByText('live-value-7781')).not.toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'Reveal' }));
    await waitFor(() => expect(screen.getByText('live-value-7781')).toBeInTheDocument());
    expect(writes).toEqual([{ method: 'POST', path: '/v1/vault/secrets/s-1/reveal', body: undefined }]);
    expect(screen.getByText(/hides in 30s/)).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'Hide now' }));
    expect(screen.queryByText('live-value-7781')).not.toBeInTheDocument();
  });

  it('stores an org secret with exactly what the admin entered, and forgets the value', async () => {
    const { writes } = serve({ ...base, role: 'org_admin', permissions: ADMIN }, { '/v1/vault/secrets': [] }, (w) =>
      secret({ ...(w.body as Record<string, unknown>), id: 's-9', version: 1, canManage: true, value: undefined }),
    );
    await openWorkspace('vault');
    fireEvent.click((await screen.findAllByRole('button', { name: 'Add org secret' }))[0]);
    const form = screen.getByRole('button', { name: 'Store secret' }).closest('form') as HTMLFormElement;
    const [name, purpose] = within(form).getAllByRole('textbox');
    fireEvent.change(name, { target: { value: 'fab-order-token' } });
    fireEvent.change(purpose, { target: { value: 'Quotes' } });
    fireEvent.change(within(form).getAllByRole('textbox')[2], { target: { value: 'tok-123' } });
    fireEvent.click(within(form).getByLabelText('Purchasing'));
    fireEvent.submit(form);

    await waitFor(() => expect(screen.getByText('fab-order-token')).toBeInTheDocument());
    expect(writes).toEqual([
      {
        method: 'POST',
        path: '/v1/vault/secrets',
        body: { scope: 'org', name: 'fab-order-token', value: 'tok-123', description: 'Quotes', allowedRoles: ['purchasing'] },
      },
    ]);
    // The form is gone and the value is nowhere in the page.
    expect(screen.queryByRole('button', { name: 'Store secret' })).not.toBeInTheDocument();
    expect(document.body.innerHTML).not.toContain('tok-123');
  });

  it('refuses a malformed secret name before anything is sent', async () => {
    const { writes } = serve({ ...base, role: 'engineer', permissions: ENGINEER }, { '/v1/vault/secrets': [] });
    await openWorkspace('vault');
    fireEvent.click((await screen.findAllByRole('button', { name: 'Add secret' }))[0]);
    const form = screen.getByRole('button', { name: 'Store secret' }).closest('form') as HTMLFormElement;
    const boxes = within(form).getAllByRole('textbox');
    fireEvent.change(boxes[0], { target: { value: 'Bad Name' } });
    fireEvent.change(boxes[2], { target: { value: 'v' } });
    fireEvent.submit(form);
    expect(await screen.findByRole('alert')).toHaveTextContent(/lowercase letters/);
    expect(writes).toEqual([]);
  });

  it('backs settings up from the console and shows the server’s refusal of a credential', async () => {
    const status = { latest: null, snapshotCount: 0, baseline: null, limits: { maxDocumentBytes: 1, history: 30, maxPinned: 20 } };
    const { writes } = serve(
      { ...base, role: 'engineer', permissions: ENGINEER },
      { '/v1/settings/snapshots': [], '/v1/settings/sync': status },
    );
    // The second POST is refused the way the server refuses a credential.
    type Fetch = (input: RequestInfo | URL, init?: RequestInit) => Promise<unknown>;
    const inner = globalThis.fetch as unknown as Fetch;
    vi.stubGlobal('fetch', async (input: RequestInfo | URL, init?: RequestInit) => {
      if (init?.method === 'POST' && String(init.body).includes('apiKey')) {
        writes.push({ method: 'POST', path: String(input), body: JSON.parse(String(init.body)) });
        return {
          ok: false,
          status: 422,
          statusText: 'Unprocessable Entity',
          json: async () => ({ error: { code: 'invalid', message: 'settings must not contain credentials (found at `llm.apiKey`)' } }),
        };
      }
      return inner(input, init);
    });

    await openWorkspace('settings');
    fireEvent.click((await screen.findAllByRole('button', { name: 'Back up settings' }))[0]);
    const form = screen.getByRole('button', { name: 'Back up' }).closest('form') as HTMLFormElement;
    const doc = within(form).getAllByRole('textbox')[0];

    fireEvent.change(doc, { target: { value: '[1, 2]' } });
    fireEvent.submit(form);
    expect(await screen.findByRole('alert')).toHaveTextContent('Settings must be a JSON object.');
    expect(writes).toEqual([]);

    fireEvent.change(doc, { target: { value: '{"llm":{"apiKey":"sk-1"}}' } });
    fireEvent.submit(form);
    await waitFor(() => expect(screen.getByRole('alert')).toHaveTextContent('llm.apiKey'));
    expect(writes[0].path).toBe('/v1/settings/snapshots');
    expect(writes[0].body).toEqual({ settings: { llm: { apiKey: 'sk-1' } }, deviceLabel: 'Web console', note: '' });
  });

  it('lets only bot managers publish, and tells them when a bot waits for approval', async () => {
    const bot = {
      id: 'b-1', handle: 'bom-buyer', name: 'BOM Buyer', description: '', provider: 'anthropic', model: 'claude-opus-5-5',
      tools: ['orders'], mcpServers: ['https://mcp.example/v1'], secretNames: [], allowedRoles: [],
      status: 'pending_approval', revision: 1, createdAt: '2026-11-01T10:00:00Z', updatedAt: '2026-11-01T10:00:00Z', canManage: true,
    };
    serve({ ...base, role: 'org_admin', permissions: ADMIN }, { '/v1/bots': [bot] });
    await openWorkspace('bots');
    await waitFor(() => expect(screen.getByText('BOM Buyer')).toBeInTheDocument());
    expect(screen.getByText('awaiting approval')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Check approval' })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Publish bot' })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Open approvals' })).toBeInTheDocument();
  });

  it('hides bot management from members', async () => {
    serve({ ...base, role: 'engineer', permissions: ENGINEER }, { '/v1/bots': [] });
    await openWorkspace('bots');
    await waitFor(() => expect(screen.getByText('No bots are shared with you')).toBeInTheDocument());
    expect(screen.queryByRole('button', { name: 'Publish bot' })).not.toBeInTheDocument();
  });

  it('shows a new access token once and sends the chosen scopes', async () => {
    const { writes } = serve({ ...base, role: 'engineer', permissions: ENGINEER }, { '/v1/me/tokens': [] }, () => ({
      token: 'bpe_once_abc',
      tokenId: 't-1',
      expiresAt: '2027-01-01T00:00:00Z',
    }));
    await openWorkspace('access');
    fireEvent.click(await screen.findByRole('button', { name: 'New access token' }));
    const form = screen.getByRole('button', { name: 'Create token' }).closest('form') as HTMLFormElement;
    fireEvent.change(within(form).getByPlaceholderText(/desktop-hub/), { target: { value: 'ci' } });
    fireEvent.click(within(form).getByRole('button', { name: 'Only selected scopes' }));
    expect(within(form).getByRole('button', { name: 'Create token' })).toBeDisabled();
    fireEvent.click(within(form).getByLabelText('secrets:read'));
    fireEvent.submit(form);
    await waitFor(() => expect(screen.getByText('bpe_once_abc')).toBeInTheDocument());
    expect(writes).toEqual([{ method: 'POST', path: '/v1/me/tokens', body: { name: 'ci', ttlDays: 90, scopes: ['secrets:read'] } }]);
    fireEvent.click(screen.getByRole('button', { name: 'Done' }));
    expect(screen.queryByText('bpe_once_abc')).not.toBeInTheDocument();
  });

  it('hides the Cloud Hubs stat on Overview when the user lacks VM permissions', async () => {
    const purchasing = ['parts_read', 'boards_read', 'boards_comment', 'orders_read', 'orders_write', 'secrets_read'];
    serve({ ...base, role: 'purchasing', permissions: purchasing }, { '/v1/boards': [], '/v1/parts': [], '/v1/orders': [] });
    window.history.replaceState(null, '', '/#/overview');
    render(<App />);
    await waitFor(() => expect(screen.getByRole('heading', { name: 'AeroWorks Avionics' })).toBeInTheDocument());
    expect(screen.queryByText('Cloud Hubs')).not.toBeInTheDocument();
  });

  it('distinguishes Cloud Hubs from Desktop Hubs on Overview stats and setup checklist', async () => {
    const desktopOnly = [
      {
        id: 'vm-desk-1',
        name: 'workstation-1',
        assignedUserEmail: 'pat@aeroworks.example',
        region: 'local',
        kicadVersion: '10.0.1',
        tunnelState: 'connected_mtls',
        kind: 'desktop',
        certExpiresAt: '2027-01-01T00:00:00Z',
        idleMinutes: 0,
        meteredHoursMonth: 0,
      },
    ];
    serve(
      { ...base, role: 'org_admin', permissions: ADMIN },
      {
        '/v1/boards': [],
        '/v1/parts': [],
        '/v1/orders': [],
        '/v1/vms': desktopOnly,
        '/v1/admin/idps': [],
        '/v1/mail/connectors': [],
        '/v1/bridges': [],
        '/v1/admin/audit': [],
      },
    );
    window.history.replaceState(null, '', '/#/overview');
    render(<App />);
    await waitFor(() => expect(screen.getByRole('heading', { name: 'AeroWorks Avionics' })).toBeInTheDocument());
    expect(screen.getByText('1 / 1 desktop online')).toBeInTheDocument();
    // A linked desktop hub should not mark "Start a Cloud Hub" as completed.
    expect(screen.getByText('Start a Cloud Hub')).toBeInTheDocument();
  });

  it('preserves workspace sub-section from plain path (/workspace/bots) and loads llmPolicy for non-admin bot managers', async () => {
    const botManagerPerms = [...ENGINEER, 'bots_manage'];
    serve(
      { ...base, role: 'engineer', permissions: botManagerPerms },
      {
        '/v1/bots': [],
        '/v1/policy': {
          llmPolicy: {
            providers: [{ provider: 'google', models: ['gemini-2.5-pro'], zdr: true }],
            zdrRequired: true,
            allowExternalMcp: false,
            monthlyBudgetCents: null,
          },
          approvalGates: [],
          mcpSkillPolicy: null,
        },
      },
    );
    window.history.replaceState(null, '', '/workspace/bots');
    render(<App />);
    await waitFor(() => expect(screen.getByRole('tab', { name: 'Shared bots', selected: true })).toBeInTheDocument());
    expect(window.location.hash).toBe('#/workspace/bots');
    fireEvent.click((await screen.findAllByRole('button', { name: 'Publish bot' }))[0]);
    const providerSelect = screen.getByLabelText(/Provider/) as HTMLSelectElement;
    // Allowed provider from /v1/policy ('google') is sorted first and has no "(not in LLM policy)" suffix.
    expect(providerSelect.options[0].value).toBe('google');
    expect(providerSelect.options[0].textContent).toBe('Google');
  });
});
