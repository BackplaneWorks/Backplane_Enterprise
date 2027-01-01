import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { App } from '../App';

const adminMe = {
  tenantId: '8a4e9b20-0000-4000-8000-000000000001',
  tenantSlug: 'acme',
  tenantName: 'Acme Hardware',
  userId: '11111111-0000-4000-8000-000000000001',
  email: 'admin@acme.test',
  displayName: 'Maya Chen',
  authKind: 'session',
  role: 'org_admin',
  canViewApprovals: true,
  permissions: [
    'admin:manage',
    'audit:read',
    'orders:read',
    'orders:approve',
    'bots:manage',
    'bots:operate',
    'bots:grant',
  ],
};

type Write = { method: string; path: string; body: unknown };

function serve(
  me: Record<string, unknown>,
  routes: Record<string, unknown>,
  writes: Write[] = [],
  answer: (w: Write) => unknown = () => ({}),
) {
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
      if (path === '/v1/me') return ok(me);
      if (path in routes) return ok(routes[path]);
      return {
        ok: false,
        status: 404,
        statusText: 'Not Found',
        json: async () => ({ error: { code: 'not_found', message: `Not found: ${path}` } }),
      };
    }),
  );
}

describe('Enterprise bot portal UI', () => {
  afterEach(() => {
    vi.unstubAllGlobals();
    window.history.replaceState(null, '', '/');
  });

  it('renders bot approval requests in plain language with scope picker, created grant, and expired state (zero raw JSON or Boat copy)', async () => {
    const writes: Write[] = [];
    const pendingBotApproval = {
      id: 'ap-bot-1',
      gateKind: 'bot_action',
      subject: 'bot:release-bot:run_drc:acme/psu',
      status: 'pending',
      requestedByEmail: 'kelly@acme.test',
      requestedVia: 'device',
      canDecide: true,
      createdAt: '2026-12-05T01:00:00Z',
      expiresAt: '2026-12-06T01:00:00Z',
      summary: {
        gateKind: 'bot_action',
        bot: { id: 'bot-rel', name: 'Release Bot', handle: 'release-bot' },
        onBehalfOf: { id: 'usr-kelly', name: 'Kelly' },
        machine: { id: 'mach-lab', name: 'Lab Mac', kind: 'desktop' },
        project: 'acme/psu',
        action: 'run DRC',
        capability: 'boards:drc',
        whatChanges: 'Runs KiCad DRC on acme/psu and uploads the report.',
        offeredScopes: ['once', 'until_time', 'this_project'],
      },
    };
    const expiredApproval = {
      id: 'ap-bot-2',
      gateKind: 'bot_secret_access',
      subject: 'bot:bom-buyer:secret:distributor-api-key',
      status: 'expired',
      requestedByEmail: 'noah@acme.test',
      requestedVia: 'device',
      canDecide: true,
      createdAt: '2026-12-01T01:00:00Z',
      expiresAt: '2026-12-02T01:00:00Z',
      summary: {
        gateKind: 'bot_secret_access',
        bot: { id: 'bot-bom', name: 'BOM Buyer' },
        onBehalfOf: { id: 'usr-noah', name: 'Noah Brooks' },
        machine: { id: 'mach-cloud', name: 'Cloud Hub West' },
        action: 'read secret distributor-api-key',
        offeredScopes: ['once', 'until_time'],
      },
    };

    const routes: Record<string, unknown> = {
      '/v1/admin/approval-gates': { gates: [], allowSelfApproval: false, ttlHours: 72 },
      '/v1/admin/approvals': [pendingBotApproval, expiredApproval],
      '/v1/admin/users': [],
      '/v1/admin/idp': [],
      '/v1/admin/audit': [],
      '/v1/orders': [],
      '/v1/admin/llm-policy': { providers: [], zdrRequired: false, allowExternalMcp: false, monthlyBudgetCents: null },
      '/v1/admin/keys': { activeVersion: 1, provider: 'local_kek', kekId: 'local:v1', wrappedDekFingerprint: 'ab', lastRotatedAt: null },
      '/v1/bridges': [],
    };

    serve(adminMe, routes, writes, () => {
      const approved = {
        ...pendingBotApproval,
        status: 'approved',
        decidedByName: 'Maya Chen',
        grant: {
          id: 'gr-101',
          expiresAt: '2026-12-12T01:00:00Z',
          untilRevoked: false,
        },
      };
      routes['/v1/admin/approvals'] = [approved, expiredApproval];
      return approved;
    });

    window.history.replaceState(null, '', '/#/admin/gates');
    const { container } = render(<App />);

    const queue = (await screen.findByText('Approval queue')).closest('section')!;
    expect(queue.textContent).toContain('Release Bot (for Kelly) wants to run DRC on Lab Mac in acme/psu.');
    expect(queue.textContent).toContain('Runs KiCad DRC on acme/psu and uploads the report.');
    expect(queue.textContent).toContain('expired');
    expect(queue.textContent).not.toContain('{"');
    expect(container.textContent).not.toMatch(/\bBoat\b/);

    // Choose Until... scope and approve (button states exact outcome)
    fireEvent.click(within(queue).getByLabelText('Until…'));
    const approveBtn = within(queue).getByRole('button', { name: /^Approve for 7 days \(until / });
    fireEvent.click(approveBtn);

    await waitFor(() => expect(writes.length).toBe(1));
    expect(writes[0].path).toBe('/v1/admin/approvals/ap-bot-1/decide');
    expect(writes[0].body).toMatchObject({ decision: 'approved', scope: 'until_time' });
    expect((writes[0].body as Record<string, unknown>).until).toEqual(expect.any(String));

    await waitFor(() => expect(queue.textContent).toContain('Approved by Maya Chen · allowed until 2026-12-12 01:00 UTC'));
  });

  it('shows inline error and refreshes fresh state when deciding a stale approval fails', async () => {
    const staleApproval = {
      id: 'ap-stale',
      gateKind: 'bot_migrate',
      subject: 'bot:dfm-review:migrate',
      status: 'pending',
      requestedByEmail: 'liam@acme.test',
      requestedVia: 'device',
      canDecide: true,
      createdAt: '2026-12-05T01:00:00Z',
      expiresAt: '2026-12-06T01:00:00Z',
      summary: {
        gateKind: 'bot_migrate',
        bot: { id: 'bot-dfm', name: 'DFM Review' },
        onBehalfOf: { id: 'usr-liam', name: 'Liam Ortiz' },
        fromMachine: { id: 'mach-lab', name: 'Lab Mac' },
        toMachine: { id: 'mach-cloud', name: 'Cloud Hub West' },
        offeredScopes: ['once', 'until_time'],
      },
    };
    const routes: Record<string, unknown> = {
      '/v1/admin/approval-gates': { gates: [], allowSelfApproval: false, ttlHours: 72 },
      '/v1/admin/approvals': [staleApproval],
      '/v1/admin/users': [],
      '/v1/admin/idp': [],
      '/v1/admin/audit': [],
      '/v1/orders': [],
      '/v1/admin/llm-policy': { providers: [], zdrRequired: false, allowExternalMcp: false, monthlyBudgetCents: null },
      '/v1/admin/keys': { activeVersion: 1, provider: 'local_kek', kekId: 'local:v1', wrappedDekFingerprint: 'ab', lastRotatedAt: null },
      '/v1/bridges': [],
    };
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const path = String(input);
        const method = init?.method ?? 'GET';
        const ok = (body: unknown) => ({ ok: true, status: 200, statusText: 'OK', json: async () => body });
        if (method !== 'GET') {
          routes['/v1/admin/approvals'] = [{ ...staleApproval, status: 'expired' }];
          return {
            ok: false,
            status: 409,
            statusText: 'Conflict',
            json: async () => ({ error: { code: 'conflict', message: 'Approval already expired' } }),
          };
        }
        if (path === '/v1/me') return ok(adminMe);
        if (path in routes) return ok(routes[path]);
        return { ok: false, status: 404, statusText: 'Not Found', json: async () => ({}) };
      }),
    );

    window.history.replaceState(null, '', '/#/admin/gates');
    render(<App />);

    const queue = (await screen.findByText('Approval queue')).closest('section')!;
    expect(queue.textContent).toContain('DFM Review (for Liam Ortiz) wants to move from Lab Mac to Cloud Hub West.');
    expect(queue.textContent).toContain('request expires 2026-12-06 01:00 UTC');

    fireEvent.click(within(queue).getByRole('button', { name: 'Approve once' }));
    await waitFor(() => expect(within(queue).getByRole('alert')).toHaveTextContent('Approval already expired'));
    await waitFor(() => expect(queue.textContent).toContain('expired'));
  });

  it('renders bot audit rows as "<bot> (for <person>) · <machine>" and supports filtering by bot/person/machine', async () => {
    serve(adminMe, {
      '/v1/admin/approval-gates': { gates: [], allowSelfApproval: false, ttlHours: 72 },
      '/v1/admin/approvals': [],
      '/v1/admin/users': [],
      '/v1/admin/idp': [],
      '/v1/admin/audit': [
        {
          seq: 201,
          timestamp: '2026-12-05T02:10:00Z',
          actorKind: 'bot',
          actor: 'bpe_b_deadbeef_secret_prefix',
          actorEmail: null,
          action: 'bot.action.admitted',
          target: 'acme/psu',
          details: {
            botId: '00000000-0000-4000-8000-000000000009',
            botName: 'Release Bot',
            onBehalfOfName: 'Kelly',
            machineName: 'Lab Mac',
          },
          prevHash: '1111aaaa',
          entryHash: '2222bbbb',
        },
        {
          seq: 200,
          timestamp: '2026-12-05T02:05:00Z',
          actorKind: 'bot',
          actor: 'bot:00000000-0000-4000-8000-000000000008',
          actorEmail: null,
          action: 'bot.lease.renewed',
          target: 'dfm-review',
          details: {
            botName: 'DFM Review',
            machineName: 'Cloud Hub West',
          },
          prevHash: '00009999',
          entryHash: '1111aaaa',
        },
      ],
      '/v1/orders': [],
      '/v1/admin/llm-policy': { providers: [], zdrRequired: false, allowExternalMcp: false, monthlyBudgetCents: null },
      '/v1/admin/keys': { activeVersion: 1, provider: 'local_kek', kekId: 'local:v1', wrappedDekFingerprint: 'ab', lastRotatedAt: null },
      '/v1/bridges': [],
    });

    window.history.replaceState(null, '', '/#/admin/audit');
    render(<App />);

    expect(await screen.findByText('Release Bot (for Kelly) · Lab Mac')).toBeInTheDocument();
    expect(screen.getByText('DFM Review · Cloud Hub West')).toBeInTheDocument();
    // Never leak bpe_b_ prefix or raw UUID in the actor cell
    expect(screen.queryByText(/bpe_b_/)).toBeNull();
    expect(screen.queryByText(/00000000-0000/)).toBeNull();

    fireEvent.change(screen.getByLabelText('Filter audit entries'), { target: { value: 'Kelly' } });
    expect(screen.getByText('Release Bot (for Kelly) · Lab Mac')).toBeInTheDocument();
    expect(screen.queryByText('DFM Review · Cloud Hub West')).toBeNull();
  });

  it('lists per-bot grants in Workspace -> Bots, handles removed member names, and revokes active grants', async () => {
    const writes: Write[] = [];
    serve(
      adminMe,
      {
        '/v1/bots': [
          {
            id: 'bot-1',
            handle: 'dfm-review',
            name: 'DFM Review',
            description: 'Checks boards before release.',
            provider: 'anthropic',
            model: 'claude-sonnet-4',
            tools: ['kicad'],
            mcpServers: [],
            secretNames: [],
            allowedRoles: ['engineer'],
            status: 'active',
            revision: 2,
            createdAt: '2026-11-01T00:00:00Z',
            updatedAt: '2026-12-01T00:00:00Z',
            canManage: true,
          },
        ],
        '/v1/bots/bot-1/grants': [
          {
            id: 'gr-1',
            botId: 'bot-1',
            capability: 'boards:drc',
            resourceKind: 'project',
            resource: 'proj-psu',
            resourceRef: { kind: 'project', id: 'proj-psu', name: 'acme/psu' },
            effect: 'allow',
            grantedBy: { id: 'usr-1', name: 'Maya Chen' },
            createdAt: '2026-12-01T00:00:00Z',
            expiresAt: new Date(Date.now() + 86_400_000).toISOString(),
            untilRevoked: false,
            revokedAt: null,
          },
          {
            id: 'gr-2',
            botId: 'bot-1',
            capability: 'secrets:read',
            resourceKind: 'secret',
            resource: 'sec-1',
            resourceRef: { kind: 'secret', id: 'sec-1', name: 'fab-api-key' },
            effect: 'allow',
            grantedBy: { id: 'usr-gone', name: null },
            createdAt: '2026-11-01T00:00:00Z',
            expiresAt: null,
            untilRevoked: true,
            revokedAt: '2026-11-15T00:00:00Z',
          },
        ],
        '/v1/admin/llm-policy': { providers: [], zdrRequired: false, allowExternalMcp: false, monthlyBudgetCents: null },
        '/v1/orders': [],
        '/v1/admin/approvals': [],
      },
      writes,
      () => ({}),
    );

    window.history.replaceState(null, '', '/#/workspace/bots');
    render(<App />);

    const grantsBtn = await screen.findByRole('button', { name: /^Grants/ });
    fireEvent.click(grantsBtn);

    expect(await screen.findByText('acme/psu')).toBeInTheDocument();
    expect(screen.getByText(/Granted by Maya Chen/)).toBeInTheDocument();
    expect(screen.getByText(/Granted by a removed member/)).toBeInTheDocument();

    // Revoked row drops "Until revoked"
    const revokedRow = screen.getByText(/Granted by a removed member/).closest('.item')!;
    expect(revokedRow.textContent).not.toContain('Until revoked');

    // Two-press revoke confirmation
    const revokeBtn = screen.getByRole('button', { name: 'Revoke' });
    fireEvent.click(revokeBtn);
    expect(writes.length).toBe(0);
    const confirmBtn = screen.getByRole('button', { name: 'Revoke: press again' });
    fireEvent.click(confirmBtn);

    await waitFor(() => expect(writes.length).toBe(1));
    expect(writes[0]).toEqual({
      method: 'DELETE',
      path: '/v1/bots/bot-1/grants/gr-1',
      body: undefined,
    });
    await waitFor(() => expect(screen.getByText(/Revoked just now by you/)).toBeInTheDocument());
    expect(screen.queryByRole('button', { name: 'Revoke' })).toBeNull();
  });

  it('hides Grants and management controls from non-operators while allowing read-only Details inspection', async () => {
    const librarianMe = {
      ...adminMe,
      email: 'lib@acme.test',
      displayName: 'Sam Patel',
      role: 'librarian',
      canViewApprovals: false,
      permissions: ['parts:read', 'parts:write', 'llm:use'],
    };
    serve(librarianMe, {
      '/v1/bots': [
        {
          id: 'bot-1',
          handle: 'bom-buyer',
          name: 'BOM Buyer',
          description: 'Checks distributor stock.',
          provider: 'anthropic',
          model: 'claude-sonnet-4',
          tools: ['librarian', 'orders'],
          mcpServers: ['https://mcp.distributor.example/v1'],
          secretNames: ['distributor-api-key'],
          allowedRoles: ['librarian'],
          status: 'active',
          revision: 3,
          createdAt: '2026-11-01T00:00:00Z',
          updatedAt: '2026-12-01T00:00:00Z',
          canManage: false,
        },
      ],
      '/v1/bots/bot-1': {
        id: 'bot-1',
        handle: 'bom-buyer',
        name: 'BOM Buyer',
        description: 'Checks distributor stock.',
        provider: 'anthropic',
        model: 'claude-sonnet-4',
        instructions: 'Never place orders automatically.',
        tools: ['librarian', 'orders'],
        mcpServers: ['https://mcp.distributor.example/v1'],
        secretNames: ['distributor-api-key'],
        allowedRoles: ['librarian'],
        status: 'active',
        revision: 3,
        createdAt: '2026-11-01T00:00:00Z',
        updatedAt: '2026-12-01T00:00:00Z',
        canManage: false,
      },
      '/v1/orders': [],
    });

    window.history.replaceState(null, '', '/#/workspace/bots');
    render(<App />);

    expect(await screen.findByText('BOM Buyer')).toBeInTheDocument();
    expect(screen.getByText('1 secret')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /^Grants/ })).toBeNull();
    expect(screen.queryByRole('button', { name: 'Publish bot' })).toBeNull();
    expect(screen.queryByRole('button', { name: 'Edit' })).toBeNull();

    fireEvent.click(screen.getByRole('button', { name: 'Details' }));
    expect(await screen.findByText('Never place orders automatically.')).toBeInTheDocument();
    expect(screen.getByText('distributor-api-key')).toBeInTheDocument();
    expect(screen.getByText('https://mcp.distributor.example/v1')).toBeInTheDocument();
  });

  it('supports create, edit, disable, activate, and remove lifecycle and validates MCP URLs before submit', async () => {
    const writes: Write[] = [];
    const createdBot = {
      id: 'bot-new',
      handle: 'drc-guard',
      name: 'DRC Guard',
      description: 'Runs DRC checks.',
      provider: 'anthropic',
      model: 'claude-fable-5-2',
      instructions: 'Check clearance rules.',
      tools: ['kicad'],
      mcpServers: [],
      secretNames: [],
      allowedRoles: [],
      status: 'active',
      revision: 1,
      createdAt: '2026-12-10T00:00:00Z',
      updatedAt: '2026-12-10T00:00:00Z',
      canManage: true,
    };

    const routes: Record<string, unknown> = {
      '/v1/bots': [],
      '/v1/bots/bot-new': createdBot,
      '/v1/admin/llm-policy': {
        providers: [{ provider: 'anthropic', models: ['claude-*'], zdr: true }],
        zdrRequired: false,
        allowExternalMcp: false,
        monthlyBudgetCents: null,
      },
      '/v1/orders': [],
      '/v1/admin/approvals': [],
    };

    serve(adminMe, routes, writes, (w) => {
      if (w.method === 'POST' && w.path === '/v1/bots') return createdBot;
      if (w.method === 'PATCH' && w.path === '/v1/bots/bot-new') {
        return { ...createdBot, ...(w.body as Record<string, unknown>), revision: 2 };
      }
      if (w.method === 'POST' && w.path === '/v1/bots/bot-new/disable') {
        return { ...createdBot, name: 'DRC Guard v2', status: 'disabled', revision: 2 };
      }
      if (w.method === 'POST' && w.path === '/v1/bots/bot-new/activate') {
        return { ...createdBot, name: 'DRC Guard v2', status: 'active', revision: 2 };
      }
      return {};
    });

    window.history.replaceState(null, '', '/#/workspace/bots');
    render(<App />);

    fireEvent.click(await screen.findByRole('button', { name: 'Publish bot' }));
    const form = screen.getByRole('button', { name: 'Publish bot' }).closest('form') as HTMLFormElement;
    fireEvent.change(within(form).getByLabelText('Name *'), { target: { value: 'DRC Guard' } });
    fireEvent.change(within(form).getByLabelText(/Handle \*/), { target: { value: 'drc-guard' } });
    fireEvent.change(within(form).getByLabelText(/Model \*/), { target: { value: 'claude-fable-5-2' } });

    // Rejects query-string MCP URL before sending
    fireEvent.change(within(form).getByLabelText(/External MCP servers/), {
      target: { value: 'https://mcp.example/v1?api_key=leak' },
    });
    fireEvent.submit(form);
    expect(await within(form).findByRole('alert')).toHaveTextContent(/query string/i);
    expect(writes).toHaveLength(0);

    // Clear invalid MCP URL and submit valid bot
    fireEvent.change(within(form).getByLabelText(/External MCP servers/), { target: { value: '' } });
    fireEvent.change(within(form).getByLabelText('Instructions'), { target: { value: 'Check clearance rules.' } });
    fireEvent.submit(form);

    expect(await screen.findByText('DRC Guard')).toBeInTheDocument();
    expect(writes[0]).toMatchObject({ method: 'POST', path: '/v1/bots' });

    // Edit
    fireEvent.click(screen.getByRole('button', { name: 'Edit' }));
    const editForm = (await screen.findByRole('button', { name: 'Save changes' })).closest('form') as HTMLFormElement;
    fireEvent.change(within(editForm).getByLabelText('Name *'), { target: { value: 'DRC Guard v2' } });
    fireEvent.submit(editForm);
    expect(await screen.findByText('DRC Guard v2')).toBeInTheDocument();
    expect(writes[1]).toMatchObject({ method: 'PATCH', path: '/v1/bots/bot-new' });

    // Disable -> Activate
    fireEvent.click(screen.getByRole('button', { name: 'Disable' }));
    expect(await screen.findByRole('button', { name: 'Activate' })).toBeInTheDocument();
    expect(writes[2]).toEqual({ method: 'POST', path: '/v1/bots/bot-new/disable', body: undefined });

    fireEvent.click(screen.getByRole('button', { name: 'Activate' }));
    expect(await screen.findByRole('button', { name: 'Disable' })).toBeInTheDocument();
    expect(writes[3]).toEqual({ method: 'POST', path: '/v1/bots/bot-new/activate', body: undefined });

    // Remove
    fireEvent.click(screen.getByRole('button', { name: 'Remove' }));
    fireEvent.click(screen.getByRole('button', { name: 'Remove for everyone' }));
    await waitFor(() => expect(screen.queryByText('DRC Guard v2')).toBeNull());
    expect(writes[4]).toEqual({ method: 'DELETE', path: '/v1/bots/bot-new', body: undefined });
  });
});
