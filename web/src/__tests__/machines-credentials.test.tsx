import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { App } from '../App';
import { connectCommands } from '../views/workspace/MachinesSection';

interface Write {
  method: string;
  path: string;
}

const me = {
  tenantId: '8a4e9b20-0000-4000-8000-000000000001',
  tenantSlug: 'aeroworks',
  tenantName: 'AeroWorks Avionics',
  userId: '11111111-0000-4000-8000-000000000001',
  email: 'pat@aeroworks.example',
  displayName: 'Pat Doe',
  authKind: 'session',
  role: 'engineer',
  scopes: ['*'],
  permissions: ['parts_read', 'boards_read', 'vm_use', 'llm_use', 'secrets_read'],
};

const VM = '7f000000-0000-4000-8000-0000000000aa';
const vm = {
  id: VM,
  name: 'pat-hub',
  assignedUserId: me.userId,
  assignedUserEmail: me.email,
  region: 'us-east-2',
  kicadVersion: '10.99.0-bp.13.5',
  state: 'running',
  tunnelState: 'connected_mtls',
  certExpiresAt: '2026-12-02T00:00:00Z',
  idleMinutes: 0,
  meteredHoursMonth: 1,
};
const secret = (id: string, name: string, scope: string) => ({
  id,
  scope,
  name,
  description: '',
  allowedRoles: scope === 'org' ? ['engineer'] : [],
  version: 1,
  valueLength: 20,
  createdAt: '2026-11-01T10:00:00Z',
  updatedAt: '2026-11-01T10:00:00Z',
  revealCount: 0,
  canManage: scope === 'user',
});

/** A live session whose grants change as the page gives and takes back. */
function serve(vmOver: Record<string, unknown> = {}, meOver: Record<string, unknown> = {}) {
  const writes: Write[] = [];
  let given = [
    {
      secretId: 's-claude',
      name: 'claude-code-oauth-token',
      scope: 'user',
      envName: 'CLAUDE_CODE_OAUTH_TOKEN',
      version: 1,
      grantedAt: '2026-11-30T10:00:00Z',
      grantedBy: me.email,
      status: 'delivered',
      syncedVersion: 1,
      syncedAt: '2026-11-30T10:01:00Z',
    },
  ];
  const routes: Record<string, () => unknown> = {
    '/v1/me': () => ({ ...me, ...meOver }),
    '/v1/vms': () => [{ ...vm, ...vmOver }],
    '/v1/vault/secrets': () => [secret('s-claude', 'claude-code-oauth-token', 'user'), secret('s-gh', 'gh-token', 'user'), secret('s-dk', 'digikey-api-key', 'org')],
    [`/v1/vms/${VM}/secrets`]: () => given,
    '/v1/push/status': () => ({ configured: false, mode: 'off' }),
    '/v1/push/devices': () => [],
  };
  vi.stubGlobal(
    'fetch',
    vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const path = String(input).split('?')[0];
      const method = init?.method ?? 'GET';
      if (method !== 'GET') {
        writes.push({ method, path });
        expect((init?.headers as Record<string, string>)['X-BP-CSRF']).toBe('1');
        expect(init?.body ?? undefined).toBeUndefined();
        const id = path.split('/').pop() as string;
        if (method === 'PUT') {
          given = [...given, { secretId: id, name: 'gh-token', scope: 'user', envName: 'GH_TOKEN', version: 1, grantedAt: '2026-12-01T07:00:00Z', grantedBy: me.email, status: 'pending' } as never];
        } else {
          given = given.filter((g) => g.secretId !== id);
        }
        return { ok: true, status: 204, statusText: 'No Content', json: async () => ({}) };
      }
      const body = routes[path]?.();
      if (body === undefined) {
        return { ok: false, status: 404, statusText: 'Not Found', json: async () => ({ error: { code: 'not_found', message: 'not found' } }) };
      }
      return { ok: true, status: 200, statusText: 'OK', json: async () => body };
    }),
  );
  return { writes };
}

describe('credentials on a Cloud Hub', () => {
  afterEach(() => {
    vi.unstubAllGlobals();
    window.history.replaceState(null, '', '/');
  });

  it('shows what a Cloud Hub was given, gives another secret, and takes one back', async () => {
    const { writes } = serve();
    window.history.replaceState(null, '', '/#/workspace/machines');
    render(<App />);
    await waitFor(() => expect(screen.getByText('pat-hub')).toBeInTheDocument());
    expect(screen.queryByText(/Boat/)).not.toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'Credentials' }));
    await waitFor(() => expect(screen.getByText('CLAUDE_CODE_OAUTH_TOKEN')).toBeInTheDocument());
    expect(screen.getByText('delivered')).toBeInTheDocument();
    // No table inside the detail row (it inherits the detail row's cell rules and lays out off-screen).
    expect(screen.getByText('CLAUDE_CODE_OAUTH_TOKEN').closest('tr.ws-detail table')).toBeNull();

    // Only what is not already there is offered; no value is ever on the page.
    const pick = screen.getByLabelText('Secret to give pat-hub') as HTMLSelectElement;
    expect(within(pick).getAllByRole('option').map((o) => o.textContent)).toEqual([
      'Choose a secret from the vault…',
      'gh-token (personal)',
      'digikey-api-key (shared)',
    ]);
    expect(screen.getByRole('button', { name: 'Give' })).toBeDisabled();
    fireEvent.change(pick, { target: { value: 's-gh' } });
    fireEvent.click(screen.getByRole('button', { name: 'Give' }));
    await waitFor(() => expect(screen.getByText('GH_TOKEN')).toBeInTheDocument());
    expect(screen.getByText('pending')).toBeInTheDocument();
    expect(writes).toEqual([{ method: 'PUT', path: `/v1/vms/${VM}/secrets/s-gh` }]);
    expect(screen.queryByRole('note')).not.toBeInTheDocument(); // the hub is running: it arrives by itself

    fireEvent.click(screen.getByRole('button', { name: 'Take back claude-code-oauth-token' }));
    await waitFor(() => expect(screen.queryByText('CLAUDE_CODE_OAUTH_TOKEN')).not.toBeInTheDocument());
    expect(writes[1]).toEqual({ method: 'DELETE', path: `/v1/vms/${VM}/secrets/s-claude` });
  });

  it('says when a pending credential waits on a stopped Cloud Hub, and not otherwise', async () => {
    serve({ tunnelState: 'stopped', state: 'stopped' });
    window.history.replaceState(null, '', '/#/workspace/machines');
    render(<App />);
    await waitFor(() => expect(screen.getByText('pat-hub')).toBeInTheDocument());
    fireEvent.click(screen.getByRole('button', { name: 'Credentials' }));
    await waitFor(() => expect(screen.getByText('CLAUDE_CODE_OAUTH_TOKEN')).toBeInTheDocument());
    // Everything delivered: nothing to say.
    expect(screen.queryByRole('note')).not.toBeInTheDocument();
    fireEvent.change(screen.getByLabelText('Secret to give pat-hub'), { target: { value: 's-gh' } });
    fireEvent.click(screen.getByRole('button', { name: 'Give' }));
    await waitFor(() => expect(screen.getByText('pending')).toBeInTheDocument());
    expect(screen.getByRole('note')).toHaveTextContent('pat-hub is stopped: pending credentials arrive when it next runs.');
  });

  it('offers Credentials only on a Cloud Hub that is yours', async () => {
    serve({ assignedUserId: '22222222-0000-4000-8000-000000000002', assignedUserEmail: 'sam@aeroworks.example' });
    window.history.replaceState(null, '', '/#/workspace/machines');
    render(<App />);
    await waitFor(() => expect(screen.getByText('pat-hub')).toBeInTheDocument());
    expect(screen.getByRole('button', { name: 'Details of pat-hub' })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Credentials' })).not.toBeInTheDocument();
  });

  it('tells a desktop how to connect without copying a token or editing a file', async () => {
    serve();
    window.history.replaceState(null, '', '/#/workspace/machines');
    render(<App />);
    await waitFor(() => expect(screen.getByText('pat-hub')).toBeInTheDocument());
    // One place says it, for every hub: no per-hub Connect button to find first.
    expect(screen.queryByRole('button', { name: 'Connect' })).not.toBeInTheDocument();
    const steps = [...document.querySelectorAll('pre.code')].map((el) => el.textContent ?? '');
    expect(steps).toHaveLength(2);
    const code = steps.join('\n');
    expect(code).toContain('bp-ent-relay login --url ');
    expect(code).toContain('--org aeroworks');
    expect(code).toContain('bp-ent-relay connect --home <your Backplane home> --pair');
    expect(screen.getByText(/no VPN, no open ports/)).toBeInTheDocument();
    expect(code).not.toMatch(/token|desktop-bridge|vm-id/);
    expect(connectCommands('https://ent.example', 'acme').split('\n')).toHaveLength(2);
  });

  it('shows a linked desktop hub with nothing to wake, enroll or copy, and unlinks it', async () => {
    const { writes } = serve({ kind: 'desktop', name: 'pat-desk', kicadVersion: '', region: '' });
    window.history.replaceState(null, '', '/#/workspace/machines');
    render(<App />);
    await waitFor(() => expect(screen.getByText('pat-desk')).toBeInTheDocument());
    expect(screen.getByText('Desktop hub')).toBeInTheDocument();
    expect(screen.getByText('connected')).toBeInTheDocument();
    for (const name of ['Wake', 'Stop', 'Connect', 'Enroll', 'Credentials']) {
      expect(screen.queryByRole('button', { name })).not.toBeInTheDocument();
    }
    fireEvent.click(screen.getByRole('button', { name: 'Unlink pat-desk' }));
    expect(writes).toHaveLength(0);
    fireEvent.click(screen.getByRole('button', { name: 'Unlink desktop hub' }));
    await waitFor(() => expect(writes).toEqual([{ method: 'POST', path: `/v1/machines/desktop/${VM}/unlink` }]));
    await waitFor(() => expect(screen.queryByText('pat-desk')).not.toBeInTheDocument());
    expect(document.body.textContent ?? '').not.toMatch(/boat/i);
  });

  it('says a desktop hub whose computer is off is away, not stopped', async () => {
    serve({ kind: 'desktop', name: 'pat-desk', tunnelState: 'stopped' });
    window.history.replaceState(null, '', '/#/workspace/machines');
    render(<App />);
    await waitFor(() => expect(screen.getByText('pat-desk')).toBeInTheDocument());
    expect(screen.getByText('away')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Wake' })).not.toBeInTheDocument();
  });

  it('shows no desktop hub wording for a server that sends no kind', async () => {
    serve();
    window.history.replaceState(null, '', '/#/workspace/machines');
    render(<App />);
    await waitFor(() => expect(screen.getByText('pat-hub')).toBeInTheDocument());
    expect(screen.queryByText('Desktop hub')).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /Unlink/ })).not.toBeInTheDocument();
  });

  it('shows an admin a desktop hub as Unmetered with Unlink and no Wake/Stop', async () => {
    const { writes } = serve(
      { kind: 'desktop', name: 'pat-desk', kicadVersion: '', region: '', meteredHoursMonth: 9.5 },
      { role: 'org_admin', permissions: ['parts_read', 'boards_read', 'vm_use', 'vm_manage', 'admin_manage'] },
    );
    window.history.replaceState(null, '', '/#/workspace/machines');
    render(<App />);
    await waitFor(() => expect(screen.getByText('pat-desk')).toBeInTheDocument());
    expect(screen.getByText('Desktop hub')).toBeInTheDocument();
    expect(screen.getByText(/Unmetered/)).toBeInTheDocument();
    expect(screen.queryByText(/h this month/)).not.toBeInTheDocument();
    expect(screen.getByText('connected')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Wake' })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Stop' })).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Unlink pat-desk' }));
    expect(writes).toHaveLength(0);
    fireEvent.click(screen.getByRole('button', { name: 'Unlink desktop hub' }));
    await waitFor(() => expect(writes).toEqual([{ method: 'POST', path: `/v1/machines/desktop/${VM}/unlink` }]));
    await waitFor(() => expect(screen.queryByText('pat-desk')).not.toBeInTheDocument());
    expect(document.body.textContent ?? '').not.toMatch(/boat/i);
  });

  it('shows an admin a cloud hub with its metered hours, one primary action, and the rest under Details', async () => {
    serve(
      { tunnelState: 'stopped', meteredHoursMonth: 12.25 },
      { role: 'org_admin', permissions: ['parts_read', 'boards_read', 'vm_use', 'vm_manage', 'admin_manage'] },
    );
    window.history.replaceState(null, '', '/#/workspace/machines');
    render(<App />);
    await waitFor(() => expect(screen.getByText('pat-hub')).toBeInTheDocument());
    const hub = screen.getByRole('listitem', { name: 'pat-hub' });
    expect(within(hub).getByRole('button', { name: 'Wake' })).toHaveClass('btn-primary');
    expect(within(hub).getByText(/12\.3 h this month/)).toBeInTheDocument();
    expect(screen.queryByText('Desktop hub')).not.toBeInTheDocument();
    // Always on and Enroll are not row buttons any more.
    expect(within(hub).queryByRole('switch')).not.toBeInTheDocument();
    fireEvent.click(within(hub).getByRole('button', { name: 'Details of pat-hub' }));
    expect(within(hub).getByRole('switch', { name: 'Always on' })).toHaveAttribute('aria-checked', 'false');
    expect(within(hub).getByRole('button', { name: 'Enroll' })).toBeInTheDocument();
    expect(within(hub).getByText(VM)).toBeInTheDocument();
  });

  it('keeps the phone steps and registered phones in the same Connect panel', async () => {
    serve();
    window.history.replaceState(null, '', '/#/workspace/machines');
    render(<App />);
    await waitFor(() => expect(screen.getByText('pat-hub')).toBeInTheDocument());
    fireEvent.click(screen.getByRole('button', { name: 'Phone' }));
    expect(screen.getByText(/Sign in with Backplane Enterprise/)).toBeInTheDocument();
    expect(screen.getByText('aeroworks')).toBeInTheDocument();
    expect(document.querySelector('pre.code')).toBeNull();
    await waitFor(() => expect(screen.getByText(/no push gateway configured/)).toBeInTheDocument());
  });

  it('lets the owner delete a Cloud Hub after inline confirmation with name and region and removes it', async () => {
    const { writes } = serve({ tunnelState: 'stopped', state: 'stopped', name: 'Backplane-Cloud', region: 'us-east-2' });
    window.history.replaceState(null, '', '/#/workspace/machines');
    render(<App />);
    await waitFor(() => expect(screen.getByText('Backplane-Cloud')).toBeInTheDocument());

    fireEvent.click(screen.getByRole('button', { name: 'Details of Backplane-Cloud' }));
    fireEvent.click(screen.getByRole('button', { name: 'Delete Backplane-Cloud' }));
    // Confirmation shows hub name & region and does not fire DELETE yet.
    expect(writes).toHaveLength(0);
    const dialog = screen.getByRole('alertdialog', { name: 'Confirm deletion of Backplane-Cloud' });
    expect(dialog).toHaveTextContent('Backplane-Cloud');
    expect(dialog).toHaveTextContent('us-east-2');
    expect(dialog).toHaveTextContent(/terminates its cloud VM/i);
    expect(document.body.textContent ?? '').not.toMatch(/boat/i);

    // Cancel closes the confirmation without calling DELETE.
    fireEvent.click(within(dialog).getByRole('button', { name: 'Cancel' }));
    expect(screen.queryByRole('alertdialog')).not.toBeInTheDocument();
    expect(writes).toHaveLength(0);

    // Confirming calls DELETE /v1/vms/{id} and removes the hub immediately.
    fireEvent.click(screen.getByRole('button', { name: 'Delete Backplane-Cloud' }));
    fireEvent.click(screen.getByRole('button', { name: 'Delete Cloud Hub' }));
    await waitFor(() => expect(writes).toEqual([{ method: 'DELETE', path: `/v1/vms/${VM}` }]));
    await waitFor(() => expect(screen.queryByText('Backplane-Cloud')).not.toBeInTheDocument());
  });

  it('hides Delete from non-owners without VmManage and shows error cleanly on delete failure', async () => {
    // Non-owner without VmManage cannot see Delete in Details.
    serve({ assignedUserId: '22222222-0000-4000-8000-000000000002', assignedUserEmail: 'sam@aeroworks.example' });
    window.history.replaceState(null, '', '/#/workspace/machines');
    const first = render(<App />);
    await waitFor(() => expect(screen.getByText('pat-hub')).toBeInTheDocument());
    fireEvent.click(screen.getByRole('button', { name: 'Details of pat-hub' }));
    expect(screen.queryByRole('button', { name: 'Delete pat-hub' })).not.toBeInTheDocument();
    first.unmount();

    // Error response keeps the hub in the list and surfaces the server message.
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const path = String(input).split('?')[0];
        const method = init?.method ?? 'GET';
        if (method === 'DELETE' && path === `/v1/vms/${VM}`) {
          return {
            ok: false,
            status: 409,
            statusText: 'Conflict',
            json: async () => ({ error: { code: 'conflict', message: 'managed VM launch outcome is still unconfirmed' } }),
          };
        }
        if (path === '/v1/me') return { ok: true, status: 200, statusText: 'OK', json: async () => me };
        if (path === '/v1/vms') return { ok: true, status: 200, statusText: 'OK', json: async () => [vm] };
        if (path === `/v1/vms/${VM}/secrets`) return { ok: true, status: 200, statusText: 'OK', json: async () => [] };
        if (path === '/v1/push/status') return { ok: true, status: 200, statusText: 'OK', json: async () => ({ configured: false, mode: 'off' }) };
        if (path === '/v1/push/devices') return { ok: true, status: 200, statusText: 'OK', json: async () => [] };
        return { ok: false, status: 404, statusText: 'Not Found', json: async () => ({}) };
      }),
    );
    window.history.replaceState(null, '', '/#/workspace/machines');
    render(<App />);
    await waitFor(() => expect(screen.getByText('pat-hub')).toBeInTheDocument());
    fireEvent.click(screen.getByRole('button', { name: 'Details of pat-hub' }));
    fireEvent.click(screen.getByRole('button', { name: 'Delete pat-hub' }));
    fireEvent.click(screen.getByRole('button', { name: 'Delete Cloud Hub' }));
    await waitFor(() => expect(screen.getByText(/managed VM launch outcome is still unconfirmed/)).toBeInTheDocument());
    expect(screen.getByText('pat-hub')).toBeInTheDocument();
  });
});

describe('hub status and admin unlink follow the server', () => {
  afterEach(() => {
    vi.unstubAllGlobals();
    window.history.replaceState(null, '', '/');
  });

  const ok = (body: unknown) => ({ ok: true, status: 200, statusText: 'OK', json: async () => body });
  const admin = { ...me, role: 'org_admin', permissions: ['parts_read', 'boards_read', 'vm_use', 'vm_manage', 'admin_manage'] };

  /** A live server whose hub list is whatever `vms()` says at the time of asking. */
  function live(vms: () => unknown[], onWrite: (method: string, path: string, body: unknown) => unknown) {
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const path = String(input).split('?')[0];
        const method = init?.method ?? 'GET';
        if (method !== 'GET') return ok(onWrite(method, path, init?.body ? JSON.parse(String(init.body)) : undefined));
        if (path === '/v1/me') return ok(admin);
        if (path === '/v1/vms') return ok(vms());
        if (path === '/v1/push/status') return ok({ configured: false, mode: 'off' });
        if (path.endsWith('/secrets') || path === '/v1/push/devices') return ok([]);
        return { ok: false, status: 404, statusText: 'Not Found', json: async () => ({}) };
      }),
    );
  }

  it('moves a woken Cloud Hub from waking to connected without a reload', async () => {
    let state = { tunnelState: 'stopped', state: 'stopped' };
    live(
      () => [{ ...vm, ...state }],
      (_method, path) => {
        expect(path).toBe(`/v1/vms/${VM}/wake`);
        const waking = { ...vm, tunnelState: 'waking', state: 'running' };
        // The hub's tunnel dials in a moment after the wake is answered.
        state = { tunnelState: 'connected_mtls', state: 'running' };
        return waking;
      },
    );
    window.history.replaceState(null, '', '/#/workspace/machines');
    render(<App />);
    const hub = await screen.findByRole('listitem', { name: 'pat-hub' });
    fireEvent.click(within(hub).getByRole('button', { name: 'Wake' }));
    await waitFor(() => expect(within(hub).getByText('waking')).toBeInTheDocument());
    await waitFor(() => expect(within(hub).getByText('connected')).toBeInTheDocument(), { timeout: 6_000 });
    expect(within(hub).getByRole('button', { name: 'Stop' })).toBeInTheDocument();
  }, 10_000);

  it('lets an admin undo unlinking someone else’s desktop hub', async () => {
    const sam = '22222222-0000-4000-8000-000000000002';
    const desk = { ...vm, kind: 'desktop', name: 'sam-desk', assignedUserId: sam, assignedUserEmail: 'sam@aeroworks.example' };
    const other = { ...desk, id: '7f000000-0000-4000-8000-0000000000bb', name: 'sam-laptop' };
    const writes: { path: string; body: unknown }[] = [];
    let listed: unknown[] = [desk, other];
    live(
      () => listed,
      (_method, path, body) => {
        writes.push({ path, body });
        if (path.endsWith('/unlink')) listed = [];
        return path.endsWith('/allow') ? { allowed: true, userId: sam } : { unlinked: true, id: VM };
      },
    );
    window.history.replaceState(null, '', '/#/workspace/machines');
    render(<App />);
    await screen.findByText('sam-desk');
    fireEvent.click(screen.getByRole('button', { name: 'Unlink sam-desk' }));
    fireEvent.click(screen.getByRole('button', { name: 'Unlink desktop hub' }));
    // The server retires all of that person's desktop hubs, so both rows go.
    await waitFor(() => expect(screen.queryByText('sam-desk')).not.toBeInTheDocument());
    expect(screen.queryByText('sam-laptop')).not.toBeInTheDocument();
    expect(screen.getByText(/cannot link a desktop hub until you allow it again/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Allow again' }));
    await waitFor(() =>
      expect(writes).toEqual([
        { path: `/v1/machines/desktop/${VM}/unlink`, body: undefined },
        { path: '/v1/machines/desktop/allow', body: { userId: sam } },
      ]),
    );
    await waitFor(() => expect(screen.queryByRole('button', { name: 'Allow again' })).not.toBeInTheDocument());
  });
});
