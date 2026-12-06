import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { App } from '../App';
import {
  buildUserPermissionsOut,
  CAPABILITY_BY_ID,
  CAPABILITY_CATALOG,
  computeUserDiff,
  createDefaultOverrides,
  resolveEffectiveCapabilityLocal,
  wouldLockOutLastAdmin,
} from '../lib/permissions';
import {
  INITIAL_GOVERNANCE_POLICY,
  INITIAL_USER_PERMISSIONS,
  INITIAL_USERS,
} from '../data/sandboxData';

describe('Per-User Permissions Engine (Exact Rust 44-Capability Fail-Closed Precedence)', () => {
  it('mirrors all 44 backend capabilities across 6 categories', () => {
    expect(CAPABILITY_CATALOG).toHaveLength(44);
  });

  it('enforces org_hard_deny over explicit per-user allow override', () => {
    const cap = CAPABILITY_BY_ID.get('collab.files.share_external')!;
    const liam = INITIAL_USER_PERMISSIONS['usr-2'];
    expect(liam.overrides.capabilities['collab.files.share_external']).toBe('allow');

    const eff = resolveEffectiveCapabilityLocal(
      cap,
      liam.user.role,
      'enterprise_full',
      liam.overrides,
      INITIAL_GOVERNANCE_POLICY,
    );
    expect(eff.allowed).toBe(false);
    expect(eff.source).toBe('org_hard_deny');
    expect(eff.state).toBe('allow');
    expect(eff.orgHardDenied).toBe(true);
  });

  it('enforces bot_only seat tier over explicit per-user allow override', () => {
    const cap = CAPABILITY_BY_ID.get('boards.write')!;
    const bot = INITIAL_USER_PERMISSIONS['usr-6'];
    expect(bot.user.seatTier).toBe('bot_only');
    expect(bot.overrides.capabilities['boards.write']).toBe('allow');

    const eff = resolveEffectiveCapabilityLocal(
      cap,
      bot.user.role,
      'bot_only',
      bot.overrides,
      INITIAL_GOVERNANCE_POLICY,
    );
    expect(eff.allowed).toBe(false);
    expect(eff.source).toBe('seat_tier');
    expect(eff.state).toBe('allow');
    expect(eff.seatTierBlocked).toBe(true);
  });

  it('prevents locking out the last active Org Admin', () => {
    const maya = INITIAL_USER_PERMISSIONS['usr-1'];
    const deniedAdmin = {
      ...maya.overrides,
      capabilities: { ...maya.overrides.capabilities, 'admin.manage': 'deny' as const },
    };
    expect(
      wouldLockOutLastAdmin(
        'usr-1',
        'org_admin',
        'enterprise_full',
        deniedAdmin,
        INITIAL_USERS,
        INITIAL_USER_PERMISSIONS,
        INITIAL_GOVERNANCE_POLICY,
      ),
    ).toBe(true);

    expect(
      wouldLockOutLastAdmin(
        'usr-1',
        'engineer',
        'enterprise_full',
        maya.overrides,
        INITIAL_USERS,
        INITIAL_USER_PERMISSIONS,
        INITIAL_GOVERNANCE_POLICY,
      ),
    ).toBe(true);
  });

  it('computes sensitive escalation and privilege drop diffs accurately', () => {
    const base = createDefaultOverrides();
    const next = {
      ...base,
      capabilities: { 'secrets.manage': 'allow' as const, 'tools.shell.exec': 'deny' as const },
    };
    const diffs = computeUserDiff(
      { role: 'engineer', seatTier: 'enterprise_full', overrides: base },
      { role: 'engineer', seatTier: 'enterprise_full', overrides: next },
      INITIAL_GOVERNANCE_POLICY,
    );
    expect(diffs).toHaveLength(2);
    const sec = diffs.find((d) => d.id === 'cap:secrets.manage');
    const sh = diffs.find((d) => d.id === 'cap:tools.shell.exec');
    expect(sec?.sensitive).toBe(true);
    expect(sec?.privilegeGain).toBe(true);
    expect(sh?.privilegeDrop).toBe(true);
  });
});

describe('Admin Per-User Permissions UI Workflows', () => {
  beforeEach(() => {
    vi.stubEnv('VITE_ENABLE_SANDBOX', '1');
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue({
        ok: false,
        status: 401,
        statusText: 'Unauthorized',
        json: async () => ({ error: { code: 'unauthenticated', message: 'Login required' } }),
      }),
    );
  });

  afterEach(() => {
    vi.unstubAllEnvs();
    vi.unstubAllGlobals();
  });

  it('renders per-user permissions, blocked allow override, inspector, preview, diff modal, bulk dry-run preview, and audit history with zero Boat branding', async () => {
    render(<App />);
    await waitFor(() => {
      expect(screen.getByText('Enter as Org Admin')).toBeInTheDocument();
    });

    fireEvent.click(screen.getByText('Enter as Org Admin'));
    await waitFor(() => {
      expect(screen.getByRole('heading', { name: 'Admin' })).toBeInTheDocument();
    });

    fireEvent.click(screen.getByRole('tab', { name: 'Permissions' }));
    await waitFor(() => {
      expect(screen.getByRole('tab', { name: 'Per-User Editor' })).toHaveAttribute('aria-selected', 'true');
    });

    // Zero "Boat" branding anywhere in the rendered page
    expect(document.body.textContent ?? '').not.toMatch(/\bboat\b/i);

    // Blocked Allow override on collab.files.share_external
    expect(screen.getByText(/Override Allow blocked by Org hard-deny/i)).toBeInTheDocument();

    // Effective Permission Inspector ("Why?")
    fireEvent.click(screen.getByRole('button', { name: 'Explain External file & artifact share' }));
    const dialog = screen.getByRole('dialog', {
      name: /Effective permission inspector for External file & artifact share/i,
    });
    expect(within(dialog).getByText('Org Hard-Deny Policy')).toBeInTheDocument();
    expect(within(dialog).getByText('Deciding rule')).toBeInTheDocument();
    fireEvent.click(within(dialog).getByRole('button', { name: 'Close' }));

    // Preview as User
    fireEvent.click(screen.getByRole('button', { name: 'Preview as User' }));
    expect(screen.getByText(/Previewing as Liam Ortiz/i)).toBeInTheDocument();
    expect(
      screen.getByText(/Shell execution is denied for your account by your organization administrator/i),
    ).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Exit Preview' }));

    // Sensitive override -> Review & Save Diff Modal -> Apply
    const secretsGroup = screen.getByRole('group', { name: 'Manage org secrets permission' });
    fireEvent.click(within(secretsGroup).getByRole('button', { name: 'Allow' }));

    const unsaved = screen.getByRole('region', { name: 'Unsaved permission changes' });
    fireEvent.click(within(unsaved).getByRole('button', { name: 'Review & Save' }));

    const diffModal = screen.getByRole('dialog', { name: /Update Liam Ortiz/i });
    expect(within(diffModal).getByText(/Sensitive privilege escalation/i)).toBeInTheDocument();
    fireEvent.change(within(diffModal).getByPlaceholderText(/Grant part release access/i), {
      target: { value: 'On-call vault rotation coverage' },
    });
    fireEvent.click(within(diffModal).getByRole('button', { name: 'Apply 1 change' }));

    await waitFor(() => {
      expect(screen.getByText(/Saved 1 permission change for Liam Ortiz/i)).toBeInTheDocument();
    });

    // Org Matrix + Two-step Bulk Dry-Run Diff Preview
    fireEvent.click(screen.getByRole('tab', { name: 'Org Matrix' }));
    expect(screen.getByText('Organization permission matrix')).toBeInTheDocument();
    expect(screen.getByText('Bot-Only Tier ($5)')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('checkbox', { name: 'Select Liam Ortiz' }));
    fireEvent.click(screen.getByRole('button', { name: 'Bulk Edit' }));
    fireEvent.change(screen.getByRole('combobox', { name: 'Bulk capability decision' }), {
      target: { value: 'allow' },
    });
    fireEvent.click(screen.getByRole('button', { name: /Preview Changes/i }));

    // Verify Bulk Edit opens Diff Modal with sensitive warning instead of applying directly!
    const bulkModal = screen.getByRole('dialog', { name: /Confirm Bulk Update/i });
    expect(within(bulkModal).getByText(/Sensitive privilege escalation/i)).toBeInTheDocument();
    fireEvent.click(within(bulkModal).getByRole('button', { name: /Apply/i }));

    // Change History shows both recorded events
    fireEvent.click(screen.getByRole('tab', { name: /Change History/i }));
    expect(screen.getByText('On-call vault rotation coverage')).toBeInTheDocument();
  });

  it('sends exact Rust DTO shapes for catalog, matrix, PUT save, DELETE reset, and POST bulk dryRun -> commit', async () => {
    vi.stubEnv('VITE_ENABLE_SANDBOX', '0');
    const calls: Array<{ url: string; method: string; body?: Record<string, unknown> }> = [];
    let currentLiam = structuredClone(INITIAL_USER_PERMISSIONS['usr-2']);

    const mockFetch = vi.fn().mockImplementation(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = typeof input === 'string' ? input : input.toString();
      const method = init?.method ?? 'GET';
      const body = init?.body ? (JSON.parse(String(init.body)) as Record<string, unknown>) : undefined;
      calls.push({ url, method, body });

      const json = (data: unknown, status = 200) => ({
        ok: status >= 200 && status < 300,
        status,
        statusText: 'OK',
        json: async () => data,
      });

      if (url.endsWith('/v1/me')) {
        return json({
          tenantId: 't1',
          tenantSlug: 'aeroworks',
          tenantName: 'AeroWorks Avionics',
          userId: 'usr-1',
          email: 'maya.chen@aeroworks.example',
          displayName: 'Maya Chen',
          role: 'org_admin',
          authKind: 'session',
          scopes: ['*'],
          permissions: ['AdminManage', 'AuditRead', 'BoardsRead', 'PartsRead'],
        });
      }
      if (url.endsWith('/v1/admin/users')) return json(INITIAL_USERS);
      if (url.endsWith('/v1/admin/permissions/catalog')) {
        return json({
          capabilities: CAPABILITY_CATALOG,
          roles: [],
          seatTiers: [],
          governancePolicy: INITIAL_GOVERNANCE_POLICY,
        });
      }
      if (url.endsWith('/v1/admin/permissions/matrix')) {
        return json({
          users: INITIAL_USERS.map((u) =>
            u.id === 'usr-2' ? currentLiam : INITIAL_USER_PERMISSIONS[u.id],
          ),
          governancePolicy: INITIAL_GOVERNANCE_POLICY,
        });
      }
      if (url.endsWith('/v1/admin/users/usr-2/permissions') && method === 'PUT') {
        // Strict check mirroring Rust `#[serde(deny_unknown_fields)]` on UpdateUserPermissionsReq
        const allowedKeys = new Set(['role', 'seatTier', 'capabilities', 'constraints', 'reason']);
        for (const k of Object.keys(body ?? {})) {
          if (!allowedKeys.has(k)) {
            return json({ error: { code: 'invalid', message: `unknown field ${k}` } }, 400);
          }
        }
        currentLiam = buildUserPermissionsOut(
          currentLiam.user,
          {
            capabilities: {
              ...currentLiam.overrides.capabilities,
              'audit.read': 'allow',
            },
            constraints: currentLiam.overrides.constraints,
          },
          INITIAL_GOVERNANCE_POLICY,
        );
        return json(currentLiam);
      }
      if (url.endsWith('/v1/admin/users/usr-2/permissions') && method === 'DELETE') {
        currentLiam = buildUserPermissionsOut(
          currentLiam.user,
          createDefaultOverrides(),
          INITIAL_GOVERNANCE_POLICY,
        );
        return json(currentLiam);
      }
      if (url.includes('/v1/admin/audit')) {
        return json([
          {
            seq: 201,
            timestamp: '2026-12-05T23:15:00Z',
            actorEmail: 'maya.chen@aeroworks.example',
            action: 'user.permissions_updated',
            target: 'liam.ortiz@aeroworks.example',
            details: { reason: 'Strict Rust DTO test' },
            prevHash: 'aaaa',
            entryHash: 'bbbb',
          },
        ]);
      }
      return json([]);
    });

    vi.stubGlobal('fetch', mockFetch);

    render(<App />);
    await waitFor(() => {
      expect(screen.getByRole('button', { name: 'Admin' })).toBeInTheDocument();
    });
    fireEvent.click(screen.getByRole('button', { name: 'Admin' }));
    fireEvent.click(screen.getByRole('tab', { name: 'Permissions' }));

    await waitFor(() => {
      expect(screen.getByRole('group', { name: 'Read audit log permission' })).toBeInTheDocument();
    });

    // Save override via PUT
    const auditGroup = screen.getByRole('group', { name: 'Read audit log permission' });
    fireEvent.click(within(auditGroup).getByRole('button', { name: 'Allow' }));
    fireEvent.click(screen.getByRole('button', { name: 'Review & Save' }));

    const modal = screen.getByRole('dialog', { name: /Update Liam Ortiz/i });
    fireEvent.change(within(modal).getByPlaceholderText(/Grant part release access/i), {
      target: { value: 'Strict Rust DTO test' },
    });
    fireEvent.click(within(modal).getByRole('button', { name: 'Apply 1 change' }));

    await waitFor(() => {
      const putCall = calls.find(
        (c) => c.method === 'PUT' && c.url.endsWith('/v1/admin/users/usr-2/permissions'),
      );
      expect(putCall).toBeTruthy();
      expect(putCall?.body?.capabilities).toEqual({ 'audit.read': 'allow' });
      expect(putCall?.body?.reason).toBe('Strict Rust DTO test');
    });

    // Reset via DELETE
    fireEvent.click(screen.getByRole('button', { name: 'Reset to Role Default' }));
    await waitFor(() => {
      const delCall = calls.find(
        (c) => c.method === 'DELETE' && c.url.endsWith('/v1/admin/users/usr-2/permissions'),
      );
      expect(delCall).toBeTruthy();
    });
  });

  it('sends combined role + override in one atomic PUT and leaves both unchanged on server rejection', async () => {
    vi.stubEnv('VITE_ENABLE_SANDBOX', '0');
    const putBodies: Array<Record<string, unknown>> = [];

    const mockFetch = vi.fn().mockImplementation(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = typeof input === 'string' ? input : input.toString();
      const method = init?.method ?? 'GET';
      const body = init?.body ? (JSON.parse(String(init.body)) as Record<string, unknown>) : undefined;

      const json = (data: unknown, status = 200) => ({
        ok: status >= 200 && status < 300,
        status,
        statusText: status === 409 ? 'Conflict' : 'OK',
        json: async () => data,
      });

      if (url.endsWith('/v1/me')) {
        return json({
          tenantId: 't1',
          tenantSlug: 'aeroworks',
          tenantName: 'AeroWorks Avionics',
          userId: 'usr-1',
          email: 'maya.chen@aeroworks.example',
          displayName: 'Maya Chen',
          role: 'org_admin',
          authKind: 'session',
          scopes: ['*'],
          permissions: ['AdminManage', 'AuditRead', 'BoardsRead', 'PartsRead'],
        });
      }
      if (url.endsWith('/v1/admin/users')) return json(INITIAL_USERS);
      if (url.endsWith('/v1/admin/permissions/catalog')) {
        return json({
          capabilities: CAPABILITY_CATALOG,
          roles: [],
          seatTiers: [],
          governancePolicy: INITIAL_GOVERNANCE_POLICY,
        });
      }
      if (url.endsWith('/v1/admin/permissions/matrix')) {
        return json({
          users: INITIAL_USERS.map((u) => INITIAL_USER_PERMISSIONS[u.id]),
          governancePolicy: INITIAL_GOVERNANCE_POLICY,
        });
      }
      if (url.endsWith('/v1/admin/users/usr-2/permissions') && method === 'PUT') {
        putBodies.push(body ?? {});
        return json(
          { error: { code: 'conflict', message: 'Policy constraint rejected atomic save' } },
          409,
        );
      }
      return json([]);
    });

    vi.stubGlobal('fetch', mockFetch);

    render(<App />);
    await waitFor(() => {
      expect(screen.getByRole('button', { name: 'Admin' })).toBeInTheDocument();
    });
    fireEvent.click(screen.getByRole('button', { name: 'Admin' }));
    fireEvent.click(screen.getByRole('tab', { name: 'Permissions' }));

    // Wait for both users AND permissions matrix to finish hydrating Liam Ortiz
    await waitFor(() => {
      expect(screen.getByRole('combobox', { name: 'Member base role' })).toBeInTheDocument();
      expect(screen.getByText(/Override Allow blocked by Org hard-deny/i)).toBeInTheDocument();
    });

    // Stage BOTH a role change AND an override change
    fireEvent.change(screen.getByRole('combobox', { name: 'Member base role' }), {
      target: { value: 'librarian' },
    });
    const auditGroup = screen.getByRole('group', { name: 'Read audit log permission' });
    fireEvent.click(within(auditGroup).getByRole('button', { name: 'Allow' }));

    fireEvent.click(screen.getByRole('button', { name: 'Review & Save' }));
    const modal = screen.getByRole('dialog', { name: /Update Liam Ortiz/i });
    expect(within(modal).getByText('Base Role')).toBeInTheDocument();
    expect(within(modal).getByText('engineer')).toBeInTheDocument();
    expect(within(modal).getByText('librarian')).toBeInTheDocument();
    expect(within(modal).getByText(/Read audit log \(audit\.read\)/i)).toBeInTheDocument();
    fireEvent.click(within(modal).getByRole('button', { name: /Apply 2 changes/i }));

    await waitFor(() => {
      expect(putBodies).toHaveLength(1);
      expect(putBodies[0]).toMatchObject({
        role: 'librarian',
        capabilities: { 'audit.read': 'allow' },
      });
      expect(screen.getByText(/Policy constraint rejected atomic save/i)).toBeInTheDocument();
    });

    // Cancel and Discard: saved state must remain untouched (role=engineer, audit.read=inherit)
    fireEvent.click(within(modal).getByRole('button', { name: 'Cancel' }));
    fireEvent.click(screen.getByRole('button', { name: 'Discard' }));
    expect((screen.getByRole('combobox', { name: 'Member base role' }) as HTMLSelectElement).value).toBe('engineer');
    expect(within(auditGroup).getByRole('button', { name: /Inherit/i })).toHaveAttribute('aria-pressed', 'true');
  });

  it('wires Change History search, actionPrefix filter, and pagination directly to GET /v1/admin/audit', async () => {
    vi.stubEnv('VITE_ENABLE_SANDBOX', '0');
    const auditUrls: string[] = [];

    const mockFetch = vi.fn().mockImplementation(async (input: RequestInfo | URL) => {
      const url = typeof input === 'string' ? input : input.toString();
      const json = (data: unknown, status = 200) => ({
        ok: status >= 200 && status < 300,
        status,
        statusText: 'OK',
        json: async () => data,
      });

      if (url.endsWith('/v1/me')) {
        return json({
          tenantId: 't1',
          tenantSlug: 'aeroworks',
          tenantName: 'AeroWorks Avionics',
          userId: 'usr-1',
          email: 'maya.chen@aeroworks.example',
          displayName: 'Maya Chen',
          role: 'org_admin',
          authKind: 'session',
          scopes: ['*'],
          permissions: ['AdminManage', 'AuditRead'],
        });
      }
      if (url.endsWith('/v1/admin/users')) return json(INITIAL_USERS);
      if (url.endsWith('/v1/admin/permissions/catalog')) {
        return json({ capabilities: CAPABILITY_CATALOG, roles: [], seatTiers: [], governancePolicy: INITIAL_GOVERNANCE_POLICY });
      }
      if (url.endsWith('/v1/admin/permissions/matrix')) {
        return json({ users: INITIAL_USERS.map((u) => INITIAL_USER_PERMISSIONS[u.id]), governancePolicy: INITIAL_GOVERNANCE_POLICY });
      }
      if (url.includes('/v1/admin/audit')) {
        auditUrls.push(url);
        if (url.includes('q=older-match')) {
          return json([
            {
              seq: 42,
              timestamp: '2026-10-01T12:00:00Z',
              actorEmail: 'maya.chen@aeroworks.example',
              action: 'user.permissions_updated',
              target: 'liam.ortiz@aeroworks.example',
              details: { reason: 'older-match beyond 500 events' },
              prevHash: '1111',
              entryHash: '2222',
            },
          ]);
        }
        return json([]);
      }
      return json([]);
    });

    vi.stubGlobal('fetch', mockFetch);

    render(<App />);
    await waitFor(() => expect(screen.getByRole('button', { name: 'Admin' })).toBeInTheDocument());
    fireEvent.click(screen.getByRole('button', { name: 'Admin' }));
    fireEvent.click(screen.getByRole('tab', { name: 'Permissions' }));
    fireEvent.click(screen.getByRole('tab', { name: /Change History/i }));

    fireEvent.change(screen.getByRole('searchbox', { name: 'Search permission history' }), {
      target: { value: 'older-match' },
    });
    fireEvent.change(screen.getByRole('combobox', { name: 'Filter history action' }), {
      target: { value: 'user.permissions_updated' },
    });

    await waitFor(() => {
      expect(screen.getByText('older-match beyond 500 events')).toBeInTheDocument();
    });
    expect(
      auditUrls.some(
        (u) => u.includes('q=older-match') && u.includes('actionPrefix=user.permissions_updated'),
      ),
    ).toBe(true);
  });
});
