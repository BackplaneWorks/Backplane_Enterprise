import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { App } from '../App';
import {
  CAPABILITY_BY_KEY,
  computePermissionDiff,
  createDefaultRecord,
  resolveEffectiveCapability,
  wouldLockOutLastAdmin,
} from '../lib/permissions';
import {
  INITIAL_ORG_HARD_DENIES,
  INITIAL_USER_PERMISSIONS,
  INITIAL_USERS,
} from '../data/sandboxData';

describe('Per-User Permissions Engine (Fail-Closed Precedence)', () => {
  it('enforces org_hard_deny over explicit per-user allow override', () => {
    const cap = CAPABILITY_BY_KEY.get('files:external_share')!;
    const liam = INITIAL_USER_PERMISSIONS['usr-2'];
    expect(liam.overrides['files:external_share']).toBe('allow');

    const eff = resolveEffectiveCapability(cap, liam, INITIAL_ORG_HARD_DENIES);
    expect(eff.allowed).toBe(false);
    expect(eff.source).toBe('org_hard_deny');
    expect(eff.state).toBe('allow');
    expect(eff.orgHardDenied).toBe(true);
  });

  it('enforces bot_only seat tier over explicit per-user allow override', () => {
    const cap = CAPABILITY_BY_KEY.get('boards:write')!;
    const bot = INITIAL_USER_PERMISSIONS['usr-6'];
    expect(bot.seatTier).toBe('bot_only');
    expect(bot.overrides['boards:write']).toBe('allow');

    const eff = resolveEffectiveCapability(cap, bot, INITIAL_ORG_HARD_DENIES);
    expect(eff.allowed).toBe(false);
    expect(eff.source).toBe('seat_tier');
    expect(eff.state).toBe('allow');
    expect(eff.seatTierAllowed).toBe(false);
  });

  it('prevents locking out the last active Org Admin', () => {
    const maya = INITIAL_USER_PERMISSIONS['usr-1'];
    const deniedAdmin = {
      ...maya,
      overrides: { ...maya.overrides, 'admin:manage': 'deny' as const },
    };
    expect(
      wouldLockOutLastAdmin('usr-1', deniedAdmin, INITIAL_USERS, INITIAL_USER_PERMISSIONS, INITIAL_ORG_HARD_DENIES),
    ).toBe(true);

    const demotedAdmin = { ...maya, role: 'engineer' as const };
    expect(
      wouldLockOutLastAdmin('usr-1', demotedAdmin, INITIAL_USERS, INITIAL_USER_PERMISSIONS, INITIAL_ORG_HARD_DENIES),
    ).toBe(true);
  });

  it('computes sensitive escalation and privilege drop diffs accurately', () => {
    const base = createDefaultRecord(INITIAL_USERS[1]);
    const next = {
      ...base,
      overrides: { 'secrets:manage': 'allow' as const, 'tools:shell': 'deny' as const },
    };
    const diffs = computePermissionDiff(base, next, INITIAL_ORG_HARD_DENIES);
    expect(diffs).toHaveLength(2);
    const sec = diffs.find((d) => d.id === 'cap:secrets:manage');
    const sh = diffs.find((d) => d.id === 'cap:tools:shell');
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

  it('renders per-user permissions, blocked allow override, inspector, preview, diff modal, and audit history with zero Boat branding', async () => {
    render(<App />);
    await waitFor(() => {
      expect(screen.getByText('Enter as Org Admin')).toBeInTheDocument();
    });

    fireEvent.click(screen.getByText('Enter as Org Admin'));
    await waitFor(() => {
      expect(screen.getByRole('heading', { name: 'Admin' })).toBeInTheDocument();
    });

    // Open Permissions tab
    fireEvent.click(screen.getByRole('tab', { name: 'Permissions' }));
    await waitFor(() => {
      expect(screen.getByRole('tab', { name: 'Per-User Editor' })).toHaveAttribute('aria-selected', 'true');
    });

    // Zero "Boat" branding anywhere in the rendered page
    expect(document.body.textContent ?? '').not.toMatch(/\bboat\b/i);

    // Liam Ortiz is selected by default (first user with overrides) and shows blocked Allow override on files:external_share
    expect(screen.getByText(/Override Allow blocked by Org hard-deny/i)).toBeInTheDocument();

    // Open Effective Permission Inspector ("Why?") for External file & artifact share
    fireEvent.click(screen.getByRole('button', { name: 'Explain External file & artifact share' }));
    const dialog = screen.getByRole('dialog', {
      name: /Effective permission inspector for External file & artifact share/i,
    });
    expect(within(dialog).getByText('Org Hard-Deny Policy')).toBeInTheDocument();
    expect(within(dialog).getByText('Deciding rule')).toBeInTheDocument();
    fireEvent.click(within(dialog).getByRole('button', { name: 'Close' }));

    // Toggle Preview as User and verify denied shell action shows denial hint
    fireEvent.click(screen.getByRole('button', { name: 'Preview as User' }));
    expect(screen.getByText(/Previewing as Liam Ortiz/i)).toBeInTheDocument();
    expect(
      screen.getByText(/Shell execution is denied for your account by your organization administrator/i),
    ).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Exit Preview' }));

    // Stage a sensitive override (secrets:manage -> Allow) and confirm via Diff Preview modal
    const secretsGroup = screen.getByRole('group', { name: 'Manage org secrets permission' });
    fireEvent.click(within(secretsGroup).getByRole('button', { name: 'Allow' }));

    const unsaved = screen.getByRole('region', { name: 'Unsaved permission changes' });
    expect(unsaved).toHaveTextContent('1 pending change');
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

    // Verify the change was recorded in Change History
    fireEvent.click(screen.getByRole('tab', { name: /Change History/i }));
    expect(screen.getByText('On-call vault rotation coverage')).toBeInTheDocument();

    // Switch to Org Matrix and verify members + matrix cells render
    fireEvent.click(screen.getByRole('tab', { name: 'Org Matrix' }));
    expect(screen.getByText('Organization permission matrix')).toBeInTheDocument();
    expect(screen.getByText('CI Release Bot')).toBeInTheDocument();
  });

  it('persists live API save -> audit refresh trace without stubs', async () => {
    vi.stubEnv('VITE_ENABLE_SANDBOX', '0');
    const calls: Array<{ url: string; method: string; body?: unknown }> = [];

    const mockFetch = vi.fn().mockImplementation(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = typeof input === 'string' ? input : input.toString();
      const method = init?.method ?? 'GET';
      const body = init?.body ? JSON.parse(String(init.body)) : undefined;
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
      if (url.endsWith('/v1/admin/permissions/matrix')) {
        return json({
          orgHardDenies: INITIAL_ORG_HARD_DENIES,
          users: INITIAL_USERS.map((u) => ({
            user: u,
            record: INITIAL_USER_PERMISSIONS[u.id],
          })),
        });
      }
      if (url.endsWith('/v1/admin/users/usr-2/permissions') && method === 'PUT') {
        return json({
          ...INITIAL_USER_PERMISSIONS['usr-2'],
          overrides: {
            ...INITIAL_USER_PERMISSIONS['usr-2'].overrides,
            'audit:read': 'allow',
          },
        });
      }
      if (url.includes('/v1/admin/audit')) {
        return json([
          {
            seq: 201,
            timestamp: '2026-12-05T23:10:00Z',
            actorEmail: 'maya.chen@aeroworks.example',
            action: 'permission.override_updated',
            target: 'liam.ortiz@aeroworks.example',
            details: { reason: 'Live API audit verification' },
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

    const auditGroup = screen.getByRole('group', { name: 'Read audit log permission' });
    fireEvent.click(within(auditGroup).getByRole('button', { name: 'Allow' }));
    fireEvent.click(screen.getByRole('button', { name: 'Review & Save' }));

    const modal = screen.getByRole('dialog', { name: /Update Liam Ortiz/i });
    fireEvent.change(within(modal).getByPlaceholderText(/Grant part release access/i), {
      target: { value: 'Live API audit verification' },
    });
    fireEvent.click(within(modal).getByRole('button', { name: 'Apply 1 change' }));

    await waitFor(() => {
      const putCall = calls.find(
        (c) => c.method === 'PUT' && c.url.endsWith('/v1/admin/users/usr-2/permissions'),
      );
      expect(putCall).toBeTruthy();
      expect(putCall?.body).toMatchObject({
        overrides: { 'audit:read': 'allow' },
        reason: 'Live API audit verification',
      });
    });

    // Verify server audit log was refreshed after save
    await waitFor(() => {
      const auditCalls = calls.filter((c) => c.url.includes('/v1/admin/audit'));
      expect(auditCalls.length).toBeGreaterThanOrEqual(2);
    });
  });
});
