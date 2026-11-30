import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { App } from '../App';

const me = {
  tenantId: '8a4e9b20-0000-4000-8000-000000000001', tenantSlug: 'acme', tenantName: 'Acme Hardware',
  userId: '11111111-0000-4000-8000-000000000001', email: 'admin@acme.test', displayName: 'Admin',
  authKind: 'session', role: 'org_admin', canViewApprovals: true, permissions: ['admin:manage', 'audit:read'],
};

const any = (provider: string) => ({ provider, models: ['*'], zdr: false });
const policy = { providers: [any('anthropic'), any('openai')], zdrRequired: false, allowExternalMcp: false, monthlyBudgetCents: null };

function serve(puts: unknown[]) {
  vi.stubGlobal(
    'fetch',
    vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const path = String(input);
      const ok = (body: unknown) => ({ ok: true, status: 200, statusText: 'OK', json: async () => body });
      if (init?.method === 'PUT' && path === '/v1/admin/llm-policy') {
        const body = JSON.parse(String(init.body));
        puts.push(body);
        return ok(body); // the server answers with the stored policy
      }
      if (path === '/v1/me') return ok(me);
      if (path === '/v1/admin/llm-policy') return ok(policy);
      if (path === '/v1/admin/approval-gates') return ok({ gates: [], allowSelfApproval: false, ttlHours: 72 });
      if (path === '/v1/admin/keys') return ok({ activeVersion: 1, provider: 'local_kek', kekId: null, wrappedDekFingerprint: '', lastRotatedAt: null });
      return ok([]);
    }),
  );
}

describe('LLM policy', () => {
  afterEach(() => {
    vi.unstubAllGlobals();
    window.history.replaceState(null, '', '/');
  });

  it('refuses ZDR-only until a provider is marked, then sends whole policies the server accepts', async () => {
    const puts: Array<typeof policy> = [];
    serve(puts);
    window.history.replaceState(null, '', '/#/admin/llm');
    render(<App />);
    await screen.findByText('0 of 2 providers marked ZDR', { exact: false });

    // With no ZDR provider the switch would block every model: nothing is sent.
    fireEvent.click(screen.getByRole('switch', { name: /ZDR-Only Enforced/ }));
    expect(puts.length).toBe(0);
    expect(screen.getByText(/Mark at least one provider as ZDR first/)).toBeInTheDocument();

    fireEvent.click(screen.getByRole('switch', { name: 'Anthropic has a ZDR contract' }));
    await waitFor(() => expect(puts.length).toBe(1));
    expect(puts[0].providers[0]).toEqual({ provider: 'anthropic', models: ['*'], zdr: true });

    fireEvent.click(screen.getByRole('switch', { name: /ZDR-Only Enforced/ }));
    await waitFor(() => expect(puts.length).toBe(2));
    expect(puts[1].zdrRequired).toBe(true);
    expect(await screen.findByText('blocked by ZDR-only')).toBeInTheDocument();

    // The only ZDR provider cannot be unmarked while ZDR-only is on.
    fireEvent.click(screen.getByRole('switch', { name: 'Anthropic has a ZDR contract' }));
    expect(puts.length).toBe(2);
  });

  it('sets the budget in cents and adds a self-hosted provider only with its https base URL', async () => {
    const puts: Array<typeof policy & { providers: Array<Record<string, unknown>> }> = [];
    serve(puts);
    window.history.replaceState(null, '', '/#/admin/llm');
    render(<App />);
    await screen.findByText('Provider allowlist');

    fireEvent.click(screen.getByText('Edit budget'));
    fireEvent.change(screen.getByLabelText('Monthly budget in USD'), { target: { value: '1500.50' } });
    fireEvent.click(screen.getByText('Save budget'));
    await waitFor(() => expect(puts.length).toBe(1));
    expect(puts[0].monthlyBudgetCents).toBe(150050);
    expect(await screen.findByText('$1,500.50')).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText('Provider'), { target: { value: 'self_hosted' } });
    fireEvent.change(screen.getByLabelText('Model ID'), { target: { value: 'llama-*' } });
    fireEvent.click(screen.getByText('Allow Model'));
    expect(puts.length).toBe(1); // no base URL: refused locally, as the server would
    fireEvent.change(screen.getByLabelText('Provider base URL'), { target: { value: 'http://llm.internal/v1' } });
    fireEvent.click(screen.getByText('Allow Model'));
    expect(puts.length).toBe(1); // not https
    fireEvent.change(screen.getByLabelText('Provider base URL'), { target: { value: 'https://llm.internal.example/v1' } });
    fireEvent.click(screen.getByText('Allow Model'));
    await waitFor(() => expect(puts.length).toBe(2));
    expect(puts[1].providers[2]).toEqual({ provider: 'self_hosted', models: ['llama-*'], zdr: false, baseUrl: 'https://llm.internal.example/v1' });
  });
});
