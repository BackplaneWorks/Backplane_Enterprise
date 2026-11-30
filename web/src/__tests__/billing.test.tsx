import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { daysLeft } from '../api/billing';
import { BillingBanner } from '../components/BillingBanner';

function serveStatus(status: unknown, portalUrl = 'https://billing.stripe.com/p/session/x') {
  const calls: string[] = [];
  vi.stubGlobal(
    'fetch',
    vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const path = String(input);
      calls.push(`${init?.method ?? 'GET'} ${path}`);
      const body = path === '/v1/billing/portal' ? { checkoutUrl: portalUrl } : status;
      return { ok: true, status: 200, statusText: 'OK', json: async () => body };
    }),
  );
  return calls;
}

describe('billing banner', () => {
  afterEach(() => vi.unstubAllGlobals());

  it('counts whole days left and never goes negative', () => {
    const now = Date.parse('2026-01-01T00:00:00Z');
    expect(daysLeft('2026-01-15T00:00:00Z', now)).toBe(14);
    expect(daysLeft('2026-01-01T01:00:00Z', now)).toBe(1);
    expect(daysLeft('2025-12-01T00:00:00Z', now)).toBe(0);
    expect(daysLeft('not a date', now)).toBe(0);
  });

  it('shows the grace banner with a portal button for admins', async () => {
    const until = new Date(Date.now() + 3 * 86_400_000 - 1000).toISOString();
    const calls = serveStatus({
      enforced: true, entitlement: { state: 'grace', until }, canWrite: false, canRunCompute: false, canManage: true, plan: 'enterprise',
    });
    render(<BillingBanner enabled />);
    const banner = await screen.findByTestId('billing-banner');
    expect(banner).toHaveTextContent('read only');
    expect(banner).toHaveTextContent('3 days left');
    expect(banner).toHaveTextContent('nothing has been deleted');
    const assign = vi.fn();
    vi.stubGlobal('location', { ...window.location, assign });
    fireEvent.click(screen.getByRole('button', { name: 'Update payment method' }));
    await waitFor(() => expect(calls).toContain('POST /v1/billing/portal'));
    await waitFor(() => expect(assign).toHaveBeenCalledWith('https://billing.stripe.com/p/session/x'));
  });

  it('tells members without billing rights to ask an admin', async () => {
    serveStatus({ enforced: true, entitlement: { state: 'lapsed' }, canWrite: false, canRunCompute: false, canManage: false, plan: null });
    render(<BillingBanner enabled />);
    const banner = await screen.findByTestId('billing-banner');
    expect(banner).toHaveTextContent('Ask an org admin');
    expect(screen.queryByRole('button')).toBeNull();
  });

  it('stays hidden when paid, unenforced or disabled', async () => {
    const calls = serveStatus({ enforced: true, entitlement: { state: 'active' }, canWrite: true, canRunCompute: true, canManage: true, plan: null });
    const { unmount } = render(<BillingBanner enabled />);
    await waitFor(() => expect(calls).toContain('GET /v1/billing/status'));
    expect(screen.queryByTestId('billing-banner')).toBeNull();
    unmount();
    serveStatus({ enforced: false, entitlement: { state: 'lapsed' }, canWrite: false, canRunCompute: false, canManage: true, plan: null });
    render(<BillingBanner enabled />);
    await new Promise((r) => setTimeout(r, 20));
    expect(screen.queryByTestId('billing-banner')).toBeNull();
  });
});
