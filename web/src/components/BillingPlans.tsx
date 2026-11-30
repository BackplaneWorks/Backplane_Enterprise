import React, { useState } from 'react';
import { billingApi, type BillingPlan } from '../api/billing';
import { sanitizeExternalUrl } from '../lib/safeUrl';

const PLANS: Array<{ id: BillingPlan; label: string; detail: string }> = [
  { id: 'cloud_home_monthly', label: 'Cloud Home · monthly', detail: 'One person, billed monthly' },
  { id: 'cloud_home_annual', label: 'Cloud Home · annual', detail: 'One person, billed yearly' },
  { id: 'enterprise', label: 'Enterprise', detail: 'Per seat, plus Boat VM minutes as used' },
];

/**
 * Choose a plan and open Stripe Checkout (tax computed by Stripe from the
 * billing address). Once subscribed, changes go through the billing portal.
 */
export const BillingPlans: React.FC<{
  sandboxMode: boolean;
  subscribed: boolean;
  seatsActive: number;
  notify: (kind: 'info' | 'error', text: string) => void;
}> = ({ sandboxMode, subscribed, seatsActive, notify }) => {
  const [plan, setPlan] = useState<BillingPlan>(seatsActive > 1 ? 'enterprise' : 'cloud_home_monthly');
  const [seats, setSeats] = useState(Math.max(1, seatsActive));
  const [busy, setBusy] = useState(false);

  if (subscribed) {
    return <span className="dim">Change plan or seats, update cards and download invoices in the billing portal.</span>;
  }

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (sandboxMode) {
      notify('info', `Sandbox: Stripe Checkout would open for ${plan}${plan === 'enterprise' ? ` × ${seats} seats` : ''}.`);
      return;
    }
    setBusy(true);
    try {
      const res = await billingApi.checkout(plan, plan === 'enterprise' ? seats : undefined);
      const safe = sanitizeExternalUrl(res.checkoutUrl);
      if (!safe) throw new Error('Blocked unsafe Stripe Checkout URL');
      window.location.assign(safe);
    } catch (err) {
      notify('error', err instanceof Error ? err.message : 'Could not start checkout');
      setBusy(false);
    }
  };

  return (
    <form className="row tight" onSubmit={(e) => void submit(e)}>
      <select
        className="input"
        aria-label="Plan"
        value={plan}
        onChange={(e) => setPlan(e.target.value as BillingPlan)}
      >
        {PLANS.map((p) => (
          <option key={p.id} value={p.id} title={p.detail}>
            {p.label}
          </option>
        ))}
      </select>
      {plan === 'enterprise' && (
        <input
          className="input mono w-qty"
          type="number"
          min={1}
          max={10000}
          aria-label="Seats to subscribe"
          value={seats}
          onChange={(e) => setSeats(Math.min(10000, Math.max(1, Number(e.target.value) || 1)))}
        />
      )}
      <button type="submit" className="btn btn-sm" disabled={busy}>
        {busy ? 'Opening…' : 'Subscribe'}
      </button>
      <span className="dim">{PLANS.find((p) => p.id === plan)?.detail} · tax added at checkout</span>
    </form>
  );
};
