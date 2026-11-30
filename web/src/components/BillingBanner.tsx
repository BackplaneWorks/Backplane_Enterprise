import React, { useCallback, useEffect, useState } from 'react';
import { billingApi, daysLeft, type BillingStatus } from '../api/billing';
import { sanitizeExternalUrl } from '../lib/safeUrl';

/**
 * Dunning banner: shown to every member while the workspace is read only
 * because a payment failed or the subscription ended. Admins get the way
 * out (the Stripe billing portal); everyone is told nothing was deleted.
 */
export const BillingBanner: React.FC<{ enabled: boolean }> = ({ enabled }) => {
  const [status, setStatus] = useState<BillingStatus | null>(null);
  const [opening, setOpening] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    try {
      setStatus(await billingApi.status());
    } catch {
      // Billing not mounted (self-hosted) or a transient error: no banner.
      setStatus(null);
    }
  }, []);

  useEffect(() => {
    if (!enabled) return;
    void load();
    const onFocus = () => void load();
    window.addEventListener('focus', onFocus);
    const timer = window.setInterval(() => void load(), 5 * 60_000);
    return () => {
      window.removeEventListener('focus', onFocus);
      window.clearInterval(timer);
    };
  }, [enabled, load]);

  if (!enabled || !status?.enforced) return null;
  const e = status.entitlement;
  if (e.state !== 'grace' && e.state !== 'lapsed') return null;

  const openPortal = async () => {
    setOpening(true);
    setError(null);
    try {
      const res = await billingApi.portal();
      const safe = sanitizeExternalUrl(res.checkoutUrl);
      if (!safe) throw new Error('Blocked an unexpected billing portal address');
      window.location.assign(safe);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not open the billing portal');
      setOpening(false);
    }
  };

  const days = e.state === 'grace' ? daysLeft(e.until) : 0;
  const headline =
    e.state === 'grace'
      ? `Payment failed: this workspace is read only and Boat VMs are paused. ${days} day${days === 1 ? '' : 's'} left in the grace period.`
      : 'Subscription lapsed: this workspace is read only and Boat VMs are stopped.';

  return (
    <div className="banner bad" role="alert" data-testid="billing-banner">
      <span>
        <strong>{headline}</strong> Your data is safe and nothing has been deleted.{' '}
        {status.canManage ? 'Update the payment method to restore full access at once.' : 'Ask an org admin to update the payment method.'}
        {error && <> ({error})</>}
      </span>
      {status.canManage && (
        <button type="button" className="btn btn-sm btn-primary" disabled={opening} onClick={() => void openPortal()}>
          {opening ? 'Opening…' : 'Update payment method'}
        </button>
      )}
    </div>
  );
};
