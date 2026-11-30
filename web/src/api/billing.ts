import { apiRequest } from './client';

/** Self-serve plans the server can sell (price ids live on the server only). */
export type BillingPlan = 'cloud_home_monthly' | 'cloud_home_annual' | 'enterprise';

export type Entitlement =
  | { state: 'active' }
  | { state: 'exempt' }
  | { state: 'none' }
  | { state: 'grace'; until: string }
  | { state: 'lapsed' };

export interface BillingStatus {
  /** False on a server that does not bill: never show a banner. */
  enforced: boolean;
  entitlement: Entitlement;
  canWrite: boolean;
  canRunCompute: boolean;
  /** The caller may open Checkout / the billing portal. */
  canManage: boolean;
  plan: BillingPlan | null;
}

export const billingApi = {
  status: () => apiRequest<BillingStatus>('/v1/billing/status'),
  checkout: (plan: BillingPlan, seats?: number) =>
    apiRequest<{ checkoutUrl: string }>('/v1/billing/checkout', {
      method: 'POST',
      body: plan === 'enterprise' ? { plan, seats } : { plan },
    }),
  portal: () => apiRequest<{ checkoutUrl: string }>('/v1/billing/portal', { method: 'POST' }),
};

/** Whole days left until `until` (never negative). */
export function daysLeft(until: string, now: number = Date.now()): number {
  const ms = new Date(until).getTime() - now;
  return Number.isFinite(ms) ? Math.max(0, Math.ceil(ms / 86_400_000)) : 0;
}
