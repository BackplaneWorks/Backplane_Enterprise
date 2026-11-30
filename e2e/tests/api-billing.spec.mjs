import crypto from 'node:crypto';
import { test, expect } from '@playwright/test';
import { apiFetch, isSandboxMode } from '../lib/api-client.mjs';

function signStripeWebhook(secret, bodyStr, timestampSec) {
  const mac = crypto
    .createHmac('sha256', secret)
    .update(`${timestampSec}.${bodyStr}`)
    .digest('hex');
  return `t=${timestampSec},v1=${mac}`;
}

test.describe('Stripe Billing & Mock Stripe HTTPS E2E (Zero AWS)', () => {
  test.skip(isSandboxMode(), 'Billing E2E suite runs against live control plane');

  test('RBAC blocks non-admins and non-interactive tokens from billing endpoints', async () => {
    const engTok = process.env.BP_ENGINEER_TOKEN;
    const revTok = process.env.BP_REVIEWER_TOKEN;
    const adminTok = process.env.BP_ADMIN_TOKEN;

    if (engTok) {
      expect((await apiFetch('/v1/billing/summary', { token: engTok })).status).toBe(403);
    }
    if (revTok) {
      expect((await apiFetch('/v1/billing/summary', { token: revTok })).status).toBe(403);
    }
    if (adminTok) {
      // Billing checkout & portal require an interactive browser session
      expect((await apiFetch('/v1/billing/checkout', { token: adminTok, method: 'POST', body: { seats: 5 } })).status).toBe(403);
      expect((await apiFetch('/v1/billing/portal', { token: adminTok, method: 'POST' })).status).toBe(403);
    }
  });

  test('live checkout, billing portal, signed webhook + replay idempotency, and usage flush', async () => {
    const sess = process.env.BP_SESSION_COOKIE;
    const webhookSecret = process.env.BP_STRIPE_WEBHOOK_SECRET || 'whsec_bp_local_test_secret';
    const mockStripeUrl = process.env.BP_MOCK_STRIPE_URL || 'https://localhost:8445';
    test.skip(!sess, 'Requires BP_SESSION_COOKIE for interactive billing flows');

    const me = await apiFetch('/v1/me', { sessionCookie: sess });
    expect(me.status).toBe(200);
    const tenantId = me.json.tenantId;

    const summaryBefore = await apiFetch('/v1/billing/summary', { sessionCookie: sess });
    expect(summaryBefore.status).toBe(200);
    expect(typeof summaryBefore.json.planName).toBe('string');

    // Start checkout -> ensures Stripe customer on file in mock-stripe
    const checkout = await apiFetch('/v1/billing/checkout', {
      sessionCookie: sess,
      method: 'POST',
      body: { seats: 5 },
    });
    expect(checkout.status).toBe(200);
    expect(checkout.json.checkoutUrl).toContain('mock_checkout=');

    const portal = await apiFetch('/v1/billing/portal', {
      sessionCookie: sess,
      method: 'POST',
    });
    expect(portal.status).toBe(200);
    expect(portal.json.checkoutUrl).toContain('mock_portal=1');

    // Find customer ID recorded by mock-stripe for this checkout session
    const mockReqs = await apiFetch('/_mock/requests', { baseUrl: mockStripeUrl });
    expect(mockReqs.status).toBe(200);
    const sessionReqs = mockReqs.json.requests.filter((r) => r.path === '/v1/checkout/sessions');
    const latestSessionReq = sessionReqs[sessionReqs.length - 1];
    expect(latestSessionReq?.form?.customer).toBeTruthy();
    const customerId = latestSessionReq.form.customer;

    const now = Math.floor(Date.now() / 1000);
    const subEventBody = JSON.stringify({
      id: `evt_e2e_sub_${now}`,
      type: 'customer.subscription.updated',
      data: {
        object: {
          id: `sub_local_${now}`,
          customer: customerId,
          status: 'active',
          current_period_end: now + 30 * 86400,
          metadata: { tenant_id: tenantId },
          items: { data: [{ quantity: 7 }] },
        },
      },
    });

    // 1. Stale timestamp (>300s) with valid HMAC must be rejected with 400
    const staleSig = signStripeWebhook(webhookSecret, subEventBody, now - 600);
    const staleRes = await apiFetch('/v1/webhooks/stripe', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'Stripe-Signature': staleSig },
      body: subEventBody,
    });
    expect(staleRes.status).toBe(400);

    // 2. Valid signed webhook updates billing_accounts
    const goodSig = signStripeWebhook(webhookSecret, subEventBody, now);
    const okRes = await apiFetch('/v1/webhooks/stripe', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'Stripe-Signature': goodSig },
      body: subEventBody,
    });
    expect(okRes.status).toBe(200);

    // 3. Replaying identical event ID is acknowledged idempotently (200)
    const dupRes = await apiFetch('/v1/webhooks/stripe', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'Stripe-Signature': goodSig },
      body: subEventBody,
    });
    expect(dupRes.status).toBe(200);

    const summaryAfter = await apiFetch('/v1/billing/summary', { sessionCookie: sess });
    expect(summaryAfter.status).toBe(200);
    expect(summaryAfter.json.stripeCustomerLinked).toBe(true);
    expect(summaryAfter.json.subscriptionStatus).toBe('active');
    expect(summaryAfter.json.seatsIncluded).toBe(7);

    // Usage flush succeeds cleanly
    const flush = await apiFetch('/v1/billing/usage/flush', {
      sessionCookie: sess,
      method: 'POST',
    });
    expect(flush.status).toBe(200);
    expect(typeof flush.json.reported).toBe('number');
  });
});
