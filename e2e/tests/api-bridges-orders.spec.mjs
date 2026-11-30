import crypto from 'node:crypto';
import { test, expect } from '@playwright/test';
import { apiFetch, isSandboxMode } from '../lib/api-client.mjs';

function hmacSha256Hex(secret, payload) {
  return crypto.createHmac('sha256', secret).update(payload).digest('hex');
}

function signHmac(secret, rawBody, ts = Math.floor(Date.now() / 1000)) {
  const sig = hmacSha256Hex(secret, `${ts}.${rawBody}`);
  return `t=${ts},v1=${sig}`;
}

function verifyBpHmac(secret, sigHeader, rawBody) {
  if (!sigHeader) return false;
  const parts = Object.fromEntries(sigHeader.split(',').map((p) => p.trim().split('=', 2)));
  if (!parts.t || !parts.v1) return false;
  const expected = hmacSha256Hex(secret, `${parts.t}.${rawBody}`);
  return crypto.timingSafeEqual(Buffer.from(expected, 'hex'), Buffer.from(parts.v1, 'hex'));
}

test.describe('Bridges Live Webhooks, Paid Order Payment Flow & Demo Seeded CAD E2E (Zero AWS)', () => {
  test.skip(isSandboxMode(), 'Live API tests require control plane');

  test('Bridges live E2E: outbound HTTPS webhook HMAC verification, secret rotation, old-secret 401, inbound acceptance & idempotent replay', async () => {
    const admin = process.env.BP_ADMIN_TOKEN;
    const mockStripe = process.env.BP_MOCK_STRIPE_URL;
    test.skip(!admin || !mockStripe, 'Requires BP_ADMIN_TOKEN and BP_MOCK_STRIPE_URL');

    const clr = await apiFetch('/_mock/webhooks', { baseUrl: mockStripe, method: 'DELETE' });
    expect(clr.status).toBe(200);

    const ts = Date.now();
    const created = await apiFetch('/v1/bridges', {
      token: admin,
      method: 'POST',
      body: {
        name: `QA Live Bridge ${ts}`,
        kind: 'webhook',
        direction: 'bidirectional',
        targetUrl: 'https://mock-stripe:8445/_mock/webhook/qa-ops',
        subscribedEvents: ['room.post'],
      },
    });
    expect(created.status).toBe(201);
    const id = created.json?.bridge?.id;
    const publicId = created.json?.bridge?.publicId;
    const inboundSecret = created.json?.inboundSecretOnce;
    const outboundSecret = created.json?.outboundSecretOnce;
    expect(id).toBeTruthy();
    expect(publicId).toBeTruthy();
    expect(inboundSecret).toBeTruthy();
    expect(outboundSecret).toBeTruthy();

    try {
      // 1. Outbound /test dispatches signed HTTPS webhook to mock-stripe capture
      const ping = await apiFetch(`/v1/bridges/${id}/test`, { token: admin, method: 'POST' });
      expect(ping.status).toBe(200);

      const cap = await apiFetch('/_mock/webhooks', { baseUrl: mockStripe });
      expect(cap.status).toBe(200);
      const hook = (cap.json?.webhooks || []).find((w) => w.channel === 'qa-ops');
      expect(hook).toBeTruthy();
      expect(verifyBpHmac(outboundSecret, hook.headers?.['x-bp-signature'], hook.body)).toBe(true);

      // 2. Rotate secrets: new inbound secret differs from initial secret
      const rotated = await apiFetch(`/v1/bridges/${id}/rotate-secret`, { token: admin, method: 'POST' });
      expect(rotated.status).toBe(200);
      const newInbound = rotated.json?.inboundSecretOnce;
      expect(newInbound).toBeTruthy();
      expect(newInbound).not.toBe(inboundSecret);

      const deliveryId = `qa-del-${ts}`;
      const inboundBody = JSON.stringify({
        eventId: deliveryId,
        eventType: 'room.post',
        actor: 'qa-external',
        channel: '#qa',
        text: 'QA signed inbound message',
      });

      // Old inbound secret must immediately be rejected with 401
      const oldTry = await apiFetch(`/v1/bridges/${publicId}/inbound`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-BP-Signature': signHmac(inboundSecret, inboundBody),
          'X-BP-Delivery': deliveryId,
        },
        body: inboundBody,
      });
      expect(oldTry.status).toBe(401);

      // New inbound secret succeeds
      const newTry = await apiFetch(`/v1/bridges/${publicId}/inbound`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-BP-Signature': signHmac(newInbound, inboundBody),
          'X-BP-Delivery': deliveryId,
        },
        body: inboundBody,
      });
      expect([200, 202]).toContain(newTry.status);

      // Idempotent replay with same deliveryId returns 200 OK cleanly
      const replay = await apiFetch(`/v1/bridges/${publicId}/inbound`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-BP-Signature': signHmac(newInbound, inboundBody),
          'X-BP-Delivery': deliveryId,
        },
        body: inboundBody,
      });
      expect(replay.status).toBe(200);
    } finally {
      await apiFetch(`/v1/bridges/${id}`, { token: admin, method: 'DELETE' });
    }
  });

  test('Order Payment E2E: draft -> approval -> four-eyes approve -> Stripe checkout -> signed webhook -> auto-placed paid', async () => {
    const eng = process.env.BP_ENGINEER_TOKEN;
    const purchasing = process.env.BP_PURCHASING_TOKEN;
    const adminSession = process.env.BP_SESSION_COOKIE;
    const mockStripe = process.env.BP_MOCK_STRIPE_URL;
    const webhookSecret = process.env.BP_STRIPE_WEBHOOK_SECRET;
    test.skip(
      !eng || !purchasing || !adminSession || !mockStripe || !webhookSecret,
      'Requires role tokens, BP_SESSION_COOKIE, BP_MOCK_STRIPE_URL, BP_STRIPE_WEBHOOK_SECRET',
    );

    const me = await apiFetch('/v1/me', { token: eng });
    expect(me.status).toBe(200);
    const tenantId = me.json.tenantId;

    const ts = Date.now();
    const order = await apiFetch('/v1/orders', {
      token: eng,
      method: 'POST',
      body: {
        title: `QA Paid Order ${ts}`,
        boardName: 'StickHub',
        quantity: 5,
        currency: 'USD',
        totalCents: 12500,
        vendorName: 'JLCPCB',
        fabReference: `QA-PAY-${ts}`,
        paymentRequired: true,
      },
    });
    expect(order.status).toBe(201);
    const orderId = order.json.id;

    // Engineer advances draft -> quote_requested -> pending_approval
    for (const nextState of ['quote_requested', 'pending_approval']) {
      const tr = await apiFetch(`/v1/orders/${orderId}/transition`, {
        token: eng,
        method: 'POST',
        body: { state: nextState },
      });
      expect(tr.status).toBe(200);
      expect(tr.json.state).toBe(nextState);
    }

    // Purchasing requests placement -> 202 awaiting four-eyes approval
    const reqPlace = await apiFetch(`/v1/orders/${orderId}/transition`, {
      token: purchasing,
      method: 'POST',
      body: { state: 'ordered' },
    });
    expect(reqPlace.status).toBe(202);
    const approvalId = reqPlace.json.approvalRequestId;
    expect(approvalId).toBeTruthy();

    // Org Admin (different user -> satisfies four-eyes) approves the gate request
    const approve = await apiFetch(`/v1/admin/approvals/${approvalId}/decide`, {
      sessionCookie: adminSession,
      method: 'POST',
      body: { decision: 'approved', reason: 'QA four-eyes approval' },
    });
    expect(approve.status).toBe(200);

    // Purchasing confirms placement -> 202 waiting on Stripe Checkout payment (paymentState=pending)
    const confirmPlace = await apiFetch(`/v1/orders/${orderId}/transition`, {
      token: purchasing,
      method: 'POST',
      body: { state: 'ordered' },
    });
    expect(confirmPlace.status).toBe(202);
    expect(confirmPlace.json.approvedBy).toBeTruthy();
    expect(confirmPlace.json.paymentState).toBe('pending');

    // Purchasing/Admin interactive session starts Stripe Checkout for the approved order
    const checkout = await apiFetch(`/v1/billing/orders/${orderId}/checkout`, {
      sessionCookie: adminSession,
      method: 'POST',
    });
    expect(checkout.status).toBe(200);
    const match = String(checkout.json?.checkoutUrl || '').match(/mock_checkout=(cs_test_[a-f0-9]+)/i);
    expect(match).toBeTruthy();
    const sessionId = match[1];

    // Mock Stripe delivers signed checkout.session.completed (purpose=order)
    const stripeEvent = JSON.stringify({
      id: `evt_qa_ord_${ts}`,
      type: 'checkout.session.completed',
      data: {
        object: {
          id: sessionId,
          payment_status: 'paid',
          amount_total: 12500,
          currency: 'usd',
          metadata: {
            purpose: 'order',
            tenant_id: tenantId,
            order_id: orderId,
          },
        },
      },
    });
    const wh = await apiFetch('/v1/webhooks/stripe', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Stripe-Signature': signHmac(webhookSecret, stripeEvent),
      },
      body: stripeEvent,
    });
    expect(wh.status).toBe(200);

    // Order is now automatically placed (state=ordered, paymentState=paid)
    const updated = await apiFetch(`/v1/orders/${orderId}`, { token: purchasing });
    expect(updated.status).toBe(200);
    expect(updated.json.state).toBe('ordered');
    expect(updated.json.paymentState).toBe('paid');
  });

  test('Demo seeded board (demo-controller) carries all 4 revision CAD/SVG artifacts', async () => {
    const admin = process.env.BP_ADMIN_TOKEN;
    test.skip(!admin, 'No BP_ADMIN_TOKEN provided');

    const boards = await apiFetch('/v1/boards', { token: admin });
    expect(boards.status).toBe(200);
    const demo = (boards.json || []).find((b) => b.slug === 'demo-controller');
    test.skip(!demo, 'demo-controller not seeded on stack');

    const detail = await apiFetch(`/v1/boards/${demo.id}`, { token: admin });
    expect(detail.status).toBe(200);
    const revs = detail.json?.revisions || [];
    expect(revs.length).toBeGreaterThanOrEqual(1);
    const rev = revs.find((r) => r.tag === 'v1.0') || revs[0];

    const arts = await apiFetch(`/v1/boards/${demo.id}/revisions/${rev.id}/artifacts`, { token: admin });
    expect(arts.status).toBe(200);
    for (const kind of ['pcb_svg', 'schematic_svg', 'model_step', 'solidcraft']) {
      const found = (arts.json || []).find((a) => a.kind === kind);
      expect(found, `demo-controller missing ${kind}`).toBeTruthy();
      expect(found.sizeBytes).toBeGreaterThan(0);
    }
  });
});
