import { test, expect } from '@playwright/test';
import { apiFetch, BASE_URL, cookieNameForBaseUrl, isSandboxMode } from '../lib/api-client.mjs';

function rewriteMockOrigin(rawUrl, mockOrigin) {
  const u = new URL(rawUrl);
  const m = new URL(mockOrigin);
  u.protocol = m.protocol;
  u.hostname = m.hostname;
  u.port = m.port;
  return u.toString();
}

async function connectMockMailbox(provider, { sessionCookie, mockMail }) {
  const start = await apiFetch(`/v1/mail/connect/${provider}`, {
    sessionCookie,
    method: 'POST',
  });
  expect(start.status, `connect ${provider}`).toBe(200);
  const authUrl = start.json?.authorizeUrl;
  expect(authUrl).toBeTruthy();

  // Follow OAuth authorize on host mock-mail -> returns 302 back to control plane callback
  const idpRes = await fetch(rewriteMockOrigin(authUrl, mockMail), { redirect: 'manual' });
  expect([302, 303, 307]).toContain(idpRes.status);
  const cbUrl = idpRes.headers.get('location');
  expect(cbUrl).toBeTruthy();

  const cname = cookieNameForBaseUrl(BASE_URL);
  const cookiePair = sessionCookie.includes('=') ? sessionCookie : `${cname}=${sessionCookie}`;
  const cbRes = await fetch(cbUrl, {
    headers: { Cookie: cookiePair },
    redirect: 'manual',
  });
  expect([302, 303]).toContain(cbRes.status);
  expect(cbRes.headers.get('location') || '').toContain('/purchasing?mail=connected');
}

test.describe('Live Gmail & Microsoft Graph Mailbox OAuth+PKCE, DMARC Auto-Apply & Notify (Zero AWS)', () => {
  test.skip(isSandboxMode(), 'Live mailbox tests require control plane + mock-mail');

  test('Gmail & Microsoft Graph connect -> DMARC pass auto-applies shipped -> spoof quarantined -> human apply -> customer notify', async () => {
    const adminSession = process.env.BP_SESSION_COOKIE;
    const purchasing = process.env.BP_PURCHASING_TOKEN;
    const engineer = process.env.BP_ENGINEER_TOKEN;
    const mockMail = process.env.BP_MOCK_MAIL_URL;
    test.skip(
      !adminSession || !purchasing || !engineer || !mockMail,
      'Requires BP_SESSION_COOKIE, role tokens, and BP_MOCK_MAIL_URL',
    );

    const reset = await apiFetch('/_mock/reset', { baseUrl: mockMail, method: 'DELETE' });
    expect(reset.status).toBe(200);

    // Clear any prior mailbox connectors before starting clean
    const existing = await apiFetch('/v1/mail/connectors', { sessionCookie: adminSession });
    expect(existing.status).toBe(200);
    for (const c of existing.json || []) {
      await apiFetch(`/v1/mail/connectors/${c.id}`, { sessionCookie: adminSession, method: 'DELETE' });
    }

    try {
      await connectMockMailbox('google', { sessionCookie: adminSession, mockMail });
      await connectMockMailbox('microsoft', { sessionCookie: adminSession, mockMail });

      const conns = await apiFetch('/v1/mail/connectors', { sessionCookie: adminSession });
      expect(conns.status).toBe(200);
      expect(conns.json.length).toBeGreaterThanOrEqual(2);
      const googleConn = conns.json.find((c) => c.provider === 'gmail');
      expect(googleConn).toBeTruthy();
      expect(conns.json.some((c) => c.provider === 'microsoft_graph')).toBe(true);

      // Create & place an order linked to jlcpcb.com without Stripe payment requirement
      const ts = Date.now();
      const order = await apiFetch('/v1/orders', {
        token: purchasing,
        method: 'POST',
        body: {
          title: `QA Mail Sync Order ${ts}`,
          boardName: 'StickHub',
          quantity: 10,
          currency: 'USD',
          totalCents: 12500,
          vendorName: 'JLCPCB',
          vendorDomain: 'jlcpcb.com',
          customerEmail: 'customer@acme.test',
          paymentRequired: false,
        },
      });
      expect(order.status).toBe(201);
      const orderId = order.json.id;
      const orderNumber = order.json.orderNumber;

      for (const nextState of ['quote_requested', 'pending_approval']) {
        const tr = await apiFetch(`/v1/orders/${orderId}/transition`, {
          token: purchasing,
          method: 'POST',
          body: { state: nextState },
        });
        expect(tr.status).toBe(200);
      }

      // Purchasing requests ordered -> 202 approval; admin four-eyes approves; purchasing places
      const reqPlace = await apiFetch(`/v1/orders/${orderId}/transition`, {
        token: purchasing,
        method: 'POST',
        body: { state: 'ordered' },
      });
      expect(reqPlace.status).toBe(202);
      const approvalId = reqPlace.json.approvalRequestId;
      expect(approvalId).toBeTruthy();

      const approve = await apiFetch(`/v1/admin/approvals/${approvalId}/decide`, {
        sessionCookie: adminSession,
        method: 'POST',
        body: { decision: 'approved', reason: 'QA mailbox sync approval' },
      });
      expect(approve.status).toBe(200);

      const placed = await apiFetch(`/v1/orders/${orderId}/transition`, {
        token: purchasing,
        method: 'POST',
        body: { state: 'ordered' },
      });
      expect(placed.status).toBe(200);
      expect(placed.json.state).toBe('ordered');

      // Inject DMARC-verified shipped message + spoofed delivered message into mock Gmail inbox
      const tracking = '1Z999AA10123456784';
      const verifiedIn = await apiFetch('/_mock/inbox/google', {
        baseUrl: mockMail,
        method: 'POST',
        body: {
          from: 'JLCPCB Orders <orders@jlcpcb.com>',
          subject: `Order ${orderNumber} shipped`,
          authResults: 'mx.google.com; dmarc=pass header.from=jlcpcb.com; dkim=pass header.d=jlcpcb.com',
          text: `Your order ${orderNumber} has shipped via UPS tracking ${tracking}.`,
        },
      });
      expect(verifiedIn.status).toBe(201);

      const spoofIn = await apiFetch('/_mock/inbox/google', {
        baseUrl: mockMail,
        method: 'POST',
        body: {
          from: 'Attacker <spoof@evil.test>',
          subject: `Order ${orderNumber} delivered`,
          authResults: 'mx.google.com; dmarc=fail header.from=evil.test',
          text: `Order ${orderNumber} was delivered to the dock.`,
        },
      });
      expect(spoofIn.status).toBe(201);

      // Sync Google connector -> verified shipped auto-applies, spoof stays quarantined
      const sync = await apiFetch(`/v1/mail/connectors/${googleConn.id}/sync`, {
        sessionCookie: adminSession,
        method: 'POST',
      });
      expect(sync.status).toBe(200);
      expect(sync.json.fetched).toBeGreaterThanOrEqual(2);
      expect(sync.json.stored).toBeGreaterThanOrEqual(2);
      expect(sync.json.applied).toBe(1);

      const afterSync = await apiFetch(`/v1/orders/${orderId}`, { token: purchasing });
      expect(afterSync.status).toBe(200);
      expect(afterSync.json.state).toBe('shipped');
      expect(afterSync.json.trackingNumber).toBe(tracking);

      // RBAC: engineer cannot read order mail events; purchasing can
      const engMail = await apiFetch(`/v1/orders/${orderId}/mail`, { token: engineer });
      expect(engMail.status).toBe(403);

      const buyMail = await apiFetch(`/v1/orders/${orderId}/mail`, { token: purchasing });
      expect(buyMail.status).toBe(200);
      const quarantined = (buyMail.json || []).find((m) => m.sender.includes('spoof@evil.test'));
      expect(quarantined).toBeTruthy();
      expect(quarantined.senderVerified).toBe(false);
      expect(quarantined.applied).toBe(false);
      expect(quarantined.proposedState).toBe('delivered');

      // Human operator reviews and explicitly applies the quarantined proposal
      const manualApply = await apiFetch(`/v1/mail/events/${quarantined.id}/apply`, {
        sessionCookie: adminSession,
        method: 'POST',
      });
      expect(manualApply.status).toBe(200);
      expect(manualApply.json.state).toBe('delivered');

      // Notify customer -> sent via connected mock mailbox and captured in /_mock/sent
      const notify = await apiFetch(`/v1/mail/orders/${orderId}/notify`, {
        sessionCookie: adminSession,
        method: 'POST',
        body: { message: 'QA confirmed board delivery.' },
      });
      expect(notify.status).toBe(204);

      const sent = await apiFetch('/_mock/sent', { baseUrl: mockMail });
      expect(sent.status).toBe(200);
      expect((sent.json?.sent || []).length).toBeGreaterThanOrEqual(1);
    } finally {
      const curr = await apiFetch('/v1/mail/connectors', { sessionCookie: adminSession });
      if (curr.status === 200) {
        for (const c of curr.json || []) {
          await apiFetch(`/v1/mail/connectors/${c.id}`, { sessionCookie: adminSession, method: 'DELETE' });
        }
      }
    }
  });
});
