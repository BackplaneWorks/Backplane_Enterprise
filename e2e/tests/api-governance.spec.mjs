import { test, expect } from '@playwright/test';
import {
  apiFetch,
  getOrMintSessionCookie,
  isSandboxMode,
} from '../lib/api-client.mjs';

test.describe('Governance API E2E (Released Board Gate, Where-Used, Token Revocation & Gate Rules)', () => {
  test.skip(isSandboxMode(), 'API tests run against live control plane');

  test('modify_released_board gate enforces payload-bound four-eyes approval and GET /v1/boards/where-used enforces RBAC', async () => {
    const adminSession = process.env.BP_SESSION_COOKIE;
    const engToken = process.env.BP_ENGINEER_TOKEN;
    const revToken = process.env.BP_REVIEWER_TOKEN;
    test.skip(!adminSession || !engToken || !revToken, 'Requires BP_SESSION_COOKIE, BP_ENGINEER_TOKEN, and BP_REVIEWER_TOKEN');

    const ts = Date.now();
    const mpn = `MPN-WU-${ts}`;
    const board = await apiFetch('/v1/boards', {
      sessionCookie: adminSession,
      method: 'POST',
      body: {
        name: `QA RelBoard ${ts}`,
        slug: `qa-relboard-${ts}`,
        widthMm: 65,
        heightMm: 50,
        layerCount: 4,
      },
    });
    expect(board.status).toBe(201);
    const boardId = board.json.id;

    const rev = await apiFetch(`/v1/boards/${boardId}/revisions`, {
      sessionCookie: adminSession,
      method: 'POST',
      body: {
        tag: 'v1.0',
        commitSha: '1234567890abcdef1234567890abcdef12345678',
        summary: 'Released board gate revision',
        bom: [
          {
            mpn,
            manufacturer: 'Texas Instruments',
            value: 'MCU',
            footprint: 'QFN-48',
            quantity: 2,
            refdes: ['U1', 'U2'],
          },
        ],
      },
    });
    expect(rev.status).toBe(201);
    const revId = rev.json.id;

    const draftSvg = '<svg xmlns="http://www.w3.org/2000/svg"><text>v1-draft</text></svg>';
    const initArt = await apiFetch(
      `/v1/boards/${boardId}/revisions/${revId}/artifacts/pcb_svg?name=F.Cu`,
      {
        sessionCookie: adminSession,
        method: 'PUT',
        headers: { 'Content-Type': 'image/svg+xml' },
        body: draftSvg,
      },
    );
    expect([200, 201]).toContain(initArt.status);

    // Where-Used RBAC before release: internal users see it (draft), external_reviewer does not (board is internal-only)
    const wuAdmin = await apiFetch(`/v1/boards/where-used?mpn=${encodeURIComponent(mpn)}`, {
      sessionCookie: adminSession,
    });
    expect(wuAdmin.status).toBe(200);
    expect(wuAdmin.json.length).toBe(1);
    expect(wuAdmin.json[0].boardId).toBe(boardId);
    expect(wuAdmin.json[0].revisionStatus).toBe('draft');
    expect(wuAdmin.json[0].quantity).toBe(2);

    const wuEng = await apiFetch(`/v1/boards/where-used?mpn=${encodeURIComponent(mpn)}`, {
      token: engToken,
    });
    expect(wuEng.status).toBe(200);
    expect(wuEng.json.length).toBe(1);

    const wuExt = await apiFetch(`/v1/boards/where-used?mpn=${encodeURIComponent(mpn)}`, {
      token: revToken,
    });
    expect(wuExt.status).toBe(200);
    expect(wuExt.json).toEqual([]);

    // Release revision -> re-releasing returns 409 Conflict
    const relRes = await apiFetch(`/v1/boards/${boardId}/revisions/${revId}/release`, {
      sessionCookie: adminSession,
      method: 'POST',
    });
    expect(relRes.status).toBe(200);
    expect(relRes.json.status).toBe('released');

    const relAgain = await apiFetch(`/v1/boards/${boardId}/revisions/${revId}/release`, {
      sessionCookie: adminSession,
      method: 'POST',
    });
    expect(relAgain.status).toBe(409);

    const wuReleased = await apiFetch(`/v1/boards/where-used?mpn=${encodeURIComponent(mpn)}`, {
      token: engToken,
    });
    expect(wuReleased.status).toBe(200);
    expect(wuReleased.json[0].revisionStatus).toBe('released');

    // Overwriting an artifact on a released revision trips modify_released_board -> 202 pending_approval
    const approvedSvg = '<svg xmlns="http://www.w3.org/2000/svg"><text>v1-approved-patch</text></svg>';
    const gatedPut = await apiFetch(
      `/v1/boards/${boardId}/revisions/${revId}/artifacts/pcb_svg?name=F.Cu`,
      {
        token: engToken,
        method: 'PUT',
        headers: { 'Content-Type': 'image/svg+xml' },
        body: approvedSvg,
      },
    );
    expect(gatedPut.status).toBe(202);
    expect(gatedPut.json?.status).toBe('pending_approval');
    const requestId = gatedPut.json?.requestId;
    expect(requestId).toBeTruthy();

    // Artifact remains untouched while waiting on second-person approval
    const beforeApprove = await apiFetch(
      `/v1/boards/${boardId}/revisions/${revId}/artifacts/pcb_svg?name=F.Cu`,
      { token: engToken },
    );
    expect(beforeApprove.status).toBe(200);
    expect(beforeApprove.text).toContain('v1-draft');

    // Requester (engineer) cannot self-approve
    const selfApprove = await apiFetch(`/v1/admin/approvals/${requestId}/decide`, {
      token: engToken,
      method: 'POST',
      body: { decision: 'approved' },
    });
    expect(selfApprove.status).toBe(403);

    // Org Admin approves exact payload digest
    const adminApprove = await apiFetch(`/v1/admin/approvals/${requestId}/decide`, {
      sessionCookie: adminSession,
      method: 'POST',
      body: { decision: 'approved' },
    });
    expect(adminApprove.status).toBe(200);

    // Payload-binding check: submitting DIFFERENT bytes must NOT consume the approval -> 202
    const tamperedSvg = '<svg xmlns="http://www.w3.org/2000/svg"><text>tampered</text></svg>';
    const tamperedPut = await apiFetch(
      `/v1/boards/${boardId}/revisions/${revId}/artifacts/pcb_svg?name=F.Cu`,
      {
        token: engToken,
        method: 'PUT',
        headers: { 'Content-Type': 'image/svg+xml' },
        body: tamperedSvg,
      },
    );
    expect(tamperedPut.status).toBe(202);
    const tamperedReqId = tamperedPut.json?.requestId;
    expect(tamperedReqId).toBeTruthy();
    expect(tamperedReqId).not.toBe(requestId);

    // Clean up extra tampered request via admin rejection
    const cleanupReject = await apiFetch(`/v1/admin/approvals/${tamperedReqId}/decide`, {
      sessionCookie: adminSession,
      method: 'POST',
      body: { decision: 'rejected', reason: 'QA payload-binding probe cleanup' },
    });
    expect(cleanupReject.status).toBe(200);

    // Replaying the EXACT approved bytes now commits cleanly
    const replayApproved = await apiFetch(
      `/v1/boards/${boardId}/revisions/${revId}/artifacts/pcb_svg?name=F.Cu`,
      {
        token: engToken,
        method: 'PUT',
        headers: { 'Content-Type': 'image/svg+xml' },
        body: approvedSvg,
      },
    );
    expect([200, 201]).toContain(replayApproved.status);

    const afterApprove = await apiFetch(
      `/v1/boards/${boardId}/revisions/${revId}/artifacts/pcb_svg?name=F.Cu`,
      { token: engToken },
    );
    expect(afterApprove.status).toBe(200);
    expect(afterApprove.text).toContain('v1-approved-patch');
  });

  test('Admin org token inventory, forced revocation, scope-escalation block, and GET /v1/vms/usage', async () => {
    const adminSession = process.env.BP_SESSION_COOKIE;
    const adminToken = process.env.BP_ADMIN_TOKEN;
    const engToken = process.env.BP_ENGINEER_TOKEN;
    const localOidc = process.env.BP_LOCAL_OIDC === '1';
    test.skip(
      !adminSession || !adminToken || !engToken || !localOidc,
      'Requires BP_SESSION_COOKIE, BP_ADMIN_TOKEN, BP_ENGINEER_TOKEN, and BP_LOCAL_OIDC=1',
    );

    // Bearer token cannot mint another token (interactive session required)
    const tokenFromToken = await apiFetch('/v1/me/tokens', {
      token: engToken,
      method: 'POST',
      body: { name: 'qa-nested-token' },
    });
    expect(tokenFromToken.status).toBe(403);

    const engSession = await getOrMintSessionCookie('eng@acme.test');

    // Engineer session cannot escalate into admin:manage scope
    const escalate = await apiFetch('/v1/me/tokens', {
      sessionCookie: engSession,
      method: 'POST',
      body: { name: 'qa-escalate', scopes: ['admin:manage'] },
    });
    expect(escalate.status).toBe(403);

    // Empty scopes array rejected
    const emptyScopes = await apiFetch('/v1/me/tokens', {
      sessionCookie: engSession,
      method: 'POST',
      body: { name: 'qa-empty-scopes', scopes: [] },
    });
    expect(emptyScopes.status).toBe(422);

    // Valid scoped token mint (boards:read only)
    const ts = Date.now();
    const mint = await apiFetch('/v1/me/tokens', {
      sessionCookie: engSession,
      method: 'POST',
      body: { name: `qa-admin-revoke-${ts}`, scopes: ['boards:read'] },
    });
    expect(mint.status).toBe(201);
    const scopedToken = mint.json?.token;
    const tokenId = mint.json?.tokenId;
    expect(scopedToken).toBeTruthy();
    expect(tokenId).toBeTruthy();

    try {
      // Token works within granted scope, blocked outside granted scope
      const me = await apiFetch('/v1/me', { token: scopedToken });
      expect(me.status).toBe(200);
      expect(me.json.email).toBe('eng@acme.test');

      const boards = await apiFetch('/v1/boards', { token: scopedToken });
      expect(boards.status).toBe(200);

      const partsDenied = await apiFetch('/v1/librarian/parts', { token: scopedToken });
      expect(partsDenied.status).toBe(403);

      // Non-admin cannot list org tokens
      const engList = await apiFetch('/v1/admin/tokens', { token: engToken });
      expect(engList.status).toBe(403);

      // Admin lists org tokens and sees newly minted tokenId
      const orgTokens = await apiFetch('/v1/admin/tokens', { sessionCookie: adminSession });
      expect(orgTokens.status).toBe(200);
      expect(orgTokens.json.some((t) => t.id === tokenId)).toBe(true);

      // Admin bearer token cannot revoke org token (interactive session required)
      const bearerRevoke = await apiFetch(`/v1/admin/tokens/${tokenId}`, {
        token: adminToken,
        method: 'DELETE',
      });
      expect(bearerRevoke.status).toBe(403);

      // Interactive admin revokes the engineer's token -> immediate 401
      const revoke = await apiFetch(`/v1/admin/tokens/${tokenId}`, {
        sessionCookie: adminSession,
        method: 'DELETE',
      });
      expect(revoke.status).toBe(204);

      const afterRevoke = await apiFetch('/v1/me', { token: scopedToken });
      expect(afterRevoke.status).toBe(401);
    } finally {
      await apiFetch(`/v1/admin/tokens/${tokenId}`, {
        sessionCookie: adminSession,
        method: 'DELETE',
      });
    }

    // Boat VM usage endpoint is admin-gated
    const usageAdmin = await apiFetch('/v1/vms/usage', { token: adminToken });
    expect(usageAdmin.status).toBe(200);
    expect(Array.isArray(usageAdmin.json)).toBe(true);

    const usageEng = await apiFetch('/v1/vms/usage', { token: engToken });
    expect(usageEng.status).toBe(403);
  });

  test('Approval gate PATCH /v1/admin/approval-gates/{gate} validates approvers, blocks non-interactive tokens, and restores', async () => {
    const adminSession = process.env.BP_SESSION_COOKIE;
    const adminToken = process.env.BP_ADMIN_TOKEN;
    test.skip(!adminSession || !adminToken, 'Requires BP_SESSION_COOKIE and BP_ADMIN_TOKEN');

    const before = await apiFetch('/v1/admin/approval-gates', { sessionCookie: adminSession });
    expect(before.status).toBe(200);
    const orig = before.json.gates.find((g) => g.kind === 'spend_over_budget');
    expect(orig).toBeTruthy();

    try {
      // Non-interactive admin token blocked from loosening/modifying approval gates
      const tokenPatch = await apiFetch('/v1/admin/approval-gates/spend_over_budget', {
        token: adminToken,
        method: 'PATCH',
        body: { thresholdCents: 25000 },
      });
      expect(tokenPatch.status).toBe(403);

      // Unknown gate returns 404
      const unknownGate = await apiFetch('/v1/admin/approval-gates/nonexistent_gate', {
        sessionCookie: adminSession,
        method: 'PATCH',
        body: { thresholdCents: 1000 },
      });
      expect(unknownGate.status).toBe(404);

      // Enabled gate with empty approvers rejected
      const emptyApprovers = await apiFetch('/v1/admin/approval-gates/spend_over_budget', {
        sessionCookie: adminSession,
        method: 'PATCH',
        body: { enabled: true, approvers: [] },
      });
      expect([400, 422]).toContain(emptyApprovers.status);
      expect(emptyApprovers.json?.error?.code).toBeTruthy();

      // External reviewer cannot be an approver
      const extApprover = await apiFetch('/v1/admin/approval-gates/spend_over_budget', {
        sessionCookie: adminSession,
        method: 'PATCH',
        body: { approvers: ['external_reviewer'] },
      });
      expect([400, 422]).toContain(extApprover.status);

      // Valid threshold update persists cleanly
      const validPatch = await apiFetch('/v1/admin/approval-gates/spend_over_budget', {
        sessionCookie: adminSession,
        method: 'PATCH',
        body: { thresholdCents: 25000 },
      });
      expect(validPatch.status).toBe(200);
      const updatedGate = validPatch.json.gates.find((g) => g.kind === 'spend_over_budget');
      expect(updatedGate.thresholdCents).toBe(25000);
    } finally {
      await apiFetch('/v1/admin/approval-gates/spend_over_budget', {
        sessionCookie: adminSession,
        method: 'PATCH',
        body: {
          enabled: orig.enabled,
          thresholdCents: orig.thresholdCents ?? null,
          approvers: orig.approvers,
          agentsOnly: orig.agentsOnly,
        },
      });
    }
  });
});
