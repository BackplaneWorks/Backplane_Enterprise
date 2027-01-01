import { apiRequest } from './client';
import type {
  ApprovalGate,
  ApprovalGatesResponse,
  AuditEntry,
  AuthProviderOption,
  BillingSummary,
  BoardDiffEntry,
  BoardProject,
  BoatVm,
  BomLine,
  BridgeConfig,
  BridgeDeliverySummary,
  BulkPermissionsOut,
  BulkPermissionsReq,
  CreateBridgeRequest,
  CreateBridgeResponse,
  EcoRecord,
  IdpConfig,
  NewIdpRequest,
  IdpProviderKind,
  KeyInfo,
  LibraryPart,
  LlmPolicy,
  MailConnector,
  McpSkillPolicy,
  OrderEmailEvent,
  OrderRecord,
  OrderState,
  OrgGovernancePolicy,
  OrgUser,
  PartLifecycle,
  PendingApproval,
  PermissionsCatalogOut,
  PermissionsMatrixOut,
  PinComment,
  Principal,
  Role,
  RotateBridgeSecretResponse,
  SeatTier,
  UpdateUserPermissionsReq,
  UserPermissionsOut,
} from '../types/domain';

export interface StartOAuthResponse {
  authorizeUrl: string;
}

export interface CreateTokenResponse {
  tokenId?: string;
  token: string;
  tokenPrefix: string;
  expiresAt: string;
}

export interface HttpLibTokenSummary {
  id: string;
  label: string;
  tokenPrefix: string;
  userId: string;
  createdAt: string;
  expiresAt?: string | null;
  revokedAt?: string | null;
}

/**
 * `/v1/admin/audit/verify`. The control plane answers `{ ok, entries, headSeq, headHash, error }`;
 * `valid`/`count` are the older field names and are still accepted.
 */
export interface AuditVerifyResponse {
  ok?: boolean;
  entries?: number;
  headSeq?: number;
  headHash?: string;
  error?: string | null;
  valid?: boolean;
  count?: number;
}

export interface CheckoutSessionResponse {
  checkoutUrl: string;
}

export const api = {
  // Auth & Me
  getMe: () => apiRequest<Principal>('/v1/me'),
  listAuthProviders: (orgSlug: string) =>
    apiRequest<AuthProviderOption[]>(
      `/v1/auth/providers?org=${encodeURIComponent(orgSlug)}`,
    ),
  startOAuth: (payload: {
    orgSlug: string;
    provider?: IdpProviderKind;
    idpId?: string;
    returnTo?: string;
  }) =>
    apiRequest<StartOAuthResponse>('/v1/auth/oauth/start', {
      method: 'POST',
      body: payload,
    }),
  logout: () => apiRequest<void>('/v1/auth/logout', { method: 'POST' }),

  // Co-Development (Boards, Pin Comments, ECOs)
  listBoards: () => apiRequest<BoardProject[]>('/v1/boards'),
  createBoard: (payload: {
    name: string;
    slug: string;
    description: string;
    widthMm: number;
    heightMm: number;
    layerCount: number;
  }) => apiRequest<BoardProject>('/v1/boards', { method: 'POST', body: payload }),
  /** Share a board with (or hide it from) external reviewers. Audited server-side. */
  setBoardExternalAccess: (boardId: string, externalAccess: boolean) =>
    apiRequest<BoardProject>(`/v1/boards/${encodeURIComponent(boardId)}`, {
      method: 'PATCH',
      body: { externalAccess },
    }),
  diffRevisions: (boardId: string, from: string, to: string) =>
    apiRequest<BoardDiffEntry[]>(
      `/v1/boards/${encodeURIComponent(boardId)}/diff?from=${encodeURIComponent(from)}&to=${encodeURIComponent(to)}`,
    ),
  addPinComment: (
    boardId: string,
    payload: Omit<PinComment, 'id' | 'boardId' | 'authorEmail' | 'resolved' | 'createdAt'>,
  ) =>
    apiRequest<PinComment>(`/v1/boards/${encodeURIComponent(boardId)}/comments`, {
      method: 'POST',
      body: payload,
    }),
  resolvePinComment: (boardId: string, commentId: string) =>
    apiRequest<PinComment>(
      `/v1/boards/${encodeURIComponent(boardId)}/comments/${encodeURIComponent(commentId)}/resolve`,
      { method: 'POST' },
    ),
  reopenPinComment: (boardId: string, commentId: string) =>
    apiRequest<PinComment>(
      `/v1/boards/${encodeURIComponent(boardId)}/comments/${encodeURIComponent(commentId)}/reopen`,
      { method: 'POST' },
    ),
  createEco: (boardId: string, payload: { title: string; rationale: string }) =>
    apiRequest<EcoRecord>(`/v1/boards/${encodeURIComponent(boardId)}/ecos`, {
      method: 'POST',
      body: payload,
    }),
  transitionEco: (boardId: string, ecoId: string, status: EcoRecord['status']) =>
    apiRequest<EcoRecord>(
      `/v1/boards/${encodeURIComponent(boardId)}/ecos/${encodeURIComponent(ecoId)}/transition`,
      { method: 'POST', body: { status } },
    ),

  // Web Librarian & Private KiCad HTTP Library
  listParts: (query?: string) =>
    apiRequest<LibraryPart[]>(
      query ? `/v1/librarian/parts?q=${encodeURIComponent(query)}` : '/v1/librarian/parts',
    ),
  createPart: (
    payload: Omit<LibraryPart, 'id' | 'whereUsed' | 'updatedAt'>,
  ) =>
    apiRequest<LibraryPart>('/v1/librarian/parts', {
      method: 'POST',
      body: payload,
    }),
  updatePartLifecycle: (partId: string, lifecycle: PartLifecycle) =>
    apiRequest<LibraryPart>(
      `/v1/librarian/parts/${encodeURIComponent(partId)}/lifecycle`,
      {
        method: 'POST',
        body: { lifecycle },
      },
    ),
  mintHttpLibToken: (tenantSlug: string, label: string) =>
    apiRequest<CreateTokenResponse>(
      `/v1/httplib/${encodeURIComponent(tenantSlug)}/tokens`,
      {
        method: 'POST',
        body: { label },
      },
    ),
  listHttpLibTokens: (tenantSlug: string) =>
    apiRequest<HttpLibTokenSummary[]>(
      `/v1/httplib/${encodeURIComponent(tenantSlug)}/tokens`,
    ),
  revokeHttpLibToken: (tenantSlug: string, tokenId: string) =>
    apiRequest<void>(
      `/v1/httplib/${encodeURIComponent(tenantSlug)}/tokens/${encodeURIComponent(tokenId)}`,
      { method: 'DELETE' },
    ),

  // Purchasing, BOM, Encrypted Orders & Mail
  listBom: (boardId: string) =>
    apiRequest<BomLine[]>(`/v1/orders/bom/${encodeURIComponent(boardId)}`),
  swapBomAlternate: (bomLineId: string, mpn: string) =>
    apiRequest<BomLine>(`/v1/orders/bom/lines/${encodeURIComponent(bomLineId)}/swap`, {
      method: 'POST',
      body: { mpn },
    }),
  listOrders: () => apiRequest<OrderRecord[]>('/v1/orders'),
  createOrder: (payload: {
    title: string;
    boardName: string;
    quantity: number;
    currency: string;
    totalCents: number;
    vendorName: string;
    fabReference: string;
    quoteNotes: string;
    paymentRequired: boolean;
    customerEmail?: string;
  }) => apiRequest<OrderRecord>('/v1/orders', { method: 'POST', body: payload }),
  transitionOrder: (orderId: string, state: OrderState) =>
    apiRequest<OrderRecord>(`/v1/orders/${encodeURIComponent(orderId)}/transition`, {
      method: 'POST',
      body: { state },
    }),
  createOrderCheckout: (orderId: string) =>
    apiRequest<CheckoutSessionResponse>(
      `/v1/billing/orders/${encodeURIComponent(orderId)}/checkout`,
      { method: 'POST' },
    ),
  listMailConnectors: () => apiRequest<MailConnector[]>('/v1/mail/connectors'),
  connectMailbox: (provider: 'google' | 'microsoft') =>
    apiRequest<StartOAuthResponse>(`/v1/mail/connect/${provider}`, { method: 'POST' }),
  listOrderEmails: () => apiRequest<OrderEmailEvent[]>('/v1/mail/events'),
  applyEmailStatus: (eventId: string) =>
    apiRequest<OrderRecord>(`/v1/mail/events/${encodeURIComponent(eventId)}/apply`, {
      method: 'POST',
    }),
  sendCustomerUpdate: (orderId: string, message: string) =>
    apiRequest<void>(`/v1/mail/orders/${encodeURIComponent(orderId)}/notify`, {
      method: 'POST',
      body: { message },
    }),

  // Boat VMs (Zero-Tailscale Relay)
  listBoatVms: () => apiRequest<BoatVm[]>('/v1/vms'),
  wakeBoatVm: (vmId: string) =>
    apiRequest<BoatVm>(`/v1/vms/${encodeURIComponent(vmId)}/wake`, { method: 'POST' }),
  stopBoatVm: (vmId: string) =>
    apiRequest<BoatVm>(`/v1/vms/${encodeURIComponent(vmId)}/stop`, { method: 'POST' }),
  deleteCloudHub: (vmId: string) =>
    apiRequest<{ deleted: boolean; id: string }>(`/v1/vms/${encodeURIComponent(vmId)}`, { method: 'DELETE' }),
  unlinkDesktopHub: (vmId: string) =>
    apiRequest<{ unlinked: boolean }>(`/v1/machines/desktop/${encodeURIComponent(vmId)}/unlink`, { method: 'POST' }),
  /** Undo an admin's unlink: lets that person link desktop hubs again. */
  allowDesktopHubs: (userId: string) =>
    apiRequest<{ allowed: boolean; userId: string }>('/v1/machines/desktop/allow', { method: 'POST', body: { userId } }),

  // Admin Governance, Audit, KMS & Stripe Billing
  listUsers: () => apiRequest<OrgUser[]>('/v1/admin/users'),
  updateUserRole: (userId: string, role: Role) =>
    apiRequest<OrgUser>(`/v1/admin/users/${encodeURIComponent(userId)}/role`, {
      method: 'PATCH',
      body: { role },
    }),
  inviteUser: (payload: { email: string; displayName: string; role: Role }) =>
    apiRequest<OrgUser>('/v1/admin/users', { method: 'POST', body: payload }),
  setUserStatus: (userId: string, status: 'active' | 'suspended') =>
    apiRequest<OrgUser>(`/v1/admin/users/${encodeURIComponent(userId)}/status`, {
      method: 'PATCH',
      body: { status },
    }),
  deleteUser: (userId: string) =>
    apiRequest<void>(`/v1/admin/users/${encodeURIComponent(userId)}`, { method: 'DELETE' }),
  // Per-User Permissions & Governance (exact Rust bp-ent-api contract)
  getPermissionCatalog: () =>
    apiRequest<PermissionsCatalogOut>('/v1/admin/permissions/catalog'),
  getGovernancePolicy: () =>
    apiRequest<OrgGovernancePolicy>('/v1/admin/governance-policy'),
  getPermissionMatrix: () =>
    apiRequest<PermissionsMatrixOut>('/v1/admin/permissions/matrix'),
  getUserPermissions: (userId: string) =>
    apiRequest<UserPermissionsOut>(
      `/v1/admin/users/${encodeURIComponent(userId)}/permissions`,
    ),
  updateUserPermissions: (userId: string, payload: UpdateUserPermissionsReq) =>
    apiRequest<UserPermissionsOut>(
      `/v1/admin/users/${encodeURIComponent(userId)}/permissions`,
      { method: 'PUT', body: payload },
    ),
  updateUserSeatTier: (userId: string, seatTier: SeatTier, reason?: string) =>
    apiRequest<OrgUser>(
      `/v1/admin/users/${encodeURIComponent(userId)}/seat-tier`,
      { method: 'PATCH', body: { seatTier, ...(reason ? { reason } : {}) } },
    ),
  resetUserPermissions: (userId: string) =>
    apiRequest<UserPermissionsOut>(
      `/v1/admin/users/${encodeURIComponent(userId)}/permissions`,
      { method: 'DELETE' },
    ),
  bulkUpdatePermissions: (payload: BulkPermissionsReq) =>
    apiRequest<BulkPermissionsOut>('/v1/admin/permissions/bulk', {
      method: 'POST',
      body: payload,
    }),
  listPermissionAuditLogs: (params?: {
    actionPrefix?: string;
    target?: string;
    q?: string;
    before?: number;
    limit?: number;
  }) => {
    const qs = new URLSearchParams();
    if (params?.actionPrefix) qs.set('actionPrefix', params.actionPrefix);
    if (params?.target) qs.set('target', params.target);
    if (params?.q) qs.set('q', params.q);
    if (params?.before !== undefined) qs.set('before', String(params.before));
    if (params?.limit) qs.set('limit', String(params.limit));
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return apiRequest<AuditEntry[]>(`/v1/admin/audit${suffix}`);
  },
  listIdps: () => apiRequest<IdpConfig[]>('/v1/admin/idp'),
  createIdp: (payload: NewIdpRequest) =>
    apiRequest<IdpConfig>('/v1/admin/idp', { method: 'POST', body: payload }),
  deleteIdp: (idpId: string) =>
    apiRequest<void>(`/v1/admin/idp/${encodeURIComponent(idpId)}`, { method: 'DELETE' }),
  getLlmPolicy: () => apiRequest<LlmPolicy>('/v1/admin/llm-policy'),
  updateLlmPolicy: (policy: LlmPolicy) =>
    apiRequest<LlmPolicy>('/v1/admin/llm-policy', {
      method: 'PUT',
      body: policy,
    }),
  getMcpSkillPolicy: () => apiRequest<McpSkillPolicy>('/v1/admin/mcp-skill-policy'),
  updateMcpSkillPolicy: (policy: McpSkillPolicy) =>
    apiRequest<McpSkillPolicy>('/v1/admin/mcp-skill-policy', {
      method: 'PUT',
      body: policy,
    }),
  getPolicy: () =>
    apiRequest<{ llmPolicy: LlmPolicy; approvalGates: unknown; mcpSkillPolicy: McpSkillPolicy }>('/v1/policy'),
  listApprovalGates: () => apiRequest<ApprovalGatesResponse>('/v1/admin/approval-gates'),
  toggleApprovalGate: (gateId: string, enabled: boolean) =>
    apiRequest<ApprovalGate>(`/v1/admin/approval-gates/${encodeURIComponent(gateId)}`, {
      method: 'PATCH',
      body: { enabled },
    }),
  listPendingApprovals: () => apiRequest<PendingApproval[]>('/v1/admin/approvals'),
  decideApproval: (
    approvalId: string,
    decision: 'approved' | 'rejected',
    reason?: string,
    scope?: 'once' | 'until_time' | 'this_project',
    until?: string,
  ) => {
    const body: Record<string, unknown> = { decision };
    if (reason) body.reason = reason;
    if (scope && scope !== 'once') body.scope = scope;
    if (until) body.until = until;
    return apiRequest<PendingApproval>(
      `/v1/admin/approvals/${encodeURIComponent(approvalId)}/decide`,
      { method: 'POST', body },
    );
  },
  listAuditLogs: () => apiRequest<AuditEntry[]>('/v1/admin/audit'),
  verifyAuditChain: () =>
    apiRequest<AuditVerifyResponse>('/v1/admin/audit/verify'),
  getKeyInfo: () => apiRequest<KeyInfo>('/v1/admin/keys'),
  rotateTenantDek: () => apiRequest<KeyInfo>('/v1/admin/keys/rotate', { method: 'POST' }),
  getBillingSummary: () => apiRequest<BillingSummary>('/v1/billing/summary'),
  startSeatsCheckout: (seats: number) =>
    apiRequest<CheckoutSessionResponse>('/v1/billing/checkout', { method: 'POST', body: { seats } }),
  openBillingPortal: () =>
    apiRequest<CheckoutSessionResponse>('/v1/billing/portal', { method: 'POST' }),

  // External Bridges & Comms (Slack, Teams, Discord, Dots/Grok Webhook, A2A Peer)
  listBridges: () => apiRequest<BridgeConfig[]>('/v1/bridges'),
  createBridge: (payload: CreateBridgeRequest) =>
    apiRequest<CreateBridgeResponse>('/v1/bridges', {
      method: 'POST',
      body: payload,
    }),
  updateBridge: (
    bridgeId: string,
    payload: Partial<
      Pick<
        BridgeConfig,
        'name' | 'enabled' | 'direction' | 'targetUrl' | 'subscribedEvents' | 'rateLimitRpm' | 'peerEnabled' | 'peerScopes'
      >
    >,
  ) =>
    apiRequest<BridgeConfig>(`/v1/bridges/${encodeURIComponent(bridgeId)}`, {
      method: 'PATCH',
      body: payload,
    }),
  deleteBridge: (bridgeId: string) =>
    apiRequest<void>(`/v1/bridges/${encodeURIComponent(bridgeId)}`, { method: 'DELETE' }),
  rotateBridgeSecret: (bridgeId: string) =>
    apiRequest<RotateBridgeSecretResponse>(
      `/v1/bridges/${encodeURIComponent(bridgeId)}/rotate-secret`,
      { method: 'POST' },
    ),
  testBridge: (bridgeId: string) =>
    apiRequest<BridgeDeliverySummary>(`/v1/bridges/${encodeURIComponent(bridgeId)}/test`, {
      method: 'POST',
    }),
  listBridgeDeliveries: (bridgeId: string) =>
    apiRequest<BridgeDeliverySummary[]>(`/v1/bridges/${encodeURIComponent(bridgeId)}/deliveries`),
};
