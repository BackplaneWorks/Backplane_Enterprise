import type {
  BulkPermissionsOut,
  BulkPermissionsReq,
  CapabilityCategory,
  CapabilityDefinition,
  EffectiveCapability,
  EffectiveUserPolicy,
  EffortLevel,
  OrgGovernancePolicy,
  OrgUser,
  OverrideState,
  ResolutionSource,
  RiskLevel,
  Role,
  SeatTier,
  UserPermissionOverrides,
  UserPermissionsOut,
  UserPolicyConstraints,
} from '../types/domain';

export const CATEGORY_META: Record<
  CapabilityCategory,
  { label: string; shortLabel: string; description: string }
> = {
  ai_models: {
    label: 'AI Providers & Models',
    shortLabel: 'AI & Models',
    description: 'Model access, reasoning effort ceilings, and provider routing.',
  },
  tools_execution: {
    label: 'Tools & Execution',
    shortLabel: 'Tools & Exec',
    description: 'Shell execution, file writes, MCP servers, custom skills, and web fetch.',
  },
  git_code: {
    label: 'Git & Code Governance',
    shortLabel: 'Git & Code',
    description: 'Repositories, pushes, force-push protection, branch merges, and pull requests.',
  },
  machines_compute: {
    label: 'Machines, Remote & Cloud Compute',
    shortLabel: 'Cloud & Bots',
    description: 'Machine pairing, remote /far access, managed browser, Cloud Hubs, and bots.',
  },
  data_secrets_collab: {
    label: 'Data, Secrets & Collaboration',
    shortLabel: 'Data & Secrets',
    description: 'Shared rooms, external sharing, vault secrets, and secret injection.',
  },
  hardware_admin: {
    label: 'Hardware, Orders & Org Admin',
    shortLabel: 'Hardware & Admin',
    description: 'Part library, boards, ECOs, orders, mail, audit logs, billing, and org admin.',
  },
};

export const CATEGORY_ORDER: readonly CapabilityCategory[] = [
  'ai_models',
  'tools_execution',
  'git_code',
  'machines_compute',
  'data_secrets_collab',
  'hardware_admin',
];

const R = (
  org_admin: boolean,
  engineer: boolean,
  librarian: boolean,
  purchasing: boolean,
  external_reviewer: boolean,
): Record<Role, boolean> => ({
  org_admin,
  engineer,
  librarian,
  purchasing,
  external_reviewer,
});

const cap = (
  id: string,
  category: CapabilityCategory,
  label: string,
  description: string,
  riskLevel: RiskLevel,
  botOnlyAllowed: boolean,
  roleDefaults: Record<Role, boolean>,
  denialHint: string,
): CapabilityDefinition => ({
  id,
  category,
  categoryLabel: CATEGORY_META[category].label,
  label,
  description,
  riskLevel,
  botOnlyAllowed,
  roleDefaults,
  denialHint,
});

/**
 * Exact 44-capability catalog mirroring `crates/bp-ent-core/src/user_policy.rs`.
 * In live mode, `GET /v1/admin/permissions/catalog` hydrates the server catalog;
 * this list serves as the deterministic fallback for sandbox & offline tests.
 */
export const CAPABILITY_CATALOG: readonly CapabilityDefinition[] = [
  // ---- AI Providers & Models (3) ----
  cap('ai.llm.use', 'ai_models', 'Use AI models', 'Invoke approved LLM providers and models through org policy.', 'low', true, R(true, true, true, false, false), 'AI model access is disabled for your account by organization policy.'),
  cap('ai.models.high_effort', 'ai_models', 'High / max reasoning effort', 'Allow high-effort and extended-thinking model runs.', 'medium', true, R(true, true, false, false, false), 'Extended reasoning effort is capped for your account.'),
  cap('ai.models.external_providers', 'ai_models', 'Non-ZDR external providers', 'Route to hosted providers outside self-hosted/ZDR boundaries.', 'high', false, R(true, true, true, false, false), 'External model providers are blocked by organization policy.'),

  // ---- Tools & Execution (9) ----
  cap('tools.shell.exec', 'tools_execution', 'Shell & command execution', 'Run terminal commands and scripts inside workspaces.', 'critical', false, R(true, true, false, false, false), 'Shell execution is denied for your account by your organization administrator.'),
  cap('tools.files.write', 'tools_execution', 'File write & edit', 'Create or modify files in repositories and local workspaces.', 'medium', false, R(true, true, true, false, false), 'File modification is restricted to read-only for your account.'),
  cap('tools.files.delete', 'tools_execution', 'File delete', 'Delete files or directories from repositories and workspaces.', 'high', false, R(true, true, false, false, false), 'File deletion is disabled for your account.'),
  cap('tools.mcp.use', 'tools_execution', 'Use approved MCP servers', 'Call tools exposed by org-approved MCP servers.', 'medium', true, R(true, true, true, true, false), 'MCP server tool calls are disabled for your account.'),
  cap('tools.mcp.register_personal', 'tools_execution', 'Register custom MCP servers', 'Connect personal or external MCP servers beyond org defaults.', 'high', false, R(true, true, false, false, false), 'Registering personal MCP servers is blocked by organization policy.'),
  cap('tools.skills.run', 'tools_execution', 'Run agent skills', 'Execute bundled and approved organization agent skills.', 'low', true, R(true, true, true, true, false), 'Running agent skills is disabled for your account.'),
  cap('tools.skills.install', 'tools_execution', 'Install custom skills', 'Install non-bundled or git-sourced agent skills and scripts.', 'high', false, R(true, true, false, false, false), 'Installing custom skills is disabled for your account.'),
  cap('tools.web.search', 'tools_execution', 'Web search', 'Search external documentation and component catalogs.', 'low', true, R(true, true, true, true, false), 'Outbound web search is disabled for your account.'),
  cap('tools.web.fetch', 'tools_execution', 'Web HTTP fetch', 'Fetch external URLs and datasheets governed by webpolicy.', 'medium', true, R(true, true, true, true, false), 'Outbound web fetch is disabled for your account.'),

  // ---- Git & Code Governance (5) ----
  cap('git.repo.read', 'git_code', 'Read repositories', 'Clone and browse organization git repositories.', 'low', true, R(true, true, true, true, true), 'Repository read access is not enabled for your account.'),
  cap('git.push', 'git_code', 'Git push to branches', 'Push commits to non-protected feature and working branches.', 'medium', false, R(true, true, false, false, false), 'Git push is disabled for your account.'),
  cap('git.force_push', 'git_code', 'Force-push git history', 'Rewrite remote branch history with force-push.', 'critical', false, R(false, false, false, false, false), 'Force-push is permanently blocked by organization policy.'),
  cap('git.branch.merge', 'git_code', 'Merge branches & PRs', 'Merge approved pull requests into protected branches.', 'high', false, R(true, true, false, false, false), 'Merging into protected branches is restricted for your account.'),
  cap('git.pr.create', 'git_code', 'Create pull requests', 'Open pull requests and submit code changes for review.', 'low', false, R(true, true, true, false, false), 'Pull request creation is disabled for your account.'),

  // ---- Machines, Remote & Cloud Compute (8) ----
  cap('machines.pair', 'machines_compute', 'Pair desktop machines', 'Link local workstations and lab machines to the org relay.', 'high', false, R(true, true, true, false, false), 'Machine pairing requires a Full Enterprise seat and pairing permission.'),
  cap('machines.remote_far', 'machines_compute', 'Remote /far access', 'Connect to paired remote machines over the encrypted /far tunnel.', 'high', false, R(true, true, false, false, false), 'Remote /far access is disabled for your account.'),
  cap('machines.remote_browser', 'machines_compute', 'Remote managed browser', 'Launch and drive hosted browser sessions for testing and research.', 'medium', false, R(true, true, false, false, false), 'Remote browser automation is disabled for your account.'),
  cap('compute.vm.use', 'machines_compute', 'Use assigned Cloud Hub', 'Wake and connect to assigned cloud MicroVMs.', 'medium', false, R(true, true, true, false, false), 'Cloud Hub access is disabled for your account.'),
  cap('compute.vm.manage', 'machines_compute', 'Provision & manage Cloud Hubs', 'Create, reassign, toggle always-on, and delete org Cloud Hubs.', 'high', false, R(true, false, false, false, false), 'Cloud Hub fleet management requires Org Admin or explicit grant.'),
  cap('compute.bots.operate', 'machines_compute', 'Operate persistent bots', 'Start, stop, and interact with persistent cloud bots.', 'medium', true, R(true, true, false, false, false), 'Persistent bot operation is disabled for your account.'),
  cap('compute.bots.manage', 'machines_compute', 'Publish & edit org bots', 'Create, configure, and publish shared organization bots.', 'high', false, R(true, false, false, false, false), 'Publishing shared bots requires Full Seat and BotsManage permission.'),
  cap('compute.bots.grant', 'machines_compute', 'Grant bot capabilities', 'Approve elevated capability grants for autonomous bots.', 'critical', false, R(true, false, false, false, false), 'Granting bot capabilities requires interactive Org Admin approval.'),

  // ---- Data, Secrets & Collaboration (5) ----
  cap('collab.rooms.use', 'data_secrets_collab', 'Shared rooms & swarms', 'Participate in multi-user rooms and collaborative agent swarms.', 'low', true, R(true, true, true, true, false), 'Shared rooms and swarm collaboration are disabled for your account.'),
  cap('collab.files.share_external', 'data_secrets_collab', 'External file & artifact share', 'Generate public or external share links for files and artifacts.', 'critical', false, R(false, false, false, false, false), 'External file sharing is hard-disabled across this organization.'),
  cap('secrets.read', 'data_secrets_collab', 'Read vault secrets', 'Use personal vault secrets and org secrets shared with your role.', 'high', true, R(true, true, true, true, false), 'Secret vault read access is disabled for your account.'),
  cap('secrets.inject', 'data_secrets_collab', 'Inject secrets into runs', 'Inject vaulted credentials into sandboxed command environments.', 'high', true, R(true, true, false, false, false), 'Secret injection into runtime commands is disabled for your account.'),
  cap('secrets.manage', 'data_secrets_collab', 'Manage org secrets', 'Create, rotate, share, and delete organization-wide secrets.', 'critical', false, R(true, false, false, false, false), 'Managing organization secrets requires Org Admin or explicit grant.'),

  // ---- Hardware, Orders & Org Admin (14) ----
  cap('parts.read', 'hardware_admin', 'Read part library', 'Browse the private KiCad HTTP part library and footprints.', 'low', true, R(true, true, true, true, false), 'Part library read access is not enabled for your account.'),
  cap('parts.write', 'hardware_admin', 'Create & edit draft parts', 'Add symbols, footprints, and draft components to the library.', 'medium', false, R(true, true, true, false, false), 'Editing library parts is not enabled for your account.'),
  cap('parts.release', 'hardware_admin', 'Release & obsolete parts', 'Promote parts to Released status or mark parts Obsolete.', 'high', false, R(true, false, true, false, false), 'Releasing parts requires Librarian or an explicit per-user grant.'),
  cap('boards.read', 'hardware_admin', 'Read boards & schematics', 'View schematics, PCB layouts, and revision diffs.', 'low', true, R(true, true, true, true, true), 'Board read access is not enabled for your account.'),
  cap('boards.comment', 'hardware_admin', 'Review & pin comments', 'Post pin-drop design comments and review feedback.', 'low', true, R(true, true, true, true, true), 'Commenting on boards is disabled for your account.'),
  cap('boards.write', 'hardware_admin', 'Edit boards & open ECOs', 'Push design revisions and create Engineering Change Orders.', 'high', false, R(true, true, false, false, false), 'Editing boards and opening ECOs requires Full Seat write permission.'),
  cap('orders.read', 'hardware_admin', 'View orders & BOM pricing', 'Read fabrication orders, BOMs, and vendor quotes.', 'low', false, R(true, true, false, true, false), 'Order and BOM visibility is not enabled for your account.'),
  cap('orders.write', 'hardware_admin', 'Draft orders & quotes', 'Create draft fabrication orders and request vendor quotes.', 'medium', false, R(true, true, false, true, false), 'Drafting fabrication orders is not enabled for your account.'),
  cap('orders.approve', 'hardware_admin', 'Approve purchase orders', 'Approve and release fabrication purchase orders.', 'critical', false, R(true, false, false, true, false), 'Purchase order approval requires Purchasing or Org Admin permission.'),
  cap('mail.manage', 'hardware_admin', 'Manage order mailboxes', 'Connect mailboxes and sync vendor order status emails.', 'high', false, R(true, false, false, true, false), 'Mailbox management is restricted for your account.'),
  cap('audit.read', 'hardware_admin', 'Read audit log', 'Inspect the hash-chained organization audit trail.', 'medium', false, R(true, false, false, false, false), 'Audit log access is restricted to Org Admins and granted auditors.'),
  cap('audit.export', 'hardware_admin', 'Export audit logs', 'Download CSV/JSON exports of the immutable audit log.', 'high', false, R(true, false, false, false, false), 'Exporting audit logs is disabled for your account.'),
  cap('billing.manage', 'hardware_admin', 'Manage billing & seats', 'Change subscription plans, seat counts, and payment methods.', 'critical', false, R(true, false, false, false, false), 'Billing management is restricted to authorized billing administrators.'),
  cap('admin.manage', 'hardware_admin', 'Organization & member admin', 'Manage SSO, roles, per-user permissions, policies, and encryption keys.', 'critical', false, R(true, false, false, false, false), 'Organization administration requires an active Org Admin session.'),
];

export const CAPABILITY_BY_ID: ReadonlyMap<string, CapabilityDefinition> = new Map(
  CAPABILITY_CATALOG.map((c) => [c.id, c]),
);

export const EMPTY_GOVERNANCE_POLICY: OrgGovernancePolicy = {
  hardDeniedCapabilities: [],
  maxEffort: null,
  monthlySpendCapCents: null,
  monthlyTokenCap: null,
  monthlyComputeCreditCap: null,
  mcpAllowlist: [],
  mcpDenylist: [],
  webDomainAllowlist: [],
  webDomainDenylist: [],
};

export const EMPTY_CONSTRAINTS: UserPolicyConstraints = {
  allowedProviders: null,
  allowedModels: null,
  maxEffort: null,
  monthlySpendCapCents: null,
  monthlyTokenCap: null,
  monthlyComputeCreditCap: null,
  mcpAllowlist: null,
  mcpDenylist: [],
  webDomainAllowlist: null,
  webDomainDenylist: [],
};

export const ALL_PROVIDERS = [
  'anthropic',
  'openai',
  'google',
  'aws_bedrock',
  'azure_openai',
  'self_hosted',
] as const;

export const EFFORT_LABELS: Record<EffortLevel, string> = {
  low: 'Low',
  medium: 'Medium',
  high: 'High',
  max: 'Max (uncapped)',
};

export const SEAT_TIER_LABELS: Record<SeatTier, { name: string; price: string; badge: string }> = {
  enterprise_full: {
    name: 'Full Enterprise Seat',
    price: '$49/mo',
    badge: 'Full · $49/mo',
  },
  bot_only: {
    name: 'Persistent Bot Tier',
    price: '$5/mo',
    badge: 'Bot-Only · $5/mo',
  },
};

export function normalizeSeatTier(raw?: string | null): SeatTier {
  return raw === 'bot_only' ? 'bot_only' : 'enterprise_full';
}

export function isSensitiveRisk(risk: RiskLevel): boolean {
  return risk === 'high' || risk === 'critical';
}

export function sourceDisplayLabel(source: ResolutionSource, role: Role): string {
  switch (source) {
    case 'org_hard_deny':
      return 'Org hard-deny';
    case 'seat_tier':
      return 'Bot-only tier';
    case 'user_override_allow':
      return 'User override (Allow)';
    case 'user_override_deny':
      return 'User override (Deny)';
    case 'token_scope':
      return 'Token scope';
    case 'role_default':
      return `${role.replace('_', ' ')} default`;
  }
}

export function createDefaultOverrides(): UserPermissionOverrides {
  return {
    capabilities: {},
    constraints: { ...EMPTY_CONSTRAINTS, mcpDenylist: [], webDomainDenylist: [] },
  };
}

/**
 * Mirrors Rust `user_policy::resolve_effective_policy` fail-closed precedence:
 * 1. Org hard-deny
 * 2. Seat tier (`bot_only` $5/mo blocks non-bot capabilities)
 * 3. Per-user override (`allow` | `deny`)
 * 4. Role default (fail-closed false if unknown)
 */
export function resolveEffectiveCapabilityLocal(
  capDef: CapabilityDefinition,
  role: Role,
  seatTier: SeatTier,
  overrides: UserPermissionOverrides,
  governancePolicy: OrgGovernancePolicy,
  roleDefaultsMap?: Record<Role, Set<string>>,
): EffectiveCapability {
  const roleDefault = roleDefaultsMap
    ? roleDefaultsMap[role]?.has(capDef.id) ?? false
    : capDef.roleDefaults?.[role] ?? false;
  const userOverride = overrides.capabilities[capDef.id];
  const state: OverrideState = userOverride ?? 'inherit';
  const orgHardDenied =
    Boolean(capDef.orgHardDenied) ||
    governancePolicy.hardDeniedCapabilities.includes(capDef.id);
  const seatTierBlocked = seatTier === 'bot_only' && !capDef.botOnlyAllowed;

  if (orgHardDenied) {
    return {
      id: capDef.id,
      allowed: false,
      source: 'org_hard_deny',
      state,
      roleDefault,
      ...(userOverride ? { userOverride } : {}),
      orgHardDenied: true,
      seatTierBlocked,
      explanation: `Denied by organization hard-deny policy. Per-user allow overrides cannot bypass this rule.`,
    };
  }

  if (seatTierBlocked) {
    return {
      id: capDef.id,
      allowed: false,
      source: 'seat_tier',
      state,
      roleDefault,
      ...(userOverride ? { userOverride } : {}),
      orgHardDenied: false,
      seatTierBlocked: true,
      explanation: `Blocked by Persistent Bot-Only tier ($5/mo). Upgrade to Enterprise Full ($49/mo) to enable ${capDef.label}.`,
    };
  }

  if (userOverride === 'deny') {
    return {
      id: capDef.id,
      allowed: false,
      source: 'user_override_deny',
      state: 'deny',
      roleDefault,
      userOverride: 'deny',
      orgHardDenied: false,
      seatTierBlocked: false,
      explanation: `Explicitly denied by per-user override, overriding the ${role.replace('_', ' ')} default (${roleDefault ? 'Allow' : 'Deny'}).`,
    };
  }

  if (userOverride === 'allow') {
    return {
      id: capDef.id,
      allowed: true,
      source: 'user_override_allow',
      state: 'allow',
      roleDefault,
      userOverride: 'allow',
      orgHardDenied: false,
      seatTierBlocked: false,
      explanation: `Explicitly allowed by per-user override, overriding the ${role.replace('_', ' ')} default (${roleDefault ? 'Allow' : 'Deny'}).`,
    };
  }

  return {
    id: capDef.id,
    allowed: roleDefault,
    source: 'role_default',
    state: 'inherit',
    roleDefault,
    orgHardDenied: false,
    seatTierBlocked: false,
    explanation: `Inherited from ${role.replace('_', ' ')} role default (${roleDefault ? 'Allow' : 'Deny'}).`,
  };
}

export function resolveEffectivePolicyLocal(
  role: Role,
  seatTier: SeatTier,
  overrides: UserPermissionOverrides,
  governancePolicy: OrgGovernancePolicy,
  catalog: readonly CapabilityDefinition[] = CAPABILITY_CATALOG,
  roleDefaultsMap?: Record<Role, Set<string>>,
): EffectiveUserPolicy {
  const capabilities = catalog.map((c) =>
    resolveEffectiveCapabilityLocal(c, role, seatTier, overrides, governancePolicy, roleDefaultsMap),
  );
  const allowedCapabilities = capabilities.filter((c) => c.allowed).map((c) => c.id);
  return {
    role,
    seatTier,
    allowedCapabilities,
    capabilities,
    constraints: {
      allowedProviders: overrides.constraints.allowedProviders ?? ['anthropic', 'openai', 'google'],
      allowedModels: overrides.constraints.allowedModels ?? null,
      maxEffort: overrides.constraints.maxEffort ?? governancePolicy.maxEffort ?? null,
      monthlySpendCapCents:
        overrides.constraints.monthlySpendCapCents ?? governancePolicy.monthlySpendCapCents ?? null,
      monthlyTokenCap:
        overrides.constraints.monthlyTokenCap ?? governancePolicy.monthlyTokenCap ?? null,
      monthlyComputeCreditCap:
        overrides.constraints.monthlyComputeCreditCap ??
        governancePolicy.monthlyComputeCreditCap ??
        null,
      mcpAllowlist: overrides.constraints.mcpAllowlist ?? null,
      mcpDenylist: [
        ...new Set([...governancePolicy.mcpDenylist, ...overrides.constraints.mcpDenylist]),
      ],
      webDomainAllowlist: overrides.constraints.webDomainAllowlist ?? null,
      webDomainDenylist: [
        ...new Set([
          ...governancePolicy.webDomainDenylist,
          ...overrides.constraints.webDomainDenylist,
        ]),
      ],
    },
  };
}

export function buildUserPermissionsOut(
  user: OrgUser,
  overrides: UserPermissionOverrides,
  governancePolicy: OrgGovernancePolicy,
  catalog: readonly CapabilityDefinition[] = CAPABILITY_CATALOG,
  roleDefaultsMap?: Record<Role, Set<string>>,
): UserPermissionsOut {
  const seatTier = normalizeSeatTier(user.seatTier);
  const effective = resolveEffectivePolicyLocal(
    user.role,
    seatTier,
    overrides,
    governancePolicy,
    catalog,
    roleDefaultsMap,
  );
  return {
    user: { ...user, seatTier },
    overrides,
    effective,
  };
}

export interface PermissionDiffItem {
  id: string;
  label: string;
  category: string;
  before: string;
  after: string;
  sensitive: boolean;
  privilegeDrop: boolean;
  privilegeGain: boolean;
}

export function computeUserDiff(
  before: { role: Role; seatTier: SeatTier; overrides: UserPermissionOverrides },
  after: { role: Role; seatTier: SeatTier; overrides: UserPermissionOverrides },
  governancePolicy: OrgGovernancePolicy,
  catalog: readonly CapabilityDefinition[] = CAPABILITY_CATALOG,
  roleDefaultsMap?: Record<Role, Set<string>>,
): PermissionDiffItem[] {
  const diffs: PermissionDiffItem[] = [];

  if (before.role !== after.role) {
    diffs.push({
      id: 'role',
      label: 'Base Role',
      category: 'Identity',
      before: before.role,
      after: after.role,
      sensitive: after.role === 'org_admin' || before.role === 'org_admin',
      privilegeDrop: before.role === 'org_admin' && after.role !== 'org_admin',
      privilegeGain: before.role !== 'org_admin' && after.role === 'org_admin',
    });
  }

  if (before.seatTier !== after.seatTier) {
    diffs.push({
      id: 'seatTier',
      label: 'Seat Tier',
      category: 'Billing & Compute',
      before: SEAT_TIER_LABELS[before.seatTier].badge,
      after: SEAT_TIER_LABELS[after.seatTier].badge,
      sensitive: false,
      privilegeDrop: before.seatTier === 'enterprise_full' && after.seatTier === 'bot_only',
      privilegeGain: before.seatTier === 'bot_only' && after.seatTier === 'enterprise_full',
    });
  }

  for (const c of catalog) {
    const bState: OverrideState = before.overrides.capabilities[c.id] ?? 'inherit';
    const aState: OverrideState = after.overrides.capabilities[c.id] ?? 'inherit';
    if (bState !== aState) {
      const bEff = resolveEffectiveCapabilityLocal(
        c,
        before.role,
        before.seatTier,
        before.overrides,
        governancePolicy,
        roleDefaultsMap,
      );
      const aEff = resolveEffectiveCapabilityLocal(
        c,
        after.role,
        after.seatTier,
        after.overrides,
        governancePolicy,
        roleDefaultsMap,
      );
      diffs.push({
        id: `cap:${c.id}`,
        label: `${c.label} (${c.id})`,
        category: CATEGORY_META[c.category]?.shortLabel ?? c.category,
        before: `${bState} → ${bEff.allowed ? 'Allow' : 'Deny'}`,
        after: `${aState} → ${aEff.allowed ? 'Allow' : 'Deny'}`,
        sensitive: isSensitiveRisk(c.riskLevel) && aEff.allowed,
        privilegeDrop: bEff.allowed && !aEff.allowed,
        privilegeGain: !bEff.allowed && aEff.allowed,
      });
    }
  }

  const bc = before.overrides.constraints;
  const ac = after.overrides.constraints;
  const fmtCents = (v?: number | null) =>
    v === undefined || v === null ? 'Org default' : `$${(v / 100).toFixed(2)}/mo`;

  if ((bc.monthlySpendCapCents ?? null) !== (ac.monthlySpendCapCents ?? null)) {
    diffs.push({
      id: 'quota:spend',
      label: 'Monthly AI Spend Cap',
      category: 'Quotas',
      before: fmtCents(bc.monthlySpendCapCents),
      after: fmtCents(ac.monthlySpendCapCents),
      sensitive: false,
      privilegeDrop:
        ac.monthlySpendCapCents != null &&
        (bc.monthlySpendCapCents == null || ac.monthlySpendCapCents < bc.monthlySpendCapCents),
      privilegeGain:
        ac.monthlySpendCapCents == null ||
        (bc.monthlySpendCapCents != null && ac.monthlySpendCapCents > bc.monthlySpendCapCents),
    });
  }

  if ((bc.maxEffort ?? null) !== (ac.maxEffort ?? null)) {
    diffs.push({
      id: 'quota:effort',
      label: 'Max Reasoning Effort',
      category: 'Quotas',
      before: bc.maxEffort ? EFFORT_LABELS[bc.maxEffort] : 'Org default',
      after: ac.maxEffort ? EFFORT_LABELS[ac.maxEffort] : 'Org default',
      sensitive: false,
      privilegeDrop: ac.maxEffort != null && ac.maxEffort !== 'max',
      privilegeGain: ac.maxEffort == null || ac.maxEffort === 'max',
    });
  }

  if ((bc.monthlyComputeCreditCap ?? null) !== (ac.monthlyComputeCreditCap ?? null)) {
    diffs.push({
      id: 'quota:compute',
      label: 'Monthly Compute Credit Cap',
      category: 'Quotas',
      before:
        bc.monthlyComputeCreditCap == null ? 'Org default' : `${bc.monthlyComputeCreditCap} cr/mo`,
      after:
        ac.monthlyComputeCreditCap == null ? 'Org default' : `${ac.monthlyComputeCreditCap} cr/mo`,
      sensitive: false,
      privilegeDrop:
        ac.monthlyComputeCreditCap != null &&
        (bc.monthlyComputeCreditCap == null ||
          ac.monthlyComputeCreditCap < bc.monthlyComputeCreditCap),
      privilegeGain: false,
    });
  }

  const listEq = (a?: string[] | null, b?: string[] | null) =>
    JSON.stringify(a ?? []) === JSON.stringify(b ?? []);

  if (!listEq(bc.allowedProviders, ac.allowedProviders)) {
    diffs.push({
      id: 'quota:providers',
      label: 'Allowed AI Providers',
      category: 'Quotas',
      before: bc.allowedProviders?.length ? bc.allowedProviders.join(', ') : 'Org default',
      after: ac.allowedProviders?.length ? ac.allowedProviders.join(', ') : 'Org default',
      sensitive: false,
      privilegeDrop: Boolean(ac.allowedProviders?.length),
      privilegeGain: false,
    });
  }

  if (!listEq(bc.webDomainAllowlist, ac.webDomainAllowlist)) {
    diffs.push({
      id: 'quota:webAllow',
      label: 'Web Domain Allowlist',
      category: 'Web Policy',
      before: bc.webDomainAllowlist?.join(', ') || 'Org default',
      after: ac.webDomainAllowlist?.join(', ') || 'Org default',
      sensitive: false,
      privilegeDrop: Boolean(ac.webDomainAllowlist?.length),
      privilegeGain: false,
    });
  }

  if (!listEq(bc.webDomainDenylist, ac.webDomainDenylist)) {
    diffs.push({
      id: 'quota:webDeny',
      label: 'Web Domain Denylist',
      category: 'Web Policy',
      before: bc.webDomainDenylist.join(', ') || 'None',
      after: ac.webDomainDenylist.join(', ') || 'None',
      sensitive: false,
      privilegeDrop: ac.webDomainDenylist.length > bc.webDomainDenylist.length,
      privilegeGain: false,
    });
  }

  if (!listEq(bc.mcpAllowlist, ac.mcpAllowlist)) {
    diffs.push({
      id: 'quota:mcpAllow',
      label: 'MCP Server Allowlist',
      category: 'Tools & Exec',
      before: bc.mcpAllowlist?.join(', ') || 'Org default',
      after: ac.mcpAllowlist?.join(', ') || 'Org default',
      sensitive: false,
      privilegeDrop: Boolean(ac.mcpAllowlist?.length),
      privilegeGain: false,
    });
  }

  if (!listEq(bc.mcpDenylist, ac.mcpDenylist)) {
    diffs.push({
      id: 'quota:mcpDeny',
      label: 'MCP Server Denylist',
      category: 'Tools & Exec',
      before: bc.mcpDenylist.join(', ') || 'None',
      after: ac.mcpDenylist.join(', ') || 'None',
      sensitive: false,
      privilegeDrop: ac.mcpDenylist.length > bc.mcpDenylist.length,
      privilegeGain: false,
    });
  }

  return diffs;
}

/**
 * Convert server `BulkPermissionsOut` (from `dryRun: true`) into diff modal items.
 */
export function bulkResponseToDiffItems(
  res: BulkPermissionsOut,
  catalogMap: ReadonlyMap<string, CapabilityDefinition> = CAPABILITY_BY_ID,
): PermissionDiffItem[] {
  const out: PermissionDiffItem[] = [];
  for (const item of res.items) {
    if (item.roleBefore !== item.roleAfter) {
      out.push({
        id: `bulk:${item.userId}:role`,
        label: `${item.email} · Base Role`,
        category: 'Bulk Identity',
        before: item.roleBefore,
        after: item.roleAfter,
        sensitive: item.roleAfter === 'org_admin' || item.roleBefore === 'org_admin',
        privilegeDrop: item.privilegesDropped,
        privilegeGain: item.roleAfter === 'org_admin' && item.roleBefore !== 'org_admin',
      });
    }
    if (item.seatTierBefore !== item.seatTierAfter) {
      out.push({
        id: `bulk:${item.userId}:tier`,
        label: `${item.email} · Seat Tier`,
        category: 'Bulk Tier',
        before: SEAT_TIER_LABELS[item.seatTierBefore].badge,
        after: SEAT_TIER_LABELS[item.seatTierAfter].badge,
        sensitive: false,
        privilegeDrop: item.seatTierBefore === 'enterprise_full' && item.seatTierAfter === 'bot_only',
        privilegeGain: item.seatTierBefore === 'bot_only' && item.seatTierAfter === 'enterprise_full',
      });
    }
    for (const d of item.diff) {
      const def = catalogMap.get(d.capability);
      const bSrc = (d.beforeSource ?? 'role_default').replace(/_/g, ' ');
      const aSrc = (d.afterSource ?? 'role_default').replace(/_/g, ' ');
      out.push({
        id: `bulk:${item.userId}:${d.capability}`,
        label: `${item.email} · ${def?.label ?? d.capability} (${d.capability})`,
        category: def ? CATEGORY_META[def.category].shortLabel : 'Bulk Capability',
        before: `${d.beforeAllowed ? 'Allow' : 'Deny'} (${bSrc})`,
        after: `${d.afterAllowed ? 'Allow' : 'Deny'} (${aSrc})`,
        sensitive: Boolean(def && isSensitiveRisk(def.riskLevel) && d.afterAllowed),
        privilegeDrop: d.beforeAllowed && !d.afterAllowed,
        privilegeGain: !d.beforeAllowed && d.afterAllowed,
      });
    }
  }
  return out;
}

/**
 * Local sandbox simulation of `POST /v1/admin/permissions/bulk` with `dryRun: true`.
 */
export function simulateBulkDryRunLocal(
  req: BulkPermissionsReq,
  users: OrgUser[],
  records: Record<string, UserPermissionsOut>,
  governancePolicy: OrgGovernancePolicy,
  catalog: readonly CapabilityDefinition[] = CAPABILITY_CATALOG,
  roleDefaultsMap?: Record<Role, Set<string>>,
): BulkPermissionsOut {
  const items = req.userIds
    .map((uid) => {
      const u = users.find((x) => x.id === uid);
      if (!u) return null;
      const cur =
        records[uid] ??
        buildUserPermissionsOut(u, createDefaultOverrides(), governancePolicy, catalog, roleDefaultsMap);
      const roleBefore = cur.user.role;
      const roleAfter = req.role ?? roleBefore;
      const tierBefore = normalizeSeatTier(cur.user.seatTier);
      const tierAfter = req.seatTier ?? tierBefore;
      const nextCaps = req.resetOverrides ? {} : { ...cur.overrides.capabilities };
      if (req.capabilityOverrides) {
        for (const [k, v] of Object.entries(req.capabilityOverrides)) {
          if (v === 'inherit') delete nextCaps[k];
          else nextCaps[k] = v;
        }
      }
      const nextOverrides: UserPermissionOverrides = {
        capabilities: nextCaps,
        constraints: req.resetOverrides
          ? { ...EMPTY_CONSTRAINTS, mcpDenylist: [], webDomainDenylist: [] }
          : cur.overrides.constraints,
      };
      const effAfter = resolveEffectivePolicyLocal(
        roleAfter,
        tierAfter,
        nextOverrides,
        governancePolicy,
        catalog,
        roleDefaultsMap,
      );
      const diff = cur.effective.capabilities
        .map((b) => {
          const a = effAfter.capabilities.find((x) => x.id === b.id);
          if (!a || (b.allowed === a.allowed && b.source === a.source)) return null;
          return {
            capability: b.id,
            beforeAllowed: b.allowed,
            afterAllowed: a.allowed,
            beforeSource: b.source,
            afterSource: a.source,
          };
        })
        .filter((x): x is NonNullable<typeof x> => x !== null);
      const privilegesDropped =
        diff.some((d) => d.beforeAllowed && !d.afterAllowed) || roleBefore !== roleAfter;
      return {
        userId: u.id,
        email: u.email,
        roleBefore,
        roleAfter,
        seatTierBefore: tierBefore,
        seatTierAfter: tierAfter,
        privilegesDropped,
        diff,
      };
    })
    .filter((x): x is NonNullable<typeof x> => x !== null);

  return {
    dryRun: Boolean(req.dryRun),
    updatedCount: items.length,
    items,
  };
}

/**
 * Guard against removing `admin.manage` from the last active Org Admin in the tenant.
 */
export function wouldLockOutLastAdmin(
  targetUserId: string,
  nextRole: Role,
  nextSeatTier: SeatTier,
  nextOverrides: UserPermissionOverrides,
  users: OrgUser[],
  records: Record<string, UserPermissionsOut>,
  governancePolicy: OrgGovernancePolicy,
  catalog: readonly CapabilityDefinition[] = CAPABILITY_CATALOG,
  roleDefaultsMap?: Record<Role, Set<string>>,
): boolean {
  const adminCap = catalog.find((c) => c.id === 'admin.manage') ?? CAPABILITY_BY_ID.get('admin.manage');
  if (!adminCap) return false;
  let remainingAdmins = 0;
  for (const u of users) {
    if (u.status !== 'active') continue;
    if (u.id === targetUserId) {
      const eff = resolveEffectiveCapabilityLocal(
        adminCap,
        nextRole,
        nextSeatTier,
        nextOverrides,
        governancePolicy,
        roleDefaultsMap,
      );
      if (eff.allowed) remainingAdmins++;
    } else {
      const rec = records[u.id];
      const allowed = rec
        ? rec.effective.allowedCapabilities.includes('admin.manage')
        : resolveEffectiveCapabilityLocal(
            adminCap,
            u.role,
            normalizeSeatTier(u.seatTier),
            createDefaultOverrides(),
            governancePolicy,
            roleDefaultsMap,
          ).allowed;
      if (allowed) remainingAdmins++;
    }
  }
  return remainingAdmins === 0;
}
