import type {
  CapabilityCategory,
  CapabilityDefinition,
  EffectiveCapability,
  EffortLevel,
  OrgUser,
  OverrideState,
  Role,
  SeatTier,
  UserPermissionQuotas,
  UserPermissionRecord,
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
  tools_exec: {
    label: 'Tools & Execution',
    shortLabel: 'Tools & Exec',
    description: 'Shell execution, file writes, MCP servers, custom skills, and web fetch.',
  },
  git_code: {
    label: 'Git & Code Governance',
    shortLabel: 'Git & Code',
    description: 'Repositories, branch pushes, merges, PRs, boards, and part library releases.',
  },
  machines_cloud: {
    label: 'Machines, Remote & Cloud',
    shortLabel: 'Cloud & Bots',
    description: 'Machine pairing, remote access, browser relay, cloud hubs, and persistent bots.',
  },
  data_governance: {
    label: 'Data, Secrets & Governance',
    shortLabel: 'Data & Admin',
    description: 'Shared rooms, external sharing, secrets vault, purchasing, audit, and org admin.',
  },
};

export const CATEGORY_ORDER: readonly CapabilityCategory[] = [
  'ai_models',
  'tools_exec',
  'git_code',
  'machines_cloud',
  'data_governance',
];

const ALL_ROLES = (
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

export const CAPABILITY_CATALOG: readonly CapabilityDefinition[] = [
  // ---- AI Providers & Models ----
  {
    key: 'llm:use',
    category: 'ai_models',
    label: 'Use AI models',
    description: 'Invoke approved LLM providers and models through the org policy.',
    botOnlyAllowed: true,
    roleDefaults: ALL_ROLES(true, true, true, false, false),
    denialHint: 'AI model access is disabled for your account by organization policy.',
  },
  {
    key: 'llm:high_effort',
    category: 'ai_models',
    label: 'High / max reasoning effort',
    description: 'Allow high-effort and extended-thinking model runs.',
    botOnlyAllowed: true,
    roleDefaults: ALL_ROLES(true, true, false, false, false),
    denialHint: 'Extended reasoning effort is capped for your account. Switch to standard effort.',
  },
  {
    key: 'llm:external_providers',
    category: 'ai_models',
    label: 'Non-ZDR external providers',
    description: 'Use providers outside the org Zero-Data-Retention allowlist.',
    sensitive: true,
    botOnlyAllowed: false,
    roleDefaults: ALL_ROLES(false, false, false, false, false),
    denialHint: 'External non-ZDR model providers are blocked by organization policy.',
  },

  // ---- Tools & Execution ----
  {
    key: 'tools:shell',
    category: 'tools_exec',
    label: 'Shell & command execution',
    description: 'Run terminal commands and scripts inside workspaces and sandboxes.',
    sensitive: true,
    botOnlyAllowed: true,
    roleDefaults: ALL_ROLES(true, true, false, false, false),
    denialHint: 'Shell execution is denied for your account by your organization administrator.',
  },
  {
    key: 'tools:file_write',
    category: 'tools_exec',
    label: 'File write & delete',
    description: 'Create, modify, or delete files in repositories and local workspaces.',
    botOnlyAllowed: true,
    roleDefaults: ALL_ROLES(true, true, true, false, false),
    denialHint: 'File modification is restricted to read-only for your account.',
  },
  {
    key: 'mcp:user_servers',
    category: 'tools_exec',
    label: 'Custom MCP servers',
    description: 'Connect user-configured MCP tool servers beyond org defaults.',
    sensitive: true,
    botOnlyAllowed: true,
    roleDefaults: ALL_ROLES(true, true, false, false, false),
    denialHint: 'User-configured MCP servers are blocked by organization policy.',
  },
  {
    key: 'skills:custom',
    category: 'tools_exec',
    label: 'Install & run custom skills',
    description: 'Add or execute non-bundled agent skills and skill scripts.',
    sensitive: true,
    botOnlyAllowed: true,
    roleDefaults: ALL_ROLES(true, true, false, false, false),
    denialHint: 'Installing or running custom skills is disabled for your account.',
  },
  {
    key: 'web:fetch',
    category: 'tools_exec',
    label: 'Web search & HTTP fetch',
    description: 'Query external documentation, datasheets, and URLs via webpolicy.',
    botOnlyAllowed: true,
    roleDefaults: ALL_ROLES(true, true, true, true, false),
    denialHint: 'Outbound web search and fetch are disabled for your account.',
  },

  // ---- Git & Code Governance ----
  {
    key: 'boards:read',
    category: 'git_code',
    label: 'Read boards & repos',
    description: 'View schematics, PCB layouts, revisions, and source repositories.',
    botOnlyAllowed: true,
    roleDefaults: ALL_ROLES(true, true, true, true, true),
    denialHint: 'Repository and board read access is not enabled for your account.',
  },
  {
    key: 'boards:comment',
    category: 'git_code',
    label: 'Review & pin comments',
    description: 'Post pin-drop design comments and review feedback.',
    botOnlyAllowed: true,
    roleDefaults: ALL_ROLES(true, true, true, true, true),
    denialHint: 'Commenting on boards and reviews is disabled for your account.',
  },
  {
    key: 'boards:write',
    category: 'git_code',
    label: 'Edit boards & open ECOs',
    description: 'Push design revisions and create Engineering Change Orders.',
    botOnlyAllowed: false,
    roleDefaults: ALL_ROLES(true, true, false, false, false),
    denialHint: 'Editing boards and opening ECOs requires Full Seat write permission.',
  },
  {
    key: 'git:push',
    category: 'git_code',
    label: 'Git push to branches',
    description: 'Push commits to non-protected feature and working branches.',
    botOnlyAllowed: true,
    roleDefaults: ALL_ROLES(true, true, false, false, false),
    denialHint: 'Git push is disabled for your account.',
  },
  {
    key: 'git:pr_create',
    category: 'git_code',
    label: 'Create pull requests',
    description: 'Open pull requests and submit changes for review.',
    botOnlyAllowed: true,
    roleDefaults: ALL_ROLES(true, true, true, false, false),
    denialHint: 'Pull request creation is disabled for your account.',
  },
  {
    key: 'git:merge',
    category: 'git_code',
    label: 'Merge branches & PRs',
    description: 'Merge approved branches into main or release branches.',
    sensitive: true,
    botOnlyAllowed: false,
    roleDefaults: ALL_ROLES(true, true, false, false, false),
    denialHint: 'Merging into protected branches is restricted for your account.',
  },
  {
    key: 'git:force_push',
    category: 'git_code',
    label: 'Force-push git history',
    description: 'Rewrite remote branch history with force-push.',
    sensitive: true,
    botOnlyAllowed: false,
    roleDefaults: ALL_ROLES(false, false, false, false, false),
    denialHint: 'Force-push is permanently blocked by organization policy.',
  },
  {
    key: 'parts:read',
    category: 'git_code',
    label: 'Read part library',
    description: 'Browse the private KiCad HTTP part library and footprints.',
    botOnlyAllowed: true,
    roleDefaults: ALL_ROLES(true, true, true, true, false),
    denialHint: 'Part library read access is not enabled for your account.',
  },
  {
    key: 'parts:write',
    category: 'git_code',
    label: 'Create & edit draft parts',
    description: 'Add symbols, footprints, and draft components to the library.',
    botOnlyAllowed: false,
    roleDefaults: ALL_ROLES(true, true, true, false, false),
    denialHint: 'Editing library parts is not enabled for your account.',
  },
  {
    key: 'parts:release',
    category: 'git_code',
    label: 'Release & obsolete parts',
    description: 'Promote parts to Released status or mark parts Obsolete.',
    sensitive: true,
    botOnlyAllowed: false,
    roleDefaults: ALL_ROLES(true, false, true, false, false),
    denialHint: 'Releasing parts requires Librarian or an explicit per-user grant.',
  },

  // ---- Machines, Remote & Cloud Compute ----
  {
    key: 'machines:pair',
    category: 'machines_cloud',
    label: 'Pair desktop machines',
    description: 'Link local workstations and lab machines to the org relay.',
    botOnlyAllowed: false,
    roleDefaults: ALL_ROLES(true, true, true, false, false),
    denialHint: 'Machine pairing requires a Full Enterprise seat and pairing permission.',
  },
  {
    key: 'remote:far',
    category: 'machines_cloud',
    label: 'Remote /far access',
    description: 'Connect to paired remote machines over the encrypted /far tunnel.',
    sensitive: true,
    botOnlyAllowed: false,
    roleDefaults: ALL_ROLES(true, true, false, false, false),
    denialHint: 'Remote /far access is disabled for your account.',
  },
  {
    key: 'remote:browser',
    category: 'machines_cloud',
    label: 'Remote managed browser',
    description: 'Launch and drive hosted browser sessions for web research and testing.',
    botOnlyAllowed: true,
    roleDefaults: ALL_ROLES(true, true, false, false, false),
    denialHint: 'Remote browser automation is disabled for your account.',
  },
  {
    key: 'vm:use',
    category: 'machines_cloud',
    label: 'Use assigned Cloud Hub',
    description: 'Wake, connect to, and work inside assigned cloud MicroVMs.',
    botOnlyAllowed: true,
    roleDefaults: ALL_ROLES(true, true, true, false, false),
    denialHint: 'Cloud Hub access is disabled for your account.',
  },
  {
    key: 'vm:manage',
    category: 'machines_cloud',
    label: 'Provision & manage Cloud Hubs',
    description: 'Create, reassign, toggle always-on, and delete org Cloud Hubs.',
    sensitive: true,
    botOnlyAllowed: false,
    roleDefaults: ALL_ROLES(true, false, false, false, false),
    denialHint: 'Cloud Hub fleet management requires Org Admin or explicit grant.',
  },
  {
    key: 'bots:operate',
    category: 'machines_cloud',
    label: 'Operate persistent bots',
    description: 'Start, stop, and interact with persistent cloud bots.',
    botOnlyAllowed: true,
    roleDefaults: ALL_ROLES(true, true, false, false, false),
    denialHint: 'Persistent bot operation is disabled for your account.',
  },
  {
    key: 'bots:manage',
    category: 'machines_cloud',
    label: 'Publish & edit org bots',
    description: 'Create, configure, and publish shared organization bots.',
    sensitive: true,
    botOnlyAllowed: false,
    roleDefaults: ALL_ROLES(true, false, false, false, false),
    denialHint: 'Publishing shared bots requires Full Seat and BotsManage permission.',
  },
  {
    key: 'bots:grant',
    category: 'machines_cloud',
    label: 'Grant bot capabilities',
    description: 'Approve elevated capability grants for autonomous bots.',
    sensitive: true,
    botOnlyAllowed: false,
    roleDefaults: ALL_ROLES(true, false, false, false, false),
    denialHint: 'Granting bot capabilities requires interactive Org Admin approval.',
  },

  // ---- Data, Secrets & Governance ----
  {
    key: 'rooms:shared',
    category: 'data_governance',
    label: 'Shared rooms & swarms',
    description: 'Participate in multi-user rooms and collaborative agent swarms.',
    botOnlyAllowed: true,
    roleDefaults: ALL_ROLES(true, true, true, true, false),
    denialHint: 'Shared rooms and swarm collaboration are disabled for your account.',
  },
  {
    key: 'files:external_share',
    category: 'data_governance',
    label: 'External file & artifact share',
    description: 'Generate public or external share links for files and artifacts.',
    sensitive: true,
    botOnlyAllowed: false,
    roleDefaults: ALL_ROLES(false, false, false, false, false),
    denialHint: 'External file sharing is hard-disabled across this organization.',
  },
  {
    key: 'secrets:read',
    category: 'data_governance',
    label: 'Read & inject vault secrets',
    description: 'Use personal vault secrets and org secrets shared with your role.',
    sensitive: true,
    botOnlyAllowed: true,
    roleDefaults: ALL_ROLES(true, true, true, true, false),
    denialHint: 'Secret vault access is disabled for your account.',
  },
  {
    key: 'secrets:manage',
    category: 'data_governance',
    label: 'Manage org secrets',
    description: 'Create, rotate, share, and delete organization-wide secrets.',
    sensitive: true,
    botOnlyAllowed: false,
    roleDefaults: ALL_ROLES(true, false, false, false, false),
    denialHint: 'Managing organization secrets requires Org Admin or explicit grant.',
  },
  {
    key: 'orders:read',
    category: 'data_governance',
    label: 'View orders & BOM pricing',
    description: 'Read fabrication orders, BOMs, and vendor quotes.',
    botOnlyAllowed: false,
    roleDefaults: ALL_ROLES(true, true, false, true, false),
    denialHint: 'Order and BOM visibility is not enabled for your account.',
  },
  {
    key: 'orders:approve',
    category: 'data_governance',
    label: 'Approve purchase orders',
    description: 'Approve and release fabrication purchase orders.',
    sensitive: true,
    botOnlyAllowed: false,
    roleDefaults: ALL_ROLES(true, false, false, true, false),
    denialHint: 'Purchase order approval requires Purchasing or Org Admin permission.',
  },
  {
    key: 'audit:read',
    category: 'data_governance',
    label: 'Read audit log',
    description: 'Inspect the hash-chained organization audit trail.',
    botOnlyAllowed: false,
    roleDefaults: ALL_ROLES(true, false, false, false, false),
    denialHint: 'Audit log access is restricted to Org Admins and granted auditors.',
  },
  {
    key: 'audit:export',
    category: 'data_governance',
    label: 'Export audit logs',
    description: 'Download CSV/JSON exports of the immutable audit log.',
    sensitive: true,
    botOnlyAllowed: false,
    roleDefaults: ALL_ROLES(true, false, false, false, false),
    denialHint: 'Exporting audit logs is disabled for your account.',
  },
  {
    key: 'billing:manage',
    category: 'data_governance',
    label: 'Manage billing & seats',
    description: 'Change subscription plans, seat counts, and payment methods.',
    sensitive: true,
    botOnlyAllowed: false,
    roleDefaults: ALL_ROLES(true, false, false, false, false),
    denialHint: 'Billing management is restricted to authorized billing administrators.',
  },
  {
    key: 'admin:manage',
    category: 'data_governance',
    label: 'Organization & member admin',
    description: 'Manage SSO, roles, per-user permissions, policies, and encryption keys.',
    sensitive: true,
    botOnlyAllowed: false,
    roleDefaults: ALL_ROLES(true, false, false, false, false),
    denialHint: 'Organization administration requires an active Org Admin session.',
  },
];

export const CAPABILITY_BY_KEY: ReadonlyMap<string, CapabilityDefinition> = new Map(
  CAPABILITY_CATALOG.map((c) => [c.key, c]),
);

export const DEFAULT_QUOTAS: UserPermissionQuotas = {
  monthlySpendCapCents: null,
  effortCap: null,
  computeHoursCap: null,
  allowedProviders: null,
  webDomainAllowlist: [],
  webDomainDenylist: [],
  mcpServerAllowlist: [],
  mcpServerDenylist: [],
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
  full: {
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

export function createDefaultRecord(user: OrgUser): UserPermissionRecord {
  return {
    userId: user.id,
    role: user.role,
    seatTier: user.seatTier ?? 'full',
    overrides: {},
    overrideMeta: {},
    quotas: { ...DEFAULT_QUOTAS },
  };
}

/**
 * Fail-closed precedence engine:
 * 1. Org Hard-Deny (always wins; cannot be bypassed by per-user allow)
 * 2. Seat Tier (`bot_only` $5/mo cannot enable full-seat-only capabilities)
 * 3. Per-User Override (`allow` | `deny`)
 * 4. Role Default (fail-closed false if unknown)
 */
export function resolveEffectiveCapability(
  cap: CapabilityDefinition,
  record: UserPermissionRecord,
  orgHardDenies: Record<string, string>,
): EffectiveCapability {
  const roleDefault = cap.roleDefaults[record.role] ?? false;
  const override = record.overrides[cap.key];
  const state: OverrideState = override ?? 'inherit';
  const meta = record.overrideMeta?.[cap.key];
  const hardDenyReason = orgHardDenies[cap.key];
  const orgHardDenied = Boolean(hardDenyReason);
  const seatTierAllowed = record.seatTier === 'full' || cap.botOnlyAllowed;

  if (orgHardDenied) {
    return {
      key: cap.key,
      allowed: false,
      state,
      source: 'org_hard_deny',
      roleDefault,
      orgHardDenied: true,
      orgHardDenyReason: hardDenyReason,
      seatTierAllowed,
      reason: `Blocked by organization hard-deny: ${hardDenyReason.replace(/\.$/, '')}. Per-user allow overrides cannot bypass this rule.`,
      updatedBy: meta?.updatedBy ?? null,
      updatedAt: meta?.updatedAt ?? null,
      overrideReason: meta?.reason ?? null,
    };
  }

  if (!seatTierAllowed) {
    return {
      key: cap.key,
      allowed: false,
      state,
      source: 'seat_tier',
      roleDefault,
      orgHardDenied: false,
      seatTierAllowed: false,
      reason: `Unavailable on the Persistent Bot tier ($5/mo). Upgrade this member to a Full Enterprise seat ($49/mo) to enable ${cap.label}.`,
      updatedBy: meta?.updatedBy ?? null,
      updatedAt: meta?.updatedAt ?? null,
      overrideReason: meta?.reason ?? null,
    };
  }

  if (override === 'allow' || override === 'deny') {
    const allowed = override === 'allow';
    const who = meta?.updatedBy ? ` by ${meta.updatedBy}` : '';
    const why = meta?.reason ? ` ("${meta.reason}")` : '';
    return {
      key: cap.key,
      allowed,
      state,
      source: 'user_override',
      roleDefault,
      orgHardDenied: false,
      seatTierAllowed: true,
      reason: `Explicitly ${allowed ? 'allowed' : 'denied'} by per-user override${who}${why}, overriding the ${record.role.replace('_', ' ')} default (${roleDefault ? 'Allow' : 'Deny'}).`,
      updatedBy: meta?.updatedBy ?? null,
      updatedAt: meta?.updatedAt ?? null,
      overrideReason: meta?.reason ?? null,
    };
  }

  return {
    key: cap.key,
    allowed: roleDefault,
    state: 'inherit',
    source: 'role_default',
    roleDefault,
    orgHardDenied: false,
    seatTierAllowed: true,
    reason: `Inherited from ${record.role.replace('_', ' ')} role default (${roleDefault ? 'Allow' : 'Deny'}).`,
    updatedBy: null,
    updatedAt: null,
    overrideReason: null,
  };
}

export function resolveAllEffective(
  record: UserPermissionRecord,
  orgHardDenies: Record<string, string>,
  catalog: readonly CapabilityDefinition[] = CAPABILITY_CATALOG,
): EffectiveCapability[] {
  return catalog.map((cap) => resolveEffectiveCapability(cap, record, orgHardDenies));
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

export function computePermissionDiff(
  before: UserPermissionRecord,
  after: UserPermissionRecord,
  orgHardDenies: Record<string, string>,
  catalog: readonly CapabilityDefinition[] = CAPABILITY_CATALOG,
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
      privilegeDrop: before.seatTier === 'full' && after.seatTier === 'bot_only',
      privilegeGain: before.seatTier === 'bot_only' && after.seatTier === 'full',
    });
  }

  for (const cap of catalog) {
    const bState: OverrideState = before.overrides[cap.key] ?? 'inherit';
    const aState: OverrideState = after.overrides[cap.key] ?? 'inherit';
    if (bState !== aState) {
      const bEff = resolveEffectiveCapability(cap, before, orgHardDenies);
      const aEff = resolveEffectiveCapability(cap, after, orgHardDenies);
      diffs.push({
        id: `cap:${cap.key}`,
        label: `${cap.label} (${cap.key})`,
        category: CATEGORY_META[cap.category].shortLabel,
        before: `${bState} → ${bEff.allowed ? 'Allow' : 'Deny'}`,
        after: `${aState} → ${aEff.allowed ? 'Allow' : 'Deny'}`,
        sensitive: Boolean(cap.sensitive) && aEff.allowed,
        privilegeDrop: bEff.allowed && !aEff.allowed,
        privilegeGain: !bEff.allowed && aEff.allowed,
      });
    }
  }

  const fmtCents = (c: number | null) => (c === null ? 'Org default' : `$${(c / 100).toFixed(2)}/mo`);
  if (before.quotas.monthlySpendCapCents !== after.quotas.monthlySpendCapCents) {
    diffs.push({
      id: 'quota:spend',
      label: 'Monthly AI Spend Cap',
      category: 'Quotas',
      before: fmtCents(before.quotas.monthlySpendCapCents),
      after: fmtCents(after.quotas.monthlySpendCapCents),
      sensitive: false,
      privilegeDrop:
        after.quotas.monthlySpendCapCents !== null &&
        (before.quotas.monthlySpendCapCents === null ||
          after.quotas.monthlySpendCapCents < before.quotas.monthlySpendCapCents),
      privilegeGain:
        after.quotas.monthlySpendCapCents === null ||
        (before.quotas.monthlySpendCapCents !== null &&
          after.quotas.monthlySpendCapCents > before.quotas.monthlySpendCapCents),
    });
  }

  if (before.quotas.effortCap !== after.quotas.effortCap) {
    diffs.push({
      id: 'quota:effort',
      label: 'Max Reasoning Effort',
      category: 'Quotas',
      before: before.quotas.effortCap ? EFFORT_LABELS[before.quotas.effortCap] : 'Org default',
      after: after.quotas.effortCap ? EFFORT_LABELS[after.quotas.effortCap] : 'Org default',
      sensitive: false,
      privilegeDrop: after.quotas.effortCap !== null && after.quotas.effortCap !== 'max',
      privilegeGain: after.quotas.effortCap === null || after.quotas.effortCap === 'max',
    });
  }

  if (before.quotas.computeHoursCap !== after.quotas.computeHoursCap) {
    diffs.push({
      id: 'quota:compute',
      label: 'Monthly Cloud Compute Cap',
      category: 'Quotas',
      before: before.quotas.computeHoursCap === null ? 'Org default' : `${before.quotas.computeHoursCap} h/mo`,
      after: after.quotas.computeHoursCap === null ? 'Org default' : `${after.quotas.computeHoursCap} h/mo`,
      sensitive: false,
      privilegeDrop:
        after.quotas.computeHoursCap !== null &&
        (before.quotas.computeHoursCap === null ||
          after.quotas.computeHoursCap < before.quotas.computeHoursCap),
      privilegeGain: false,
    });
  }

  const listEq = (a: string[] | null, b: string[] | null) =>
    JSON.stringify(a ?? []) === JSON.stringify(b ?? []);

  if (!listEq(before.quotas.allowedProviders, after.quotas.allowedProviders)) {
    diffs.push({
      id: 'quota:providers',
      label: 'Allowed AI Providers',
      category: 'Quotas',
      before: before.quotas.allowedProviders ? before.quotas.allowedProviders.join(', ') : 'Org default',
      after: after.quotas.allowedProviders ? after.quotas.allowedProviders.join(', ') : 'Org default',
      sensitive: false,
      privilegeDrop: Boolean(after.quotas.allowedProviders),
      privilegeGain: false,
    });
  }

  if (!listEq(before.quotas.webDomainAllowlist, after.quotas.webDomainAllowlist)) {
    diffs.push({
      id: 'quota:webAllow',
      label: 'Web Domain Allowlist',
      category: 'Web Policy',
      before: before.quotas.webDomainAllowlist.join(', ') || 'None (inherit)',
      after: after.quotas.webDomainAllowlist.join(', ') || 'None (inherit)',
      sensitive: false,
      privilegeDrop: false,
      privilegeGain: false,
    });
  }

  if (!listEq(before.quotas.webDomainDenylist, after.quotas.webDomainDenylist)) {
    diffs.push({
      id: 'quota:webDeny',
      label: 'Web Domain Denylist',
      category: 'Web Policy',
      before: before.quotas.webDomainDenylist.join(', ') || 'None',
      after: after.quotas.webDomainDenylist.join(', ') || 'None',
      sensitive: false,
      privilegeDrop: after.quotas.webDomainDenylist.length > before.quotas.webDomainDenylist.length,
      privilegeGain: false,
    });
  }

  if (!listEq(before.quotas.mcpServerAllowlist, after.quotas.mcpServerAllowlist)) {
    diffs.push({
      id: 'quota:mcpAllow',
      label: 'MCP Server Allowlist',
      category: 'Tools & Exec',
      before: before.quotas.mcpServerAllowlist.join(', ') || 'Org default',
      after: after.quotas.mcpServerAllowlist.join(', ') || 'Org default',
      sensitive: false,
      privilegeDrop: false,
      privilegeGain: false,
    });
  }

  if (!listEq(before.quotas.mcpServerDenylist, after.quotas.mcpServerDenylist)) {
    diffs.push({
      id: 'quota:mcpDeny',
      label: 'MCP Server Denylist',
      category: 'Tools & Exec',
      before: before.quotas.mcpServerDenylist.join(', ') || 'None',
      after: after.quotas.mcpServerDenylist.join(', ') || 'None',
      sensitive: false,
      privilegeDrop: after.quotas.mcpServerDenylist.length > before.quotas.mcpServerDenylist.length,
      privilegeGain: false,
    });
  }

  return diffs;
}

/**
 * Guard against removing `admin:manage` from the last active Org Admin in the tenant.
 */
export function wouldLockOutLastAdmin(
  targetUserId: string,
  nextRecord: UserPermissionRecord,
  users: OrgUser[],
  records: Record<string, UserPermissionRecord>,
  orgHardDenies: Record<string, string>,
): boolean {
  const adminCap = CAPABILITY_BY_KEY.get('admin:manage');
  if (!adminCap) return false;
  let remainingAdmins = 0;
  for (const u of users) {
    if (u.status !== 'active') continue;
    const rec = u.id === targetUserId ? nextRecord : records[u.id] ?? createDefaultRecord(u);
    const eff = resolveEffectiveCapability(adminCap, rec, orgHardDenies);
    if (eff.allowed) remainingAdmins++;
  }
  return remainingAdmins === 0;
}
