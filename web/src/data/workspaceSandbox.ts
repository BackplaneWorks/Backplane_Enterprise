// In-memory stand-in for the workspace API, used by the sandbox preview only.
// Same surface as `workspaceApi`, so the views cannot tell the difference;
// everything here is synthetic and lives until the page reloads.
import { ApiError } from '../api/client';
import type {
  AccessToken,
  BotDraft,
  BotGrant,
  HubConfig,
  McpServer,
  McpServerDraft,
  OrgBot,
  PushDevice,
  RegistryScope,
  SettingsDocument,
  SettingsSnapshot,
  SettingsSnapshotFull,
  Skill,
  SkillDraft,
  VaultSecret,
  VmCredential,
  workspaceApi,
} from '../api/workspace';
import type { BoatVm } from '../types/domain';

type WorkspaceApi = typeof workspaceApi;

let counter = 0;
const nextId = (prefix: string) => `${prefix}-${(++counter).toString(36).padStart(4, '0')}`;
const now = () => new Date().toISOString();

/** Stable, readable stand-in for a SHA-256 digest (the sandbox has no need for the real one). */
function digest(doc: unknown): string {
  const text = JSON.stringify(doc);
  let a = 0x811c9dc5;
  let b = 0x01000193;
  for (let i = 0; i < text.length; i += 1) {
    a = Math.imul(a ^ text.charCodeAt(i), 0x01000193) >>> 0;
    b = Math.imul(b + text.charCodeAt(i), 0x85ebca6b) >>> 0;
  }
  const word = (n: number) => n.toString(16).padStart(8, '0');
  return (word(a) + word(b)).repeat(4);
}

const clone = <T,>(v: T): T => JSON.parse(JSON.stringify(v)) as T;

interface StoredSnapshot extends SettingsSnapshot {
  settings: SettingsDocument;
}

function snapshot(
  partial: Partial<StoredSnapshot> & { settings: SettingsDocument; createdAt: string },
): StoredSnapshot {
  const text = JSON.stringify(partial.settings);
  return {
    id: nextId('snap'),
    scope: 'user',
    seq: counter,
    deviceLabel: '',
    clientVersion: '',
    note: '',
    origin: 'backup',
    pinned: false,
    keyCount: Object.keys(partial.settings).length,
    sizeBytes: text.length,
    sha256: digest(partial.settings),
    lockedKeys: [],
    ...partial,
  };
}

const BASE_SETTINGS: SettingsDocument = {
  appearance: { theme: 'system', density: 'compact', monoFont: 'JetBrains Mono' },
  agent: { defaultModel: 'claude-fable-5-2', planBeforeEdit: true, maxTokens: 32000 },
  kicad: { runtime: '10.99.0-bp.13', autosaveMinutes: 5, ercOnSave: true },
  solidcraft: { exportStep: true, units: 'mm' },
  notifications: { push: true, quietHours: '22:00-07:00' },
};

const state: {
  snapshots: StoredSnapshot[];
  baseline: StoredSnapshot | null;
  secrets: Array<VaultSecret & { value: string }>;
  bots: Array<OrgBot & { instructions: string }>;
  mcpServers: McpServer[];
  skills: Array<Skill & { content: string; files: Record<string, string> }>;
  tokens: AccessToken[];
  devices: PushDevice[];
} = {
  snapshots: [
    snapshot({
      settings: BASE_SETTINGS,
      deviceLabel: 'workstation-lab-2',
      clientVersion: '1.42.0',
      createdAt: '2026-11-29T21:14:00Z',
    }),
    snapshot({
      settings: { ...BASE_SETTINGS, appearance: { theme: 'dark', density: 'compact', monoFont: 'JetBrains Mono' } },
      deviceLabel: 'laptop',
      clientVersion: '1.41.3',
      createdAt: '2026-11-27T09:02:00Z',
    }),
    snapshot({
      settings: { ...BASE_SETTINGS, kicad: { runtime: '10.99.0-bp.12', autosaveMinutes: 10, ercOnSave: false } },
      deviceLabel: 'bp-vm-1',
      clientVersion: '1.41.3',
      note: 'Before the KiCad runtime upgrade',
      pinned: true,
      createdAt: '2026-11-20T16:40:00Z',
    }),
  ],
  baseline: snapshot({
    scope: 'org',
    origin: 'baseline',
    settings: {
      agent: { defaultModel: 'claude-fable-5-2', planBeforeEdit: true },
      kicad: { runtime: '10.99.0-bp.13', ercOnSave: true },
      telemetry: { share: false },
    },
    lockedKeys: ['kicad.runtime', 'telemetry.share'],
    note: 'Q4 defaults',
    publishedBy: 'admin@acme-hardware.example',
    createdAt: '2026-11-18T10:00:00Z',
  }),
  secrets: [
    {
      id: nextId('sec'),
      scope: 'org',
      name: 'distributor-api-key',
      description: 'Live stock and pricing lookups',
      allowedRoles: ['engineer', 'purchasing'],
      version: 3,
      valueLength: 40,
      keyVersion: 2,
      createdAt: '2026-09-02T12:00:00Z',
      updatedAt: '2026-11-12T08:30:00Z',
      updatedBy: 'admin@acme-hardware.example',
      lastRevealedAt: '2026-11-29T18:05:00Z',
      revealCount: 41,
      canManage: true,
      value: 'sandbox-distributor-key-0000000000000000',
    },
    {
      id: nextId('sec'),
      scope: 'org',
      name: 'fab-order-token',
      description: 'Quote and order submission at the fab',
      allowedRoles: ['purchasing'],
      version: 1,
      valueLength: 32,
      keyVersion: 2,
      createdAt: '2026-10-14T15:20:00Z',
      updatedAt: '2026-10-14T15:20:00Z',
      updatedBy: 'admin@acme-hardware.example',
      lastRevealedAt: '2026-11-20T10:42:00Z',
      revealCount: 6,
      canManage: true,
      value: 'sandbox-fab-token-00000000000000',
    },
    {
      id: nextId('sec'),
      scope: 'user',
      name: 'git-deploy-key',
      description: 'Firmware repository, read only',
      allowedRoles: [],
      version: 1,
      valueLength: 24,
      keyVersion: 2,
      createdAt: '2026-11-01T09:00:00Z',
      updatedAt: '2026-11-01T09:00:00Z',
      lastRevealedAt: '2026-11-03T16:20:00Z',
      revealCount: 2,
      canManage: true,
      value: 'sandbox-personal-key-000',
    },
  ],
  bots: [
    {
      id: nextId('bot'),
      handle: 'dfm-review',
      name: 'DFM Review',
      description: 'Checks a board revision against the fab’s rules before release.',
      provider: 'anthropic',
      model: 'claude-fable-5-2',
      tools: ['codev', 'kicad'],
      mcpServers: [],
      secretNames: [],
      allowedRoles: ['engineer'],
      status: 'active',
      revision: 4,
      createdAt: '2026-10-02T11:00:00Z',
      updatedAt: '2026-11-21T14:12:00Z',
      updatedBy: 'admin@acme-hardware.example',
      canManage: true,
      instructions:
        'Review the pushed board revision for manufacturability.\nReport clearance, annular ring and silkscreen issues with their coordinates.',
    },
    {
      id: nextId('bot'),
      handle: 'bom-buyer',
      name: 'BOM Buyer',
      description: 'Finds in-stock alternates and drafts orders for approval.',
      provider: 'anthropic',
      model: 'claude-opus-5-5',
      tools: ['librarian', 'orders', 'web'],
      mcpServers: ['https://mcp.distributor.example/v1'],
      secretNames: ['distributor-api-key'],
      allowedRoles: ['engineer', 'purchasing'],
      status: 'pending_approval',
      approvalId: 'appr-sandbox-01',
      revision: 2,
      createdAt: '2026-11-25T09:30:00Z',
      updatedAt: '2026-11-28T16:45:00Z',
      updatedBy: 'admin@acme-hardware.example',
      canManage: true,
      instructions: 'Keep the BOM buildable. Never place an order: draft it and request approval.',
    },
    {
      id: nextId('bot'),
      handle: 'enclosure',
      name: 'Enclosure Fit',
      description: 'Checks the board outline and connectors against the SolidCraft enclosure.',
      provider: 'openai',
      model: 'gpt-legacy-4',
      tools: ['kicad', 'solidcraft'],
      mcpServers: [],
      secretNames: [],
      allowedRoles: [],
      status: 'active',
      policyBlocked: 'the org LLM policy does not allow this model',
      revision: 1,
      createdAt: '2026-08-11T13:00:00Z',
      updatedAt: '2026-08-11T13:00:00Z',
      updatedBy: 'admin@acme-hardware.example',
      canManage: true,
      instructions: 'Compare the board STEP export with the enclosure model and list interferences.',
    },
  ],
  mcpServers: [
    {
      id: nextId('mcp'),
      scope: 'org',
      slug: 'distributor-catalog',
      name: 'Distributor Stock & Pricing',
      description: 'Org-approved remote MCP for live distributor stock, lead times, and lifecycle checks.',
      transport: 'http',
      command: '',
      args: [],
      cwd: '',
      url: 'https://mcp.distributor.example/v1',
      env: [],
      headers: [{ k: 'Authorization', v: 'distributor-api-key', secret: true, pre: 'Bearer ' }],
      secretNames: ['distributor-api-key'],
      providers: [],
      projects: [],
      bots: null,
      disabledTools: ['place_live_order'],
      allowedTools: [],
      allowedRoles: ['engineer', 'purchasing'],
      enabled: true,
      status: 'active',
      source: 'manual',
      revision: 3,
      createdAt: '2026-10-10T09:00:00Z',
      updatedAt: '2026-11-24T14:20:00Z',
      updatedBy: 'admin@acme-hardware.example',
      canManage: true,
    },
    {
      id: nextId('mcp'),
      scope: 'org',
      slug: 'stm32-docs',
      name: 'STM32 Datasheet Index',
      description: 'Local stdio MCP serving indexed STMicroelectronics reference manuals and errata.',
      transport: 'stdio',
      command: 'npx',
      args: ['-y', '@acme/stm32-docs-mcp'],
      cwd: '',
      url: '',
      env: [{ k: 'LOG_LEVEL', v: 'warn', secret: false }],
      headers: [],
      secretNames: [],
      providers: ['claude', 'codex', 'antigravity'],
      projects: [],
      bots: ['dfm-review'],
      disabledTools: [],
      allowedTools: [],
      allowedRoles: [],
      enabled: true,
      status: 'active',
      source: 'manual',
      revision: 1,
      createdAt: '2026-11-05T11:30:00Z',
      updatedAt: '2026-11-05T11:30:00Z',
      updatedBy: 'admin@acme-hardware.example',
      canManage: true,
    },
    {
      id: nextId('mcp'),
      scope: 'user',
      slug: 'lab-oscilloscope',
      name: 'Bench Oscilloscope Bridge',
      description: 'Personal bench instrument MCP for waveform captures.',
      transport: 'sse',
      command: '',
      args: [],
      cwd: '',
      url: 'https://bench.local.example/mcp/sse',
      env: [],
      headers: [],
      secretNames: [],
      providers: [],
      projects: [],
      bots: [],
      disabledTools: [],
      allowedTools: [],
      allowedRoles: [],
      enabled: true,
      status: 'pending_approval',
      approvalId: 'appr-mcp-01',
      source: 'manual',
      revision: 1,
      createdAt: '2026-11-28T17:15:00Z',
      updatedAt: '2026-11-28T17:15:00Z',
      canManage: true,
    },
  ],
  skills: [
    {
      id: nextId('skl'),
      scope: 'org',
      slug: 'dfm-signoff-checklist',
      name: 'DFM Sign-off Checklist',
      description: 'Run before releasing any 4+ layer board revision for fabrication.',
      sourceKind: 'inline',
      gitUrl: '',
      gitRef: '',
      subpath: '',
      scripts: [],
      providers: [],
      projects: [],
      bots: null,
      modelPattern: '',
      allowedRoles: ['engineer', 'librarian'],
      userInvocable: true,
      disableModelInvocation: false,
      enabled: true,
      status: 'active',
      revision: 2,
      createdAt: '2026-10-18T12:00:00Z',
      updatedAt: '2026-11-22T09:10:00Z',
      updatedBy: 'admin@acme-hardware.example',
      canManage: true,
      content:
        '---\nname: dfm-signoff-checklist\ndescription: "Run before releasing any 4+ layer board revision for fabrication."\n---\n\n# DFM Sign-off\n1. Verify fab stackup impedance targets.\n2. Confirm silkscreen-to-pad clearances >= 0.15 mm.\n3. Verify all BOM lines carry preferred MPNs.\n',
      files: { 'references/stackup.md': '# 4-Layer Reference Stackup\nSignal / GND / PWR / Signal' },
    },
    {
      id: nextId('skl'),
      scope: 'org',
      slug: 'bom-cost-rollup',
      name: 'BOM Cost Rollup',
      description: 'Computes tiered prototype and pilot BOM cost estimates with a helper script.',
      sourceKind: 'inline',
      gitUrl: '',
      gitRef: '',
      subpath: '',
      scripts: ['scripts/rollup.py'],
      providers: ['claude', 'codex'],
      projects: [],
      bots: ['bom-buyer'],
      modelPattern: 'claude-*',
      allowedRoles: [],
      userInvocable: true,
      disableModelInvocation: false,
      enabled: true,
      status: 'pending_approval',
      approvalId: 'appr-skl-01',
      revision: 1,
      createdAt: '2026-11-26T15:00:00Z',
      updatedAt: '2026-11-26T15:00:00Z',
      updatedBy: 'admin@acme-hardware.example',
      canManage: true,
      content:
        '---\nname: bom-cost-rollup\ndescription: "Computes tiered prototype and pilot BOM cost estimates."\n---\n\nRun `python3 scripts/rollup.py bom.csv` and summarize unit prices at qty 10, 50, and 250.\n',
      files: { 'scripts/rollup.py': '#!/usr/bin/env python3\nprint("rollup ready")\n' },
    },
    {
      id: nextId('skl'),
      scope: 'user',
      slug: 'schematic-notes',
      name: 'Personal Schematic Review Notes',
      description: 'Quick personal checklist for power rail sequencing and test points.',
      sourceKind: 'inline',
      gitUrl: '',
      gitRef: '',
      subpath: '',
      scripts: [],
      providers: [],
      projects: [],
      bots: [],
      modelPattern: '',
      allowedRoles: [],
      userInvocable: true,
      disableModelInvocation: false,
      enabled: true,
      status: 'active',
      revision: 1,
      createdAt: '2026-11-20T08:40:00Z',
      updatedAt: '2026-11-20T08:40:00Z',
      canManage: true,
      content:
        '---\nname: schematic-notes\ndescription: "Quick personal checklist for power rail sequencing and test points."\n---\n\nCheck EN pull-downs, bulk capacitance derating, and SWD test pads.\n',
      files: {},
    },
  ],
  tokens: [
    {
      id: nextId('tok'),
      userId: 'sandbox-user',
      kind: 'session',
      name: 'Browser session',
      scopes: ['*'],
      createdAt: '2026-11-30T05:58:00Z',
      expiresAt: '2026-11-30T17:58:00Z',
      lastUsedAt: '2026-11-30T06:20:00Z',
      current: true,
    },
    {
      id: nextId('tok'),
      userId: 'sandbox-user',
      kind: 'user_token',
      name: 'desktop-hub',
      scopes: ['*'],
      createdAt: '2026-11-02T10:00:00Z',
      expiresAt: '2027-01-31T10:00:00Z',
      lastUsedAt: '2026-11-30T06:19:00Z',
      current: false,
    },
    {
      id: nextId('tok'),
      userId: 'sandbox-user',
      kind: 'user_token',
      name: 'ci-bom-export',
      scopes: ['boards:read', 'orders:read'],
      createdAt: '2026-10-20T08:00:00Z',
      expiresAt: '2026-12-19T08:00:00Z',
      lastUsedAt: null,
      current: false,
    },
  ],
  devices: [
    {
      id: nextId('dev'),
      handle: 'a41f0c9be2d7',
      platform: 'ios',
      bundle: 'works.backplane.ios',
      env: 'production',
      kind: 'alert',
      deviceName: 'iPhone 17 Pro',
      muted: false,
      updatedAt: '2026-11-29T22:10:00Z',
    },
  ],
};

const strip = ({ settings: _settings, ...meta }: StoredSnapshot): SettingsSnapshot => meta;
const secretOut = ({ value: _value, ...meta }: VaultSecret & { value: string }): VaultSecret => meta;

function find<T extends { id: string }>(list: T[], id: string): T {
  const hit = list.find((x) => x.id === id);
  if (!hit) throw new ApiError(404, 'not_found', 'Not found');
  return hit;
}

const SECRET_KEY = /(password|passwd|secret|api[-_]?key|access[-_]?key|private[-_]?key|token)$/i;

function assertNoCredentials(doc: unknown, path: string[] = []): void {
  if (Array.isArray(doc)) {
    doc.forEach((v, i) => assertNoCredentials(v, [...path, String(i)]));
    return;
  }
  if (doc && typeof doc === 'object') {
    for (const [k, v] of Object.entries(doc)) {
      if (SECRET_KEY.test(k) && typeof v === 'string' && v.trim() !== '') {
        throw new ApiError(
          422,
          'invalid',
          `settings must not contain credentials (found at \`${[...path, k].join('.')}\`); store it in the vault and reference it by name`,
        );
      }
      assertNoCredentials(v, [...path, k]);
    }
  }
}

// The demo admin's own Cloud Hub starts with two vault secrets given: one arrived, one on its way.
const vmCredentials = new Map<string, VmCredential[]>([
  [
    'vm-hub-03',
    state.secrets
      .filter((s) => s.scope === 'org')
      .slice(0, 2)
      .map((s, i) => ({
        secretId: s.id,
        name: s.name,
        scope: s.scope,
        envName: s.name.toUpperCase().replace(/[^A-Z0-9_]/g, '_'),
        version: s.version,
        grantedAt: '2026-11-22T09:10:00Z',
        status: i === 0 ? ('delivered' as const) : ('pending' as const),
        ...(i === 0 ? { syncedVersion: s.version, syncedAt: '2026-11-22T09:11:00Z' } : {}),
      })),
  ],
]);

// Seeded grants per bot so Workspace -> Bots shows active, until-revoked, expired, and revoked grants.
const botGrants = new Map<string, BotGrant[]>([
  [
    state.bots[0].id,
    [
      {
        id: 'gr-dfm-01',
        botId: state.bots[0].id,
        capability: 'boards:drc',
        resourceKind: 'project',
        resource: 'proj-psu',
        resourceRef: { kind: 'project', id: 'proj-psu', name: 'acme/psu' },
        effect: 'allow',
        grantedBy: { id: 'usr-1', name: 'Maya Chen' },
        createdAt: '2026-12-01T14:00:00Z',
        expiresAt: '2026-12-19T14:00:00Z',
        untilRevoked: false,
        revokedAt: null,
      },
      {
        id: 'gr-dfm-02',
        botId: state.bots[0].id,
        capability: 'boards:comment',
        resourceKind: 'project',
        resource: 'proj-fc',
        resourceRef: { kind: 'project', id: 'proj-fc', name: 'acme/flight-ctrl' },
        effect: 'allow',
        grantedBy: { id: 'usr-2', name: 'Liam Ortiz' },
        createdAt: '2026-11-18T10:30:00Z',
        expiresAt: null,
        untilRevoked: true,
        revokedAt: null,
      },
      {
        id: 'gr-dfm-03',
        botId: state.bots[0].id,
        capability: 'bot:migrate',
        resourceKind: 'machine',
        resource: 'mach-cloud-west',
        resourceRef: { kind: 'machine', id: 'mach-cloud-west', name: 'Cloud Hub West' },
        effect: 'allow',
        grantedBy: { id: 'usr-1', name: 'Maya Chen' },
        createdAt: '2026-11-01T08:00:00Z',
        expiresAt: '2026-11-08T08:00:00Z',
        untilRevoked: false,
        revokedAt: null,
      },
      {
        id: 'gr-dfm-04',
        botId: state.bots[0].id,
        capability: 'secrets:read',
        resourceKind: 'secret',
        resource: 'sec-fab',
        resourceRef: { kind: 'secret', id: 'sec-fab', name: 'fab-api-key' },
        effect: 'allow',
        grantedBy: { id: 'usr-former', name: null },
        createdAt: '2026-10-15T12:00:00Z',
        expiresAt: null,
        untilRevoked: true,
        revokedAt: '2026-11-10T09:45:00Z',
        revokedBy: 'Maya Chen',
      },
    ],
  ],
  [
    state.bots[1].id,
    [
      {
        id: 'gr-bom-01',
        botId: state.bots[1].id,
        capability: 'secrets:read',
        resourceKind: 'secret',
        resource: 'sec-dist',
        resourceRef: { kind: 'secret', id: 'sec-dist', name: 'distributor-api-key' },
        effect: 'allow',
        grantedBy: { id: 'usr-4', name: 'Noah Brooks' },
        createdAt: '2026-12-01T11:00:00Z',
        expiresAt: '2026-12-26T11:00:00Z',
        untilRevoked: false,
        revokedAt: null,
      },
    ],
  ],
]);

export const sandboxWorkspaceApi: WorkspaceApi = {
  // Settings sync
  settingsStatus: async () => ({
    latest: state.snapshots[0] ? strip(state.snapshots[0]) : null,
    snapshotCount: state.snapshots.length,
    baseline: state.baseline ? strip(state.baseline) : null,
    limits: { maxDocumentBytes: 512 * 1024, history: 30, maxPinned: 20 },
  }),
  listSnapshots: async () => state.snapshots.map(strip),
  createSnapshot: async (body) => {
    assertNoCredentials(body.settings);
    const head = state.snapshots[0];
    if (head && head.sha256 === digest(body.settings)) return { snapshot: strip(head), created: false };
    const created = snapshot({
      settings: clone(body.settings),
      deviceLabel: body.deviceLabel ?? '',
      clientVersion: body.clientVersion ?? '',
      note: body.note ?? '',
      pinned: body.pinned ?? false,
      createdAt: now(),
    });
    state.snapshots.unshift(created);
    return { snapshot: strip(created), created: true };
  },
  getSnapshot: async (id) => clone(find(state.snapshots, id)) as SettingsSnapshotFull,
  updateSnapshot: async (id, body) => {
    const snap = find(state.snapshots, id);
    if (body.pinned !== undefined) snap.pinned = body.pinned;
    if (body.note !== undefined) snap.note = body.note;
    return strip(snap);
  },
  deleteSnapshot: async (id) => {
    find(state.snapshots, id);
    state.snapshots = state.snapshots.filter((s) => s.id !== id);
  },
  restoreSnapshot: async (id) => {
    const source = find(state.snapshots, id);
    if (state.snapshots[0]?.sha256 === source.sha256) return clone(state.snapshots[0]) as SettingsSnapshotFull;
    const restored = snapshot({
      settings: clone(source.settings),
      deviceLabel: source.deviceLabel,
      clientVersion: source.clientVersion,
      origin: 'restore',
      restoredFrom: source.id,
      note: `Restored from ${source.createdAt}`,
      createdAt: now(),
    });
    state.snapshots.unshift(restored);
    return clone(restored) as SettingsSnapshotFull;
  },
  getBaseline: async () => {
    if (!state.baseline) throw new ApiError(404, 'not_found', 'Not found');
    return clone(state.baseline) as SettingsSnapshotFull;
  },
  putBaseline: async (body) => {
    assertNoCredentials(body.settings);
    state.baseline = snapshot({
      scope: 'org',
      origin: 'baseline',
      settings: clone(body.settings),
      lockedKeys: [...body.lockedKeys].sort(),
      note: body.note ?? '',
      publishedBy: 'admin@acme-hardware.example',
      createdAt: now(),
    });
    return strip(state.baseline);
  },
  deleteBaseline: async () => {
    state.baseline = null;
  },

  // Vault
  listSecrets: async () => state.secrets.map(secretOut),
  createSecret: async (body) => {
    if (state.secrets.some((s) => s.scope === body.scope && s.name === body.name)) {
      throw new ApiError(409, 'conflict', `a ${body.scope} secret named \`${body.name}\` already exists`);
    }
    const created = {
      id: nextId('sec'),
      scope: body.scope,
      name: body.name,
      description: body.description ?? '',
      allowedRoles: body.scope === 'org' ? body.allowedRoles ?? [] : [],
      version: 1,
      valueLength: body.value.length,
      keyVersion: 2,
      createdAt: now(),
      updatedAt: now(),
      revealCount: 0,
      canManage: true,
      value: body.value,
    };
    state.secrets.push(created);
    return secretOut(created);
  },
  updateSecret: async (id, body) => {
    const secret = find(state.secrets, id);
    if (body.value !== undefined) {
      secret.value = body.value;
      secret.valueLength = body.value.length;
      secret.version += 1;
    }
    if (body.description !== undefined) secret.description = body.description;
    if (body.allowedRoles !== undefined) secret.allowedRoles = body.allowedRoles;
    secret.updatedAt = now();
    return secretOut(secret);
  },
  deleteSecret: async (id) => {
    find(state.secrets, id);
    state.secrets = state.secrets.filter((s) => s.id !== id);
  },
  revealSecret: async (id) => {
    const secret = find(state.secrets, id);
    secret.revealCount += 1;
    secret.lastRevealedAt = now();
    return { id, scope: secret.scope, name: secret.name, version: secret.version, value: secret.value };
  },

  // Shared bots
  listBots: async () => state.bots.map(({ instructions: _i, ...bot }) => bot),
  getBot: async (id) => clone(find(state.bots, id)),
  createBot: async (body: BotDraft) => {
    if (state.bots.some((b) => b.handle === body.handle)) {
      throw new ApiError(409, 'conflict', `a bot with the handle \`${body.handle}\` already exists`);
    }
    const gated = body.mcpServers.length > 0;
    const created = {
      id: nextId('bot'),
      ...clone(body),
      status: gated ? ('pending_approval' as const) : ('active' as const),
      approvalId: gated ? nextId('appr') : undefined,
      revision: 1,
      createdAt: now(),
      updatedAt: now(),
      canManage: true,
    };
    state.bots.push(created);
    return clone(created);
  },
  updateBot: async (id, body) => {
    const bot = find(state.bots, id);
    const serversChanged =
      body.mcpServers !== undefined && JSON.stringify(body.mcpServers) !== JSON.stringify(bot.mcpServers);
    Object.assign(bot, clone(body));
    bot.revision += 1;
    bot.updatedAt = now();
    delete bot.policyBlocked;
    if (serversChanged && bot.status !== 'disabled') {
      bot.status = bot.mcpServers.length > 0 ? 'pending_approval' : 'active';
      bot.approvalId = bot.mcpServers.length > 0 ? nextId('appr') : undefined;
    }
    return clone(bot);
  },
  deleteBot: async (id) => {
    find(state.bots, id);
    state.bots = state.bots.filter((b) => b.id !== id);
    botGrants.delete(id);
  },
  activateBot: async (id) => {
    const bot = find(state.bots, id);
    if (bot.policyBlocked) throw new ApiError(409, 'conflict', bot.policyBlocked);
    if (bot.status === 'disabled') bot.status = bot.mcpServers.length > 0 ? 'pending_approval' : 'active';
    return clone(bot);
  },
  disableBot: async (id) => {
    const bot = find(state.bots, id);
    bot.status = 'disabled';
    return clone(bot);
  },
  listBotGrants: async (botId) => {
    find(state.bots, botId);
    return clone(botGrants.get(botId) ?? []);
  },
  revokeBotGrant: async (botId, grantId) => {
    find(state.bots, botId);
    const grants = botGrants.get(botId) ?? [];
    const grant = grants.find((g) => g.id === grantId);
    if (!grant || grant.revokedAt) throw new ApiError(404, 'not_found', 'not found');
    grant.revokedAt = now();
  },

  // Personal access tokens
  listTokens: async () => clone(state.tokens),
  createToken: async (body) => {
    const expiresAt = new Date(Date.now() + body.ttlDays * 86_400_000).toISOString();
    const token: AccessToken = {
      id: nextId('tok'),
      userId: 'sandbox-user',
      kind: 'user_token',
      name: body.name,
      scopes: body.scopes ?? ['*'],
      createdAt: now(),
      expiresAt,
      lastUsedAt: null,
      current: false,
    };
    state.tokens.splice(1, 0, token);
    return { token: `bpe_sandbox_${token.id}_not_a_real_token`, tokenId: token.id, expiresAt };
  },
  revokeToken: async (id) => {
    find(state.tokens, id);
    state.tokens = state.tokens.filter((t) => t.id !== id);
  },

  // Push devices
  pushStatus: async () => ({ configured: true, mode: 'mock', deviceCount: state.devices.length }),
  listPushDevices: async () => clone(state.devices),
  deletePushDevice: async (id) => {
    find(state.devices, id);
    state.devices = state.devices.filter((d) => d.id !== id);
  },
  sendTestPush: async () => ({ sent: state.devices.length, retired: 0, failed: 0 }),

  // Credentials handed to a remote hub
  listVmCredentials: async (vmId) => [...(vmCredentials.get(vmId) ?? [])],
  grantVmCredential: async (vmId, secretId) => {
    const secret = state.secrets.find((s) => s.id === secretId);
    if (!secret) throw new ApiError(404, 'not_found', 'not found');
    const held = vmCredentials.get(vmId) ?? [];
    if (!held.some((c) => c.secretId === secretId)) {
      held.push({
        secretId,
        name: secret.name,
        scope: secret.scope,
        envName: secret.name.toUpperCase().replace(/[^A-Z0-9_]/g, '_'),
        version: secret.version,
        grantedAt: new Date().toISOString(),
        status: 'pending',
      });
    }
    vmCredentials.set(vmId, held);
  },
  revokeVmCredential: async (vmId, secretId) => {
    vmCredentials.set(vmId, (vmCredentials.get(vmId) ?? []).filter((c) => c.secretId !== secretId));
  },

  // Remote VMs
  setBoatAlwaysOn: async (id, alwaysOn) =>
    ({
      id,
      name: '',
      assignedUserEmail: '',
      region: 'local',
      kicadVersion: '10.99.0-bp.13',
      tunnelState: 'stopped',
      certExpiresAt: '',
      idleMinutes: 0,
      meteredHoursMonth: 0,
      alwaysOn,
    }) satisfies BoatVm,
  createBoat: async (name, opts = {}) =>
    ({
      id: nextId('vm'),
      name,
      alwaysOn: !!opts.alwaysOn,
      assignedUserEmail: '',
      region: 'local',
      kicadVersion: '10.99.0-bp.13',
      tunnelState: 'stopped',
      certExpiresAt: '',
      idleMinutes: 0,
      meteredHoursMonth: 0,
    }) satisfies BoatVm,
  enrollBoat: async (id) => ({
    enrollmentToken: `bpe_enroll_sandbox_${id}_not_a_real_token`,
    expiresAt: new Date(Date.now() + 15 * 60_000).toISOString(),
  }),

  // MCP servers
  listMcpServers: async (scope?: RegistryScope) =>
    clone(scope ? state.mcpServers.filter((s) => s.scope === scope) : state.mcpServers),
  getMcpServer: async (id) => clone(find(state.mcpServers, id)),
  createMcpServer: async (body: McpServerDraft) => {
    if (state.mcpServers.some((s) => s.scope === body.scope && s.slug === body.slug)) {
      throw new ApiError(409, 'conflict', `an MCP server with slug \`${body.slug}\` already exists in this scope`);
    }
    const secretNames = [...body.env, ...body.headers].filter((kv) => kv.secret).map((kv) => kv.v);
    const created: McpServer = {
      ...clone(body),
      id: nextId('mcp'),
      secretNames,
      status: !body.enabled ? 'disabled' : body.scope === 'user' ? 'pending_approval' : 'active',
      approvalId: body.enabled && body.scope === 'user' ? nextId('appr') : undefined,
      source: 'manual',
      revision: 1,
      createdAt: now(),
      updatedAt: now(),
      updatedBy: 'sandbox@acme-hardware.example',
      canManage: true,
    };
    state.mcpServers.push(created);
    return clone(created);
  },
  updateMcpServer: async (id, body) => {
    const server = find(state.mcpServers, id);
    Object.assign(server, clone(body));
    server.secretNames = [...server.env, ...server.headers].filter((kv) => kv.secret).map((kv) => kv.v);
    server.revision += 1;
    server.updatedAt = now();
    if (body.enabled === false) server.status = 'disabled';
    else if (body.enabled === true && server.status === 'disabled') {
      server.status = server.scope === 'user' ? 'pending_approval' : 'active';
    }
    return clone(server);
  },
  deleteMcpServer: async (id) => {
    find(state.mcpServers, id);
    state.mcpServers = state.mcpServers.filter((s) => s.id !== id);
  },
  activateMcpServer: async (id) => {
    const server = find(state.mcpServers, id);
    server.enabled = true;
    server.status = 'active';
    server.updatedAt = now();
    return clone(server);
  },
  disableMcpServer: async (id) => {
    const server = find(state.mcpServers, id);
    server.enabled = false;
    server.status = 'disabled';
    server.updatedAt = now();
    return clone(server);
  },

  // Custom skills
  listSkills: async (scope?: RegistryScope) =>
    clone(
      (scope ? state.skills.filter((s) => s.scope === scope) : state.skills).map(
        ({ content: _content, files: _files, ...meta }) => meta,
      ),
    ),
  getSkill: async (id) => clone(find(state.skills, id)),
  createSkill: async (body: SkillDraft) => {
    if (state.skills.some((s) => s.scope === body.scope && s.slug === body.slug)) {
      throw new ApiError(409, 'conflict', `a skill with slug \`${body.slug}\` already exists in this scope`);
    }
    const scripts = detectSandboxScripts(body.content, body.files);
    const needsGate = scripts.length > 0 || (body.scope === 'user' && body.sourceKind === 'git');
    const created: Skill & { content: string; files: Record<string, string> } = {
      ...clone(body),
      id: nextId('skl'),
      scripts,
      status: !body.enabled ? 'disabled' : needsGate ? 'pending_approval' : 'active',
      approvalId: body.enabled && needsGate ? nextId('appr') : undefined,
      revision: 1,
      createdAt: now(),
      updatedAt: now(),
      updatedBy: 'sandbox@acme-hardware.example',
      canManage: true,
    };
    state.skills.push(created);
    return clone(created);
  },
  updateSkill: async (id, body) => {
    const skill = find(state.skills, id);
    Object.assign(skill, clone(body));
    skill.scripts = detectSandboxScripts(skill.content, skill.files);
    skill.revision += 1;
    skill.updatedAt = now();
    if (body.enabled === false) skill.status = 'disabled';
    else if (skill.scripts.length > 0 && skill.status === 'disabled') skill.status = 'pending_approval';
    else if (body.enabled === true && skill.status === 'disabled') skill.status = 'active';
    return clone(skill);
  },
  deleteSkill: async (id) => {
    find(state.skills, id);
    state.skills = state.skills.filter((s) => s.id !== id);
  },
  activateSkill: async (id) => {
    const skill = find(state.skills, id);
    skill.enabled = true;
    skill.status = 'active';
    skill.updatedAt = now();
    return clone(skill);
  },
  disableSkill: async (id) => {
    const skill = find(state.skills, id);
    skill.enabled = false;
    skill.status = 'disabled';
    skill.updatedAt = now();
    return clone(skill);
  },

  // Hub config sync
  getHubConfig: async (): Promise<HubConfig> => {
    const activeMcp = state.mcpServers.filter((s) => s.enabled && s.status === 'active');
    const activeSkills = state.skills.filter((s) => s.enabled && s.status === 'active');
    const payload = {
      version: 1,
      unchanged: false,
      mcpServers: activeMcp.map((s) => ({
        id: s.slug,
        enterpriseId: s.id,
        scope: s.scope,
        name: s.name,
        transport: s.transport,
        command: s.command,
        args: s.args,
        env: s.env,
        cwd: s.cwd,
        url: s.url,
        headers: s.headers,
        enabled: true,
        providers: s.providers,
        projects: s.projects,
        bots: s.bots,
        disabledTools: s.disabledTools,
        allowedTools: s.allowedTools,
        source: s.source,
        revision: s.revision,
      })),
      skills: activeSkills.map((s) => ({
        id: s.slug,
        enterpriseId: s.id,
        scope: s.scope,
        name: s.name,
        description: s.description,
        sourceKind: s.sourceKind,
        content: s.content,
        files: s.files,
        gitUrl: s.gitUrl,
        gitRef: s.gitRef,
        subpath: s.subpath,
        scripts: s.scripts,
        providers: s.providers,
        projects: s.projects,
        bots: s.bots,
        modelPattern: s.modelPattern,
        userInvocable: s.userInvocable,
        disableModelInvocation: s.disableModelInvocation,
        enabled: true,
        revision: s.revision,
      })),
      disabledBundledSkills: [],
    };
    return { ...payload, fingerprint: digest(payload) };
  },
};

function detectSandboxScripts(content: string, files: Record<string, string>): string[] {
  const out: string[] = [];
  if (/^hooks:/m.test(content)) out.push('SKILL.md (frontmatter hooks)');
  if (/!`[^`\n]+`/.test(content)) out.push('SKILL.md (inline shell command)');
  for (const [k, v] of Object.entries(files)) {
    if (/\.(sh|py|js|ts|bash|rb|pl|ps1)$/i.test(k) || /(^|\/)(scripts|bin)\//.test(k) || v.startsWith('#!')) {
      out.push(k);
    }
  }
  return Array.from(new Set(out)).sort();
}
