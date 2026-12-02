// In-memory stand-in for the workspace API, used by the sandbox preview only.
// Same surface as `workspaceApi`, so the views cannot tell the difference;
// everything here is synthetic and lives until the page reloads.
import { ApiError } from '../api/client';
import type {
  AccessToken,
  BotDraft,
  OrgBot,
  PushDevice,
  SettingsDocument,
  SettingsSnapshot,
  SettingsSnapshotFull,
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
};
