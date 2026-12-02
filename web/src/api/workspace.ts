// Workspace API: settings backup/restore sync, the vault, shared bots,
// personal access tokens, push devices and remote VM enrollment.
// Mirrors crates/bp-ent-workspace (and the me / push / relay routes it sits beside).
import { apiRequest } from './client';
import type { BoatVm, Role } from '../types/domain';

// ---------------------------------------------------------------- settings

export interface SettingsSnapshot {
  id: string;
  scope: 'user' | 'org';
  seq: number;
  deviceLabel: string;
  clientVersion: string;
  note: string;
  origin: 'backup' | 'restore' | 'baseline';
  restoredFrom?: string;
  pinned: boolean;
  keyCount: number;
  sizeBytes: number;
  sha256: string;
  lockedKeys: string[];
  createdAt: string;
  publishedBy?: string;
}

export type SettingsDocument = Record<string, unknown>;

export interface SettingsSnapshotFull extends SettingsSnapshot {
  settings: SettingsDocument;
}

export interface SettingsSyncStatus {
  latest: SettingsSnapshot | null;
  snapshotCount: number;
  baseline: SettingsSnapshot | null;
  limits: { maxDocumentBytes: number; history: number; maxPinned: number };
}

export interface CreateSnapshotRequest {
  settings: SettingsDocument;
  deviceLabel?: string;
  clientVersion?: string;
  note?: string;
  pinned?: boolean;
  baseSha?: string;
}

// ------------------------------------------------------------------- vault

export type SecretScope = 'org' | 'user';

/** A vault secret a remote hub (VM) was given. The value is never listed. */
export interface VmCredential {
  secretId: string;
  name: string;
  scope: SecretScope;
  /** The environment variable agents on the remote hub see it as. */
  envName: string;
  version: number;
  grantedAt: string;
  grantedBy?: string;
  /** `blocked`: whoever gave it can no longer use the hub or read the secret; nothing is delivered. */
  status: 'pending' | 'delivered' | 'blocked';
  syncedVersion?: number;
  syncedAt?: string;
}

export interface VaultSecret {
  id: string;
  scope: SecretScope;
  name: string;
  description: string;
  allowedRoles: Role[];
  version: number;
  valueLength: number;
  keyVersion?: number;
  createdAt: string;
  updatedAt: string;
  updatedBy?: string;
  lastRevealedAt?: string;
  revealCount: number;
  canManage: boolean;
}

export interface RevealedSecret {
  id: string;
  scope: SecretScope;
  name: string;
  version: number;
  value: string;
}

// -------------------------------------------------------------------- bots

export type BotStatus = 'active' | 'disabled' | 'pending_approval';

export interface OrgBot {
  id: string;
  handle: string;
  name: string;
  description: string;
  provider: string;
  model: string;
  tools: string[];
  mcpServers: string[];
  secretNames: string[];
  allowedRoles: Role[];
  status: BotStatus;
  approvalId?: string;
  policyBlocked?: string;
  revision: number;
  createdAt: string;
  updatedAt: string;
  updatedBy?: string;
  canManage: boolean;
  instructions?: string;
}

export interface BotDraft {
  handle: string;
  name: string;
  description: string;
  provider: string;
  model: string;
  instructions: string;
  tools: string[];
  mcpServers: string[];
  secretNames: string[];
  allowedRoles: Role[];
}

/** Built-in tool groups, as crates/bp-ent-workspace/src/bots.rs lists them. */
export const BOT_TOOLS: Array<{ id: string; label: string; hint: string }> = [
  { id: 'kicad', label: 'KiCad', hint: 'Schematics, boards, ERC/DRC' },
  { id: 'solidcraft', label: 'SolidCraft', hint: 'Mechanical parts and STEP' },
  { id: 'librarian', label: 'Library', hint: 'Private part library' },
  { id: 'codev', label: 'Boards & review', hint: 'Revisions, comments, ECOs' },
  { id: 'orders', label: 'Orders', hint: 'BOM, quotes, order drafts' },
  { id: 'files', label: 'Files', hint: 'Project files' },
  { id: 'shell', label: 'Shell', hint: 'Commands on the remote VM' },
  { id: 'web', label: 'Web', hint: 'Datasheets and distributor pages' },
];

// ----------------------------------------------------------- access tokens

export interface AccessToken {
  id: string;
  userId: string;
  kind: 'session' | 'user_token' | 'device_token';
  name: string;
  scopes: string[];
  createdAt: string;
  expiresAt: string;
  lastUsedAt?: string | null;
  current: boolean;
}

export interface CreatedAccessToken {
  token: string;
  tokenId: string;
  expiresAt: string;
}

// ------------------------------------------------------------ push devices

export interface PushDevice {
  id: string;
  handle: string;
  platform: 'ios' | 'android';
  bundle: string;
  env: 'sandbox' | 'production';
  kind: 'alert' | 'activity' | 'start';
  deviceName: string;
  muted: boolean;
  updatedAt: string;
}

export interface PushStatus {
  configured: boolean;
  mode: string;
  deviceCount: number;
}

export interface PushSendResult {
  sent: number;
  retired: number;
  failed: number;
}

export interface BoatEnrollment {
  enrollmentToken: string;
  expiresAt?: string;
}

const enc = encodeURIComponent;

export const workspaceApi = {
  // Settings sync
  settingsStatus: () => apiRequest<SettingsSyncStatus>('/v1/settings/sync'),
  listSnapshots: () => apiRequest<SettingsSnapshot[]>('/v1/settings/snapshots'),
  createSnapshot: (body: CreateSnapshotRequest) =>
    apiRequest<{ snapshot: SettingsSnapshot; created: boolean }>('/v1/settings/snapshots', {
      method: 'POST',
      body,
    }),
  getSnapshot: (id: string) => apiRequest<SettingsSnapshotFull>(`/v1/settings/snapshots/${enc(id)}`),
  updateSnapshot: (id: string, body: { pinned?: boolean; note?: string }) =>
    apiRequest<SettingsSnapshot>(`/v1/settings/snapshots/${enc(id)}`, { method: 'PATCH', body }),
  deleteSnapshot: (id: string) =>
    apiRequest<void>(`/v1/settings/snapshots/${enc(id)}`, { method: 'DELETE' }),
  restoreSnapshot: (id: string) =>
    apiRequest<SettingsSnapshotFull>(`/v1/settings/snapshots/${enc(id)}/restore`, { method: 'POST' }),
  getBaseline: () => apiRequest<SettingsSnapshotFull>('/v1/settings/baseline'),
  putBaseline: (body: { settings: SettingsDocument; lockedKeys: string[]; note?: string }) =>
    apiRequest<SettingsSnapshot>('/v1/settings/baseline', { method: 'PUT', body }),
  deleteBaseline: () => apiRequest<void>('/v1/settings/baseline', { method: 'DELETE' }),

  // Vault
  listSecrets: () => apiRequest<VaultSecret[]>('/v1/vault/secrets'),
  createSecret: (body: {
    scope: SecretScope;
    name: string;
    value: string;
    description?: string;
    allowedRoles?: Role[];
  }) => apiRequest<VaultSecret>('/v1/vault/secrets', { method: 'POST', body }),
  updateSecret: (id: string, body: { value?: string; description?: string; allowedRoles?: Role[] }) =>
    apiRequest<VaultSecret>(`/v1/vault/secrets/${enc(id)}`, { method: 'PATCH', body }),
  deleteSecret: (id: string) => apiRequest<void>(`/v1/vault/secrets/${enc(id)}`, { method: 'DELETE' }),
  revealSecret: (id: string) =>
    apiRequest<RevealedSecret>(`/v1/vault/secrets/${enc(id)}/reveal`, { method: 'POST' }),

  // Shared bots
  listBots: () => apiRequest<OrgBot[]>('/v1/bots'),
  getBot: (id: string) => apiRequest<OrgBot>(`/v1/bots/${enc(id)}`),
  createBot: (body: BotDraft) => apiRequest<OrgBot>('/v1/bots', { method: 'POST', body }),
  updateBot: (id: string, body: Partial<Omit<BotDraft, 'handle'>>) =>
    apiRequest<OrgBot>(`/v1/bots/${enc(id)}`, { method: 'PATCH', body }),
  deleteBot: (id: string) => apiRequest<void>(`/v1/bots/${enc(id)}`, { method: 'DELETE' }),
  activateBot: (id: string) => apiRequest<OrgBot>(`/v1/bots/${enc(id)}/activate`, { method: 'POST' }),
  disableBot: (id: string) => apiRequest<OrgBot>(`/v1/bots/${enc(id)}/disable`, { method: 'POST' }),

  // Personal access tokens
  listTokens: () => apiRequest<AccessToken[]>('/v1/me/tokens'),
  createToken: (body: { name: string; ttlDays: number; scopes?: string[] }) =>
    apiRequest<CreatedAccessToken>('/v1/me/tokens', { method: 'POST', body }),
  revokeToken: (id: string) => apiRequest<void>(`/v1/me/tokens/${enc(id)}`, { method: 'DELETE' }),

  // Push devices
  pushStatus: () => apiRequest<PushStatus>('/v1/push/status'),
  listPushDevices: () => apiRequest<PushDevice[]>('/v1/push/devices'),
  deletePushDevice: (id: string) =>
    apiRequest<void>(`/v1/push/devices/${enc(id)}`, { method: 'DELETE' }),
  sendTestPush: () =>
    apiRequest<PushSendResult>('/v1/push/send', {
      method: 'POST',
      body: {
        pushType: 'alert',
        collapseId: 'bp-enterprise-test',
        payload: { aps: { alert: { title: 'Backplane Enterprise', body: 'Test notification from the console.' } } },
      },
    }),

  // Credentials handed to a remote hub (VM): vault secrets it may fetch.
  listVmCredentials: (vmId: string) => apiRequest<VmCredential[]>(`/v1/vms/${enc(vmId)}/secrets`),
  grantVmCredential: (vmId: string, secretId: string) =>
    apiRequest<void>(`/v1/vms/${enc(vmId)}/secrets/${enc(secretId)}`, { method: 'PUT' }),
  revokeVmCredential: (vmId: string, secretId: string) =>
    apiRequest<void>(`/v1/vms/${enc(vmId)}/secrets/${enc(secretId)}`, { method: 'DELETE' }),

  // Remote VMs
  createBoat: (name: string, opts: { assignedUserId?: string; alwaysOn?: boolean } = {}) =>
    apiRequest<BoatVm>('/v1/vms', { method: 'POST', body: { name, ...opts } }),
  setBoatAlwaysOn: (id: string, alwaysOn: boolean) =>
    apiRequest<BoatVm>(`/v1/vms/${enc(id)}`, { method: 'PATCH', body: { alwaysOn } }),
  enrollBoat: (id: string) =>
    apiRequest<BoatEnrollment>(`/v1/vms/${enc(id)}/enroll`, { method: 'POST' }),
};
