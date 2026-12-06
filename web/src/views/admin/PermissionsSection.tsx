import React, { useEffect, useMemo, useState } from 'react';
import { api } from '../../api/endpoints';
import { Empty, Panel, Stat, Status, Tag } from '../../components/ui';
import { useSession } from '../../context/SessionContext';
import { auditAction, fmtTime, personName } from '../../lib/format';
import {
  ALL_PROVIDERS,
  CAPABILITY_BY_KEY,
  CAPABILITY_CATALOG,
  CATEGORY_META,
  CATEGORY_ORDER,
  computePermissionDiff,
  createDefaultRecord,
  EFFORT_LABELS,
  resolveAllEffective,
  resolveEffectiveCapability,
  SEAT_TIER_LABELS,
  wouldLockOutLastAdmin,
} from '../../lib/permissions';
import { roleLabel } from '../../lib/rbac';
import type {
  CapabilityCategory,
  CapabilityDefinition,
  EffortLevel,
  OrgUser,
  OverrideState,
  Role,
  SeatTier,
  UserPermissionRecord,
} from '../../types/domain';
import { EffectiveInspector } from './EffectiveInspector';
import { PermissionDiffModal } from './PermissionDiffModal';

type SubMode = 'user' | 'matrix' | 'history';
type RosterFilter = 'all' | 'overridden' | 'bot_only' | 'full' | 'admins';
type CapFilter = 'all' | 'overridden' | 'denied' | 'sensitive';

const ROLE_OPTIONS: Array<[Role, string]> = [
  ['org_admin', 'Org Admin'],
  ['engineer', 'Engineer'],
  ['librarian', 'Librarian'],
  ['purchasing', 'Purchasing'],
  ['external_reviewer', 'External Reviewer'],
];

const parseList = (raw: string): string[] =>
  raw
    .split(/[\s,]+/)
    .map((s) => s.trim())
    .filter(Boolean);

const initialsOf = (user: OrgUser): string => {
  const name = personName(user.displayName, user.email);
  const parts = name.split(/\s+/).filter(Boolean);
  if (parts.length >= 2) return (parts[0][0] + parts[1][0]).toUpperCase();
  return name.slice(0, 2).toUpperCase();
};

const message = (err: unknown, fallback: string) =>
  err instanceof Error ? err.message : fallback;

export const PermissionsSection: React.FC = () => {
  const {
    principal,
    sandboxMode,
    users,
    setUsers,
    userPermissions,
    setUserPermissions,
    orgHardDenies,
    auditLogs,
    notify,
    recordAudit,
    permissionFocusUserId,
    clearPermissionFocus,
  } = useSession();

  const [subMode, setSubMode] = useState<SubMode>('user');
  const [rosterQuery, setRosterQuery] = useState('');
  const [rosterFilter, setRosterFilter] = useState<RosterFilter>('all');
  const [selectedUserId, setSelectedUserId] = useState<string>('');
  const [capQuery, setCapQuery] = useState('');
  const [capFilter, setCapFilter] = useState<CapFilter>('all');
  const [matrixCategory, setMatrixCategory] = useState<CapabilityCategory | 'all'>('all');
  const [historyQuery, setHistoryQuery] = useState('');
  const [collapsedCats, setCollapsedCats] = useState<Record<string, boolean>>({});

  // Draft edits for the currently selected user (staged until Review & Save)
  const [draft, setDraft] = useState<UserPermissionRecord | null>(null);
  const [showDiffModal, setShowDiffModal] = useState(false);
  const [saving, setSaving] = useState(false);

  // Effective Permission Inspector ("Why?")
  const [inspectCapKey, setInspectCapKey] = useState<string | null>(null);

  // Preview as User mode
  const [previewAsUser, setPreviewAsUser] = useState(false);
  const [simulatedCapKey, setSimulatedCapKey] = useState<string>('tools:shell');

  // Bulk selection & bulk edit panel
  const [bulkSelected, setBulkSelected] = useState<string[]>([]);
  const [showBulkPanel, setShowBulkPanel] = useState(false);
  const [bulkRole, setBulkRole] = useState<Role | ''>('');
  const [bulkSeatTier, setBulkSeatTier] = useState<SeatTier | ''>('');
  const [bulkCapKey, setBulkCapKey] = useState<string>('tools:shell');
  const [bulkCapState, setBulkCapState] = useState<OverrideState | ''>('');
  const [bulkReason, setBulkReason] = useState('');

  // Resolve record for any user (always falls back to clean defaults)
  const savedRecordFor = (u: OrgUser): UserPermissionRecord =>
    userPermissions[u.id] ?? createDefaultRecord(u);

  // Focus a specific user when jumped from Members & SSO, or pick first user with overrides
  useEffect(() => {
    if (permissionFocusUserId && users.some((u) => u.id === permissionFocusUserId)) {
      setSelectedUserId(permissionFocusUserId);
      setSubMode('user');
      clearPermissionFocus();
      return;
    }
    if (!selectedUserId && users.length > 0) {
      const preferred =
        users.find((u) => Object.keys(userPermissions[u.id]?.overrides ?? {}).length > 0) ??
        users[0];
      setSelectedUserId(preferred.id);
    }
  }, [permissionFocusUserId, users, selectedUserId, userPermissions, clearPermissionFocus]);

  const selectedUser = useMemo(
    () => users.find((u) => u.id === selectedUserId) ?? users[0] ?? null,
    [users, selectedUserId],
  );

  const savedSelectedRecord = useMemo(
    () => (selectedUser ? savedRecordFor(selectedUser) : null),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [selectedUser, userPermissions],
  );

  // Sync draft when switching selected user or after save
  useEffect(() => {
    if (!savedSelectedRecord) {
      setDraft(null);
      return;
    }
    setDraft(structuredClone(savedSelectedRecord));
    setInspectCapKey(null);
  }, [savedSelectedRecord]);

  const activeRecord = draft ?? savedSelectedRecord;

  const pendingDiffs = useMemo(() => {
    if (!savedSelectedRecord || !activeRecord) return [];
    return computePermissionDiff(savedSelectedRecord, activeRecord, orgHardDenies);
  }, [savedSelectedRecord, activeRecord, orgHardDenies]);

  // Summary stats
  const stats = useMemo(() => {
    let totalOverrides = 0;
    let usersWithOverrides = 0;
    let botOnlyCount = 0;
    for (const u of users) {
      const rec = savedRecordFor(u);
      const count = Object.keys(rec.overrides).length;
      if (count > 0) {
        totalOverrides += count;
        usersWithOverrides++;
      }
      if (rec.seatTier === 'bot_only') botOnlyCount++;
    }
    return {
      totalUsers: users.length,
      totalOverrides,
      usersWithOverrides,
      botOnlyCount,
      hardDenyCount: Object.keys(orgHardDenies).length,
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [users, userPermissions, orgHardDenies]);

  // Filtered user roster
  const filteredUsers = useMemo(() => {
    const q = rosterQuery.trim().toLowerCase();
    return users.filter((u) => {
      const rec = savedRecordFor(u);
      if (rosterFilter === 'overridden' && Object.keys(rec.overrides).length === 0) return false;
      if (rosterFilter === 'bot_only' && rec.seatTier !== 'bot_only') return false;
      if (rosterFilter === 'full' && rec.seatTier !== 'full') return false;
      if (rosterFilter === 'admins' && rec.role !== 'org_admin') return false;
      if (!q) return true;
      return (
        u.email.toLowerCase().includes(q) ||
        u.displayName.toLowerCase().includes(q) ||
        roleLabel(rec.role).toLowerCase().includes(q)
      );
    });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [users, userPermissions, rosterQuery, rosterFilter]);

  const effectiveMap = useMemo(() => {
    if (!activeRecord) return new Map();
    return new Map(
      resolveAllEffective(activeRecord, orgHardDenies).map((eff) => [eff.key, eff]),
    );
  }, [activeRecord, orgHardDenies]);

  const isLockedLastAdmin = useMemo(() => {
    if (!selectedUser || !activeRecord) return false;
    const hypothetical: UserPermissionRecord = {
      ...activeRecord,
      overrides: { ...activeRecord.overrides, 'admin:manage': 'deny' },
    };
    return wouldLockOutLastAdmin(
      selectedUser.id,
      hypothetical,
      users,
      userPermissions,
      orgHardDenies,
    );
  }, [selectedUser, activeRecord, users, userPermissions, orgHardDenies]);

  // Stage an override change in draft
  const setCapOverride = (capKey: string, next: OverrideState) => {
    if (!draft || !selectedUser) return;
    if (capKey === 'admin:manage' && next === 'deny' && isLockedLastAdmin) {
      notify('error', 'Cannot revoke admin:manage from the last active Org Admin.');
      return;
    }
    const nextOverrides = { ...draft.overrides };
    if (next === 'inherit') {
      delete nextOverrides[capKey];
    } else {
      nextOverrides[capKey] = next;
    }
    setDraft({ ...draft, overrides: nextOverrides });
  };

  const setDraftRole = (role: Role) => {
    if (!draft || !selectedUser) return;
    const nextRec: UserPermissionRecord = { ...draft, role };
    if (wouldLockOutLastAdmin(selectedUser.id, nextRec, users, userPermissions, orgHardDenies)) {
      notify('error', 'Cannot demote the last active Org Admin.');
      return;
    }
    setDraft(nextRec);
  };

  const setDraftSeatTier = (seatTier: SeatTier) => {
    if (!draft || !selectedUser) return;
    const nextRec: UserPermissionRecord = { ...draft, seatTier };
    if (wouldLockOutLastAdmin(selectedUser.id, nextRec, users, userPermissions, orgHardDenies)) {
      notify('error', 'Cannot move the last active Org Admin to the Bot-Only tier.');
      return;
    }
    setDraft(nextRec);
  };

  // Persist staged single-user changes
  const handleConfirmSave = async (reason: string) => {
    if (!selectedUser || !draft || !savedSelectedRecord) return;
    if (wouldLockOutLastAdmin(selectedUser.id, draft, users, userPermissions, orgHardDenies)) {
      notify('error', 'Blocked: cannot remove admin:manage from the last active Org Admin.');
      return;
    }
    setSaving(true);
    try {
      const overridesPayload: Record<string, OverrideState> = {};
      for (const cap of CAPABILITY_CATALOG) {
        const beforeState: OverrideState = savedSelectedRecord.overrides[cap.key] ?? 'inherit';
        const afterState: OverrideState = draft.overrides[cap.key] ?? 'inherit';
        if (beforeState !== afterState) {
          overridesPayload[cap.key] = afterState;
        }
      }

      const nowStr = new Date().toISOString().slice(0, 16).replace('T', ' ') + ' UTC';
      const nextMeta = { ...(draft.overrideMeta ?? {}) };
      for (const [k, v] of Object.entries(overridesPayload)) {
        if (v === 'inherit') {
          delete nextMeta[k];
        } else {
          nextMeta[k] = {
            updatedBy: principal?.email ?? 'admin@aeroworks.example',
            updatedAt: nowStr,
            ...(reason ? { reason } : {}),
          };
        }
      }

      let persisted: UserPermissionRecord = {
        ...draft,
        overrideMeta: nextMeta,
      };

      if (!sandboxMode) {
        persisted = await api.updateUserPermissions(selectedUser.id, {
          overrides: overridesPayload,
          quotas: draft.quotas,
          seatTier: draft.seatTier,
          role: draft.role,
          reason: reason || undefined,
        });
      }

      setUserPermissions((prev) => ({ ...prev, [selectedUser.id]: persisted }));
      setUsers((prev) =>
        prev.map((u) =>
          u.id === selectedUser.id
            ? { ...u, role: persisted.role, seatTier: persisted.seatTier }
            : u,
        ),
      );
      recordAudit('permission.override_updated', selectedUser.email, {
        reason: reason || 'Updated per-user permissions',
        changes: pendingDiffs.map((d) => ({
          capability: d.label,
          before: d.before,
          after: d.after,
        })),
      });
      notify(
        'success',
        `Saved ${pendingDiffs.length} permission change${pendingDiffs.length === 1 ? '' : 's'} for ${personName(selectedUser.displayName, selectedUser.email)}.`,
      );
      setShowDiffModal(false);
    } catch (err) {
      notify('error', message(err, 'Could not save permission changes'));
    } finally {
      setSaving(false);
    }
  };

  // Reset all overrides for selected user
  const handleResetToRoleDefaults = async () => {
    if (!selectedUser || !savedSelectedRecord) return;
    const count = Object.keys(savedSelectedRecord.overrides).length;
    if (count === 0 && pendingDiffs.length === 0) return;
    setSaving(true);
    try {
      let resetRec: UserPermissionRecord = {
        ...savedSelectedRecord,
        overrides: {},
        overrideMeta: {},
      };
      if (!sandboxMode) {
        resetRec = await api.resetUserPermissions(
          selectedUser.id,
          'Reset all per-user overrides to role defaults',
        );
      }
      setUserPermissions((prev) => ({ ...prev, [selectedUser.id]: resetRec }));
      setDraft(structuredClone(resetRec));
      recordAudit('permission.reset', selectedUser.email, {
        reason: 'Reset all per-user overrides to role defaults',
        clearedOverrides: Object.keys(savedSelectedRecord.overrides),
      });
      notify(
        'success',
        `Reset ${personName(selectedUser.displayName, selectedUser.email)} to ${roleLabel(resetRec.role)} defaults.`,
      );
    } catch (err) {
      notify('error', message(err, 'Could not reset overrides'));
    } finally {
      setSaving(false);
    }
  };

  // Bulk update handler
  const handleApplyBulk = async (e: React.FormEvent) => {
    e.preventDefault();
    if (bulkSelected.length === 0) return;
    if (!bulkRole && !bulkSeatTier && !bulkCapState) {
      notify('error', 'Choose at least one role, seat tier, or capability override to apply.');
      return;
    }

    // Fail-closed check: never lock out last active admin
    for (const uid of bulkSelected) {
      const u = users.find((x) => x.id === uid);
      if (!u) continue;
      const cur = savedRecordFor(u);
      const next: UserPermissionRecord = {
        ...cur,
        role: bulkRole || cur.role,
        seatTier: bulkSeatTier || cur.seatTier,
        overrides:
          bulkCapState && bulkCapKey
            ? bulkCapState === 'inherit'
              ? Object.fromEntries(Object.entries(cur.overrides).filter(([k]) => k !== bulkCapKey))
              : { ...cur.overrides, [bulkCapKey]: bulkCapState }
            : cur.overrides,
      };
      if (wouldLockOutLastAdmin(uid, next, users, userPermissions, orgHardDenies)) {
        notify('error', `Blocked: bulk update would revoke admin:manage from the last active Org Admin (${u.email}).`);
        return;
      }
    }

    setSaving(true);
    try {
      const payload = {
        userIds: bulkSelected,
        ...(bulkRole ? { role: bulkRole } : {}),
        ...(bulkSeatTier ? { seatTier: bulkSeatTier } : {}),
        ...(bulkCapState && bulkCapKey ? { overrides: { [bulkCapKey]: bulkCapState } } : {}),
        ...(bulkReason.trim() ? { reason: bulkReason.trim() } : {}),
      };

      if (!sandboxMode) {
        const res = await api.bulkUpdatePermissions(payload);
        const byId = new Map(res.updated.map((r) => [r.userId, r]));
        setUserPermissions((prev) => {
          const next = { ...prev };
          for (const [id, r] of byId) next[id] = r;
          return next;
        });
      } else {
        const nowStr = new Date().toISOString().slice(0, 16).replace('T', ' ') + ' UTC';
        setUserPermissions((prev) => {
          const next = { ...prev };
          for (const uid of bulkSelected) {
            const u = users.find((x) => x.id === uid);
            if (!u) continue;
            const cur = prev[uid] ?? createDefaultRecord(u);
            const overrides = { ...cur.overrides };
            const overrideMeta = { ...(cur.overrideMeta ?? {}) };
            if (bulkCapState && bulkCapKey) {
              if (bulkCapState === 'inherit') {
                delete overrides[bulkCapKey];
                delete overrideMeta[bulkCapKey];
              } else {
                overrides[bulkCapKey] = bulkCapState;
                overrideMeta[bulkCapKey] = {
                  updatedBy: principal?.email ?? 'admin@aeroworks.example',
                  updatedAt: nowStr,
                  ...(bulkReason.trim() ? { reason: bulkReason.trim() } : {}),
                };
              }
            }
            next[uid] = {
              ...cur,
              role: bulkRole || cur.role,
              seatTier: bulkSeatTier || cur.seatTier,
              overrides,
              overrideMeta,
            };
          }
          return next;
        });
      }

      if (bulkRole || bulkSeatTier) {
        setUsers((prev) =>
          prev.map((u) =>
            bulkSelected.includes(u.id)
              ? {
                  ...u,
                  role: bulkRole || u.role,
                  seatTier: bulkSeatTier || u.seatTier,
                }
              : u,
          ),
        );
      }

      recordAudit('permission.bulk_updated', `${bulkSelected.length} members`, {
        reason: bulkReason.trim() || 'Bulk permission update',
        userIds: bulkSelected,
        ...(bulkRole ? { role: bulkRole } : {}),
        ...(bulkSeatTier ? { seatTier: bulkSeatTier } : {}),
        ...(bulkCapState ? { override: `${bulkCapKey}=${bulkCapState}` } : {}),
      });

      notify('success', `Updated permissions for ${bulkSelected.length} members.`);
      setShowBulkPanel(false);
      setBulkSelected([]);
      setBulkRole('');
      setBulkSeatTier('');
      setBulkCapState('');
      setBulkReason('');
    } catch (err) {
      notify('error', message(err, 'Bulk update failed'));
    } finally {
      setSaving(false);
    }
  };

  // Filtered capabilities for Per-User Editor
  const groupedCaps = useMemo(() => {
    const q = capQuery.trim().toLowerCase();
    return CATEGORY_ORDER.map((cat) => {
      const caps = CAPABILITY_CATALOG.filter((c) => {
        if (c.category !== cat) return false;
        const eff = effectiveMap.get(c.key);
        if (capFilter === 'overridden' && eff?.state === 'inherit') return false;
        if (capFilter === 'denied' && eff?.allowed) return false;
        if (capFilter === 'sensitive' && !c.sensitive) return false;
        if (!q) return true;
        return (
          c.label.toLowerCase().includes(q) ||
          c.key.toLowerCase().includes(q) ||
          c.description.toLowerCase().includes(q)
        );
      });
      return { category: cat, caps };
    }).filter((g) => g.caps.length > 0);
  }, [capQuery, capFilter, effectiveMap]);

  // Matrix capabilities (filtered by category)
  const matrixCaps = useMemo(() => {
    if (matrixCategory === 'all') {
      // High-signal subset across all 5 domains when viewing "All" so table stays crisp
      const keyCaps = [
        'llm:use',
        'tools:shell',
        'mcp:user_servers',
        'web:fetch',
        'boards:write',
        'git:force_push',
        'parts:release',
        'machines:pair',
        'bots:operate',
        'files:external_share',
        'secrets:manage',
        'admin:manage',
      ];
      return CAPABILITY_CATALOG.filter((c) => keyCaps.includes(c.key));
    }
    return CAPABILITY_CATALOG.filter((c) => c.category === matrixCategory);
  }, [matrixCategory]);

  // Permission-related audit entries
  const permissionAuditEntries = useMemo(() => {
    const q = historyQuery.trim().toLowerCase();
    return auditLogs.filter((entry) => {
      const isPerm =
        entry.action.startsWith('permission.') ||
        entry.action === 'user.role_changed' ||
        entry.action === 'user.status_changed';
      if (!isPerm) return false;
      if (!q) return true;
      const detailsText = entry.details ? JSON.stringify(entry.details).toLowerCase() : '';
      return (
        entry.action.toLowerCase().includes(q) ||
        entry.target.toLowerCase().includes(q) ||
        (entry.actorEmail ?? '').toLowerCase().includes(q) ||
        detailsText.includes(q)
      );
    });
  }, [auditLogs, historyQuery]);

  const toggleBulkUser = (userId: string) => {
    setBulkSelected((prev) =>
      prev.includes(userId) ? prev.filter((id) => id !== userId) : [...prev, userId],
    );
  };

  const inspectCap: CapabilityDefinition | null = inspectCapKey
    ? CAPABILITY_BY_KEY.get(inspectCapKey) ?? null
    : null;
  const inspectEff = inspectCap && activeRecord
    ? resolveEffectiveCapability(inspectCap, activeRecord, orgHardDenies)
    : null;

  const simulatedCap = CAPABILITY_BY_KEY.get(simulatedCapKey) ?? CAPABILITY_CATALOG[0];
  const simulatedEff =
    activeRecord && simulatedCap
      ? resolveEffectiveCapability(simulatedCap, activeRecord, orgHardDenies)
      : null;

  return (
    <div className="perm-root">
      {/* Top KPI summary */}
      <div className="stats">
        <Stat
          label="Org Members"
          value={stats.totalUsers}
          sub={`${stats.totalUsers - stats.botOnlyCount} full · ${stats.botOnlyCount} bot-only`}
        />
        <Stat
          label="Active Overrides"
          value={stats.totalOverrides}
          tone={stats.totalOverrides > 0 ? 'accent' : 'plain'}
          sub={`across ${stats.usersWithOverrides} member${stats.usersWithOverrides === 1 ? '' : 's'}`}
        />
        <Stat
          label="Persistent Bot Seats"
          value={stats.botOnlyCount}
          sub="$5/mo tier · scoped capabilities"
        />
        <Stat
          label="Org Hard-Denies"
          value={stats.hardDenyCount}
          tone={stats.hardDenyCount > 0 ? 'warn' : 'plain'}
          sub="cannot be overridden per user"
        />
      </div>

      {/* Mode switcher + bulk actions bar */}
      <div className="perm-toolbar">
        <div className="seg" role="tablist" aria-label="Permissions workspace view">
          <button
            type="button"
            role="tab"
            aria-selected={subMode === 'user'}
            className={subMode === 'user' ? 'on' : ''}
            onClick={() => setSubMode('user')}
          >
            Per-User Editor
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={subMode === 'matrix'}
            className={subMode === 'matrix' ? 'on' : ''}
            onClick={() => setSubMode('matrix')}
          >
            Org Matrix
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={subMode === 'history'}
            className={subMode === 'history' ? 'on' : ''}
            onClick={() => setSubMode('history')}
          >
            Change History ({permissionAuditEntries.length})
          </button>
        </div>

        <div className="row tight">
          {bulkSelected.length > 0 && (
            <div className="perm-bulk-pill">
              <span className="mono sm">{bulkSelected.length} selected</span>
              <button
                type="button"
                className="btn btn-primary btn-sm"
                onClick={() => setShowBulkPanel((v) => !v)}
              >
                Bulk Edit
              </button>
              <button
                type="button"
                className="btn btn-ghost btn-sm"
                onClick={() => {
                  setBulkSelected([]);
                  setShowBulkPanel(false);
                }}
              >
                Clear
              </button>
            </div>
          )}
        </div>
      </div>

      {/* Inline Bulk Assignment Drawer */}
      {showBulkPanel && bulkSelected.length > 0 && (
        <Panel
          title={`Bulk update (${bulkSelected.length} members)`}
          meta="Atomic & audited"
          actions={
            <button
              type="button"
              className="btn btn-ghost btn-sm"
              onClick={() => setShowBulkPanel(false)}
            >
              Close
            </button>
          }
        >
          <form className="panel-body stack" onSubmit={(e) => void handleApplyBulk(e)}>
            <div className="form-grid three">
              <label className="field">
                <span className="field-cap">Assign Base Role (optional)</span>
                <select
                  aria-label="Bulk role"
                  className="select"
                  value={bulkRole}
                  onChange={(e) => setBulkRole(e.target.value as Role | '')}
                >
                  <option value="">Keep current roles</option>
                  {ROLE_OPTIONS.map(([id, label]) => (
                    <option key={id} value={id}>
                      {label}
                    </option>
                  ))}
                </select>
              </label>

              <label className="field">
                <span className="field-cap">Seat Tier (optional)</span>
                <select
                  aria-label="Bulk seat tier"
                  className="select"
                  value={bulkSeatTier}
                  onChange={(e) => setBulkSeatTier(e.target.value as SeatTier | '')}
                >
                  <option value="">Keep current tiers</option>
                  <option value="full">Full Enterprise Seat ($49/mo)</option>
                  <option value="bot_only">Persistent Bot Tier ($5/mo)</option>
                </select>
              </label>

              <label className="field">
                <span className="field-cap">Capability Override (optional)</span>
                <div className="row tight">
                  <select
                    aria-label="Bulk capability"
                    className="select"
                    value={bulkCapKey}
                    onChange={(e) => setBulkCapKey(e.target.value)}
                  >
                    {CAPABILITY_CATALOG.map((c) => (
                      <option key={c.key} value={c.key}>
                        {c.label} ({c.key})
                      </option>
                    ))}
                  </select>
                  <select
                    aria-label="Bulk capability decision"
                    className="select auto"
                    value={bulkCapState}
                    onChange={(e) => setBulkCapState(e.target.value as OverrideState | '')}
                  >
                    <option value="">No change</option>
                    <option value="allow">Allow</option>
                    <option value="deny">Deny</option>
                    <option value="inherit">Reset to Inherit</option>
                  </select>
                </div>
              </label>
            </div>

            <div className="row">
              <input
                className="input"
                aria-label="Bulk update reason"
                placeholder="Audit reason for bulk change (e.g. Q4 security audit lock)…"
                value={bulkReason}
                onChange={(e) => setBulkReason(e.target.value)}
              />
              <button type="submit" className="btn btn-primary btn-sm" disabled={saving}>
                {saving ? 'Applying…' : `Apply to ${bulkSelected.length} members`}
              </button>
            </div>
          </form>
        </Panel>
      )}

      {/* ================================================================== */}
      {/* MODE 1: PER-USER EDITOR (Master-Detail)                            */}
      {/* ================================================================== */}
      {subMode === 'user' && (
        <div className="perm-split">
          {/* Left Roster Rail */}
          <aside className="panel perm-roster" aria-label="Organization members">
            <header className="panel-head">
              <div className="row tight">
                <h3 className="panel-title">Members</h3>
                <span className="panel-meta">{filteredUsers.length}</span>
              </div>
              <button
                type="button"
                className="btn btn-ghost btn-sm"
                onClick={() => {
                  const ids = filteredUsers.map((u) => u.id);
                  setBulkSelected((prev) => (prev.length === ids.length ? [] : ids));
                }}
              >
                {bulkSelected.length === filteredUsers.length && filteredUsers.length > 0
                  ? 'Deselect all'
                  : 'Select all'}
              </button>
            </header>

            <div className="perm-roster-controls">
              <input
                type="search"
                aria-label="Search members"
                className="input"
                placeholder="Search name, email, role…"
                value={rosterQuery}
                onChange={(e) => setRosterQuery(e.target.value)}
              />
              <div className="perm-chip-row" role="group" aria-label="Filter members">
                {(
                  [
                    ['all', 'All'],
                    ['overridden', 'Overridden'],
                    ['bot_only', 'Bot-Only'],
                    ['full', 'Full Seat'],
                    ['admins', 'Admins'],
                  ] as Array<[RosterFilter, string]>
                ).map(([id, label]) => (
                  <button
                    key={id}
                    type="button"
                    className={`perm-chip${rosterFilter === id ? ' on' : ''}`}
                    onClick={() => setRosterFilter(id)}
                  >
                    {label}
                  </button>
                ))}
              </div>
            </div>

            <div className="perm-roster-list" role="listbox" aria-label="Member list">
              {filteredUsers.length === 0 ? (
                <Empty title="No matching members" variant="compact">
                  Adjust the search query or filter.
                </Empty>
              ) : (
                filteredUsers.map((u) => {
                  const rec = savedRecordFor(u);
                  const overrideCount = Object.keys(rec.overrides).length;
                  const active = selectedUser?.id === u.id;
                  const checked = bulkSelected.includes(u.id);
                  return (
                    <div
                      key={u.id}
                      className={`perm-user-item${active ? ' sel' : ''}`}
                      role="option"
                      aria-selected={active}
                    >
                      <input
                        type="checkbox"
                        aria-label={`Select ${personName(u.displayName, u.email)} for bulk edit`}
                        checked={checked}
                        onChange={() => toggleBulkUser(u.id)}
                      />
                      <button
                        type="button"
                        className="perm-user-btn"
                        onClick={() => setSelectedUserId(u.id)}
                      >
                        <span className="avatar perm-avatar">{initialsOf(u)}</span>
                        <span className="perm-user-meta">
                          <span className="perm-user-name">
                            {personName(u.displayName, u.email)}
                            {u.id === principal?.userId && <span className="faint"> (you)</span>}
                          </span>
                          <span className="perm-user-email trunc">{u.email}</span>
                          <span className="perm-user-badges">
                            <Tag>{roleLabel(rec.role)}</Tag>
                            <Tag tone={rec.seatTier === 'bot_only' ? 'warn' : 'plain'}>
                              {rec.seatTier === 'bot_only' ? 'Bot · $5' : 'Full · $49'}
                            </Tag>
                            {overrideCount > 0 && (
                              <Tag tone="accent">
                                {overrideCount} override{overrideCount === 1 ? '' : 's'}
                              </Tag>
                            )}
                          </span>
                        </span>
                      </button>
                    </div>
                  );
                })
              )}
            </div>
          </aside>

          {/* Right Detail Editor */}
          <div className="perm-detail">
            {!selectedUser || !activeRecord || !savedSelectedRecord ? (
              <Panel title="Per-User Permissions">
                <Empty title="Select a member" icon="people" variant="compact">
                  Choose a member from the roster to inspect and customize their permissions.
                </Empty>
              </Panel>
            ) : (
              <>
                {/* Member Identity & Seat Header */}
                <Panel
                  title={
                    <span className="row tight">
                      <span>{personName(selectedUser.displayName, selectedUser.email)}</span>
                      {selectedUser.id === principal?.userId && (
                        <Tag tone="plain">You</Tag>
                      )}
                      <Status
                        tone={
                          selectedUser.status === 'active'
                            ? 'ok'
                            : selectedUser.status === 'invited'
                              ? 'accent'
                              : 'bad'
                        }
                      >
                        {selectedUser.status}
                      </Status>
                    </span>
                  }
                  meta={selectedUser.email}
                  actions={
                    <>
                      <button
                        type="button"
                        className={`btn btn-sm${previewAsUser ? ' btn-primary' : ''}`}
                        aria-pressed={previewAsUser}
                        onClick={() => setPreviewAsUser((v) => !v)}
                      >
                        {previewAsUser ? 'Exit Preview' : 'Preview as User'}
                      </button>
                      <button
                        type="button"
                        className="btn btn-sm"
                        disabled={
                          saving ||
                          (Object.keys(savedSelectedRecord.overrides).length === 0 &&
                            Object.keys(activeRecord.overrides).length === 0)
                        }
                        onClick={() => void handleResetToRoleDefaults()}
                      >
                        Reset to Role Default
                      </button>
                    </>
                  }
                >
                  <div className="panel-body perm-user-head-grid">
                    <label className="field">
                      <span className="field-cap">Base Role</span>
                      <select
                        aria-label="Member base role"
                        className="select"
                        value={activeRecord.role}
                        onChange={(e) => setDraftRole(e.target.value as Role)}
                      >
                        {ROLE_OPTIONS.map(([id, label]) => (
                          <option key={id} value={id}>
                            {label}
                          </option>
                        ))}
                      </select>
                      <span className="field-hint">
                        Capabilities set to Inherit follow this role’s defaults.
                      </span>
                    </label>

                    <div className="field">
                      <span className="field-cap">Seat Tier & Billing Scope</span>
                      <div className="seg perm-seat-seg" role="group" aria-label="Seat tier">
                        <button
                          type="button"
                          className={activeRecord.seatTier === 'full' ? 'on' : ''}
                          aria-pressed={activeRecord.seatTier === 'full'}
                          onClick={() => setDraftSeatTier('full')}
                        >
                          Full Enterprise · $49/mo
                        </button>
                        <button
                          type="button"
                          className={activeRecord.seatTier === 'bot_only' ? 'on' : ''}
                          aria-pressed={activeRecord.seatTier === 'bot_only'}
                          onClick={() => setDraftSeatTier('bot_only')}
                        >
                          Persistent Bot · $5/mo
                        </button>
                      </div>
                      <span className="field-hint">
                        {activeRecord.seatTier === 'bot_only'
                          ? 'Bot-Only seats are scoped to autonomous bots, AI models, and sandboxes.'
                          : 'Full seats unlock desktop pairing, boards, libraries, and admin workflows.'}
                      </span>
                    </div>
                  </div>
                </Panel>

                {/* Preview as User Interactive Simulator */}
                {previewAsUser && simulatedCap && simulatedEff && (
                  <Panel
                    className="perm-preview-panel"
                    title={`Previewing as ${personName(selectedUser.displayName, selectedUser.email)}`}
                    meta={`${roleLabel(activeRecord.role)} · ${SEAT_TIER_LABELS[activeRecord.seatTier].badge}`}
                    actions={
                      <button
                        type="button"
                        className="btn btn-ghost btn-sm"
                        onClick={() => setPreviewAsUser(false)}
                      >
                        Dismiss
                      </button>
                    }
                  >
                    <div className="panel-body stack">
                      <div className="perm-preview-grid">
                        <div>
                          <div className="field-cap">Visible Portal Surfaces</div>
                          <div className="perm-chip-row">
                            <Tag tone="ok">Overview</Tag>
                            {effectiveMap.get('boards:read')?.allowed && <Tag tone="ok">Boards</Tag>}
                            {effectiveMap.get('parts:read')?.allowed && <Tag tone="ok">Part Library</Tag>}
                            {effectiveMap.get('orders:read')?.allowed && <Tag tone="ok">Purchasing</Tag>}
                            {activeRecord.role !== 'external_reviewer' && <Tag tone="ok">Workspace</Tag>}
                            {(effectiveMap.get('admin:manage')?.allowed ||
                              effectiveMap.get('audit:read')?.allowed) && (
                              <Tag tone="accent">Admin</Tag>
                            )}
                          </div>
                        </div>
                        <div>
                          <div className="field-cap">Effective Quotas</div>
                          <div className="mono sm dim">
                            Spend:{' '}
                            {activeRecord.quotas.monthlySpendCapCents !== null
                              ? `$${(activeRecord.quotas.monthlySpendCapCents / 100).toFixed(0)}/mo`
                              : 'Org default'}{' '}
                            · Effort:{' '}
                            {activeRecord.quotas.effortCap
                              ? EFFORT_LABELS[activeRecord.quotas.effortCap]
                              : 'Org default'}{' '}
                            · Compute:{' '}
                            {activeRecord.quotas.computeHoursCap !== null
                              ? `${activeRecord.quotas.computeHoursCap}h/mo`
                              : 'Org default'}
                          </div>
                        </div>
                      </div>

                      <div className="perm-sim-row">
                        <label className="field perm-sim-select">
                          <span className="field-cap">Simulate user attempting action</span>
                          <select
                            aria-label="Simulate capability"
                            className="select"
                            value={simulatedCapKey}
                            onChange={(e) => setSimulatedCapKey(e.target.value)}
                          >
                            {CAPABILITY_CATALOG.map((c) => (
                              <option key={c.key} value={c.key}>
                                {c.label} ({c.key})
                              </option>
                            ))}
                          </select>
                        </label>
                        <div
                          className={`perm-sim-result ${simulatedEff.allowed ? 'ok' : 'bad'}`}
                          role="status"
                        >
                          <div className="row tight">
                            <Status tone={simulatedEff.allowed ? 'ok' : 'bad'}>
                              {simulatedEff.allowed ? 'Action Allowed' : 'Action Denied'}
                            </Status>
                            <Tag>{simulatedEff.source.replace(/_/g, ' ')}</Tag>
                          </div>
                          <p className="prose">
                            {simulatedEff.allowed
                              ? `${personName(selectedUser.displayName, selectedUser.email)} can perform "${simulatedCap.label}".`
                              : simulatedCap.denialHint}
                          </p>
                        </div>
                      </div>
                    </div>
                  </Panel>
                )}

                {/* Capability Search & Filter */}
                <div className="perm-cap-toolbar">
                  <input
                    type="search"
                    aria-label="Filter capabilities"
                    className="input perm-cap-search"
                    placeholder="Filter capabilities by name or key (e.g. tools:shell, git:)…"
                    value={capQuery}
                    onChange={(e) => setCapQuery(e.target.value)}
                  />
                  <div className="seg seg-sm" role="group" aria-label="Capability filter">
                    {(
                      [
                        ['all', 'All'],
                        ['overridden', 'Overridden'],
                        ['denied', 'Denied'],
                        ['sensitive', 'Sensitive'],
                      ] as Array<[CapFilter, string]>
                    ).map(([id, label]) => (
                      <button
                        key={id}
                        type="button"
                        className={capFilter === id ? 'on' : ''}
                        onClick={() => setCapFilter(id)}
                      >
                        {label}
                      </button>
                    ))}
                  </div>
                </div>

                {/* Grouped Capability Categories */}
                {groupedCaps.length === 0 ? (
                  <Panel title="Capabilities">
                    <Empty title="No capabilities match this filter" variant="compact">
                      Clear the search box or switch back to All.
                    </Empty>
                  </Panel>
                ) : (
                  groupedCaps.map(({ category, caps }) => {
                    const meta = CATEGORY_META[category];
                    const allowedCount = caps.filter((c) => effectiveMap.get(c.key)?.allowed).length;
                    const overrideCount = caps.filter(
                      (c) => effectiveMap.get(c.key)?.state !== 'inherit',
                    ).length;
                    const collapsed = Boolean(collapsedCats[category]);

                    return (
                      <Panel
                        key={category}
                        title={meta.label}
                        meta={`${allowedCount}/${caps.length} allowed${overrideCount > 0 ? ` · ${overrideCount} overridden` : ''}`}
                        actions={
                          <button
                            type="button"
                            className="btn btn-ghost btn-sm"
                            onClick={() =>
                              setCollapsedCats((prev) => ({
                                ...prev,
                                [category]: !prev[category],
                              }))
                            }
                          >
                            {collapsed ? 'Expand' : 'Collapse'}
                          </button>
                        }
                      >
                        {!collapsed && (
                          <div className="perm-cap-list">
                            {caps.map((cap) => {
                              const eff = effectiveMap.get(cap.key);
                              if (!eff) return null;
                              const isOverridden = eff.state !== 'inherit';
                              const isBlockedAllow =
                                eff.state === 'allow' &&
                                !eff.allowed &&
                                (eff.orgHardDenied || !eff.seatTierAllowed);
                              const cannotAllow = eff.orgHardDenied || !eff.seatTierAllowed;
                              const cannotDeny =
                                isLockedLastAdmin && cap.key === 'admin:manage';
                              const sourceLabel =
                                eff.source === 'org_hard_deny'
                                  ? 'Org hard-deny'
                                  : eff.source === 'seat_tier'
                                    ? 'Bot-only tier'
                                    : eff.source === 'user_override'
                                      ? 'User override'
                                      : `${roleLabel(activeRecord.role)} default`;

                              return (
                                <div
                                  key={cap.key}
                                  className={`perm-cap-row${isOverridden ? ' overridden' : ''}${
                                    eff.orgHardDenied || isBlockedAllow ? ' locked' : ''
                                  }`}
                                >
                                  <div className="perm-cap-info">
                                    <div className="perm-cap-title-row">
                                      <span className="cell-main">{cap.label}</span>
                                      <code className="perm-cap-key">{cap.key}</code>
                                      {cap.sensitive && <Tag tone="warn">Sensitive</Tag>}
                                      {isOverridden && !isBlockedAllow && (
                                        <Tag tone="accent">Overridden</Tag>
                                      )}
                                      {isBlockedAllow && (
                                        <Tag tone="bad">
                                          Override Allow blocked by {sourceLabel}
                                        </Tag>
                                      )}
                                      {eff.orgHardDenied && !isBlockedAllow && (
                                        <Tag tone="bad">Org hard-deny</Tag>
                                      )}
                                      {!eff.orgHardDenied && !eff.seatTierAllowed && !isBlockedAllow && (
                                        <Tag tone="warn">Full seat only</Tag>
                                      )}
                                    </div>
                                    <div className="cell-sub">{cap.description}</div>
                                    <div className="perm-eff-line">
                                      <Status tone={eff.allowed ? 'ok' : 'bad'}>
                                        Effective: {eff.allowed ? 'Allowed' : 'Denied'}
                                      </Status>
                                      <span className="faint">·</span>
                                      <span className="dim">Source: {sourceLabel}</span>
                                      <span className="faint">·</span>
                                      <span className="faint">
                                        Configured:{' '}
                                        {eff.state === 'inherit'
                                          ? `Inherit (${eff.roleDefault ? 'Allow' : 'Deny'})`
                                          : eff.state === 'allow'
                                            ? 'Allow override'
                                            : 'Deny override'}
                                      </span>
                                    </div>
                                  </div>

                                  <div className="perm-cap-controls">
                                    <div
                                      className="seg seg-sm perm-tri-seg"
                                      role="group"
                                      aria-label={`${cap.label} permission`}
                                    >
                                      <button
                                        type="button"
                                        className={eff.state === 'inherit' ? 'on' : ''}
                                        aria-pressed={eff.state === 'inherit'}
                                        onClick={() => setCapOverride(cap.key, 'inherit')}
                                      >
                                        Inherit ({eff.roleDefault ? 'Allow' : 'Deny'})
                                      </button>
                                      <button
                                        type="button"
                                        className={
                                          eff.state === 'allow'
                                            ? isBlockedAllow
                                              ? 'on perm-seg-blocked'
                                              : 'on perm-seg-allow'
                                            : ''
                                        }
                                        aria-pressed={eff.state === 'allow'}
                                        disabled={cannotAllow && eff.state !== 'allow'}
                                        title={
                                          eff.orgHardDenied
                                            ? `Org hard-deny: ${eff.orgHardDenyReason}`
                                            : !eff.seatTierAllowed
                                              ? 'Unavailable on Bot-Only ($5/mo) tier'
                                              : undefined
                                        }
                                        onClick={() => {
                                          if (cannotAllow) {
                                            setInspectCapKey(cap.key);
                                            return;
                                          }
                                          setCapOverride(cap.key, 'allow');
                                        }}
                                      >
                                        {isBlockedAllow ? 'Allow (Blocked)' : 'Allow'}
                                      </button>
                                      <button
                                        type="button"
                                        className={
                                          eff.state === 'deny' ? 'on perm-seg-deny' : ''
                                        }
                                        aria-pressed={eff.state === 'deny'}
                                        disabled={cannotDeny}
                                        title={
                                          cannotDeny
                                            ? 'Cannot revoke admin:manage from the last active Org Admin'
                                            : undefined
                                        }
                                        onClick={() => setCapOverride(cap.key, 'deny')}
                                      >
                                        Deny
                                      </button>
                                    </div>

                                    <button
                                      type="button"
                                      className="btn btn-ghost btn-sm perm-why-btn"
                                      aria-label={`Explain ${cap.label}`}
                                      onClick={() => setInspectCapKey(cap.key)}
                                    >
                                      Why?
                                    </button>
                                  </div>
                                </div>
                              );
                            })}
                          </div>
                        )}
                      </Panel>
                    );
                  })
                )}

                {/* Per-User Quotas & Domain / MCP Guardrails */}
                <Panel
                  title="Per-user quotas & network guardrails"
                  meta="Strict caps cannot exceed org limits"
                >
                  <div className="panel-body stack">
                    <div className="form-grid three">
                      <label className="field">
                        <span className="field-cap">Monthly AI Spend Cap (USD)</span>
                        <input
                          type="number"
                          min={0}
                          step={5}
                          className="input mono"
                          aria-label="Monthly AI Spend Cap"
                          placeholder="Inherit org default"
                          value={
                            activeRecord.quotas.monthlySpendCapCents !== null
                              ? String(activeRecord.quotas.monthlySpendCapCents / 100)
                              : ''
                          }
                          onChange={(e) => {
                            const raw = e.target.value.trim();
                            setDraft((prev) =>
                              prev
                                ? {
                                    ...prev,
                                    quotas: {
                                      ...prev.quotas,
                                      monthlySpendCapCents:
                                        raw === '' ? null : Math.max(0, Math.round(Number(raw) * 100)),
                                    },
                                  }
                                : prev,
                            );
                          }}
                        />
                      </label>

                      <label className="field">
                        <span className="field-cap">Max Reasoning Effort</span>
                        <select
                          aria-label="Max Reasoning Effort"
                          className="select"
                          value={activeRecord.quotas.effortCap ?? ''}
                          onChange={(e) => {
                            const v = e.target.value as EffortLevel | '';
                            setDraft((prev) =>
                              prev
                                ? {
                                    ...prev,
                                    quotas: {
                                      ...prev.quotas,
                                      effortCap: v === '' ? null : v,
                                    },
                                  }
                                : prev,
                            );
                          }}
                        >
                          <option value="">Inherit org default</option>
                          <option value="low">Low</option>
                          <option value="medium">Medium</option>
                          <option value="high">High</option>
                          <option value="max">Max (uncapped)</option>
                        </select>
                      </label>

                      <label className="field">
                        <span className="field-cap">Cloud Compute Cap (hours/mo)</span>
                        <input
                          type="number"
                          min={0}
                          step={5}
                          className="input mono"
                          aria-label="Cloud Compute Cap"
                          placeholder="Inherit org default"
                          value={
                            activeRecord.quotas.computeHoursCap !== null
                              ? String(activeRecord.quotas.computeHoursCap)
                              : ''
                          }
                          onChange={(e) => {
                            const raw = e.target.value.trim();
                            setDraft((prev) =>
                              prev
                                ? {
                                    ...prev,
                                    quotas: {
                                      ...prev.quotas,
                                      computeHoursCap:
                                        raw === '' ? null : Math.max(0, Number(raw)),
                                    },
                                  }
                                : prev,
                            );
                          }}
                        />
                      </label>
                    </div>

                    <div className="field">
                      <span className="field-cap">Allowed AI Providers (leave all unchecked to inherit org policy)</span>
                      <div className="perm-chip-row">
                        {ALL_PROVIDERS.map((prov) => {
                          const list = activeRecord.quotas.allowedProviders;
                          const on = list !== null && list.includes(prov);
                          return (
                            <button
                              key={prov}
                              type="button"
                              className={`perm-chip${on ? ' on' : ''}`}
                              aria-pressed={on}
                              onClick={() => {
                                setDraft((prev) => {
                                  if (!prev) return prev;
                                  const cur = prev.quotas.allowedProviders ?? [];
                                  const next = cur.includes(prov)
                                    ? cur.filter((p) => p !== prov)
                                    : [...cur, prov];
                                  return {
                                    ...prev,
                                    quotas: {
                                      ...prev.quotas,
                                      allowedProviders: next.length === 0 ? null : next,
                                    },
                                  };
                                });
                              }}
                            >
                              {prov}
                            </button>
                          );
                        })}
                      </div>
                    </div>

                    <div className="form-grid two">
                      <label className="field">
                        <span className="field-cap">Web Fetch Domain Allowlist (comma-separated)</span>
                        <input
                          className="input mono"
                          placeholder="e.g. st.com, ti.com, digikey.com"
                          value={activeRecord.quotas.webDomainAllowlist.join(', ')}
                          onChange={(e) =>
                            setDraft((prev) =>
                              prev
                                ? {
                                    ...prev,
                                    quotas: {
                                      ...prev.quotas,
                                      webDomainAllowlist: parseList(e.target.value),
                                    },
                                  }
                                : prev,
                            )
                          }
                        />
                      </label>

                      <label className="field">
                        <span className="field-cap">Web Fetch Domain Denylist (comma-separated)</span>
                        <input
                          className="input mono"
                          placeholder="e.g. pastebin.com, *"
                          value={activeRecord.quotas.webDomainDenylist.join(', ')}
                          onChange={(e) =>
                            setDraft((prev) =>
                              prev
                                ? {
                                    ...prev,
                                    quotas: {
                                      ...prev.quotas,
                                      webDomainDenylist: parseList(e.target.value),
                                    },
                                  }
                                : prev,
                            )
                          }
                        />
                      </label>
                    </div>

                    <div className="form-grid two">
                      <label className="field">
                        <span className="field-cap">MCP Server Allowlist</span>
                        <input
                          className="input mono"
                          placeholder="e.g. pcbparts, backplane"
                          value={activeRecord.quotas.mcpServerAllowlist.join(', ')}
                          onChange={(e) =>
                            setDraft((prev) =>
                              prev
                                ? {
                                    ...prev,
                                    quotas: {
                                      ...prev.quotas,
                                      mcpServerAllowlist: parseList(e.target.value),
                                    },
                                  }
                                : prev,
                            )
                          }
                        />
                      </label>

                      <label className="field">
                        <span className="field-cap">MCP Server Denylist</span>
                        <input
                          className="input mono"
                          placeholder="e.g. untrusted-mcp"
                          value={activeRecord.quotas.mcpServerDenylist.join(', ')}
                          onChange={(e) =>
                            setDraft((prev) =>
                              prev
                                ? {
                                    ...prev,
                                    quotas: {
                                      ...prev.quotas,
                                      mcpServerDenylist: parseList(e.target.value),
                                    },
                                  }
                                : prev,
                            )
                          }
                        />
                      </label>
                    </div>
                  </div>
                </Panel>

                {/* Sticky Unsaved Changes Bar */}
                {pendingDiffs.length > 0 && (
                  <div className="perm-unsaved-bar" role="region" aria-label="Unsaved permission changes">
                    <div className="row tight">
                      <Status tone="accent">
                        {pendingDiffs.length} pending change{pendingDiffs.length === 1 ? '' : 's'}
                      </Status>
                      <span className="dim sm">
                        for {personName(selectedUser.displayName, selectedUser.email)}
                      </span>
                    </div>
                    <div className="row tight">
                      <button
                        type="button"
                        className="btn btn-sm"
                        disabled={saving}
                        onClick={() => setDraft(structuredClone(savedSelectedRecord))}
                      >
                        Discard
                      </button>
                      <button
                        type="button"
                        className="btn btn-primary btn-sm"
                        disabled={saving}
                        onClick={() => setShowDiffModal(true)}
                      >
                        Review & Save
                      </button>
                    </div>
                  </div>
                )}
              </>
            )}
          </div>
        </div>
      )}

      {/* ================================================================== */}
      {/* MODE 2: ORG MATRIX VIEW                                            */}
      {/* ================================================================== */}
      {subMode === 'matrix' && (
        <Panel
          title="Organization permission matrix"
          meta={`${filteredUsers.length} members × ${matrixCaps.length} capabilities`}
          actions={
            <div className="row tight">
              <select
                aria-label="Matrix capability category"
                className="select auto"
                value={matrixCategory}
                onChange={(e) =>
                  setMatrixCategory(e.target.value as CapabilityCategory | 'all')
                }
              >
                <option value="all">Key capabilities (All domains)</option>
                {CATEGORY_ORDER.map((cat) => (
                  <option key={cat} value={cat}>
                    {CATEGORY_META[cat].label}
                  </option>
                ))}
              </select>
            </div>
          }
        >
          <div className="perm-matrix-legend">
            <span className="perm-legend-item">
              <span className="perm-cell-badge role-allow">✓</span> Inherited Allow
            </span>
            <span className="perm-legend-item">
              <span className="perm-cell-badge role-deny">·</span> Inherited Deny
            </span>
            <span className="perm-legend-item">
              <span className="perm-cell-badge ov-allow">✓+</span> Override Allow
            </span>
            <span className="perm-legend-item">
              <span className="perm-cell-badge ov-deny">✕</span> Override Deny
            </span>
            <span className="perm-legend-item">
              <span className="perm-cell-badge org-lock">⊘</span> Org Hard-Deny / Bot Tier
            </span>
          </div>

          <div className="tbl-wrap perm-matrix-wrap">
            <table className="tbl perm-matrix-tbl">
              <thead>
                <tr>
                  <th className="perm-sticky-col">Member</th>
                  {matrixCaps.map((cap) => (
                    <th key={cap.key} title={`${cap.label} (${cap.key})`}>
                      <div className="perm-matrix-th">{cap.label}</div>
                      <div className="mono sm faint">{cap.key}</div>
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {filteredUsers.map((u) => {
                  const rec = savedRecordFor(u);
                  return (
                    <tr key={u.id}>
                      <td className="perm-sticky-col">
                        <div className="row tight">
                          <input
                            type="checkbox"
                            aria-label={`Select ${personName(u.displayName, u.email)}`}
                            checked={bulkSelected.includes(u.id)}
                            onChange={() => toggleBulkUser(u.id)}
                          />
                          <div>
                            <button
                              type="button"
                              className="perm-link-btn"
                              onClick={() => {
                                setSelectedUserId(u.id);
                                setSubMode('user');
                              }}
                            >
                              {personName(u.displayName, u.email)}
                            </button>
                            <div className="cell-sub">
                              {roleLabel(rec.role)} · {rec.seatTier === 'bot_only' ? '$5 Bot' : '$49 Full'}
                            </div>
                          </div>
                        </div>
                      </td>
                      {matrixCaps.map((cap) => {
                        const eff = resolveEffectiveCapability(cap, rec, orgHardDenies);
                        const cls =
                          eff.source === 'org_hard_deny' || eff.source === 'seat_tier'
                            ? 'org-lock'
                            : eff.source === 'user_override'
                              ? eff.allowed
                                ? 'ov-allow'
                                : 'ov-deny'
                              : eff.allowed
                                ? 'role-allow'
                                : 'role-deny';
                        const sym =
                          eff.source === 'org_hard_deny'
                            ? '⊘'
                            : eff.source === 'seat_tier'
                              ? 'B⊘'
                              : eff.source === 'user_override'
                                ? eff.allowed
                                  ? '✓+'
                                  : '✕'
                                : eff.allowed
                                  ? '✓'
                                  : '·';
                        return (
                          <td key={cap.key} className="perm-matrix-td">
                            <button
                              type="button"
                              className={`perm-cell-btn ${cls}`}
                              title={`${personName(u.displayName, u.email)} · ${cap.key}: ${eff.reason}`}
                              onClick={() => {
                                setSelectedUserId(u.id);
                                setSubMode('user');
                                setInspectCapKey(cap.key);
                              }}
                            >
                              {sym}
                            </button>
                          </td>
                        );
                      })}
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </Panel>
      )}

      {/* ================================================================== */}
      {/* MODE 3: PERMISSION CHANGE AUDIT HISTORY                            */}
      {/* ================================================================== */}
      {subMode === 'history' && (
        <Panel
          title="Permission change audit history"
          meta={`${permissionAuditEntries.length} recorded events`}
        >
          <div className="panel-body row">
            <input
              type="search"
              aria-label="Search permission history"
              className="input"
              placeholder="Search by member email, admin actor, capability, or reason…"
              value={historyQuery}
              onChange={(e) => setHistoryQuery(e.target.value)}
            />
          </div>

          {permissionAuditEntries.length === 0 ? (
            <Empty title="No permission changes recorded yet" variant="compact">
              Every per-user override, role change, seat tier update, reset, and bulk edit is
              logged here with before/after diffs.
            </Empty>
          ) : (
            <div className="tbl-wrap">
              <table className="tbl">
                <thead>
                  <tr>
                    <th className="shrink">Seq</th>
                    <th>Timestamp</th>
                    <th>Admin</th>
                    <th>Action</th>
                    <th>Target</th>
                    <th>Before → After & Reason</th>
                  </tr>
                </thead>
                <tbody>
                  {permissionAuditEntries.map((entry) => {
                    const d =
                      entry.details && typeof entry.details === 'object'
                        ? (entry.details as Record<string, unknown>)
                        : null;
                    const reason = typeof d?.reason === 'string' ? d.reason : null;
                    const changes = Array.isArray(d?.changes)
                      ? (d.changes as Array<{ capability: string; before: string; after: string }>)
                      : [];
                    return (
                      <tr key={entry.seq}>
                        <td className="num dim shrink">#{entry.seq}</td>
                        <td className="dim nowrap">{fmtTime(entry.timestamp)}</td>
                        <td className="mono sm">{entry.actorEmail ?? 'system'}</td>
                        <td className="cell-main">{auditAction(entry.action)}</td>
                        <td className="mono sm">{entry.target}</td>
                        <td>
                          {reason && <div className="prose sm">{reason}</div>}
                          {changes.length > 0 && (
                            <div className="perm-history-diffs">
                              {changes.map((c, idx) => (
                                <span key={idx} className="perm-history-chip">
                                  <code>{c.capability}</code>{' '}
                                  <span className="faint">{c.before}</span> →{' '}
                                  <span className="c-accent">{c.after}</span>
                                </span>
                              ))}
                            </div>
                          )}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </Panel>
      )}

      {/* Effective Permission Inspector Modal */}
      {inspectCap && inspectEff && selectedUser && activeRecord && (
        <EffectiveInspector
          user={selectedUser}
          record={activeRecord}
          capability={inspectCap}
          effective={inspectEff}
          isLockedLastAdmin={isLockedLastAdmin}
          onSetOverride={(state) => {
            setCapOverride(inspectCap.key, state);
          }}
          onClose={() => setInspectCapKey(null)}
        />
      )}

      {/* Review & Save Diff Preview Modal */}
      {showDiffModal && selectedUser && (
        <PermissionDiffModal
          title={`Update ${personName(selectedUser.displayName, selectedUser.email)}`}
          subtitle={`${selectedUser.email} · ${pendingDiffs.length} change${pendingDiffs.length === 1 ? '' : 's'}`}
          diffs={pendingDiffs}
          busy={saving}
          onConfirm={handleConfirmSave}
          onCancel={() => setShowDiffModal(false)}
        />
      )}
    </div>
  );
};
