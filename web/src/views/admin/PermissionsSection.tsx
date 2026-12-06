import React, { useEffect, useMemo, useState } from 'react';
import { api } from '../../api/endpoints';
import { Empty, Panel, Stat, Status, Tag } from '../../components/ui';
import { useSession } from '../../context/SessionContext';
import { auditAction, fmtTime, personName } from '../../lib/format';
import {
  ALL_PROVIDERS,
  buildUserPermissionsOut,
  bulkResponseToDiffItems,
  CAPABILITY_CATALOG,
  CATEGORY_META,
  CATEGORY_ORDER,
  computeUserDiff,
  createDefaultOverrides,
  EFFORT_LABELS,
  isSensitiveRisk,
  normalizeSeatTier,
  resolveEffectivePolicyLocal,
  SEAT_TIER_LABELS,
  simulateBulkDryRunLocal,
  sourceDisplayLabel,
  wouldLockOutLastAdmin,
  type PermissionDiffItem,
} from '../../lib/permissions';
import { roleLabel } from '../../lib/rbac';
import type {
  AuditEntry,
  BulkPermissionsReq,
  CapabilityCategory,
  CapabilityDefinition,
  CapabilityDiffEntry,
  EffectiveCapability,
  EffortLevel,
  OrgUser,
  OverrideState,
  Role,
  SeatTier,
  UpdateUserPermissionsReq,
  UserPermissionOverrides,
  UserPermissionsOut,
} from '../../types/domain';
import { EffectiveInspector } from './EffectiveInspector';
import { PermissionDiffModal } from './PermissionDiffModal';

type SubMode = 'user' | 'matrix' | 'history';
type RosterFilter = 'all' | 'overridden' | 'bot_only' | 'enterprise_full' | 'admins';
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

interface DraftState {
  role: Role;
  seatTier: SeatTier;
  overrides: UserPermissionOverrides;
}

export const PermissionsSection: React.FC = () => {
  const {
    principal,
    sandboxMode,
    users,
    setUsers,
    permissionCatalog,
    userPermissions,
    setUserPermissions,
    governancePolicy,
    auditLogs,
    notify,
    recordAudit,
    permissionFocusUserId,
    clearPermissionFocus,
  } = useSession();

  // Prefer live Rust catalog when loaded; fall back to exact 44-capability mirror in sandbox
  const catalog: readonly CapabilityDefinition[] = useMemo(() => {
    if (permissionCatalog?.capabilities?.length) {
      return permissionCatalog.capabilities.map((srv) => {
        const local = CAPABILITY_CATALOG.find((c) => c.id === srv.id);
        return {
          ...srv,
          roleDefaults: local?.roleDefaults,
          denialHint: local?.denialHint,
        };
      });
    }
    return CAPABILITY_CATALOG;
  }, [permissionCatalog]);

  const catalogById = useMemo(
    () => new Map(catalog.map((c) => [c.id, c])),
    [catalog],
  );

  const roleDefaultsMap = useMemo(() => {
    if (!permissionCatalog?.roles?.length) return undefined;
    const map = {} as Record<Role, Set<string>>;
    for (const r of permissionCatalog.roles) {
      map[r.role] = new Set(r.allowedCapabilities);
    }
    return map;
  }, [permissionCatalog]);

  const [subMode, setSubMode] = useState<SubMode>('user');
  const [rosterQuery, setRosterQuery] = useState('');
  const [rosterFilter, setRosterFilter] = useState<RosterFilter>('all');
  const [selectedUserId, setSelectedUserId] = useState<string>('');
  const [capQuery, setCapQuery] = useState('');
  const [capFilter, setCapFilter] = useState<CapFilter>('all');
  const [matrixCategory, setMatrixCategory] = useState<CapabilityCategory | 'all'>('all');
  const [historyQuery, setHistoryQuery] = useState('');
  const [historyActionFilter, setHistoryActionFilter] = useState<string>('');
  const [serverHistory, setServerHistory] = useState<AuditEntry[]>([]);
  const [historyLoading, setHistoryLoading] = useState(false);
  const [historyError, setHistoryError] = useState<string | null>(null);
  const [historyHasMore, setHistoryHasMore] = useState(false);
  const [collapsedCats, setCollapsedCats] = useState<Record<string, boolean>>({});

  // Draft edits for selected user (staged until Review & Save)
  const [draft, setDraft] = useState<DraftState | null>(null);
  const [showDiffModal, setShowDiffModal] = useState(false);
  const [saving, setSaving] = useState(false);

  // Effective Permission Inspector ("Why?")
  const [inspectCapId, setInspectCapId] = useState<string | null>(null);

  // Preview as User mode
  const [previewAsUser, setPreviewAsUser] = useState(false);
  const [simulatedCapId, setSimulatedCapId] = useState<string>('tools.shell.exec');

  // Bulk selection + two-step server dryRun diff preview
  const [bulkSelected, setBulkSelected] = useState<string[]>([]);
  const [showBulkPanel, setShowBulkPanel] = useState(false);
  const [bulkRole, setBulkRole] = useState<Role | ''>('');
  const [bulkSeatTier, setBulkSeatTier] = useState<SeatTier | ''>('');
  const [bulkCapId, setBulkCapId] = useState<string>('tools.shell.exec');
  const [bulkCapState, setBulkCapState] = useState<OverrideState | ''>('');
  const [bulkResetOverrides, setBulkResetOverrides] = useState(false);
  const [bulkPreviewModal, setBulkPreviewModal] = useState<{
    req: BulkPermissionsReq;
    diffs: PermissionDiffItem[];
  } | null>(null);

  const savedOutFor = (u: OrgUser): UserPermissionsOut =>
    userPermissions[u.id] ??
    buildUserPermissionsOut(u, createDefaultOverrides(), governancePolicy, catalog, roleDefaultsMap);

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
        users.find((u) => Object.keys(userPermissions[u.id]?.overrides?.capabilities ?? {}).length > 0) ??
        users[0];
      setSelectedUserId(preferred.id);
    }
  }, [permissionFocusUserId, users, selectedUserId, userPermissions, clearPermissionFocus]);

  const selectedUser = useMemo(
    () => users.find((u) => u.id === selectedUserId) ?? users[0] ?? null,
    [users, selectedUserId],
  );

  const savedSelectedOut = useMemo(
    () => (selectedUser ? savedOutFor(selectedUser) : null),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [selectedUser, userPermissions, governancePolicy, catalog, roleDefaultsMap],
  );

  // Sync draft when switching selected user or after server save
  useEffect(() => {
    if (!savedSelectedOut) {
      setDraft(null);
      return;
    }
    setDraft({
      role: savedSelectedOut.user.role,
      seatTier: normalizeSeatTier(savedSelectedOut.user.seatTier),
      overrides: structuredClone(savedSelectedOut.overrides),
    });
    setInspectCapId(null);
  }, [savedSelectedOut]);

  const savedBase: DraftState | null = useMemo(() => {
    if (!savedSelectedOut) return null;
    return {
      role: savedSelectedOut.user.role,
      seatTier: normalizeSeatTier(savedSelectedOut.user.seatTier),
      overrides: savedSelectedOut.overrides,
    };
  }, [savedSelectedOut]);

  const activeDraft = draft ?? savedBase;

  const pendingDiffs = useMemo(() => {
    if (!savedBase || !activeDraft) return [];
    return computeUserDiff(savedBase, activeDraft, governancePolicy, catalog, roleDefaultsMap);
  }, [savedBase, activeDraft, governancePolicy, catalog, roleDefaultsMap]);

  // Use server-authoritative `effective` when there are no local draft edits;
  // recompute live preview locally while staging edits before save.
  const effectiveMap = useMemo(() => {
    const map = new Map<string, EffectiveCapability>();
    if (!savedSelectedOut || !activeDraft) return map;
    if (pendingDiffs.length === 0 && savedSelectedOut.effective.capabilities.length > 0) {
      for (const eff of savedSelectedOut.effective.capabilities) {
        map.set(eff.id, eff);
      }
      return map;
    }
    const localEff = resolveEffectivePolicyLocal(
      activeDraft.role,
      activeDraft.seatTier,
      activeDraft.overrides,
      governancePolicy,
      catalog,
      roleDefaultsMap,
    );
    for (const eff of localEff.capabilities) {
      map.set(eff.id, eff);
    }
    return map;
  }, [savedSelectedOut, activeDraft, pendingDiffs.length, governancePolicy, catalog, roleDefaultsMap]);

  // Summary stats
  const stats = useMemo(() => {
    let totalOverrides = 0;
    let usersWithOverrides = 0;
    let botOnlyCount = 0;
    for (const u of users) {
      const rec = savedOutFor(u);
      const count = Object.keys(rec.overrides.capabilities).length;
      if (count > 0) {
        totalOverrides += count;
        usersWithOverrides++;
      }
      if (normalizeSeatTier(rec.user.seatTier) === 'bot_only') botOnlyCount++;
    }
    return {
      totalUsers: users.length,
      totalOverrides,
      usersWithOverrides,
      botOnlyCount,
      hardDenyCount: governancePolicy.hardDeniedCapabilities.length,
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [users, userPermissions, governancePolicy]);

  // Filtered user roster
  const filteredUsers = useMemo(() => {
    const q = rosterQuery.trim().toLowerCase();
    return users.filter((u) => {
      const rec = savedOutFor(u);
      const tier = normalizeSeatTier(rec.user.seatTier);
      if (rosterFilter === 'overridden' && Object.keys(rec.overrides.capabilities).length === 0)
        return false;
      if (rosterFilter === 'bot_only' && tier !== 'bot_only') return false;
      if (rosterFilter === 'enterprise_full' && tier !== 'enterprise_full') return false;
      if (rosterFilter === 'admins' && rec.user.role !== 'org_admin') return false;
      if (!q) return true;
      return (
        u.email.toLowerCase().includes(q) ||
        u.displayName.toLowerCase().includes(q) ||
        roleLabel(rec.user.role).toLowerCase().includes(q)
      );
    });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [users, userPermissions, rosterQuery, rosterFilter]);

  const isLockedLastAdmin = useMemo(() => {
    if (!selectedUser || !activeDraft) return false;
    const hypothetical: UserPermissionOverrides = {
      ...activeDraft.overrides,
      capabilities: { ...activeDraft.overrides.capabilities, 'admin.manage': 'deny' },
    };
    return wouldLockOutLastAdmin(
      selectedUser.id,
      activeDraft.role,
      activeDraft.seatTier,
      hypothetical,
      users,
      userPermissions,
      governancePolicy,
      catalog,
      roleDefaultsMap,
    );
  }, [selectedUser, activeDraft, users, userPermissions, governancePolicy, catalog, roleDefaultsMap]);

  // Stage an override change in draft (functional updater so rapid toggles never clobber)
  const setCapOverride = (capId: string, next: OverrideState) => {
    if (!selectedUser) return;
    if (capId === 'admin.manage' && next === 'deny' && isLockedLastAdmin) {
      notify('error', 'Cannot revoke admin.manage from the last active Org Admin.');
      return;
    }
    setDraft((prev) => {
      if (!prev) return prev;
      const nextCaps = { ...prev.overrides.capabilities };
      if (next === 'inherit') {
        delete nextCaps[capId];
      } else {
        nextCaps[capId] = next;
      }
      return {
        ...prev,
        overrides: { ...prev.overrides, capabilities: nextCaps },
      };
    });
  };

  const setDraftRole = (role: Role) => {
    if (!selectedUser) return;
    setDraft((prev) => {
      if (!prev) return prev;
      if (
        wouldLockOutLastAdmin(
          selectedUser.id,
          role,
          prev.seatTier,
          prev.overrides,
          users,
          userPermissions,
          governancePolicy,
          catalog,
          roleDefaultsMap,
        )
      ) {
        notify('error', 'Cannot demote the last active Org Admin.');
        return prev;
      }
      return { ...prev, role };
    });
  };

  const setDraftSeatTier = (seatTier: SeatTier) => {
    if (!selectedUser) return;
    setDraft((prev) => {
      if (!prev) return prev;
      if (
        wouldLockOutLastAdmin(
          selectedUser.id,
          prev.role,
          seatTier,
          prev.overrides,
          users,
          userPermissions,
          governancePolicy,
          catalog,
          roleDefaultsMap,
        )
      ) {
        notify('error', 'Cannot move the last active Org Admin to the Bot-Only tier.');
        return prev;
      }
      return { ...prev, seatTier };
    });
  };

  // Persist staged single-user changes using exact Rust `UpdateUserPermissionsReq`
  const handleConfirmSave = async (reason: string) => {
    if (!selectedUser || !draft || !savedBase) return;
    if (
      wouldLockOutLastAdmin(
        selectedUser.id,
        draft.role,
        draft.seatTier,
        draft.overrides,
        users,
        userPermissions,
        governancePolicy,
        catalog,
        roleDefaultsMap,
      )
    ) {
      notify('error', 'Blocked: cannot remove admin.manage from the last active Org Admin.');
      return;
    }
    setSaving(true);
    try {
      const capPatch: Record<string, OverrideState> = {};
      for (const c of catalog) {
        const beforeState: OverrideState = savedBase.overrides.capabilities[c.id] ?? 'inherit';
        const afterState: OverrideState = draft.overrides.capabilities[c.id] ?? 'inherit';
        if (beforeState !== afterState) {
          capPatch[c.id] = afterState;
        }
      }

      const payload: UpdateUserPermissionsReq = {
        ...(draft.role !== savedBase.role ? { role: draft.role } : {}),
        ...(draft.seatTier !== savedBase.seatTier ? { seatTier: draft.seatTier } : {}),
        ...(Object.keys(capPatch).length > 0 ? { capabilities: capPatch } : {}),
        constraints: draft.overrides.constraints,
        ...(reason ? { reason } : {}),
      };

      let persisted: UserPermissionsOut;
      if (!sandboxMode) {
        persisted = await api.updateUserPermissions(selectedUser.id, payload);
      } else {
        persisted = buildUserPermissionsOut(
          { ...selectedUser, role: draft.role, seatTier: draft.seatTier },
          draft.overrides,
          governancePolicy,
          catalog,
          roleDefaultsMap,
        );
      }

      setUserPermissions((prev) => ({ ...prev, [selectedUser.id]: persisted }));
      setUsers((prev) =>
        prev.map((u) => (u.id === selectedUser.id ? { ...u, ...persisted.user } : u)),
      );
      recordAudit('user.permissions_updated', selectedUser.email, {
        reason: reason || 'Updated per-user permissions',
        diff: pendingDiffs.map((d) => ({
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

  // Reset all overrides for selected user (`DELETE /v1/admin/users/{id}/permissions`)
  const handleResetToRoleDefaults = async () => {
    if (!selectedUser || !savedSelectedOut) return;
    const count = Object.keys(savedSelectedOut.overrides.capabilities).length;
    if (count === 0 && pendingDiffs.length === 0) return;
    setSaving(true);
    try {
      let resetOut: UserPermissionsOut;
      if (!sandboxMode) {
        resetOut = await api.resetUserPermissions(selectedUser.id);
      } else {
        resetOut = buildUserPermissionsOut(
          savedSelectedOut.user,
          createDefaultOverrides(),
          governancePolicy,
          catalog,
          roleDefaultsMap,
        );
      }
      setUserPermissions((prev) => ({ ...prev, [selectedUser.id]: resetOut }));
      setDraft({
        role: resetOut.user.role,
        seatTier: normalizeSeatTier(resetOut.user.seatTier),
        overrides: structuredClone(resetOut.overrides),
      });
      recordAudit('user.permissions_reset', selectedUser.email, {
        reason: 'Reset all per-user overrides to role defaults',
      });
      notify(
        'success',
        `Reset ${personName(selectedUser.displayName, selectedUser.email)} to ${roleLabel(resetOut.user.role)} defaults.`,
      );
    } catch (err) {
      notify('error', message(err, 'Could not reset overrides'));
    } finally {
      setSaving(false);
    }
  };

  // Step 1 of Bulk Edit: call `POST /v1/admin/permissions/bulk` with `dryRun: true`
  // and open the Diff Preview Modal before applying!
  const handlePreviewBulk = async (e: React.FormEvent) => {
    e.preventDefault();
    if (bulkSelected.length === 0) return;
    if (!bulkRole && !bulkSeatTier && !bulkCapState && !bulkResetOverrides) {
      notify('error', 'Choose at least one role, seat tier, override, or reset option.');
      return;
    }

    const req: BulkPermissionsReq = {
      userIds: bulkSelected,
      ...(bulkRole ? { role: bulkRole } : {}),
      ...(bulkSeatTier ? { seatTier: bulkSeatTier } : {}),
      ...(bulkCapState && bulkCapId ? { capabilityOverrides: { [bulkCapId]: bulkCapState } } : {}),
      ...(bulkResetOverrides ? { resetOverrides: true } : {}),
      dryRun: true,
    };

    setSaving(true);
    try {
      const preview = sandboxMode
        ? simulateBulkDryRunLocal(
            req,
            users,
            userPermissions,
            governancePolicy,
            catalog,
            roleDefaultsMap,
          )
        : await api.bulkUpdatePermissions(req);

      const diffs = bulkResponseToDiffItems(preview, catalogById);
      if (diffs.length === 0) {
        notify('info', 'No effective permission changes would result for the selected members.');
        return;
      }
      setBulkPreviewModal({ req: { ...req, dryRun: false }, diffs });
    } catch (err) {
      notify('error', message(err, 'Could not preview bulk changes'));
    } finally {
      setSaving(false);
    }
  };

  // Step 2 of Bulk Edit: commit after reviewing diff in PermissionDiffModal
  const handleConfirmBulk = async (reason: string) => {
    if (!bulkPreviewModal) return;
    setSaving(true);
    try {
      const commitReq: BulkPermissionsReq = {
        ...bulkPreviewModal.req,
        dryRun: false,
        ...(reason ? { reason } : {}),
      };
      if (!sandboxMode) {
        await api.bulkUpdatePermissions(commitReq);
        const refreshed = await api.getPermissionMatrix();
        const map: Record<string, UserPermissionsOut> = {};
        for (const item of refreshed.users) map[item.user.id] = item;
        setUserPermissions(map);
        setUsers(refreshed.users.map((item) => item.user));
      } else {
        setUserPermissions((prev) => {
          const next = { ...prev };
          for (const uid of commitReq.userIds) {
            const u = users.find((x) => x.id === uid);
            if (!u) continue;
            const cur = prev[uid] ?? savedOutFor(u);
            const nextCaps = commitReq.resetOverrides ? {} : { ...cur.overrides.capabilities };
            if (commitReq.capabilityOverrides) {
              for (const [k, v] of Object.entries(commitReq.capabilityOverrides)) {
                if (v === 'inherit') delete nextCaps[k];
                else nextCaps[k] = v;
              }
            }
            const nextOverrides: UserPermissionOverrides = {
              capabilities: nextCaps,
              constraints: commitReq.resetOverrides
                ? createDefaultOverrides().constraints
                : cur.overrides.constraints,
            };
            next[uid] = buildUserPermissionsOut(
              {
                ...cur.user,
                role: commitReq.role ?? cur.user.role,
                seatTier: commitReq.seatTier ?? normalizeSeatTier(cur.user.seatTier),
              },
              nextOverrides,
              governancePolicy,
              catalog,
              roleDefaultsMap,
            );
          }
          return next;
        });
        if (commitReq.role || commitReq.seatTier) {
          setUsers((prev) =>
            prev.map((u) =>
              commitReq.userIds.includes(u.id)
                ? {
                    ...u,
                    role: commitReq.role ?? u.role,
                    seatTier: commitReq.seatTier ?? u.seatTier,
                  }
                : u,
            ),
          );
        }
      }

      recordAudit('permissions.bulk_updated', `${commitReq.userIds.length} members`, {
        reason: reason || 'Bulk permission update',
        updatedCount: commitReq.userIds.length,
        diff: bulkPreviewModal.diffs.map((d) => ({
          capability: d.label,
          before: d.before,
          after: d.after,
        })),
      });

      notify('success', `Applied bulk permission update to ${commitReq.userIds.length} members.`);
      setBulkPreviewModal(null);
      setShowBulkPanel(false);
      setBulkSelected([]);
      setBulkRole('');
      setBulkSeatTier('');
      setBulkCapState('');
      setBulkResetOverrides(false);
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
      const caps = catalog.filter((c) => {
        if (c.category !== cat) return false;
        const eff = effectiveMap.get(c.id);
        if (capFilter === 'overridden' && eff?.state === 'inherit') return false;
        if (capFilter === 'denied' && eff?.allowed) return false;
        if (capFilter === 'sensitive' && !isSensitiveRisk(c.riskLevel)) return false;
        if (!q) return true;
        return (
          c.label.toLowerCase().includes(q) ||
          c.id.toLowerCase().includes(q) ||
          c.description.toLowerCase().includes(q)
        );
      });
      return { category: cat, caps };
    }).filter((g) => g.caps.length > 0);
  }, [catalog, capQuery, capFilter, effectiveMap]);

  // Matrix capabilities (filtered by category)
  const matrixCaps = useMemo(() => {
    if (matrixCategory === 'all') {
      const keyIds = [
        'ai.llm.use',
        'tools.shell.exec',
        'tools.mcp.use',
        'tools.web.fetch',
        'boards.write',
        'git.force_push',
        'parts.release',
        'machines.pair',
        'compute.bots.operate',
        'collab.files.share_external',
        'secrets.manage',
        'admin.manage',
      ];
      return catalog.filter((c) => keyIds.includes(c.id));
    }
    return catalog.filter((c) => c.category === matrixCategory);
  }, [catalog, matrixCategory]);

  // Server-backed Change History search & pagination (reaches SQL audit::list_filtered before LIMIT)
  const HISTORY_PAGE_SIZE = 50;
  const fetchServerHistory = async (opts?: { before?: number; append?: boolean }) => {
    if (sandboxMode) return;
    setHistoryLoading(true);
    setHistoryError(null);
    try {
      const rows = await api.listPermissionAuditLogs({
        actionPrefix: historyActionFilter || undefined,
        q: historyQuery.trim() || undefined,
        before: opts?.before,
        limit: HISTORY_PAGE_SIZE,
      });
      setHistoryHasMore(rows.length >= HISTORY_PAGE_SIZE);
      setServerHistory((prev) => {
        if (!opts?.append) return rows;
        const seen = new Set(prev.map((e) => e.seq));
        return [...prev, ...rows.filter((e) => !seen.has(e.seq))];
      });
    } catch (err) {
      setHistoryError(message(err, 'Could not load permission audit history'));
    } finally {
      setHistoryLoading(false);
    }
  };

  useEffect(() => {
    if (sandboxMode || subMode !== 'history') return;
    let active = true;
    const timer = setTimeout(() => {
      if (!active) return;
      void fetchServerHistory({ append: false });
    }, 150);
    return () => {
      active = false;
      clearTimeout(timer);
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [sandboxMode, subMode, historyQuery, historyActionFilter]);

  // Permission-related audit entries:
  // - Live mode: server-filtered results from GET /v1/admin/audit?q=...&actionPrefix=...&before=...
  // - Sandbox mode: local filter over demo auditLogs
  const permissionAuditEntries = useMemo(() => {
    const isPermAction = (action: string) =>
      action.startsWith('permission') ||
      action === 'user.permissions_updated' ||
      action === 'user.permissions_reset' ||
      action === 'user.seat_tier_changed' ||
      action === 'user.role_changed' ||
      action === 'user.status_changed' ||
      action === 'governance_policy.updated';

    if (!sandboxMode) {
      if (historyActionFilter) return serverHistory;
      return serverHistory.filter((e) => isPermAction(e.action));
    }

    const q = historyQuery.trim().toLowerCase();
    return auditLogs.filter((entry) => {
      if (!isPermAction(entry.action)) return false;
      if (historyActionFilter && !entry.action.startsWith(historyActionFilter)) return false;
      if (!q) return true;
      const detailsText = entry.details ? JSON.stringify(entry.details).toLowerCase() : '';
      return (
        entry.action.toLowerCase().includes(q) ||
        entry.target.toLowerCase().includes(q) ||
        (entry.actorEmail ?? '').toLowerCase().includes(q) ||
        detailsText.includes(q)
      );
    });
  }, [sandboxMode, serverHistory, auditLogs, historyQuery, historyActionFilter]);

  const toggleBulkUser = (userId: string) => {
    setBulkSelected((prev) =>
      prev.includes(userId) ? prev.filter((id) => id !== userId) : [...prev, userId],
    );
  };

  const inspectCap = inspectCapId ? catalogById.get(inspectCapId) ?? null : null;
  const inspectEff = inspectCap ? effectiveMap.get(inspectCap.id) ?? null : null;
  const simulatedCap = catalogById.get(simulatedCapId) ?? catalog[0];
  const simulatedEff = simulatedCap ? effectiveMap.get(simulatedCap.id) ?? null : null;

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

      {/* Inline Bulk Assignment Drawer (Step 1 -> dryRun diff preview modal) */}
      {showBulkPanel && bulkSelected.length > 0 && (
        <Panel
          title={`Bulk update (${bulkSelected.length} members)`}
          meta="Server dry-run preview before apply"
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
          <form className="panel-body stack" onSubmit={(e) => void handlePreviewBulk(e)}>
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
                  <option value="enterprise_full">Full Enterprise Seat ($49/mo)</option>
                  <option value="bot_only">Persistent Bot Tier ($5/mo)</option>
                </select>
              </label>

              <label className="field">
                <span className="field-cap">Capability Override (optional)</span>
                <div className="row tight">
                  <select
                    aria-label="Bulk capability"
                    className="select"
                    value={bulkCapId}
                    onChange={(e) => setBulkCapId(e.target.value)}
                  >
                    {catalog.map((c) => (
                      <option key={c.id} value={c.id}>
                        {c.label} ({c.id})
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
              <label className="row tight">
                <input
                  type="checkbox"
                  checked={bulkResetOverrides}
                  onChange={(e) => setBulkResetOverrides(e.target.checked)}
                />
                <span className="sm dim">Reset existing per-user overrides first</span>
              </label>
              <button type="submit" className="btn btn-primary btn-sm" disabled={saving}>
                {saving ? 'Computing preview…' : `Preview Changes (${bulkSelected.length})`}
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
                    ['enterprise_full', 'Full Seat'],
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
                  const rec = savedOutFor(u);
                  const tier = normalizeSeatTier(rec.user.seatTier);
                  const overrideCount = Object.keys(rec.overrides.capabilities).length;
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
                            <Tag>{roleLabel(rec.user.role)}</Tag>
                            <Tag tone={tier === 'bot_only' ? 'warn' : 'plain'}>
                              {tier === 'bot_only' ? 'Bot · $5' : 'Full · $49'}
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
            {!selectedUser || !activeDraft || !savedSelectedOut ? (
              <Panel title="Per-User Permissions">
                <Empty title="Select a member" icon="people" variant="compact">
                  Choose a member from the roster to inspect and customize their permissions.
                </Empty>
              </Panel>
            ) : (
              <>
                {/* Member Identity & Seat Header (wraps cleanly on narrow screens) */}
                <section className="panel">
                  <header className="panel-head perm-panel-head">
                    <div className="perm-member-head-id">
                      <div className="row tight perm-wrap-row">
                        <h3 className="panel-title break-soft">
                          {personName(selectedUser.displayName, selectedUser.email)}
                        </h3>
                        {selectedUser.id === principal?.userId && <Tag tone="plain">You</Tag>}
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
                      </div>
                      <div className="perm-member-head-email mono sm faint break">
                        {selectedUser.email}
                      </div>
                    </div>
                    <div className="row tight perm-wrap-row">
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
                          (Object.keys(savedSelectedOut.overrides.capabilities).length === 0 &&
                            Object.keys(activeDraft.overrides.capabilities).length === 0)
                        }
                        onClick={() => void handleResetToRoleDefaults()}
                      >
                        Reset to Role Default
                      </button>
                    </div>
                  </header>

                  <div className="panel-body perm-user-head-grid">
                    <label className="field">
                      <span className="field-cap">Base Role</span>
                      <select
                        aria-label="Member base role"
                        className="select"
                        value={activeDraft.role}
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
                          className={activeDraft.seatTier === 'enterprise_full' ? 'on' : ''}
                          aria-pressed={activeDraft.seatTier === 'enterprise_full'}
                          onClick={() => setDraftSeatTier('enterprise_full')}
                        >
                          Full Enterprise · $49/mo
                        </button>
                        <button
                          type="button"
                          className={activeDraft.seatTier === 'bot_only' ? 'on' : ''}
                          aria-pressed={activeDraft.seatTier === 'bot_only'}
                          onClick={() => setDraftSeatTier('bot_only')}
                        >
                          Persistent Bot · $5/mo
                        </button>
                      </div>
                      <span className="field-hint">
                        {activeDraft.seatTier === 'bot_only'
                          ? 'Bot-Only seats are scoped to autonomous bots, AI models, and read-only context.'
                          : 'Full seats unlock desktop pairing, boards, libraries, and admin workflows.'}
                      </span>
                    </div>
                  </div>
                </section>

                {/* Preview as User Interactive Simulator */}
                {previewAsUser && simulatedCap && simulatedEff && (
                  <Panel
                    className="perm-preview-panel"
                    title={`Previewing as ${personName(selectedUser.displayName, selectedUser.email)}`}
                    meta={`${roleLabel(activeDraft.role)} · ${SEAT_TIER_LABELS[activeDraft.seatTier].badge}`}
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
                            {effectiveMap.get('boards.read')?.allowed && <Tag tone="ok">Boards</Tag>}
                            {effectiveMap.get('parts.read')?.allowed && (
                              <Tag tone="ok">Part Library</Tag>
                            )}
                            {effectiveMap.get('orders.read')?.allowed && (
                              <Tag tone="ok">Purchasing</Tag>
                            )}
                            {activeDraft.role !== 'external_reviewer' && (
                              <Tag tone="ok">Workspace</Tag>
                            )}
                            {(effectiveMap.get('admin.manage')?.allowed ||
                              effectiveMap.get('audit.read')?.allowed) && (
                              <Tag tone="accent">Admin</Tag>
                            )}
                          </div>
                        </div>
                        <div>
                          <div className="field-cap">Effective Quotas</div>
                          <div className="mono sm dim">
                            Spend:{' '}
                            {activeDraft.overrides.constraints.monthlySpendCapCents != null
                              ? `$${(activeDraft.overrides.constraints.monthlySpendCapCents / 100).toFixed(0)}/mo`
                              : 'Org default'}{' '}
                            · Effort:{' '}
                            {activeDraft.overrides.constraints.maxEffort
                              ? EFFORT_LABELS[activeDraft.overrides.constraints.maxEffort]
                              : 'Org default'}{' '}
                            · Compute:{' '}
                            {activeDraft.overrides.constraints.monthlyComputeCreditCap != null
                              ? `${activeDraft.overrides.constraints.monthlyComputeCreditCap} cr/mo`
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
                            value={simulatedCapId}
                            onChange={(e) => setSimulatedCapId(e.target.value)}
                          >
                            {catalog.map((c) => (
                              <option key={c.id} value={c.id}>
                                {c.label} ({c.id})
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
                              : simulatedCap.denialHint ?? simulatedEff.explanation}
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
                    placeholder="Filter capabilities by name or key (e.g. tools.shell, git.)…"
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

                {/* Grouped Capability Categories (6 Rust domains) */}
                {groupedCaps.length === 0 ? (
                  <Panel title="Capabilities">
                    <Empty title="No capabilities match this filter" variant="compact">
                      Clear the search box or switch back to All.
                    </Empty>
                  </Panel>
                ) : (
                  groupedCaps.map(({ category, caps }) => {
                    const meta = CATEGORY_META[category];
                    const allowedCount = caps.filter((c) => effectiveMap.get(c.id)?.allowed).length;
                    const overrideCount = caps.filter(
                      (c) => effectiveMap.get(c.id)?.state !== 'inherit',
                    ).length;
                    const collapsed = Boolean(collapsedCats[category]);

                    return (
                      <section key={category} className="panel">
                        <header className="panel-head perm-panel-head">
                          <div className="perm-cat-head-text">
                            <h3 className="panel-title">{meta.label}</h3>
                            <span className="panel-meta">
                              {allowedCount}/{caps.length} allowed
                              {overrideCount > 0 ? ` · ${overrideCount} overridden` : ''}
                            </span>
                          </div>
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
                        </header>
                        {!collapsed && (
                          <div className="perm-cap-list">
                            {caps.map((cap) => {
                              const eff = effectiveMap.get(cap.id);
                              if (!eff) return null;
                              const isOverridden = eff.state !== 'inherit';
                              const isBlockedAllow =
                                eff.state === 'allow' &&
                                !eff.allowed &&
                                (eff.orgHardDenied || eff.seatTierBlocked);
                              const cannotAllow = eff.orgHardDenied || eff.seatTierBlocked;
                              const cannotDeny =
                                isLockedLastAdmin && cap.id === 'admin.manage';
                              const sourceLabel = sourceDisplayLabel(eff.source, activeDraft.role);
                              const sensitive = isSensitiveRisk(cap.riskLevel);

                              return (
                                <div
                                  key={cap.id}
                                  className={`perm-cap-row${isOverridden ? ' overridden' : ''}${
                                    eff.orgHardDenied || isBlockedAllow ? ' locked' : ''
                                  }`}
                                >
                                  <div className="perm-cap-info">
                                    <div className="perm-cap-title-row">
                                      <span className="cell-main">{cap.label}</span>
                                      <code className="perm-cap-key">{cap.id}</code>
                                      {sensitive && <Tag tone="warn">{cap.riskLevel}</Tag>}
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
                                      {!eff.orgHardDenied && eff.seatTierBlocked && !isBlockedAllow && (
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
                                        onClick={() => setCapOverride(cap.id, 'inherit')}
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
                                            ? 'Blocked by org hard-deny policy'
                                            : eff.seatTierBlocked
                                              ? 'Unavailable on Bot-Only ($5/mo) tier'
                                              : undefined
                                        }
                                        onClick={() => {
                                          if (cannotAllow) {
                                            setInspectCapId(cap.id);
                                            return;
                                          }
                                          setCapOverride(cap.id, 'allow');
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
                                            ? 'Cannot revoke admin.manage from the last active Org Admin'
                                            : undefined
                                        }
                                        onClick={() => setCapOverride(cap.id, 'deny')}
                                      >
                                        Deny
                                      </button>
                                    </div>

                                    <button
                                      type="button"
                                      className="btn btn-ghost btn-sm perm-why-btn"
                                      aria-label={`Explain ${cap.label}`}
                                      onClick={() => setInspectCapId(cap.id)}
                                    >
                                      Why?
                                    </button>
                                  </div>
                                </div>
                              );
                            })}
                          </div>
                        )}
                      </section>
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
                            activeDraft.overrides.constraints.monthlySpendCapCents != null
                              ? String(activeDraft.overrides.constraints.monthlySpendCapCents / 100)
                              : ''
                          }
                          onChange={(e) => {
                            const raw = e.target.value.trim();
                            setDraft((prev) =>
                              prev
                                ? {
                                    ...prev,
                                    overrides: {
                                      ...prev.overrides,
                                      constraints: {
                                        ...prev.overrides.constraints,
                                        monthlySpendCapCents:
                                          raw === '' ? null : Math.max(0, Math.round(Number(raw) * 100)),
                                      },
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
                          value={activeDraft.overrides.constraints.maxEffort ?? ''}
                          onChange={(e) => {
                            const v = e.target.value as EffortLevel | '';
                            setDraft((prev) =>
                              prev
                                ? {
                                    ...prev,
                                    overrides: {
                                      ...prev.overrides,
                                      constraints: {
                                        ...prev.overrides.constraints,
                                        maxEffort: v === '' ? null : v,
                                      },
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
                        <span className="field-cap">Compute Credit Cap (credits/mo)</span>
                        <input
                          type="number"
                          min={0}
                          step={5}
                          className="input mono"
                          aria-label="Compute Credit Cap"
                          placeholder="Inherit org default"
                          value={
                            activeDraft.overrides.constraints.monthlyComputeCreditCap != null
                              ? String(activeDraft.overrides.constraints.monthlyComputeCreditCap)
                              : ''
                          }
                          onChange={(e) => {
                            const raw = e.target.value.trim();
                            setDraft((prev) =>
                              prev
                                ? {
                                    ...prev,
                                    overrides: {
                                      ...prev.overrides,
                                      constraints: {
                                        ...prev.overrides.constraints,
                                        monthlyComputeCreditCap:
                                          raw === '' ? null : Math.max(0, Math.round(Number(raw))),
                                      },
                                    },
                                  }
                                : prev,
                            );
                          }}
                        />
                      </label>
                    </div>

                    <div className="field">
                      <span className="field-cap">
                        Allowed AI Providers (leave all unchecked to inherit org policy)
                      </span>
                      <div className="perm-chip-row">
                        {ALL_PROVIDERS.map((prov) => {
                          const list = activeDraft.overrides.constraints.allowedProviders ?? null;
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
                                  const cur = prev.overrides.constraints.allowedProviders ?? [];
                                  const next = cur.includes(prov)
                                    ? cur.filter((p) => p !== prov)
                                    : [...cur, prov];
                                  return {
                                    ...prev,
                                    overrides: {
                                      ...prev.overrides,
                                      constraints: {
                                        ...prev.overrides.constraints,
                                        allowedProviders: next.length === 0 ? null : next,
                                      },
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
                          value={(activeDraft.overrides.constraints.webDomainAllowlist ?? []).join(', ')}
                          onChange={(e) => {
                            const list = parseList(e.target.value);
                            setDraft((prev) =>
                              prev
                                ? {
                                    ...prev,
                                    overrides: {
                                      ...prev.overrides,
                                      constraints: {
                                        ...prev.overrides.constraints,
                                        webDomainAllowlist: list.length ? list : null,
                                      },
                                    },
                                  }
                                : prev,
                            );
                          }}
                        />
                      </label>

                      <label className="field">
                        <span className="field-cap">Web Fetch Domain Denylist (comma-separated)</span>
                        <input
                          className="input mono"
                          placeholder="e.g. pastebin.com, *"
                          value={activeDraft.overrides.constraints.webDomainDenylist.join(', ')}
                          onChange={(e) =>
                            setDraft((prev) =>
                              prev
                                ? {
                                    ...prev,
                                    overrides: {
                                      ...prev.overrides,
                                      constraints: {
                                        ...prev.overrides.constraints,
                                        webDomainDenylist: parseList(e.target.value),
                                      },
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
                          value={(activeDraft.overrides.constraints.mcpAllowlist ?? []).join(', ')}
                          onChange={(e) => {
                            const list = parseList(e.target.value);
                            setDraft((prev) =>
                              prev
                                ? {
                                    ...prev,
                                    overrides: {
                                      ...prev.overrides,
                                      constraints: {
                                        ...prev.overrides.constraints,
                                        mcpAllowlist: list.length ? list : null,
                                      },
                                    },
                                  }
                                : prev,
                            );
                          }}
                        />
                      </label>

                      <label className="field">
                        <span className="field-cap">MCP Server Denylist</span>
                        <input
                          className="input mono"
                          placeholder="e.g. untrusted-mcp"
                          value={activeDraft.overrides.constraints.mcpDenylist.join(', ')}
                          onChange={(e) =>
                            setDraft((prev) =>
                              prev
                                ? {
                                    ...prev,
                                    overrides: {
                                      ...prev.overrides,
                                      constraints: {
                                        ...prev.overrides.constraints,
                                        mcpDenylist: parseList(e.target.value),
                                      },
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
                        onClick={() =>
                          setDraft({
                            role: savedSelectedOut.user.role,
                            seatTier: normalizeSeatTier(savedSelectedOut.user.seatTier),
                            overrides: structuredClone(savedSelectedOut.overrides),
                          })
                        }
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
          className="perm-matrix-panel"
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
              <span className="perm-cell-badge org-lock">⊘</span> Org Hard-Deny
            </span>
            <span className="perm-legend-item">
              <span className="perm-cell-badge bot-lock">B⊘</span> Bot-Only Tier ($5)
            </span>
          </div>

          <div className="tbl-wrap perm-matrix-wrap">
            <table className="tbl perm-matrix-tbl">
              <thead>
                <tr>
                  <th className="perm-sticky-col">Member</th>
                  {matrixCaps.map((cap) => (
                    <th key={cap.id} title={`${cap.label} (${cap.id})`}>
                      <div className="perm-matrix-th">{cap.label}</div>
                      <div className="perm-matrix-id mono faint">{cap.id}</div>
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {filteredUsers.map((u) => {
                  const rec = savedOutFor(u);
                  const tier = normalizeSeatTier(rec.user.seatTier);
                  const effById = new Map(rec.effective.capabilities.map((e) => [e.id, e]));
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
                          <div className="perm-matrix-member">
                            <button
                              type="button"
                              className="perm-link-btn break-soft"
                              onClick={() => {
                                setSelectedUserId(u.id);
                                setSubMode('user');
                              }}
                            >
                              {personName(u.displayName, u.email)}
                            </button>
                            <div className="cell-sub">
                              {roleLabel(rec.user.role)} · {tier === 'bot_only' ? '$5 Bot' : '$49 Full'}
                            </div>
                          </div>
                        </div>
                      </td>
                      {matrixCaps.map((cap) => {
                        const eff = effById.get(cap.id);
                        if (!eff) return <td key={cap.id} className="perm-matrix-td">—</td>;
                        const cls =
                          eff.source === 'org_hard_deny'
                            ? 'org-lock'
                            : eff.source === 'seat_tier'
                              ? 'bot-lock'
                              : eff.source === 'user_override_allow'
                                ? 'ov-allow'
                                : eff.source === 'user_override_deny'
                                  ? 'ov-deny'
                                  : eff.allowed
                                    ? 'role-allow'
                                    : 'role-deny';
                        const sym =
                          eff.source === 'org_hard_deny'
                            ? '⊘'
                            : eff.source === 'seat_tier'
                              ? 'B⊘'
                              : eff.source === 'user_override_allow'
                                ? '✓+'
                                : eff.source === 'user_override_deny'
                                  ? '✕'
                                  : eff.allowed
                                    ? '✓'
                                    : '·';
                        return (
                          <td key={cap.id} className="perm-matrix-td">
                            <button
                              type="button"
                              className={`perm-cell-btn ${cls}`}
                              title={`${personName(u.displayName, u.email)} · ${cap.id}: ${eff.explanation}`}
                              onClick={() => {
                                setSelectedUserId(u.id);
                                setSubMode('user');
                                setInspectCapId(cap.id);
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
          meta={
            historyLoading
              ? 'Loading…'
              : `${permissionAuditEntries.length} event${permissionAuditEntries.length === 1 ? '' : 's'}`
          }
          actions={
            !sandboxMode && (
              <button
                type="button"
                className="btn btn-sm"
                disabled={historyLoading}
                onClick={() => void fetchServerHistory({ append: false })}
              >
                {historyLoading ? 'Searching…' : 'Refresh'}
              </button>
            )
          }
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
            <select
              aria-label="Filter history action"
              className="select auto"
              value={historyActionFilter}
              onChange={(e) => setHistoryActionFilter(e.target.value)}
            >
              <option value="">All permission events</option>
              <option value="user.permissions_updated">Per-user updates</option>
              <option value="user.permissions_reset">Resets to default</option>
              <option value="permissions.bulk_updated">Bulk updates</option>
              <option value="user.seat_tier_changed">Seat tier changes</option>
              <option value="user.role_changed">Role changes</option>
              <option value="governance_policy.updated">Org governance policy</option>
            </select>
          </div>

          {historyError && (
            <div className="panel-body">
              <div className="perm-alert warn" role="alert">
                <Status tone="bad">Could not load audit history</Status>
                <p className="prose">{historyError}</p>
                <div>
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={() => void fetchServerHistory({ append: false })}
                  >
                    Retry
                  </button>
                </div>
              </div>
            </div>
          )}

          {historyLoading && permissionAuditEntries.length === 0 ? (
            <div className="panel-note dim">Searching organization audit log…</div>
          ) : permissionAuditEntries.length === 0 ? (
            <Empty title="No matching permission changes" variant="compact">
              Every per-user override, role change, seat tier update, reset, and bulk edit is
              logged here with before/after diffs.
            </Empty>
          ) : (
            <>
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
                      const rawDiff = Array.isArray(d?.diff) ? d.diff : [];
                      return (
                        <tr key={entry.seq}>
                          <td className="num dim shrink">#{entry.seq}</td>
                          <td className="dim nowrap">{fmtTime(entry.timestamp)}</td>
                          <td className="mono sm break">{entry.actorEmail ?? 'system'}</td>
                          <td className="cell-main">{auditAction(entry.action)}</td>
                          <td className="mono sm break">{entry.target}</td>
                          <td>
                            {reason && <div className="prose sm">{reason}</div>}
                            {rawDiff.length > 0 && (
                              <div className="perm-history-diffs">
                                {rawDiff.map((item, idx) => {
                                  const row = item as Partial<CapabilityDiffEntry> & {
                                    before?: string;
                                    after?: string;
                                  };
                                  const beforeText =
                                    row.before ??
                                    (typeof row.beforeAllowed === 'boolean'
                                      ? `${row.beforeAllowed ? 'Allow' : 'Deny'}`
                                      : '');
                                  const afterText =
                                    row.after ??
                                    (typeof row.afterAllowed === 'boolean'
                                      ? `${row.afterAllowed ? 'Allow' : 'Deny'}`
                                      : '');
                                  return (
                                    <span key={idx} className="perm-history-chip">
                                      <code>{row.capability ?? 'change'}</code>{' '}
                                      <span className="faint">{beforeText}</span> →{' '}
                                      <span className="c-accent">{afterText}</span>
                                    </span>
                                  );
                                })}
                              </div>
                            )}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>

              {!sandboxMode && historyHasMore && permissionAuditEntries.length > 0 && (
                <div className="panel-foot">
                  <span className="dim sm">
                    Showing down to #{permissionAuditEntries[permissionAuditEntries.length - 1].seq}
                  </span>
                  <button
                    type="button"
                    className="btn btn-sm"
                    disabled={historyLoading}
                    onClick={() =>
                      void fetchServerHistory({
                        before: permissionAuditEntries[permissionAuditEntries.length - 1].seq,
                        append: true,
                      })
                    }
                  >
                    {historyLoading ? 'Loading…' : `Load ${HISTORY_PAGE_SIZE} older`}
                  </button>
                </div>
              )}
            </>
          )}
        </Panel>
      )}

      {/* Effective Permission Inspector Modal */}
      {inspectCap && inspectEff && selectedUser && activeDraft && (
        <EffectiveInspector
          user={selectedUser}
          role={activeDraft.role}
          seatTier={activeDraft.seatTier}
          capability={inspectCap}
          effective={inspectEff}
          isLockedLastAdmin={isLockedLastAdmin}
          onSetOverride={(state) => setCapOverride(inspectCap.id, state)}
          onClose={() => setInspectCapId(null)}
        />
      )}

      {/* Single-User Review & Save Diff Preview Modal */}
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

      {/* Bulk Edit Server Dry-Run Diff Preview Modal */}
      {bulkPreviewModal && (
        <PermissionDiffModal
          title={`Confirm Bulk Update (${bulkPreviewModal.req.userIds.length} members)`}
          subtitle={`Server dry-run preview · ${bulkPreviewModal.diffs.length} effective change${bulkPreviewModal.diffs.length === 1 ? '' : 's'}`}
          diffs={bulkPreviewModal.diffs}
          busy={saving}
          onConfirm={handleConfirmBulk}
          onCancel={() => setBulkPreviewModal(null)}
        />
      )}
    </div>
  );
};
