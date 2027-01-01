import React, { createContext, useCallback, useContext, useEffect, useMemo, useState } from 'react';
import { ApiError, SESSION_ENDED_EVENT } from '../api/client';
import { api } from '../api/endpoints';
import { isSandboxEnabled } from '../lib/env';
import { canAccessTab, getDefaultTabForRole, hasPermission, normalizeRole } from '../lib/rbac';
import type {
  Permission,
  AdminSection,
  ApprovalGate,
  AuditEntry,
  BillingSummary,
  BoardProject,
  BoatVm,
  BomLine,
  BridgeConfig,
  IdpConfig,
  KeyInfo,
  LibraryPart,
  LlmPolicy,
  MailConnector,
  McpSkillPolicy,
  NavTab,
  OrderEmailEvent,
  OrderRecord,
  OrgGovernancePolicy,
  OrgUser,
  PendingApproval,
  PermissionsCatalogOut,
  Principal,
  Role,
  UserPermissionsOut,
} from '../types/domain';
import { EMPTY_GOVERNANCE_POLICY } from '../lib/permissions';

const NAV_TABS: readonly NavTab[] = ['overview', 'codev', 'librarian', 'purchasing', 'workspace', 'admin'];
const ADMIN_SECTIONS: readonly AdminSection[] = [
  'sso',
  'permissions',
  'llm',
  'mcp',
  'gates',
  'bridges',
  'billing',
  'audit',
];

// A live tenant starts from nothing: synthetic demo records are only ever
// loaded by `enterSandboxAsRole`, never shown as if they were real data.
const EMPTY_LLM_POLICY: LlmPolicy = {
  providers: [],
  zdrRequired: false,
  allowExternalMcp: false,
  monthlyBudgetCents: null,
};
const DEFAULT_MCP_SKILL_POLICY: McpSkillPolicy = {
  allowUserMcpServers: true,
  requireApprovalForUserMcp: true,
  allowedTransports: ['stdio', 'http', 'sse'],
  allowedRemoteHosts: [],
  allowUserSkills: true,
  allowGitSkills: true,
  requireApprovalForScriptSkills: true,
  disabledBundledSkills: [],
};
const EMPTY_KEY_INFO: KeyInfo = {
  activeVersion: 0,
  provider: 'local_kek',
  lastRotatedAt: '',
  wrappedDekFingerprint: '',
};
const EMPTY_BILLING: BillingSummary = {
  planName: '—',
  seatsActive: 0,
  seatsIncluded: 0,
  vmHoursThisCycle: 0,
  estimatedInvoiceUsd: 0,
  stripeCustomerLinked: false,
};

/** `#/admin/audit` -> { tab: 'admin', section: 'audit' } */
function parseHash(hash: string): { tab: NavTab | null; section: AdminSection | null } {
  const [rawTab, rawSection] = hash.replace(/^#\/?/, '').split('/');
  // The VM fleet used to be an Admin section; Cloud Hubs now live in one place, the Workspace.
  if (rawTab === 'admin' && rawSection === 'vms') return { tab: 'workspace', section: null };
  const tab = NAV_TABS.find((t) => t === rawTab) ?? null;
  const section = ADMIN_SECTIONS.find((sec) => sec === rawSection) ?? null;
  return { tab, section };
}

const WORKSPACE_SECTIONS = ['machines', 'bots', 'mcp', 'vault', 'settings', 'account'] as const;
type WorkspaceSectionSlug = (typeof WORKSPACE_SECTIONS)[number];

function parseWorkspaceSection(raw: string | undefined): WorkspaceSectionSlug | null {
  if (!raw) return null;
  if (raw === 'access') return 'account';
  return WORKSPACE_SECTIONS.find((sec) => sec === raw) ?? null;
}

/**
 * The server sends the browser back to plain paths after an external round trip
 * (mailbox consent, Stripe, a failed sign-in): `/purchasing?mail=connected`,
 * `/admin/billing`, `/workspace/bots`, `/login?error=…`. Map those onto the hash routes the portal uses.
 */
export function parsePath(
  pathname: string,
  search: string,
): {
  tab: NavTab | null;
  section: AdminSection | null;
  workspaceSection: WorkspaceSectionSlug | null;
  notice: ToastMessage | null;
} {
  const [rawTab, rawSection] = pathname.replace(/^\/+|\/+$/g, '').split('/');
  if (rawTab === 'admin' && rawSection === 'vms') {
    return { tab: 'workspace', section: null, workspaceSection: 'machines', notice: null };
  }
  const tab = NAV_TABS.find((t) => t === rawTab) ?? null;
  const section = tab === 'admin' ? (ADMIN_SECTIONS.find((sec) => sec === rawSection) ?? null) : null;
  const workspaceSection = tab === 'workspace' ? parseWorkspaceSection(rawSection) : null;
  let notice: ToastMessage | null = null;
  if (tab === 'purchasing') {
    const mail = new URLSearchParams(search).get('mail');
    if (mail === 'connected') notice = { kind: 'success', text: 'Mailbox connected. Order emails will sync shortly.' };
    else if (mail === 'failed') notice = { kind: 'error', text: 'The mailbox was not connected. Try again, or check the provider consent.' };
  }
  return { tab, section, workspaceSection, notice };
}

export interface ToastMessage {
  kind: 'info' | 'success' | 'error';
  text: string;
}

interface SessionContextValue {
  principal: Principal | null;
  loading: boolean;
  sandboxMode: boolean;
  activeTab: NavTab;
  setActiveTab: (tab: NavTab) => void;
  adminSection: AdminSection;
  navigate: (tab: NavTab, section?: AdminSection) => void;
  /** Open Boards on one board. The view takes `boardFocus` once and clears it. */
  openBoard: (boardId: string) => void;
  boardFocus: string | null;
  clearBoardFocus: () => void;
  /** Open Admin → Permissions focused on one user. */
  openUserPermissions: (userId: string) => void;
  permissionFocusUserId: string | null;
  clearPermissionFocus: () => void;
  toast: ToastMessage | null;
  notify: (kind: ToastMessage['kind'], text: string) => void;
  clearToast: () => void;
  enterSandboxAsRole: (role: Role) => void;
  signOut: () => Promise<void>;
  refreshAll: () => Promise<void>;
  /** What the last load could not read (names for the banner); empty when all is current. */
  loadErrors: string[];
  /** The session ended under the page; the sign-in view says so. */
  sessionEnded: boolean;
  /** The session probe got no answer (network, 5xx): the server is down, not the session. */
  unreachable: boolean;
  retryBoot: () => void;

  // Shared domain stores (synced with API when live, mutated in-memory in sandbox)
  boards: BoardProject[];
  setBoards: React.Dispatch<React.SetStateAction<BoardProject[]>>;
  parts: LibraryPart[];
  setParts: React.Dispatch<React.SetStateAction<LibraryPart[]>>;
  bomLines: BomLine[];
  setBomLines: React.Dispatch<React.SetStateAction<BomLine[]>>;
  orders: OrderRecord[];
  setOrders: React.Dispatch<React.SetStateAction<OrderRecord[]>>;
  mailConnectors: MailConnector[];
  orderEmails: OrderEmailEvent[];
  setOrderEmails: React.Dispatch<React.SetStateAction<OrderEmailEvent[]>>;
  boatVms: BoatVm[];
  setBoatVms: React.Dispatch<React.SetStateAction<BoatVm[]>>;
  llmPolicy: LlmPolicy;
  setLlmPolicy: React.Dispatch<React.SetStateAction<LlmPolicy>>;
  mcpSkillPolicy: McpSkillPolicy;
  setMcpSkillPolicy: React.Dispatch<React.SetStateAction<McpSkillPolicy>>;
  approvalGates: ApprovalGate[];
  setApprovalGates: React.Dispatch<React.SetStateAction<ApprovalGate[]>>;
  pendingApprovals: PendingApproval[];
  setPendingApprovals: React.Dispatch<React.SetStateAction<PendingApproval[]>>;
  auditLogs: AuditEntry[];
  setAuditLogs: React.Dispatch<React.SetStateAction<AuditEntry[]>>;
  keyInfo: KeyInfo;
  setKeyInfo: React.Dispatch<React.SetStateAction<KeyInfo>>;
  billing: BillingSummary;
  idps: IdpConfig[];
  setIdps: React.Dispatch<React.SetStateAction<IdpConfig[]>>;
  users: OrgUser[];
  setUsers: React.Dispatch<React.SetStateAction<OrgUser[]>>;
  permissionCatalog: PermissionsCatalogOut | null;
  userPermissions: Record<string, UserPermissionsOut>;
  setUserPermissions: React.Dispatch<React.SetStateAction<Record<string, UserPermissionsOut>>>;
  governancePolicy: OrgGovernancePolicy;
  setGovernancePolicy: React.Dispatch<React.SetStateAction<OrgGovernancePolicy>>;
  bridges: BridgeConfig[];
  setBridges: React.Dispatch<React.SetStateAction<BridgeConfig[]>>;
  recordAudit: (action: string, target: string, details?: unknown) => void;
}

type SandboxData = typeof import('../data/sandboxData');

const SessionContext = createContext<SessionContextValue | null>(null);

export const SessionProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const [principal, setPrincipal] = useState<Principal | null>(null);
  const [loading, setLoading] = useState(true);
  const [sandboxMode, setSandboxMode] = useState(false);
  const [activeTab, setActiveTabState] = useState<NavTab>('codev');
  const [adminSection, setAdminSection] = useState<AdminSection>('sso');
  const [toast, setToast] = useState<ToastMessage | null>(null);
  const [loadErrors, setLoadErrors] = useState<string[]>([]);
  const [sessionEnded, setSessionEnded] = useState(false);
  const [unreachable, setUnreachable] = useState(false);
  const [bootTick, setBootTick] = useState(0);

  const [boards, setBoards] = useState<BoardProject[]>([]);
  const [parts, setParts] = useState<LibraryPart[]>([]);
  const [bomLines, setBomLines] = useState<BomLine[]>([]);
  const [orders, setOrders] = useState<OrderRecord[]>([]);
  const [mailConnectors, setMailConnectors] = useState<MailConnector[]>([]);
  const [orderEmails, setOrderEmails] = useState<OrderEmailEvent[]>([]);
  const [boatVms, setBoatVms] = useState<BoatVm[]>([]);
  const [llmPolicy, setLlmPolicy] = useState<LlmPolicy>(EMPTY_LLM_POLICY);
  const [mcpSkillPolicy, setMcpSkillPolicy] = useState<McpSkillPolicy>(DEFAULT_MCP_SKILL_POLICY);
  const [approvalGates, setApprovalGates] = useState<ApprovalGate[]>([]);
  const [pendingApprovals, setPendingApprovals] = useState<PendingApproval[]>([]);
  const [auditLogs, setAuditLogs] = useState<AuditEntry[]>([]);
  const [keyInfo, setKeyInfo] = useState<KeyInfo>(EMPTY_KEY_INFO);
  const [billing, setBilling] = useState<BillingSummary>(EMPTY_BILLING);
  const [idps, setIdps] = useState<IdpConfig[]>([]);
  const [users, setUsers] = useState<OrgUser[]>([]);
  const [permissionCatalog, setPermissionCatalog] = useState<PermissionsCatalogOut | null>(null);
  const [userPermissions, setUserPermissions] = useState<Record<string, UserPermissionsOut>>({});
  const [governancePolicy, setGovernancePolicy] = useState<OrgGovernancePolicy>(EMPTY_GOVERNANCE_POLICY);
  const [bridges, setBridges] = useState<BridgeConfig[]>([]);

  const notify = useCallback((kind: ToastMessage['kind'], text: string) => {
    setToast({ kind, text });
  }, []);

  const clearToast = useCallback(() => setToast(null), []);

  const navigate = useCallback(
    (tab: NavTab, section?: AdminSection) => {
      if (!canAccessTab(principal, tab)) return;
      setActiveTabState(tab);
      if (tab === 'admin' && section) setAdminSection(section);
    },
    [principal],
  );

  const setActiveTab = useCallback((tab: NavTab) => navigate(tab), [navigate]);

  const [boardFocus, setBoardFocus] = useState<string | null>(null);
  const openBoard = useCallback(
    (boardId: string) => {
      setBoardFocus(boardId);
      navigate('codev');
    },
    [navigate],
  );
  const clearBoardFocus = useCallback(() => setBoardFocus(null), []);
  const [permissionFocusUserId, setPermissionFocusUserId] = useState<string | null>(null);
  const openUserPermissions = useCallback(
    (userId: string) => {
      setPermissionFocusUserId(userId);
      navigate('admin', 'permissions');
    },
    [navigate],
  );
  const clearPermissionFocus = useCallback(() => setPermissionFocusUserId(null), []);

  // Keep the place across reloads and make back/forward work: `#/tab[/section]`.
  useEffect(() => {
    if (!principal || typeof window === 'undefined') return;
    const next = activeTab === 'admin' ? `#/admin/${adminSection}` : `#/${activeTab}`;
    // Always land on `/#/tab`: a return path (`/purchasing?mail=…`, `/login?error=…`) is spent once read.
    const clean = window.location.pathname === '/' && window.location.search === '';
    // The Workspace keeps its own section in the address (`#/workspace/vault`): leave it alone.
    const within = activeTab === 'workspace' && window.location.hash.startsWith(`${next}/`);
    if ((window.location.hash !== next && !within) || !clean) {
      window.history.replaceState(null, '', `/${next}`);
    }
  }, [principal, activeTab, adminSection]);

  useEffect(() => {
    if (!principal || typeof window === 'undefined') return;
    const onHashChange = () => {
      const { tab, section } = parseHash(window.location.hash);
      if (tab && canAccessTab(principal, tab)) {
        setActiveTabState(tab);
        if (tab === 'admin' && section) setAdminSection(section);
      }
    };
    window.addEventListener('hashchange', onHashChange);
    return () => window.removeEventListener('hashchange', onHashChange);
  }, [principal]);

  // The demo organization is a separate chunk: a production page never downloads it.
  const applyStores = useCallback((demo: SandboxData | null) => {
    setBoards(demo ? demo.INITIAL_BOARDS : []);
    setParts(demo ? demo.INITIAL_PARTS : []);
    setBomLines(demo ? demo.INITIAL_BOM_LINES : []);
    setOrders(demo ? demo.INITIAL_ORDERS : []);
    setMailConnectors(demo ? demo.INITIAL_MAIL_CONNECTORS : []);
    setOrderEmails(demo ? demo.INITIAL_ORDER_EMAILS : []);
    setBoatVms(demo ? demo.INITIAL_BOAT_VMS : []);
    setLlmPolicy(demo ? demo.INITIAL_LLM_POLICY : EMPTY_LLM_POLICY);
    setMcpSkillPolicy(demo ? demo.INITIAL_MCP_SKILL_POLICY : DEFAULT_MCP_SKILL_POLICY);
    setApprovalGates(demo ? demo.INITIAL_APPROVAL_GATES : []);
    setPendingApprovals(demo ? demo.INITIAL_PENDING_APPROVALS : []);
    setAuditLogs(demo ? demo.INITIAL_AUDIT_LOGS : []);
    setKeyInfo(demo ? demo.INITIAL_KEY_INFO : EMPTY_KEY_INFO);
    setBilling(demo ? demo.INITIAL_BILLING : EMPTY_BILLING);
    setIdps(demo ? demo.INITIAL_IDPS : []);
    setUsers(demo ? demo.INITIAL_USERS : []);
    setPermissionCatalog(null);
    setUserPermissions(demo ? demo.INITIAL_USER_PERMISSIONS : {});
    setGovernancePolicy(demo ? demo.INITIAL_GOVERNANCE_POLICY : EMPTY_GOVERNANCE_POLICY);
    setBridges(demo ? demo.INITIAL_BRIDGES : []);
  }, []);

  const recordAudit = useCallback(
    (action: string, target: string, details?: unknown) => {
      if (!sandboxMode) {
        // Live: the server writes the hash-chained entry. Re-read it instead of
        // fabricating a local row that the chain would not contain.
        if (hasPermission(principal, 'AuditRead')) {
          api
            .listAuditLogs()
            .then(setAuditLogs)
            .catch(() => undefined);
        }
        return;
      }
      setAuditLogs((prev) => {
        const top = prev[0];
        const nextSeq = top ? top.seq + 1 : 1;
        const prevHash = top ? top.entryHash : '00000000...0000';
        const pseudoHash = `${nextSeq.toString(16).padStart(4, '0')}c9e1...${action
          .slice(0, 4)
          .replace(/[^a-z0-9]/gi, 'f')}`;
        const entry: AuditEntry = {
          seq: nextSeq,
          timestamp: new Date().toISOString().slice(0, 16).replace('T', ' ') + ' UTC',
          actorEmail: principal?.email ?? 'system@aeroworks.example',
          action,
          target,
          ...(details !== undefined ? { details } : {}),
          prevHash,
          entryHash: pseudoHash,
        };
        return [entry, ...prev];
      });
    },
    [principal, sandboxMode],
  );

  const loadLiveResources = useCallback(async (me: Principal) => {
    // Ask only for what this principal may read: a 403 is noise in the console and the audit log.
    const can = (perm: Permission) => hasPermission(me, perm);
    const jobs: Array<Promise<unknown>> = [];
    // What could not be read. An empty list must mean "none", never "the request failed".
    const failed: string[] = [];
    const load = <T,>(what: string, allowed: boolean, fetcher: () => Promise<T>, apply: (value: T) => void) => {
      if (!allowed) return;
      jobs.push(
        fetcher().then(apply, (err: unknown) => {
          // 401 ends the session (handled globally); 403 means the server knows better than
          // the permission list we were given; 404 means this server does not have the
          // feature. None of those is a failure to show: a 5xx or a dropped connection is.
          if (err instanceof ApiError && [401, 403, 404].includes(err.status)) return;
          failed.push(what);
        }),
      );
    };

    load('boards', can('BoardsRead'), api.listBoards, setBoards);
    load('parts', can('PartsRead'), api.listParts, setParts);
    load('orders', can('OrdersRead'), api.listOrders, setOrders);
    load('machines', can('VmUse') || can('VmManage'), api.listBoatVms, setBoatVms);

    const admin = can('AdminManage');
    load('members', admin, api.listUsers, setUsers);
    load('permissions catalog', admin, api.getPermissionCatalog, (cat) => {
      setPermissionCatalog(cat);
      if (cat.governancePolicy) setGovernancePolicy(cat.governancePolicy);
    });
    load('permissions matrix', admin, api.getPermissionMatrix, (res) => {
      if (res.governancePolicy) setGovernancePolicy(res.governancePolicy);
      const map: Record<string, UserPermissionsOut> = {};
      for (const item of res.users ?? []) {
        map[item.user.id] = item;
      }
      setUserPermissions(map);
    });
    load('identity providers', admin, api.listIdps, setIdps);
    load('LLM policy', admin, api.getLlmPolicy, setLlmPolicy);
    load('MCP & skill policy', admin, api.getMcpSkillPolicy, setMcpSkillPolicy);
    if (!admin && me.role !== 'external_reviewer') {
      load('workspace policy', true, api.getPolicy, (res) => {
        if (res.llmPolicy) setLlmPolicy(res.llmPolicy);
        if (res.mcpSkillPolicy) setMcpSkillPolicy(res.mcpSkillPolicy);
      });
    }
    load('approval gates', admin, api.listApprovalGates, (res) => setApprovalGates(res.gates));
    load('tenant keys', admin, api.getKeyInfo, setKeyInfo);
    load('bridges', admin, api.listBridges, setBridges);
    // The queue is also open to gate approvers; `/v1/me` says whether this caller is one
    // (older servers do not: fall back to the default approver roles).
    const seesQueue =
      typeof me.canViewApprovals === 'boolean'
        ? me.canViewApprovals
        : admin || can('OrdersApprove') || can('PartsRelease');
    load('approvals', seesQueue, api.listPendingApprovals, setPendingApprovals);
    // A refresh brings the newest page; older pages already paged in stay below it.
    load('audit log', can('AuditRead'), api.listAuditLogs, (page) =>
      setAuditLogs((prev) => {
        if (page.length === 0) return page;
        const oldest = page[page.length - 1].seq;
        return [...page, ...prev.filter((e) => e.seq < oldest)];
      }),
    );
    load('billing', can('BillingManage'), api.getBillingSummary, setBilling);
    load('mailboxes', can('MailManage'), api.listMailConnectors, setMailConnectors);
    load('order mail', can('MailManage'), api.listOrderEmails, setOrderEmails);

    await Promise.all(jobs);
    setLoadErrors(failed);
  }, []);

  const refreshAll = useCallback(async () => {
    if (sandboxMode || !principal) return;
    await loadLiveResources(principal);
  }, [loadLiveResources, principal, sandboxMode]);

  // A session that ends under the page (expired, revoked, signed out elsewhere) goes back to
  // sign-in with the reason, instead of leaving a console where every action fails.
  useEffect(() => {
    if (sandboxMode || !principal) return;
    const onEnded = () => {
      setPrincipal(null);
      applyStores(null);
      setLoadErrors([]);
      setSessionEnded(true);
      setToast(null);
    };
    window.addEventListener(SESSION_ENDED_EVENT, onEnded);
    return () => window.removeEventListener(SESSION_ENDED_EVENT, onEnded);
  }, [applyStores, principal, sandboxMode]);

  // Come back to the tab and the data is current: re-read when the window regains focus,
  // at most twice a minute.
  useEffect(() => {
    if (sandboxMode || !principal) return;
    let last = Date.now();
    const onFocus = () => {
      if (document.visibilityState === 'hidden' || Date.now() - last < 30_000) return;
      last = Date.now();
      void loadLiveResources(principal);
    };
    window.addEventListener('focus', onFocus);
    document.addEventListener('visibilitychange', onFocus);
    return () => {
      window.removeEventListener('focus', onFocus);
      document.removeEventListener('visibilitychange', onFocus);
    };
  }, [loadLiveResources, principal, sandboxMode]);

  useEffect(() => {
    let active = true;
    (async () => {
      try {
        const me = await api.getMe();
        if (!active) return;
        const normalized: Principal = {
          ...me,
          role: normalizeRole(me.role),
        };
        setPrincipal(normalized);
        setSandboxMode(false);
        const fromHash = parseHash(window.location.hash);
        const fromPath = parsePath(window.location.pathname, window.location.search);
        const target = fromHash.tab ? fromHash : fromPath;
        if (target.tab && canAccessTab(normalized, target.tab)) {
          setActiveTabState(target.tab);
          if (target.section) setAdminSection(target.section);
          if (!fromHash.tab && fromPath.tab === 'workspace' && fromPath.workspaceSection && typeof window !== 'undefined') {
            window.history.replaceState(null, '', `/#/workspace/${fromPath.workspaceSection}`);
          }
        } else {
          setActiveTabState('overview');
        }
        if (fromPath.notice) setToast(fromPath.notice);
        await loadLiveResources(normalized);
        setUnreachable(false);
      } catch (err) {
        if (!active) return;
        setPrincipal(null);
        // "Not signed in" (401) is the sign-in page. A server that does not answer, or answers
        // 5xx, is not: say so and offer to try again, rather than a sign-in form that cannot work.
        const down = !(err instanceof ApiError) || err.status >= 500;
        setUnreachable(down && !isSandboxEnabled());
      } finally {
        if (active) setLoading(false);
      }
    })();
    return () => {
      active = false;
    };
  }, [loadLiveResources, bootTick]);

  const retryBoot = useCallback(() => {
    setLoading(true);
    setBootTick((n) => n + 1);
  }, []);

  // The sandbox follows the server's rule for the approval queue: a role sees the requests
  // of the gates it approves, and nobody decides a request of their own.
  const shownApprovals = useMemo(() => {
    if (!sandboxMode || !principal) return pendingApprovals;
    return pendingApprovals
      .filter((a) => approvalGates.some((g) => g.kind === a.gateKind && (g.approvers ?? []).includes(principal.role)))
      .map((a) => ({ ...a, canDecide: a.requestedByEmail !== principal.email }));
  }, [sandboxMode, principal, pendingApprovals, approvalGates]);

  const enterSandboxAsRole = useCallback((role: Role) => {
    if (!isSandboxEnabled()) return;
    void import('../data/sandboxData').then((demo) => {
    const nextPrincipal = demo.buildSandboxPrincipal(role);
    // Seed once; switching preview role keeps edits made in the sandbox.
    if (!sandboxMode) applyStores(demo);
    setPrincipal(nextPrincipal);
    setSandboxMode(true);
    setActiveTabState(getDefaultTabForRole(role));
    setAdminSection('sso');
    // The banner and the top bar already say this is the sandbox: no toast over the page.
    setToast(null);
    });
  }, [applyStores, sandboxMode]);

  const signOut = useCallback(async () => {
    if (!sandboxMode) {
      try {
        await api.logout();
      } catch {
        // clear client session regardless
      }
    }
    setPrincipal(null);
    setSandboxMode(false);
    setToast(null);
    applyStores(null);
    if (typeof window !== 'undefined' && window.location.hash) {
      window.history.replaceState(null, '', window.location.pathname + window.location.search);
    }
  }, [applyStores, sandboxMode]);

  return (
    <SessionContext.Provider
      value={{
        principal,
        loading,
        sandboxMode,
        activeTab,
        setActiveTab,
        adminSection,
        navigate,
        openBoard,
        boardFocus,
        clearBoardFocus,
        openUserPermissions,
        permissionFocusUserId,
        clearPermissionFocus,
        toast,
        notify,
        clearToast,
        enterSandboxAsRole,
        signOut,
        refreshAll,
        loadErrors,
        sessionEnded,
        unreachable,
        retryBoot,
        boards,
        setBoards,
        parts,
        setParts,
        bomLines,
        setBomLines,
        orders,
        setOrders,
        mailConnectors,
        orderEmails,
        setOrderEmails,
        boatVms,
        setBoatVms,
        llmPolicy,
        setLlmPolicy,
        mcpSkillPolicy,
        setMcpSkillPolicy,
        approvalGates,
        setApprovalGates,
        pendingApprovals: shownApprovals,
        setPendingApprovals,
        auditLogs,
        setAuditLogs,
        keyInfo,
        setKeyInfo,
        billing,
        idps,
        setIdps,
        users,
        setUsers,
        permissionCatalog,
        userPermissions,
        setUserPermissions,
        governancePolicy,
        setGovernancePolicy,
        bridges,
        setBridges,
        recordAudit,
      }}
    >
      {children}
    </SessionContext.Provider>
  );
};

export function useSession(): SessionContextValue {
  const ctx = useContext(SessionContext);
  if (!ctx) {
    throw new Error('useSession must be used inside SessionProvider');
  }
  return ctx;
}
