import React, { useEffect, useState } from "react";
import { useSession } from "../context/SessionContext";
import { initials, personName } from "../lib/format";
import { canAccessTab, roleLabel } from "../lib/rbac";
import { useActiveInView } from "../lib/scrollActive";
import type { NavTab } from "../types/domain";
import { BillingBanner } from "./BillingBanner";
import { Icon, Mark, ThemeSwitch, type IconName } from "./ui";

const TABS: Array<{ id: NavTab; label: string; icon: IconName }> = [
  { id: "overview", label: "Overview", icon: "overview" },
  { id: "codev", label: "Boards & Review", icon: "board" },
  { id: "librarian", label: "Library", icon: "library" },
  { id: "purchasing", label: "Orders", icon: "orders" },
  { id: "workspace", label: "Workspace", icon: "workspace" },
  { id: "admin", label: "Admin", icon: "admin" },
];

export const AppShell: React.FC<{ children: React.ReactNode }> = ({
  children,
}) => {
  const {
    principal,
    sandboxMode,
    activeTab,
    setActiveTab,
    toast,
    clearToast,
    signOut,
    refreshAll,
    loadErrors,
    enterSandboxAsRole,
    boards,
    parts,
    orders,
    pendingApprovals,
  } = useSession();

  // Confirmations clear themselves; errors stay until dismissed.
  useEffect(() => {
    if (!toast || toast.kind === "error") return;
    const timer = window.setTimeout(clearToast, 7000);
    return () => window.clearTimeout(timer);
  }, [toast, clearToast]);

  const [retrying, setRetrying] = useState(false);
  const retry = async () => {
    setRetrying(true);
    try {
      await refreshAll();
    } finally {
      setRetrying(false);
    }
  };

  const navRef = useActiveInView<HTMLElement>(activeTab);

  if (!principal) return null;

  const pendingCount = pendingApprovals.filter(
    (a) => a.status === "pending",
  ).length;
  const name = personName(principal.displayName, principal.email);

  const counts: Partial<Record<NavTab, number>> = {
    codev: boards.length,
    librarian: parts.length,
    purchasing: orders.length,
    admin: pendingCount,
  };

  return (
    <div className="app">
      <aside className="side" aria-label="Workspace navigation">
        <div className="brand">
          <Mark size={22} />
          <span className="brand-name">backplane</span>
          <span className="brand-tier">Enterprise</span>
        </div>

        <div className="org">
          <div className="org-name trunc">{principal.tenantName}</div>
        </div>

        <nav className="nav" ref={navRef}>
          {TABS.filter((t) => canAccessTab(principal, t.id)).map((tab) => {
            const count = counts[tab.id];
            return (
              <button
                key={tab.id}
                type="button"
                className={`nav-item${activeTab === tab.id ? " on" : ""}`}
                aria-current={activeTab === tab.id ? "page" : undefined}
                onClick={() => setActiveTab(tab.id)}
              >
                <Icon name={tab.icon} />
                <span className="nav-label trunc">{tab.label}</span>
                {count !== undefined && count > 0 && (
                  <span
                    className={`nav-count${tab.id === "admin" ? " hot" : ""}`}
                  >
                    {count}
                  </span>
                )}
              </button>
            );
          })}
        </nav>

        <div className="side-foot">
          {sandboxMode && (
            <label className="field">
              <span className="field-cap">Preview role</span>
              <select
                aria-label="Preview Role Switch"
                className="select"
                value={principal.role}
                onChange={(e) =>
                  enterSandboxAsRole(e.target.value as typeof principal.role)
                }
              >
                <option value="org_admin">Org Admin</option>
                <option value="engineer">Engineer</option>
                <option value="librarian">Librarian</option>
                <option value="purchasing">Purchasing</option>
                <option value="external_reviewer">External Reviewer</option>
              </select>
            </label>
          )}
          <div className="who">
            <span className="avatar" aria-hidden="true">
              {initials(name)}
            </span>
            <div className="who-text grow">
              <div className="who-name trunc" title={principal.email}>
                {name}
              </div>
              {/* The sandbox's role select, just above, already names the role. */}
              {!sandboxMode && (
                <div className="who-role trunc">
                  {roleLabel(principal.role)}
                  {" · "}
                  <span className="who-live">live session</span>
                </div>
              )}
            </div>
          </div>
          <div className="side-tools">
            <ThemeSwitch />
            <button
              type="button"
              className="btn btn-ghost btn-sm"
              onClick={() => void signOut()}
            >
              Sign out
            </button>
          </div>
        </div>
      </aside>

      <div className="main">
        {sandboxMode && (
          <div className="banner" role="alert">
            <strong>Sandbox preview</strong> — demo data only.
          </div>
        )}

        {/* External reviewers see only boards: no billing request for them. */}
        <BillingBanner
          enabled={
            Boolean(principal) &&
            principal?.role !== "external_reviewer" &&
            !sandboxMode
          }
        />

        {loadErrors.length > 0 && (
          <div className="banner bad" role="alert">
            <span>
              Could not load {loadErrors.join(", ")}. What you see for{" "}
              {loadErrors.length === 1 ? "it" : "them"} may be empty or out of
              date.
            </span>
            <button
              type="button"
              className="btn btn-sm"
              disabled={retrying}
              onClick={() => void retry()}
            >
              {retrying ? "Retrying…" : "Retry"}
            </button>
          </div>
        )}

        <main className="work">
          <div className="page">{children}</div>
        </main>
      </div>

      {toast && (
        <div className="toasts">
          <div className={`toast ${toast.kind}`} role="status">
            <span>{toast.text}</span>
            <button
              type="button"
              className="btn btn-ghost btn-sm"
              onClick={clearToast}
            >
              Dismiss
            </button>
          </div>
        </div>
      )}
    </div>
  );
};
