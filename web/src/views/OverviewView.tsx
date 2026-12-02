import React from "react";
import {
  Empty,
  PageHead,
  Panel,
  Stat,
  Status,
  type Tone,
} from "../components/ui";
import { useSession } from "../context/SessionContext";
import { activityLabel, fmtTime, shortTarget, usd } from "../lib/format";
import { canAccessTab, hasPermission } from "../lib/rbac";
import type { AdminSection, NavTab } from "../types/domain";

interface AttentionItem {
  key: string;
  tone: Tone;
  label: string;
  detail: string;
  tab: NavTab;
  section?: AdminSection;
}

interface SetupStep {
  key: string;
  done: boolean;
  label: string;
  detail: string;
  tab: NavTab;
  section?: AdminSection;
}

import { ApprovalQueue, gateTitle } from "./admin/Approvals";

export const OverviewView: React.FC = () => {
  const {
    principal,
    navigate,
    openBoard,
    boards,
    parts,
    orders,
    boatVms,
    pendingApprovals,
    auditLogs,
    idps,
    mailConnectors,
    bridges,
  } = useSession();

  if (!principal) return null;

  const isAdmin = canAccessTab(principal, "admin");
  const seesParts = canAccessTab(principal, "librarian");
  const seesOrders = canAccessTab(principal, "purchasing");
  const seesAudit = hasPermission(principal, "AuditRead");
  const seesHubs = canAccessTab(principal, "workspace");

  const released = parts.filter((p) => p.lifecycle === "Released").length;
  const inReview = parts.filter((p) => p.lifecycle === "In Review");
  const openOrders = orders.filter(
    (o) => o.state !== "delivered" && o.state !== "cancelled",
  );
  const awaitingPo = orders.filter((o) => o.state === "pending_approval");
  const pending = pendingApprovals.filter((a) => a.status === "pending");
  const vmsUp = boatVms.filter(
    (vm) => vm.tunnelState === "connected_mtls",
  ).length;
  const openComments = boards.reduce(
    (acc, b) => acc + b.comments.filter((c) => !c.resolved).length,
    0,
  );
  const openEcos = boards.reduce(
    (acc, b) =>
      acc +
      b.ecos.filter((e) => e.status === "in_review" || e.status === "draft")
        .length,
    0,
  );

  const attention: AttentionItem[] = [];
  // Approvers who are not admins decide right here: the queue is the panel below.
  const decidable = pending.filter((a) => a.canDecide !== false);
  if (isAdmin && pending.length > 0) {
    attention.push({
      key: "approvals",
      tone: "warn",
      label: `${pending.length} approval request${pending.length === 1 ? "" : "s"} waiting`,
      detail: Array.from(
        new Set(pending.map((a) => gateTitle(a.gateKind))),
      ).join(", "),
      tab: "admin",
      section: "gates",
    });
  }
  // An admin's approval queue already holds every order that waits: say it once.
  const ordersInQueue =
    isAdmin && pending.some((a) => a.gateKind === "place_order");
  if (seesOrders && awaitingPo.length > 0 && !ordersInQueue) {
    attention.push({
      key: "orders",
      tone: "warn",
      label: `${awaitingPo.length} order${awaitingPo.length === 1 ? "" : "s"} pending approval`,
      detail: awaitingPo.map((o) => o.orderNumber).join(", "),
      tab: "purchasing",
    });
  }
  if (seesParts && inReview.length > 0) {
    attention.push({
      key: "parts",
      tone: "accent",
      label: `${inReview.length} part${inReview.length === 1 ? "" : "s"} in review`,
      detail: inReview.map((p) => p.mpn).join(", "),
      tab: "librarian",
    });
  }
  if (openComments > 0) {
    attention.push({
      key: "comments",
      tone: "accent",
      label: `${openComments} open review comment${openComments === 1 ? "" : "s"}`,
      detail: `${openEcos} ECO${openEcos === 1 ? "" : "s"} in progress`,
      tab: "codev",
    });
  }

  const setup: SetupStep[] = isAdmin
    ? [
        {
          key: "idp",
          done: idps.length > 0,
          label: "Connect an identity provider",
          detail: "Google Workspace, Entra ID, OIDC, or SAML",
          tab: "admin",
          section: "sso",
        },
        {
          key: "parts",
          done: parts.length > 0,
          label: "Add the first library part",
          detail: "Create a part with a footprint",
          tab: "librarian",
        },
        {
          key: "vm",
          done: boatVms.length > 0,
          label: "Start a Cloud Hub",
          detail: "A managed machine that keeps working when desktops are off",
          tab: "workspace",
        },
        {
          key: "mail",
          done: mailConnectors.length > 0,
          label: "Connect an orders mailbox",
          detail: "Gmail or Microsoft 365",
          tab: "purchasing",
        },
        {
          key: "bridge",
          done: bridges.length > 0,
          label: "Bridge a team channel",
          detail: "Slack, Teams, Discord, or webhook",
          tab: "admin",
          section: "bridges",
        },
      ]
    : [];
  const setupDone = setup.filter((s) => s.done).length;
  const showSetup = setup.length > 0 && setupDone < setup.length;

  return (
    <>
      <PageHead title={principal.tenantName} />

      <div className="stats">
        <Stat
          label="Boards"
          value={boards.length}
          sub={`${openComments} open comment${openComments === 1 ? "" : "s"} · ${openEcos} ECO${openEcos === 1 ? "" : "s"}`}
          onClick={() => navigate("codev")}
        />
        {seesParts && (
          <Stat
            label="Library parts"
            value={
              <>
                {parts.length}
                <small> / {released} released</small>
              </>
            }
            sub={`${inReview.length} in review`}
            onClick={() => navigate("librarian")}
          />
        )}
        {seesOrders && (
          <Stat
            label="Open orders"
            value={openOrders.length}
            sub={
              openOrders.length > 0
                ? usd(
                    openOrders.reduce((acc, o) => acc + o.totalCents, 0) / 100,
                  )
                : `${orders.length} total`
            }
            onClick={() => navigate("purchasing")}
          />
        )}
        {seesHubs && (
          <Stat
            label="Cloud Hubs"
            value={
              <>
                {vmsUp}
                <small> / {boatVms.length} online</small>
              </>
            }
            sub={boatVms.length === 0 ? "none yet" : undefined}
            onClick={() => navigate("workspace")}
          />
        )}
      </div>

      <div className="cols-2">
        <div className="stack lg-gap">
          {!isAdmin && pending.length > 0 && (
            <ApprovalQueue
              title={
                decidable.length > 0
                  ? "Waiting for your sign-off"
                  : "Approval requests"
              }
            />
          )}

          <Panel
            title="Needs attention"
            meta={attention.length > 0 ? attention.length : undefined}
          >
            {attention.length === 0 ? (
              <Empty title="All clear" variant="compact">
                Approvals, orders, and review comments appear here.
              </Empty>
            ) : (
              <div>
                {attention.map((item) => (
                  <button
                    key={item.key}
                    type="button"
                    className="item-link"
                    onClick={() => navigate(item.tab, item.section)}
                  >
                    <span className="grow">
                      <Status tone={item.tone}>{item.label}</Status>
                      <div className="cell-sub trunc">{item.detail}</div>
                    </span>
                    <span className="arrow">→</span>
                  </button>
                ))}
              </div>
            )}
          </Panel>

          {showSetup && (
            <Panel
              title="Finish setup"
              meta={`${setupDone} of ${setup.length} done`}
            >
              <div>
                {setup
                  .filter((step) => !step.done)
                  .map((step) => (
                    <button
                      key={step.key}
                      type="button"
                      className="item-link"
                      onClick={() => navigate(step.tab, step.section)}
                    >
                      <span className="grow">
                        <div className="cell-main">{step.label}</div>
                        <div className="cell-sub trunc">{step.detail}</div>
                      </span>
                      <span className="arrow">→</span>
                    </button>
                  ))}
              </div>
            </Panel>
          )}
        </div>

        {seesAudit ? (
          <Panel
            title="Recent activity"
            actions={
              <button
                type="button"
                className="btn btn-ghost btn-sm"
                onClick={() => navigate("admin", "audit")}
              >
                Audit log →
              </button>
            }
          >
            {auditLogs.length === 0 ? (
              <Empty title="No activity yet" variant="compact">
                Changes to parts, boards, orders, and settings appear here.
              </Empty>
            ) : (
              <div className="tbl-wrap">
                <table className="tbl">
                  <tbody>
                    {auditLogs.slice(0, 10).map((entry) => {
                      const actor = entry.actorEmail ?? entry.actor ?? "system";
                      const target = shortTarget(entry.target);
                      return (
                        <tr key={entry.seq}>
                          <td>
                            <div>{activityLabel(entry.action)}</div>
                            <div
                              className="cell-sub break"
                              title={entry.target}
                            >
                              {actor.split("@")[0]}
                              {target ? ` · ${target}` : ""} ·{" "}
                              {fmtTime(entry.timestamp)}
                            </div>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </Panel>
        ) : (
          <Panel title="Boards" meta={boards.length}>
            {boards.length === 0 ? (
              <Empty title="No boards yet" icon="board" variant="compact">
                Boards appear here once a revision is pushed.
              </Empty>
            ) : (
              <div>
                {boards.slice(0, 8).map((b) => (
                  <button
                    key={b.id}
                    type="button"
                    className="item-link"
                    onClick={() => openBoard(b.id)}
                  >
                    <span className="grow">
                      <div className="cell-main">{b.name}</div>
                      <div className="cell-sub">
                        {b.widthMm > 0 && b.heightMm > 0
                          ? `${b.widthMm} × ${b.heightMm} mm · `
                          : ""}
                        {b.layerCount}L ·{" "}
                        {b.revisions[0]?.tag ?? "no revisions"}
                      </div>
                    </span>
                    <span className="arrow">→</span>
                  </button>
                ))}
                {boards.length > 8 && (
                  <button
                    type="button"
                    className="item-link"
                    onClick={() => navigate("codev")}
                  >
                    <span className="grow dim">
                      and {boards.length - 8} more
                    </span>
                    <span className="arrow">All boards →</span>
                  </button>
                )}
              </div>
            )}
          </Panel>
        )}
      </div>
    </>
  );
};
