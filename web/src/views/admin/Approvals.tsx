import React, { useState } from 'react';
import { apiRequest } from '../../api/client';
import { api } from '../../api/endpoints';
import { Empty, Panel, Tag } from '../../components/ui';
import { useSession } from '../../context/SessionContext';
import { fmtTime, usd } from '../../lib/format';
import { roleLabel } from '../../lib/rbac';
import type { ApprovalGate, ApprovalGatesResponse, PendingApproval, Role } from '../../types/domain';

// What each gate guards, in words. The ids are the API's.
const GATE: Record<string, { title: string; guards: string; threshold?: string }> = {
  place_order: { title: 'Place an order', guards: 'Placing a purchase order with a fab or vendor', threshold: 'Only orders over' },
  modify_released_part: { title: 'Change a released part', guards: 'Editing or removing a part that is already Released' },
  modify_released_board: { title: 'Change a released board', guards: 'Changing the files of a released board revision' },
  enable_external_mcp: { title: 'Connect an external MCP server', guards: 'Giving an agent a tool server outside the organization' },
  approve_skill_scripts: { title: 'Enable a skill with scripts', guards: 'Enabling a custom skill that runs scripts, hooks, or shell commands' },
  spend_over_budget: { title: 'Spend over the LLM budget', guards: 'Agent spend beyond the monthly LLM budget', threshold: 'Only spend over' },
};

export const gateTitle = (kind: string) => GATE[kind]?.title ?? kind.replace(/_/g, ' ');

// External reviewers can never approve (the server refuses them as approvers).
const APPROVER_ROLES: Role[] = ['org_admin', 'engineer', 'librarian', 'purchasing'];

const message = (err: unknown, fallback: string) => (err instanceof Error ? err.message : fallback);

/** A request's summary is whatever the gate recorded: show it as labelled facts, not as JSON. */
function summaryFacts(summary: PendingApproval['summary']): Array<[string, string]> {
  if (typeof summary === 'string') return summary ? [['', summary]] : [];
  if (!summary || typeof summary !== 'object') return [];
  return Object.entries(summary).map(([key, value]) => {
    const label = key.replace(/([a-z])([A-Z])/g, '$1 $2').replace(/_/g, ' ').toLowerCase();
    let text: string;
    if (Array.isArray(value)) text = value.map((v) => (typeof v === 'object' ? JSON.stringify(v) : String(v))).join(', ');
    else if (value !== null && typeof value === 'object') text = JSON.stringify(value);
    else if (/cents$/i.test(key) && typeof value === 'number') text = usd(value / 100);
    else text = String(value);
    return [/cents$/i.test(key) ? label.replace(/ ?cents$/, '') : label, text];
  });
}

/**
 * Requests waiting for a second person. Shown to everyone the server lets see the queue
 * (admins and the gates' approver roles): on Overview and under Admin → Approval Gates.
 */
export const ApprovalQueue: React.FC<{ title?: string }> = ({ title = 'Approval queue' }) => {
  const { sandboxMode, pendingApprovals, setPendingApprovals, notify, recordAudit, refreshAll } = useSession();
  const [rejecting, setRejecting] = useState<string | null>(null);
  const [reason, setReason] = useState('');
  const [busy, setBusy] = useState<string | null>(null);

  const pendingCount = pendingApprovals.filter((a) => a.status === 'pending').length;

  const decide = async (item: PendingApproval, decision: 'approved' | 'rejected', why?: string) => {
    setBusy(item.id);
    try {
      const updated = sandboxMode ? null : await api.decideApproval(item.id, decision, why || undefined);
      setPendingApprovals((prev) => prev.map((a) => (a.id === item.id ? { ...a, ...(updated ?? {}), status: decision } : a)));
      recordAudit(`approval.${decision}`, item.id);
      notify('success', `${gateTitle(item.gateKind)}: request ${decision}.`);
      setRejecting(null);
      setReason('');
      // What was waiting on this decision (an order, a part, a bot) has moved: re-read it.
      void refreshAll();
    } catch (err) {
      notify('error', message(err, 'Could not record the decision'));
    } finally {
      setBusy(null);
    }
  };

  return (
    <Panel title={title} meta={`${pendingCount} pending`}>
      {pendingApprovals.length === 0 ? (
        <Empty title="Queue is clear" icon="gate" variant="compact">
          Actions requiring approval appear here.
        </Empty>
      ) : (
        pendingApprovals.map((item) => {
          const facts = summaryFacts(item.summary);
          const viaAgent = item.requestedVia === 'token' || item.requestedVia === 'device';
          return (
            <div key={item.id} className="item">
              <div className="item-head">
                <strong className="cell-main">{gateTitle(item.gateKind)}</strong>
                <Tag tone={item.status === 'approved' ? 'ok' : item.status === 'rejected' ? 'bad' : 'warn'}>
                  {item.status}
                </Tag>
              </div>
              {facts.length > 0 && (
                <dl className="facts">
                  {facts.map(([label, text]) => (
                    <React.Fragment key={label + text}>
                      {label && <dt>{label}</dt>}
                      <dd className={label ? 'break' : 'break span'}>{text}</dd>
                    </React.Fragment>
                  ))}
                </dl>
              )}
              <div className="item-meta break">
                requested by {item.requestedByEmail ?? 'unknown'}
                {viaAgent ? ' through an agent' : ''} · {fmtTime(item.createdAt)}
                {item.status === 'pending' && item.expiresAt ? ` · expires ${fmtTime(item.expiresAt)}` : ''}
              </div>
              {item.status === 'pending' &&
                (rejecting === item.id ? (
                  <form
                    className="item-actions"
                    onSubmit={(e) => {
                      e.preventDefault();
                      void decide(item, 'rejected', reason.trim());
                    }}
                  >
                    <input
                      className="input grow"
                      aria-label="Reason for rejecting"
                      placeholder="Reason (the requester sees it)"
                      maxLength={500}
                      autoFocus
                      value={reason}
                      onChange={(e) => setReason(e.target.value)}
                    />
                    <button type="submit" className="btn btn-danger btn-sm" disabled={busy === item.id}>
                      Reject request
                    </button>
                    <button type="button" className="btn btn-sm" onClick={() => setRejecting(null)}>
                      Back
                    </button>
                  </form>
                ) : (
                  <div className="item-actions">
                    <button
                      type="button"
                      className="btn btn-success btn-sm"
                      disabled={item.canDecide === false || busy === item.id}
                      onClick={() => void decide(item, 'approved')}
                    >
                      Approve
                    </button>
                    <button
                      type="button"
                      className="btn btn-danger btn-sm"
                      disabled={item.canDecide === false || busy === item.id}
                      onClick={() => {
                        setReason('');
                        setRejecting(item.id);
                      }}
                    >
                      Reject
                    </button>
                    {item.canDecide === false && (
                      <span className="dim sm">Another approver must decide.</span>
                    )}
                  </div>
                ))}
            </div>
          );
        })
      )}
    </Panel>
  );
};

/** Admin: which actions wait for a second person, who may give it, and above what amount. */
export const GatesPanel: React.FC = () => {
  const { sandboxMode, approvalGates, setApprovalGates, notify, recordAudit } = useSession();
  const [editing, setEditing] = useState<string | null>(null);
  const [roles, setRoles] = useState<Role[]>([]);
  const [threshold, setThreshold] = useState('');
  const [agentsOnly, setAgentsOnly] = useState(false);
  const [busy, setBusy] = useState(false);

  const patch = async (gate: ApprovalGate, body: Record<string, unknown>, local: Partial<ApprovalGate>) => {
    setBusy(true);
    try {
      if (sandboxMode) {
        setApprovalGates((prev) => prev.map((g) => (g.id === gate.id ? { ...g, ...local } : g)));
      } else {
        // The server answers with every gate as it now stands.
        const res = await apiRequest<ApprovalGatesResponse>(
          `/v1/admin/approval-gates/${encodeURIComponent(gate.id)}`,
          { method: 'PATCH', body },
        );
        setApprovalGates(res.gates);
      }
      recordAudit('admin.approval_gate.changed', gate.id);
      return true;
    } catch (err) {
      notify('error', message(err, 'Could not change the gate'));
      return false;
    } finally {
      setBusy(false);
    }
  };

  const startEdit = (gate: ApprovalGate) => {
    setEditing(gate.id);
    setRoles((gate.approvers ?? []).filter((r): r is Role => APPROVER_ROLES.includes(r as Role)));
    setThreshold(gate.thresholdCents ? (gate.thresholdCents / 100).toString() : '');
    setAgentsOnly(Boolean(gate.agentsOnly));
  };

  const save = async (gate: ApprovalGate) => {
    const amount = threshold.trim() === '' ? null : Number(threshold);
    if (amount !== null && (!Number.isFinite(amount) || amount < 0)) {
      notify('error', 'The amount must be a positive number, or empty to always ask.');
      return;
    }
    if (gate.enabled && roles.length === 0) {
      notify('error', 'An enabled gate needs at least one approver role.');
      return;
    }
    const thresholdCents = amount === null ? null : Math.round(amount * 100);
    const ok = await patch(
      gate,
      { approvers: roles, thresholdCents, agentsOnly },
      { approvers: roles, thresholdCents, agentsOnly },
    );
    if (ok) {
      notify('success', `${gateTitle(gate.kind)}: gate updated.`);
      setEditing(null);
    }
  };

  return (
    <Panel title="Human approval gates" meta={approvalGates.length || undefined}>
      {approvalGates.length === 0 ? (
        <Empty title="No gates defined" icon="gate" variant="compact">
          Require approval before risky actions.
        </Empty>
      ) : (
        approvalGates.map((gate) => {
          const info = GATE[gate.kind];
          return (
            <div key={gate.id} className="item">
              <div className="item-head">
                <strong className="cell-main">{gateTitle(gate.kind)}</strong>
                <button
                  type="button"
                  role="switch"
                  aria-checked={gate.enabled}
                  aria-label={`Gate ${gate.kind}`}
                  className="switch sm"
                  disabled={busy}
                  onClick={() => void patch(gate, { enabled: !gate.enabled }, { enabled: !gate.enabled })}
                >
                  {gate.enabled ? 'Enabled' : 'Disabled'}
                </button>
              </div>
              <div className="dim prose">{info?.guards ?? gate.description}</div>

              {editing === gate.id ? (
                <div className="stack sm-gap gate-edit">
                  <div className="field">
                    <span className="field-cap">Who may approve</span>
                    <div className="row tight">
                      {APPROVER_ROLES.map((role) => (
                        <label key={role} className="check">
                          <input
                            type="checkbox"
                            checked={roles.includes(role)}
                            onChange={(e) =>
                              setRoles((prev) => (e.target.checked ? [...prev, role] : prev.filter((r) => r !== role)))
                            }
                          />
                          {roleLabel(role)}
                        </label>
                      ))}
                    </div>
                  </div>
                  <div className="row">
                    {info?.threshold && (
                      <label className="field">
                        <span className="field-cap">{info.threshold} (USD)</span>
                        <input
                          className="input mono w-amount"
                          inputMode="decimal"
                          placeholder="always ask"
                          value={threshold}
                          onChange={(e) => setThreshold(e.target.value)}
                        />
                      </label>
                    )}
                    <label className="check">
                      <input type="checkbox" checked={agentsOnly} onChange={(e) => setAgentsOnly(e.target.checked)} />
                      Only when an agent asks
                    </label>
                  </div>
                  <div className="row tight">
                    <button type="button" className="btn btn-primary btn-sm" disabled={busy} onClick={() => void save(gate)}>
                      Save gate
                    </button>
                    <button type="button" className="btn btn-sm" onClick={() => setEditing(null)}>
                      Cancel
                    </button>
                  </div>
                </div>
              ) : (
                <div className="between">
                  <span className="item-meta">
                    {gate.approvers?.length
                      ? `approved by ${gate.approvers.map((r) => roleLabel(r as Role) ?? r).join(' or ')}`
                      : 'no approver roles'}
                    {gate.thresholdCents ? ` · over ${usd(gate.thresholdCents / 100)}` : ''}
                    {gate.agentsOnly ? ' · agent requests only' : ''}
                  </span>
                  <button type="button" className="btn btn-ghost btn-sm" onClick={() => startEdit(gate)}>
                    Edit
                  </button>
                </div>
              )}
            </div>
          );
        })
      )}
    </Panel>
  );
};
