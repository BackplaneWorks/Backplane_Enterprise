import React, { useState } from 'react';
import { apiRequest } from '../../api/client';
import { api } from '../../api/endpoints';
import { Empty, Panel, Tag } from '../../components/ui';
import { useSession } from '../../context/SessionContext';
import { fmtTime, usd } from '../../lib/format';
import { roleLabel } from '../../lib/rbac';
import type {
  ApprovalGate,
  ApprovalGateKind,
  ApprovalGatesResponse,
  ApprovalGrantScope,
  CreatedApprovalGrant,
  PendingApproval,
  Role,
} from '../../types/domain';

// What each gate guards, in words. The ids are the API's.
const GATE: Record<string, { title: string; guards: string; threshold?: string }> = {
  place_order: { title: 'Place an order', guards: 'Placing a purchase order with a fab or vendor', threshold: 'Only orders over' },
  modify_released_part: { title: 'Change a released part', guards: 'Editing or removing a part that is already Released' },
  modify_released_board: { title: 'Change a released board', guards: 'Changing the files of a released board revision' },
  enable_external_mcp: { title: 'Connect an external MCP server', guards: 'Giving an agent a tool server outside the organization' },
  approve_skill_scripts: { title: 'Enable a skill with scripts', guards: 'Enabling a custom skill that runs scripts, hooks, or shell commands' },
  spend_over_budget: { title: 'Spend over the LLM budget', guards: 'Agent spend beyond the monthly LLM budget', threshold: 'Only spend over' },
  bot_action: { title: 'Run a bot action', guards: 'Running a guarded tool or action from a bot' },
  bot_migrate: { title: 'Move a bot to another machine', guards: 'Transferring a bot and its custody to another machine' },
  bot_secret_access: { title: 'Give a bot a vault secret', guards: 'Allowing a bot to read an organization vault secret' },
};

const BOT_GATES = new Set<ApprovalGateKind>(['bot_action', 'bot_migrate', 'bot_secret_access']);

const UNTIL_PRESETS: Array<{ hours: number; label: string }> = [
  { hours: 24, label: '24 hours' },
  { hours: 24 * 7, label: '7 days' },
  { hours: 24 * 30, label: '30 days' },
];

export const gateTitle = (kind: string) => GATE[kind]?.title ?? kind.replace(/_/g, ' ');

// External reviewers can never approve (the server refuses them as approvers).
const APPROVER_ROLES: Role[] = ['org_admin', 'engineer', 'librarian', 'purchasing'];

const message = (err: unknown, fallback: string) => (err instanceof Error ? err.message : fallback);

function namedField(value: unknown): string | null {
  if (typeof value === 'string') return value.trim() || null;
  if (value && typeof value === 'object') {
    const obj = value as Record<string, unknown>;
    for (const k of ['name', 'displayName', 'label', 'handle', 'email', 'id']) {
      if (typeof obj[k] === 'string' && (obj[k] as string).trim()) return (obj[k] as string).trim();
    }
  }
  return null;
}

export interface BotApprovalView {
  gateKind: ApprovalGateKind;
  botName: string;
  onBehalfOf: string | null;
  fromMachine: string | null;
  toMachine: string | null;
  machineName: string | null;
  secretName: string | null;
  project: string | null;
  action: string;
  capability: string | null;
  whatChanges: string | null;
  offeredScopes: ApprovalGrantScope[];
}

const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];

function fmtShortDate(date: Date): string {
  return `${MONTHS[date.getUTCMonth()]} ${date.getUTCDate()}`;
}

export function parseBotApproval(item: PendingApproval): BotApprovalView | null {
  if (!BOT_GATES.has(item.gateKind)) return null;
  if (!item.summary || typeof item.summary !== 'object') return null;
  const s = item.summary as Record<string, unknown>;
  const botName = namedField(s.bot) ?? namedField(s.botName) ?? 'A bot';
  const onBehalfOf = namedField(s.onBehalfOf) ?? namedField(s.onBehalfOfName);
  const fromMachine = namedField(s.fromMachine) ?? namedField(s.sourceMachine);
  const toMachine = namedField(s.toMachine) ?? namedField(s.targetMachine) ?? namedField(s.machine) ?? namedField(s.machineName);
  const machineName = namedField(s.machine) ?? namedField(s.machineName) ?? toMachine;
  const secretName =
    (typeof s.secretName === 'string' && s.secretName.trim()) ||
    namedField(s.secret) ||
    null;
  const project = namedField(s.project);
  const capability = typeof s.capability === 'string' && s.capability.trim() ? s.capability.trim() : null;
  const action =
    (typeof s.action === 'string' && s.action.trim()) ||
    capability ||
    (item.gateKind === 'bot_migrate'
      ? 'move'
      : item.gateKind === 'bot_secret_access'
        ? secretName
          ? `read secret ${secretName}`
          : 'read a vault secret'
        : 'run an action');
  const whatChanges = typeof s.whatChanges === 'string' && s.whatChanges.trim() ? s.whatChanges.trim() : null;
  const rawScopes = Array.isArray(s.offeredScopes) ? s.offeredScopes : [];
  const validScopes: ApprovalGrantScope[] = rawScopes.filter(
    (v): v is ApprovalGrantScope => v === 'once' || v === 'until_time' || v === 'this_project',
  );
  const offeredScopes: ApprovalGrantScope[] =
    validScopes.length > 0 ? validScopes : ['once', 'until_time', 'this_project'];
  return {
    gateKind: item.gateKind,
    botName,
    onBehalfOf,
    fromMachine,
    toMachine,
    machineName,
    secretName,
    project,
    action,
    capability,
    whatChanges,
    offeredScopes,
  };
}

export function grantStatusLine(grant: CreatedApprovalGrant, approver?: string | null): string {
  const clause = grant.untilRevoked
    ? 'allowed for this project until revoked'
    : grant.expiresAt
      ? `allowed until ${fmtTime(grant.expiresAt)}`
      : 'allowed once';
  if (approver) return `Approved by ${approver} · ${clause}`;
  return clause.charAt(0).toUpperCase() + clause.slice(1);
}

function botApproveButtonLabel(
  botReq: BotApprovalView,
  scope: ApprovalGrantScope,
  hours: number,
): string {
  if (scope === 'once') return 'Approve once';
  if (scope === 'this_project') {
    return botReq.project ? `Approve for ${botReq.project}` : 'Approve for this project';
  }
  const preset = UNTIL_PRESETS.find((p) => p.hours === hours);
  const label = preset ? preset.label : `${hours} hours`;
  const untilDate = new Date(Date.now() + hours * 3_600_000);
  return `Approve for ${label} (until ${fmtShortDate(untilDate)})`;
}

function BotRequestSentence({ botReq }: { botReq: BotApprovalView }) {
  const forPerson = botReq.onBehalfOf ? ` (for ${botReq.onBehalfOf})` : '';
  if (botReq.gateKind === 'bot_migrate') {
    return (
      <div className="prose">
        <strong>{botReq.botName}</strong>
        {forPerson} wants to <strong>move</strong>
        {botReq.fromMachine ? (
          <>
            {' '}
            from <strong>{botReq.fromMachine}</strong>
          </>
        ) : null}
        {botReq.toMachine ? (
          <>
            {' '}
            to <strong>{botReq.toMachine}</strong>
          </>
        ) : null}
        {botReq.project ? (
          <>
            {' '}
            in <strong>{botReq.project}</strong>
          </>
        ) : null}
        .
      </div>
    );
  }
  if (botReq.gateKind === 'bot_secret_access') {
    const secretPhrase = botReq.secretName ? `read secret ${botReq.secretName}` : botReq.action;
    return (
      <div className="prose">
        <strong>{botReq.botName}</strong>
        {forPerson} wants to <strong>{secretPhrase}</strong>
        {botReq.machineName ? (
          <>
            {' '}
            on <strong>{botReq.machineName}</strong>
          </>
        ) : null}
        {botReq.project ? (
          <>
            {' '}
            in <strong>{botReq.project}</strong>
          </>
        ) : null}
        .
      </div>
    );
  }
  return (
    <div className="prose">
      <strong>{botReq.botName}</strong>
      {forPerson} wants to <strong>{botReq.action}</strong>
      {botReq.machineName ? (
        <>
          {' '}
          on <strong>{botReq.machineName}</strong>
        </>
      ) : null}
      {botReq.project ? (
        <>
          {' '}
          in <strong>{botReq.project}</strong>
        </>
      ) : null}
      .
    </div>
  );
}

/** A request's summary is whatever the gate recorded: show it as labelled facts, not as JSON. */
function summaryFacts(summary: PendingApproval['summary']): Array<[string, string]> {
  if (typeof summary === 'string') return summary ? [['', summary]] : [];
  if (!summary || typeof summary !== 'object') return [];
  const hidden = new Set(['gateKind', 'offeredScopes']);
  return Object.entries(summary)
    .filter(([key]) => !hidden.has(key))
    .map(([key, value]) => {
      const label = key.replace(/([a-z])([A-Z])/g, '$1 $2').replace(/_/g, ' ').toLowerCase();
      let text: string;
      if (Array.isArray(value)) {
        text = value.map((v) => namedField(v) ?? String(v)).join(', ');
      } else if (value !== null && typeof value === 'object') {
        text = namedField(value) ?? '';
      } else if (/cents$/i.test(key) && typeof value === 'number') {
        text = usd(value / 100);
      } else {
        text = String(value ?? '');
      }
      return [/cents$/i.test(key) ? label.replace(/ ?cents$/, '') : label, text] as [string, string];
    })
    .filter(([, text]) => text.length > 0);
}

/**
 * Requests waiting for a second person. Shown to everyone the server lets see the queue
 * (admins and the gates' approver roles): on Overview and under Admin → Approval Gates.
 */
export const ApprovalQueue: React.FC<{ title?: string }> = ({ title = 'Approval queue' }) => {
  const { principal, sandboxMode, pendingApprovals, setPendingApprovals, notify, recordAudit, refreshAll } = useSession();
  const [rejecting, setRejecting] = useState<string | null>(null);
  const [reason, setReason] = useState('');
  const [busy, setBusy] = useState<string | null>(null);
  const [scopeById, setScopeById] = useState<Record<string, ApprovalGrantScope>>({});
  const [hoursById, setHoursById] = useState<Record<string, number>>({});
  const [inlineErrorById, setInlineErrorById] = useState<Record<string, string>>({});

  const pendingCount = pendingApprovals.filter((a) => a.status === 'pending').length;

  const decide = async (
    item: PendingApproval,
    decision: 'approved' | 'rejected',
    why?: string,
    scope?: ApprovalGrantScope,
    until?: string,
  ) => {
    setBusy(item.id);
    setInlineErrorById((prev) => {
      if (!(item.id in prev)) return prev;
      const next = { ...prev };
      delete next[item.id];
      return next;
    });
    try {
      const updated = sandboxMode
        ? null
        : await api.decideApproval(item.id, decision, why || undefined, scope, until);
      const sandboxGrant: CreatedApprovalGrant | null | undefined =
        sandboxMode && decision === 'approved' && scope && scope !== 'once'
          ? {
              id: `gr-${item.id}`,
              expiresAt: scope === 'until_time' ? (until ?? null) : null,
              untilRevoked: scope === 'this_project',
            }
          : undefined;
      setPendingApprovals((prev) =>
        prev.map((a) =>
          a.id === item.id
            ? {
                ...a,
                ...(updated ?? {}),
                status: decision,
                decidedByName: updated?.decidedByName ?? principal?.displayName ?? a.decidedByName,
                decidedByEmail: updated?.decidedByEmail ?? principal?.email ?? a.decidedByEmail,
                ...(sandboxGrant !== undefined ? { grant: sandboxGrant } : {}),
              }
            : a,
        ),
      );
      recordAudit(`approval.${decision}`, item.id);
      notify('success', `${gateTitle(item.gateKind)}: request ${decision}.`);
      setRejecting(null);
      setReason('');
      // What was waiting on this decision (an order, a part, a bot) has moved: re-read it.
      void refreshAll();
    } catch (err) {
      const text = message(err, 'Could not record the decision');
      setInlineErrorById((prev) => ({ ...prev, [item.id]: text }));
      notify('error', text);
      // Stale / already-decided / expired request: pull the fresh queue state inline.
      void refreshAll();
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
          const botReq = parseBotApproval(item);
          const facts = botReq ? [] : summaryFacts(item.summary);
          const viaAgent = item.requestedVia === 'token' || item.requestedVia === 'device';
          const selectedScope: ApprovalGrantScope = scopeById[item.id] ?? botReq?.offeredScopes[0] ?? 'once';
          const selectedHours = hoursById[item.id] ?? 24 * 7;
          const approver = item.decidedByName ?? item.decidedByEmail ?? null;
          const inlineError = inlineErrorById[item.id];
          const statusTone =
            item.status === 'approved'
              ? 'ok'
              : item.status === 'rejected'
                ? 'bad'
                : item.status === 'expired'
                  ? 'idle'
                  : 'warn';

          const handleApprove = () => {
            if (!botReq) {
              void decide(item, 'approved');
              return;
            }
            const until =
              selectedScope === 'until_time'
                ? new Date(Date.now() + selectedHours * 3_600_000).toISOString()
                : undefined;
            void decide(item, 'approved', undefined, selectedScope, until);
          };

          return (
            <div key={item.id} className={item.status === 'expired' ? 'item off' : 'item'}>
              <div className="item-head">
                <strong className="cell-main">{gateTitle(item.gateKind)}</strong>
                <Tag tone={statusTone}>{item.status}</Tag>
              </div>
              {botReq ? (
                <div className="stack sm-gap">
                  <BotRequestSentence botReq={botReq} />
                  {(botReq.whatChanges || botReq.capability) && (
                    <dl className="facts">
                      {botReq.whatChanges && (
                        <>
                          <dt>what changes</dt>
                          <dd className="break">{botReq.whatChanges}</dd>
                        </>
                      )}
                      {botReq.capability && (
                        <>
                          <dt>capability</dt>
                          <dd className="mono break">{botReq.capability}</dd>
                        </>
                      )}
                    </dl>
                  )}
                </div>
              ) : (
                facts.length > 0 && (
                  <dl className="facts">
                    {facts.map(([label, text]) => (
                      <React.Fragment key={label + text}>
                        {label && <dt>{label}</dt>}
                        <dd className={label ? 'break' : 'break span'}>{text}</dd>
                      </React.Fragment>
                    ))}
                  </dl>
                )
              )}
              {item.status === 'approved' && (item.grant || approver) && (
                <div className="row tight">
                  <Tag tone="ok">
                    {item.grant ? grantStatusLine(item.grant, approver) : `Approved by ${approver}`}
                  </Tag>
                </div>
              )}
              <div className="item-meta break">
                requested by {item.requestedByEmail ?? 'unknown'}
                {viaAgent ? ' through an agent' : ''} · {fmtTime(item.createdAt)}
                {item.status === 'pending' && item.expiresAt ? ` · request expires ${fmtTime(item.expiresAt)}` : ''}
                {item.status === 'expired' && item.expiresAt ? ` · request expired ${fmtTime(item.expiresAt)}` : ''}
              </div>
              {inlineError && (
                <div className="note warn" role="alert">
                  {inlineError}
                </div>
              )}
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
                  <div className="stack sm-gap">
                    {botReq && (
                      <div
                        className="scope-group"
                        role="radiogroup"
                        aria-label="Approval scope"
                      >
                        {botReq.offeredScopes.includes('once') && (
                          <label className="check">
                            <input
                              type="radio"
                              name={`scope-${item.id}`}
                              checked={selectedScope === 'once'}
                              onChange={() => setScopeById((prev) => ({ ...prev, [item.id]: 'once' }))}
                            />
                            Once
                          </label>
                        )}
                        {botReq.offeredScopes.includes('until_time') && (
                          <span className="scope-until">
                            <label className="check">
                              <input
                                type="radio"
                                name={`scope-${item.id}`}
                                checked={selectedScope === 'until_time'}
                                onChange={() => setScopeById((prev) => ({ ...prev, [item.id]: 'until_time' }))}
                              />
                              Until…
                            </label>
                            {selectedScope === 'until_time' && (
                              <select
                                className="select select-inline"
                                aria-label="Grant duration"
                                value={selectedHours}
                                onChange={(e) =>
                                  setHoursById((prev) => ({ ...prev, [item.id]: Number(e.target.value) }))
                                }
                              >
                                {UNTIL_PRESETS.map((p) => (
                                  <option key={p.hours} value={p.hours}>
                                    {p.label}
                                  </option>
                                ))}
                              </select>
                            )}
                          </span>
                        )}
                        {botReq.offeredScopes.includes('this_project') && (
                          <label className="check">
                            <input
                              type="radio"
                              name={`scope-${item.id}`}
                              checked={selectedScope === 'this_project'}
                              onChange={() => setScopeById((prev) => ({ ...prev, [item.id]: 'this_project' }))}
                            />
                            <span>
                              {botReq.project ? (
                                <>
                                  <strong>{botReq.project}</strong>, until revoked
                                </>
                              ) : (
                                'This project, until revoked'
                              )}
                            </span>
                          </label>
                        )}
                      </div>
                    )}
                    <div className="item-actions">
                      <button
                        type="button"
                        className="btn btn-success btn-sm"
                        disabled={item.canDecide === false || busy === item.id}
                        onClick={handleApprove}
                      >
                        {botReq ? botApproveButtonLabel(botReq, selectedScope, selectedHours) : 'Approve'}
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
