import React, { useState } from 'react';
import { BOT_TOOLS, type BotDraft, type BotGrant, type OrgBot } from '../../api/workspace';
import { Empty, Panel, Status, Tag, type Tone } from '../../components/ui';
import { useSession } from '../../context/SessionContext';
import { fmtTime } from '../../lib/format';
import { hasPermission, roleLabel } from '../../lib/rbac';
import { errText, LoadError, RolePicker, useLoad, useWorkspaceApi } from './shared';

const PROVIDERS: Array<[string, string]> = [
  ['anthropic', 'Anthropic'],
  ['openai', 'OpenAI'],
  ['google', 'Google'],
  ['aws_bedrock', 'AWS Bedrock'],
  ['azure_openai', 'Azure OpenAI'],
  ['self_hosted', 'Self-hosted'],
];
const PROVIDER_LABEL = Object.fromEntries(PROVIDERS) as Record<string, string>;
const TOOL_LABEL = Object.fromEntries(BOT_TOOLS.map((t) => [t.id, t.label])) as Record<string, string>;
const HANDLE_RE = /^[a-z0-9][a-z0-9-]{1,31}$/;

const EMPTY_DRAFT: BotDraft = {
  handle: '',
  name: '',
  description: '',
  provider: 'anthropic',
  model: '',
  instructions: '',
  tools: [],
  mcpServers: [],
  secretNames: [],
  allowedRoles: [],
};

const splitList = (raw: string) =>
  raw
    .split(/[\s,]+/)
    .map((s) => s.trim())
    .filter(Boolean);

function botState(bot: OrgBot): { tone: Tone; label: string } {
  if (bot.policyBlocked) return { tone: 'bad', label: 'blocked by policy' };
  if (bot.status === 'pending_approval') return { tone: 'warn', label: 'awaiting approval' };
  if (bot.status === 'disabled') return { tone: 'idle', label: 'disabled' };
  return { tone: 'ok', label: 'active' };
}

export function grantStatus(grant: BotGrant): 'active' | 'expired' | 'revoked' {
  if (grant.revokedAt) return 'revoked';
  if (grant.expiresAt && Number.isFinite(Date.parse(grant.expiresAt)) && Date.parse(grant.expiresAt) <= Date.now()) {
    return 'expired';
  }
  return 'active';
}

/** Workspace → Bots: agents the org publishes to its members. */
export const BotsSection: React.FC = () => {
  const { principal, llmPolicy, notify, recordAudit, navigate } = useSession();
  const ws = useWorkspaceApi();
  const canManage = hasPermission(principal, 'BotsManage');
  const canGrant = hasPermission(principal, 'BotsGrant');
  const seesApprovals = hasPermission(principal, 'AdminManage');

  const bots = useLoad(() => ws.listBots(), 'Could not load the shared bots');
  const list = bots.data ?? [];

  // The providers the org's LLM policy allows come first; the rest stay selectable so the
  // server's answer (not this list) is what refuses a model.
  const allowed = new Set(llmPolicy.providers.map((p) => p.provider));
  const providerOptions = [...PROVIDERS].sort((a, b) => Number(allowed.has(b[0])) - Number(allowed.has(a[0])));

  const [editing, setEditing] = useState<'new' | string | null>(null);
  const [draft, setDraft] = useState<BotDraft>(EMPTY_DRAFT);
  const [servers, setServers] = useState('');
  const [secretNames, setSecretNames] = useState('');
  const [formError, setFormError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [confirming, setConfirming] = useState<string | null>(null);
  const [grantsOpen, setGrantsOpen] = useState<string | null>(null);
  const [grantsByBot, setGrantsByBot] = useState<Record<string, BotGrant[]>>({});
  const [grantsLoading, setGrantsLoading] = useState<string | null>(null);
  const [grantsError, setGrantsError] = useState<Record<string, string | null>>({});
  const [confirmingGrant, setConfirmingGrant] = useState<string | null>(null);
  const [revokingGrant, setRevokingGrant] = useState<string | null>(null);
  const [revokedJustNow, setRevokedJustNow] = useState<Record<string, boolean>>({});

  const loadGrants = async (botId: string) => {
    setGrantsLoading(botId);
    setGrantsError((prev) => ({ ...prev, [botId]: null }));
    try {
      const rows = await ws.listBotGrants(botId);
      setGrantsByBot((prev) => ({ ...prev, [botId]: rows }));
    } catch (err) {
      setGrantsError((prev) => ({ ...prev, [botId]: errText(err, 'Could not load grants') }));
    } finally {
      setGrantsLoading((cur) => (cur === botId ? null : cur));
    }
  };

  const toggleGrants = (botId: string) => {
    if (grantsOpen === botId) {
      setGrantsOpen(null);
      return;
    }
    setGrantsOpen(botId);
    void loadGrants(botId);
  };

  const handleRevokeGrant = async (bot: OrgBot, grant: BotGrant) => {
    setRevokingGrant(grant.id);
    try {
      await ws.revokeBotGrant(bot.id, grant.id);
      setGrantsByBot((prev) => ({
        ...prev,
        [bot.id]: (prev[bot.id] ?? []).map((g) =>
          g.id === grant.id ? { ...g, revokedAt: new Date().toISOString(), revokedBy: 'you' } : g,
        ),
      }));
      setRevokedJustNow((prev) => ({ ...prev, [grant.id]: true }));
      setConfirmingGrant(null);
      recordAudit('bot.grant.revoked', `${bot.handle}:${grant.capability}`);
      notify('success', `Revoked ${grant.capability} on ${grant.resourceRef.name} for ${bot.name}.`);
    } catch (err) {
      notify('error', errText(err, 'Could not revoke the grant'));
    } finally {
      setRevokingGrant(null);
    }
  };

  const patch = (p: Partial<BotDraft>) => setDraft((d) => ({ ...d, ...p }));

  const openNew = () => {
    setDraft({ ...EMPTY_DRAFT, provider: providerOptions[0][0] });
    setServers('');
    setSecretNames('');
    setFormError(null);
    setEditing('new');
  };

  const openEdit = async (bot: OrgBot) => {
    setFormError(null);
    try {
      // The list carries no instructions; the single read does.
      const full = await ws.getBot(bot.id);
      setDraft({
        handle: full.handle,
        name: full.name,
        description: full.description,
        provider: full.provider,
        model: full.model,
        instructions: full.instructions ?? '',
        tools: full.tools,
        mcpServers: full.mcpServers,
        secretNames: full.secretNames,
        allowedRoles: full.allowedRoles,
      });
      setServers(full.mcpServers.join('\n'));
      setSecretNames(full.secretNames.join(', '));
      setEditing(bot.id);
    } catch (err) {
      notify('error', errText(err, 'Could not open the bot'));
    }
  };

  const replace = (bot: OrgBot) =>
    bots.setData((prev) => {
      const rest = (prev ?? []).filter((b) => b.id !== bot.id);
      const { instructions: _instructions, ...row } = bot;
      return [...rest, row].sort((a, b) => a.name.localeCompare(b.name));
    });

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    const handle = draft.handle.trim();
    if (editing === 'new' && !HANDLE_RE.test(handle)) {
      setFormError('A handle is 2–32 lowercase letters, digits and “-”.');
      return;
    }
    const body: BotDraft = {
      ...draft,
      handle,
      name: draft.name.trim(),
      description: draft.description.trim(),
      model: draft.model.trim(),
      mcpServers: splitList(servers),
      secretNames: splitList(secretNames),
    };
    setBusy(true);
    setFormError(null);
    try {
      let saved: OrgBot;
      if (editing === 'new') {
        saved = await ws.createBot(body);
      } else {
        const { handle: _handle, ...changes } = body;
        saved = await ws.updateBot(editing as string, changes);
      }
      replace(saved);
      recordAudit(editing === 'new' ? 'bot.created' : 'bot.updated', saved.handle);
      notify(
        saved.status === 'pending_approval' ? 'info' : 'success',
        saved.status === 'pending_approval'
          ? `${saved.name} is saved and waits for approval of its external MCP servers. Members do not see it until then.`
          : `${saved.name} ${editing === 'new' ? 'published' : 'updated'}.`,
      );
      setEditing(null);
    } catch (err) {
      setFormError(errText(err, 'Could not save the bot'));
    } finally {
      setBusy(false);
    }
  };

  const handleToggle = async (bot: OrgBot) => {
    try {
      const updated = bot.status === 'disabled' ? await ws.activateBot(bot.id) : await ws.disableBot(bot.id);
      replace(updated);
      recordAudit('bot.status_changed', `${bot.handle} -> ${updated.status}`);
      notify('success', `${bot.name} is ${updated.status === 'active' ? 'active' : updated.status.replace('_', ' ')}.`);
    } catch (err) {
      notify('error', errText(err, 'Could not change the bot'));
    }
  };

  /** An approval may have been given since: ask the server to pick it up. */
  const handleCheckApproval = async (bot: OrgBot) => {
    try {
      const updated = await ws.activateBot(bot.id);
      replace(updated);
      notify(
        updated.status === 'active' ? 'success' : 'info',
        updated.status === 'active'
          ? `${bot.name} is approved and active.`
          : `${bot.name} is still waiting for an approver.`,
      );
    } catch (err) {
      notify('error', errText(err, 'Could not check the approval'));
    }
  };

  const handleDelete = async (bot: OrgBot) => {
    try {
      await ws.deleteBot(bot.id);
      bots.setData((prev) => (prev ?? []).filter((b) => b.id !== bot.id));
      recordAudit('bot.deleted', bot.handle);
      notify('success', `${bot.name} removed.`);
    } catch (err) {
      notify('error', errText(err, 'Could not remove the bot'));
    } finally {
      setConfirming(null);
    }
  };

  const serverCount = splitList(servers).length;

  const canSeeHubs = hasPermission(principal, 'VmUse') || hasPermission(principal, 'VmManage');

  return (
    <Panel
      title="Shared bots"
      meta={list.length || undefined}
      actions={
        <div className="row tight">
          {canSeeHubs && (
            <button
              type="button"
              className="btn btn-ghost btn-sm"
              onClick={() => {
                window.location.hash = '#/workspace/machines';
              }}
            >
              Bot Home &amp; Cloud Hubs →
            </button>
          )}
          {canManage && list.length > 0 && editing === null && (
            <button type="button" className="btn btn-sm" onClick={openNew}>
              Publish bot
            </button>
          )}
        </div>
      }
    >
      <div className="panel-note">
        Team agents available in the desktop app and on Cloud Hubs.
      </div>

      {editing !== null && (
        <form className="panel-body stack inset-form" onSubmit={(e) => void handleSave(e)}>
          <div className="form-grid three">
            <label className="field">
              <span className="field-cap">Name *</span>
              <input
                className="input"
                required
                maxLength={80}
                placeholder="DFM Review"
                value={draft.name}
                onChange={(e) => patch({ name: e.target.value })}
              />
            </label>
            <label className="field">
              <span className="field-cap">Handle *</span>
              <input
                className="input mono"
                required
                maxLength={32}
                spellCheck={false}
                disabled={editing !== 'new'}
                placeholder="dfm-review"
                value={draft.handle}
                onChange={(e) => patch({ handle: e.target.value })}
              />
              <span className="field-hint">
                {editing === 'new' ? 'Used as @handle. Cannot be changed later.' : 'Cannot be changed.'}
              </span>
            </label>
            <label className="field">
              <span className="field-cap">What it does</span>
              <input
                className="input"
                maxLength={280}
                value={draft.description}
                onChange={(e) => patch({ description: e.target.value })}
              />
            </label>
          </div>

          <div className="form-grid three">
            <label className="field">
              <span className="field-cap">Provider *</span>
              <select className="select" value={draft.provider} onChange={(e) => patch({ provider: e.target.value })}>
                {providerOptions.map(([id, label]) => (
                  <option key={id} value={id}>
                    {label}
                    {allowed.has(id) ? '' : ' (not in LLM policy)'}
                  </option>
                ))}
              </select>
            </label>
            <label className="field span-2">
              <span className="field-cap">Model *</span>
              <input
                className="input mono"
                required
                maxLength={200}
                spellCheck={false}
                placeholder="claude-fable-5-2"
                value={draft.model}
                onChange={(e) => patch({ model: e.target.value })}
              />
              <span className="field-hint">Must match the org LLM policy.</span>
            </label>
          </div>

          <label className="field">
            <span className="field-cap">Instructions</span>
            <textarea
              className="textarea"
              rows={5}
              placeholder="What the bot is for, what it must check, and what it must never do."
              value={draft.instructions}
              onChange={(e) => patch({ instructions: e.target.value })}
            />
          </label>

          <fieldset className="field ws-fieldset">
            <legend className="field-cap">Tools</legend>
            <div className="row">
              {BOT_TOOLS.map((tool) => (
                <label key={tool.id} className="check" title={tool.hint}>
                  <input
                    type="checkbox"
                    checked={draft.tools.includes(tool.id)}
                    onChange={(e) =>
                      patch({
                        tools: e.target.checked ? [...draft.tools, tool.id] : draft.tools.filter((t) => t !== tool.id),
                      })
                    }
                  />
                  <span>{tool.label}</span>
                </label>
              ))}
            </div>
          </fieldset>

          <div className="form-grid two">
            <label className="field">
              <span className="field-cap">External MCP servers</span>
              <textarea
                className="textarea mono"
                rows={2}
                spellCheck={false}
                placeholder="https://mcp.vendor.example/v1"
                value={servers}
                onChange={(e) => setServers(e.target.value)}
              />
              <span className="field-hint">
                One https URL per line.
                {serverCount > 0 && !llmPolicy.allowExternalMcp ? ' Requires approval.' : ''}
              </span>
            </label>
            <label className="field">
              <span className="field-cap">Vault secrets</span>
              <input
                className="input mono"
                spellCheck={false}
                placeholder="distributor-api-key"
                value={secretNames}
                onChange={(e) => setSecretNames(e.target.value)}
              />
              <span className="field-hint">Comma-separated org secret names.</span>
            </label>
          </div>

          <RolePicker
            legend="Available to"
            value={draft.allowedRoles}
            onChange={(allowedRoles) => patch({ allowedRoles })}
            hint="Leave empty to allow all members."
          />

          {formError && (
            <div className="note error" role="alert">
              {formError}
            </div>
          )}
          <div className="row">
            <button type="submit" className="btn btn-primary btn-sm" disabled={busy}>
              {editing === 'new' ? 'Publish bot' : 'Save changes'}
            </button>
            <button type="button" className="btn btn-sm" onClick={() => setEditing(null)}>
              Cancel
            </button>
          </div>
        </form>
      )}

      {bots.error ? (
        <LoadError text={bots.error} onRetry={() => void bots.reload()} />
      ) : list.length === 0 ? (
        editing === null &&
        !bots.loading && (
          <Empty
            title={canManage ? 'No shared bots yet' : 'No bots are shared with you'}
            icon="bridge"
            variant="compact"
            actions={
              canManage && (
                <button type="button" className="btn btn-primary btn-sm" onClick={openNew}>
                  Publish bot
                </button>
              )
            }
          >
            {canManage
              ? 'Publish a bot to share it with your team.'
              : 'Published bots appear here and in the desktop app.'}
          </Empty>
        )
      ) : (
        <div className="tbl-wrap">
          <table className="tbl">
            <thead>
              <tr>
                <th>Bot</th>
                <th>Model</th>
                <th>Tools</th>
                <th>Available to</th>
                <th>State</th>
                <th className="shrink" aria-label="Actions" />
              </tr>
            </thead>
            <tbody>
              {list.map((bot) => {
                const state = botState(bot);
                const showingGrants = grantsOpen === bot.id;
                const botGrants = grantsByBot[bot.id];
                const activeGrantCount = botGrants?.filter((g) => grantStatus(g) === 'active').length;
                return (
                  <React.Fragment key={bot.id}>
                    <tr className={bot.status === 'disabled' ? 'off' : undefined}>
                      <td>
                        <div className="cell-main">{bot.name}</div>
                        <div className="cell-sub">
                          <span className="mono">@{bot.handle}</span>
                          {bot.description && ` · ${bot.description}`}
                        </div>
                      </td>
                      <td>
                        <div className="mono ws-nowrap">{bot.model}</div>
                        <div className="cell-sub">{PROVIDER_LABEL[bot.provider] ?? bot.provider}</div>
                      </td>
                      <td>
                        <span className="row tight">
                          {bot.tools.map((t) => (
                            <Tag key={t}>{TOOL_LABEL[t] ?? t}</Tag>
                          ))}
                          {bot.mcpServers.length > 0 && (
                            <Tag tone="warn">
                              {bot.mcpServers.length} MCP server{bot.mcpServers.length === 1 ? '' : 's'}
                            </Tag>
                          )}
                          {bot.tools.length === 0 && bot.mcpServers.length === 0 && <span className="faint">—</span>}
                        </span>
                      </td>
                      <td>
                        {bot.allowedRoles.length === 0 ? (
                          <span className="dim">Everyone with LLM access</span>
                        ) : (
                          <span className="row tight">
                            {bot.allowedRoles.map((r) => (
                              <Tag key={r} tone="accent">
                                {roleLabel(r)}
                              </Tag>
                            ))}
                          </span>
                        )}
                      </td>
                      <td>
                        <Status tone={state.tone}>{state.label}</Status>
                        <div className="cell-sub mono ws-nowrap">
                          rev {bot.revision} · {fmtTime(bot.updatedAt)}
                        </div>
                      </td>
                      <td className="shrink">
                        {canManage && confirming === bot.id ? (
                          <div className="row tight nowrap">
                            <button type="button" className="btn btn-danger btn-sm" onClick={() => void handleDelete(bot)}>
                              Remove for everyone
                            </button>
                            <button type="button" className="btn btn-sm" onClick={() => setConfirming(null)}>
                              Cancel
                            </button>
                          </div>
                        ) : (
                          <div className="row tight nowrap">
                            <button
                              type="button"
                              className={showingGrants ? 'btn btn-primary btn-sm' : 'btn btn-sm'}
                              aria-expanded={showingGrants}
                              onClick={() => toggleGrants(bot.id)}
                            >
                              Grants{activeGrantCount !== undefined ? ` (${activeGrantCount})` : ''}
                            </button>
                            {canManage && (
                              <>
                                <button type="button" className="btn btn-sm" onClick={() => void openEdit(bot)}>
                                  Edit
                                </button>
                                {bot.status === 'pending_approval' ? (
                                  <button type="button" className="btn btn-sm" onClick={() => void handleCheckApproval(bot)}>
                                    Check approval
                                  </button>
                                ) : (
                                  <button type="button" className="btn btn-sm" onClick={() => void handleToggle(bot)}>
                                    {bot.status === 'disabled' ? 'Activate' : 'Disable'}
                                  </button>
                                )}
                                <button type="button" className="btn btn-ghost btn-sm" onClick={() => setConfirming(bot.id)}>
                                  Remove
                                </button>
                              </>
                            )}
                          </div>
                        )}
                      </td>
                    </tr>
                    {showingGrants && (
                      <tr className="ws-detail">
                        <td colSpan={6}>
                          <div className="stack sm-gap">
                            <div className="between">
                              <strong className="sm">Capability grants for {bot.name}</strong>
                              <button type="button" className="btn btn-ghost btn-sm" onClick={() => void loadGrants(bot.id)}>
                                Refresh
                              </button>
                            </div>
                            {grantsLoading === bot.id && !botGrants ? (
                              <div className="dim sm">Loading grants…</div>
                            ) : grantsError[bot.id] ? (
                              <LoadError text={grantsError[bot.id] as string} onRetry={() => void loadGrants(bot.id)} />
                            ) : !botGrants || botGrants.length === 0 ? (
                              <div className="dim sm">No grants recorded for this bot.</div>
                            ) : (
                              <div className="stack sm-gap">
                                {botGrants.map((grant) => {
                                  const status = grantStatus(grant);
                                  const inactive = status !== 'active';
                                  const statusTone: Tone = status === 'active' ? 'ok' : 'idle';
                                  return (
                                    <div key={grant.id} className={inactive ? 'item off' : 'item'}>
                                      <div className="between">
                                        <div className="row tight">
                                          <span className="mono cell-main">{grant.capability}</span>
                                          <span className="dim">on</span>
                                          <strong>{grant.resourceRef.name}</strong>
                                          <Tag tone={grant.effect === 'deny' ? 'bad' : 'accent'}>{grant.effect}</Tag>
                                          <Tag tone={statusTone}>{status}</Tag>
                                        </div>
                                        {status === 'active' && canGrant &&
                                          (confirmingGrant === grant.id ? (
                                            <div className="row tight nowrap">
                                              <button
                                                type="button"
                                                className="btn btn-danger btn-sm"
                                                disabled={revokingGrant === grant.id}
                                                onClick={() => void handleRevokeGrant(bot, grant)}
                                              >
                                                {revokingGrant === grant.id ? 'Revoking…' : 'Revoke: press again'}
                                              </button>
                                              <button
                                                type="button"
                                                className="btn btn-sm"
                                                onClick={() => setConfirmingGrant(null)}
                                              >
                                                Cancel
                                              </button>
                                            </div>
                                          ) : (
                                            <button
                                              type="button"
                                              className="btn btn-danger btn-sm"
                                              disabled={revokingGrant === grant.id}
                                              onClick={() => setConfirmingGrant(grant.id)}
                                            >
                                              Revoke
                                            </button>
                                          ))}
                                      </div>
                                      <div className="item-meta break">
                                        Granted by {grant.grantedBy.name ?? 'a removed member'} ·{' '}
                                        {status === 'revoked'
                                          ? revokedJustNow[grant.id]
                                            ? 'Revoked just now by you'
                                            : `Revoked ${fmtTime(grant.revokedAt)}${grant.revokedBy ? ` by ${grant.revokedBy}` : ''}`
                                          : grant.untilRevoked || !grant.expiresAt
                                            ? 'Until revoked'
                                            : status === 'expired'
                                              ? `Expired ${fmtTime(grant.expiresAt)}`
                                              : `Expires ${fmtTime(grant.expiresAt)}`}
                                      </div>
                                    </div>
                                  );
                                })}
                              </div>
                            )}
                          </div>
                        </td>
                      </tr>
                    )}
                    {(bot.policyBlocked || bot.status === 'pending_approval') && (
                      <tr className="ws-detail">
                        <td colSpan={6}>
                          {bot.policyBlocked ? (
                            <div className="note error">
                              Hidden from members: {bot.policyBlocked}.
                            </div>
                          ) : (
                            <div className="note warn between">
                              <span>
                                Pending approval for external MCP servers:{' '}
                                <span className="mono">{bot.mcpServers.join(', ')}</span>.
                              </span>
                              {seesApprovals && (
                                <button type="button" className="btn btn-sm" onClick={() => navigate('admin', 'gates')}>
                                  Open approvals
                                </button>
                              )}
                            </div>
                          )}
                        </td>
                      </tr>
                    )}
                  </React.Fragment>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </Panel>
  );
};
