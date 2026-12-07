import React, { useState } from 'react';
import {
  AGENT_PROVIDERS,
  type McpKv,
  type McpServer,
  type McpServerDraft,
  type McpTransport,
  type RegistryScope,
  type Skill,
  type SkillDraft,
  type SkillSourceKind,
} from '../../api/workspace';
import { Empty, Panel, Status, Tag, type Tone } from '../../components/ui';
import { useSession } from '../../context/SessionContext';
import { fmtTime } from '../../lib/format';
import { hasPermission, roleLabel } from '../../lib/rbac';
import { errText, LoadError, RolePicker, useLoad, useWorkspaceApi } from './shared';

const MCP_SLUG_RE = /^[a-z0-9][a-z0-9_-]{0,39}$/;
const SKILL_SLUG_RE = /^[a-z0-9][a-z0-9_-]{0,63}$/;
const RESERVED_MCP = new Set(['backplane', 'pcbparts']);

const TRANSPORTS: Array<{ id: McpTransport; label: string }> = [
  { id: 'http', label: 'Streamable HTTP' },
  { id: 'sse', label: 'HTTP + SSE' },
  { id: 'stdio', label: 'Stdio command' },
];

const splitTokens = (raw: string) =>
  raw
    .split(/[\s,]+/)
    .map((s) => s.trim())
    .filter(Boolean);

const splitArgs = (raw: string) =>
  raw
    .split(/\s+/)
    .map((s) => s.trim())
    .filter(Boolean);

function itemTone(status: string, enabled: boolean, policyBlocked?: string): { tone: Tone; label: string } {
  if (policyBlocked) return { tone: 'bad', label: 'blocked by policy' };
  if (status === 'pending_approval') return { tone: 'warn', label: 'awaiting approval' };
  if (!enabled || status === 'disabled') return { tone: 'idle', label: 'disabled' };
  return { tone: 'ok', label: 'active' };
}

function botsModeFrom(bots: string[] | null): 'all' | 'none' | 'specific' {
  if (bots === null) return 'all';
  if (bots.length === 0) return 'none';
  return 'specific';
}

function botsValueFrom(mode: 'all' | 'none' | 'specific', text: string): string[] | null {
  if (mode === 'all') return null;
  if (mode === 'none') return [];
  return splitTokens(text);
}

// =========================================================== MCP Servers Panel

const EMPTY_MCP: McpServerDraft = {
  scope: 'user',
  slug: '',
  name: '',
  description: '',
  transport: 'http',
  command: '',
  args: [],
  cwd: '',
  url: '',
  env: [],
  headers: [],
  providers: [],
  projects: [],
  bots: null,
  disabledTools: [],
  allowedTools: [],
  allowedRoles: [],
  enabled: true,
};

interface PanelModeProps {
  mode: 'admin' | 'workspace';
}

export const McpServersPanel: React.FC<PanelModeProps> = ({ mode }) => {
  const { principal, mcpSkillPolicy, notify, recordAudit, navigate } = useSession();
  const ws = useWorkspaceApi();
  const isAdmin = hasPermission(principal, 'AdminManage');
  const defaultScope: RegistryScope = mode === 'admin' ? 'org' : 'user';
  const canCreate = mode === 'admin' ? isAdmin : mcpSkillPolicy.allowUserMcpServers;

  const servers = useLoad(
    () => ws.listMcpServers(mode === 'admin' ? 'org' : undefined),
    'Could not load MCP servers',
  );
  const list = servers.data ?? [];

  const [editing, setEditing] = useState<'new' | string | null>(null);
  const [draft, setDraft] = useState<McpServerDraft>({ ...EMPTY_MCP, scope: defaultScope });
  const [argsText, setArgsText] = useState('');
  const [projectsText, setProjectsText] = useState('');
  const [botsMode, setBotsMode] = useState<'all' | 'none' | 'specific'>('all');
  const [botsText, setBotsText] = useState('');
  const [disabledToolsText, setDisabledToolsText] = useState('');
  const [allowedToolsText, setAllowedToolsText] = useState('');
  const [formError, setFormError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [confirming, setConfirming] = useState<string | null>(null);

  const patch = (p: Partial<McpServerDraft>) => setDraft((d) => ({ ...d, ...p }));

  const openNew = () => {
    const firstTransport: McpTransport = mcpSkillPolicy.allowedTransports.includes('http')
      ? 'http'
      : ((mcpSkillPolicy.allowedTransports[0] as McpTransport | undefined) ?? 'http');
    setDraft({ ...EMPTY_MCP, scope: defaultScope, transport: firstTransport });
    setArgsText('');
    setProjectsText('');
    setBotsMode('all');
    setBotsText('');
    setDisabledToolsText('');
    setAllowedToolsText('');
    setFormError(null);
    setEditing('new');
  };

  const openEdit = async (s: McpServer) => {
    setFormError(null);
    try {
      const full = await ws.getMcpServer(s.id);
      setDraft({
        scope: full.scope,
        slug: full.slug,
        name: full.name,
        description: full.description,
        transport: full.transport,
        command: full.command,
        args: full.args,
        cwd: full.cwd,
        url: full.url,
        env: full.env,
        headers: full.headers,
        providers: full.providers,
        projects: full.projects,
        bots: full.bots,
        disabledTools: full.disabledTools,
        allowedTools: full.allowedTools,
        allowedRoles: full.allowedRoles,
        enabled: full.enabled,
      });
      setArgsText(full.args.join(' '));
      setProjectsText(full.projects.join(', '));
      setBotsMode(botsModeFrom(full.bots));
      setBotsText((full.bots ?? []).join(', '));
      setDisabledToolsText(full.disabledTools.join(', '));
      setAllowedToolsText(full.allowedTools.join(', '));
      setEditing(full.id);
    } catch (err) {
      notify('error', errText(err, 'Could not open MCP server'));
    }
  };

  const replace = (saved: McpServer) =>
    servers.setData((prev) => {
      const rest = (prev ?? []).filter((x) => x.id !== saved.id);
      return [...rest, saved].sort((a, b) => a.scope.localeCompare(b.scope) || a.name.localeCompare(b.name));
    });

  const kvList = draft.transport === 'stdio' ? draft.env : draft.headers;
  const setKvList = (next: McpKv[]) =>
    patch(draft.transport === 'stdio' ? { env: next } : { headers: next });

  const addKvRow = () => setKvList([...kvList, { k: '', v: '', secret: false, pre: '' }]);
  const updateKvRow = (idx: number, change: Partial<McpKv>) =>
    setKvList(kvList.map((row, i) => (i === idx ? { ...row, ...change } : row)));
  const removeKvRow = (idx: number) => setKvList(kvList.filter((_, i) => i !== idx));

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    const slug = draft.slug.trim();
    if (editing === 'new') {
      if (RESERVED_MCP.has(slug)) {
        setFormError(`“${slug}” is reserved by Backplane.`);
        return;
      }
      if (!MCP_SLUG_RE.test(slug)) {
        setFormError('Slug must be 1–40 lowercase letters, digits, “-”, or “_”.');
        return;
      }
    }
    const cleanKv = kvList
      .map((kv) => ({
        k: kv.k.trim(),
        v: kv.v.trim(),
        secret: Boolean(kv.secret),
        ...(kv.secret && kv.pre?.trim() ? { pre: kv.pre } : {}),
      }))
      .filter((kv) => kv.k.length > 0);

    const body: McpServerDraft = {
      ...draft,
      slug,
      name: draft.name.trim(),
      description: draft.description.trim(),
      command: draft.transport === 'stdio' ? draft.command.trim() : '',
      args: draft.transport === 'stdio' ? splitArgs(argsText) : [],
      cwd: draft.transport === 'stdio' ? draft.cwd.trim() : '',
      url: draft.transport !== 'stdio' ? draft.url.trim() : '',
      env: draft.transport === 'stdio' ? cleanKv : [],
      headers: draft.transport !== 'stdio' ? cleanKv : [],
      projects: splitTokens(projectsText),
      bots: botsValueFrom(botsMode, botsText),
      disabledTools: splitTokens(disabledToolsText),
      allowedTools: splitTokens(allowedToolsText),
      allowedRoles: draft.scope === 'org' ? draft.allowedRoles : [],
    };

    setBusy(true);
    setFormError(null);
    try {
      let saved: McpServer;
      if (editing === 'new') {
        saved = await ws.createMcpServer(body);
      } else {
        const { scope: _scope, slug: _slug, ...changes } = body;
        saved = await ws.updateMcpServer(editing as string, changes);
      }
      replace(saved);
      recordAudit(editing === 'new' ? 'mcp_server.created' : 'mcp_server.updated', saved.slug);
      notify(
        saved.status === 'pending_approval' ? 'info' : 'success',
        saved.status === 'pending_approval'
          ? `${saved.name} saved and waiting for approval before hubs can connect.`
          : `${saved.name} ${editing === 'new' ? 'registered' : 'updated'}.`,
      );
      setEditing(null);
    } catch (err) {
      setFormError(errText(err, 'Could not save MCP server'));
    } finally {
      setBusy(false);
    }
  };

  const handleToggle = async (s: McpServer) => {
    try {
      const updated = s.enabled && s.status !== 'disabled' ? await ws.disableMcpServer(s.id) : await ws.activateMcpServer(s.id);
      replace(updated);
      recordAudit('mcp_server.status_changed', `${s.slug} -> ${updated.status}`);
      notify('success', `${s.name} is now ${updated.status.replace('_', ' ')}.`);
    } catch (err) {
      notify('error', errText(err, 'Could not update MCP server'));
    }
  };

  const handleCheckApproval = async (s: McpServer) => {
    try {
      const updated = await ws.activateMcpServer(s.id);
      replace(updated);
      notify(
        updated.status === 'active' ? 'success' : 'info',
        updated.status === 'active'
          ? `${s.name} is approved and active.`
          : `${s.name} is still waiting for an approver.`,
      );
    } catch (err) {
      notify('error', errText(err, 'Could not check approval'));
    }
  };

  const handleDelete = async (s: McpServer) => {
    try {
      await ws.deleteMcpServer(s.id);
      servers.setData((prev) => (prev ?? []).filter((x) => x.id !== s.id));
      recordAudit('mcp_server.deleted', s.slug);
      notify('success', `${s.name} removed.`);
    } catch (err) {
      notify('error', errText(err, 'Could not remove MCP server'));
    } finally {
      setConfirming(null);
    }
  };

  const toggleProvider = (id: string, checked: boolean) => {
    patch({
      providers: checked ? [...draft.providers, id] : draft.providers.filter((p) => p !== id),
    });
  };

  return (
    <Panel
      title={mode === 'admin' ? 'Org MCP server catalog' : 'MCP servers'}
      meta={list.length || undefined}
      actions={
        canCreate &&
        list.length > 0 &&
        editing === null && (
          <button type="button" className="btn btn-sm" onClick={openNew}>
            {mode === 'admin' ? 'Add org MCP server' : 'Add personal MCP server'}
          </button>
        )
      }
    >
      <div className="panel-note">
        {mode === 'admin'
          ? 'Approved MCP servers delivered to desktop apps and Cloud Hubs across the organization. Secrets are referenced from the vault by name — never stored in plain text.'
          : 'Org-approved MCP servers and your personal MCP servers synced to your desktop app and Cloud Hubs.'}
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
                placeholder="Distributor Stock MCP"
                value={draft.name}
                onChange={(e) => patch({ name: e.target.value })}
              />
            </label>
            <label className="field">
              <span className="field-cap">Slug *</span>
              <input
                className="input mono"
                required
                maxLength={40}
                spellCheck={false}
                disabled={editing !== 'new'}
                placeholder="distributor-catalog"
                value={draft.slug}
                onChange={(e) => patch({ slug: e.target.value })}
              />
              <span className="field-hint">
                {editing === 'new' ? 'Exposed as mcp__<slug>__<tool>.' : 'Cannot be changed.'}
              </span>
            </label>
            <label className="field">
              <span className="field-cap">Transport *</span>
              <select
                className="select"
                value={draft.transport}
                onChange={(e) => patch({ transport: e.target.value as McpTransport })}
              >
                {TRANSPORTS.map((t) => (
                  <option key={t.id} value={t.id} disabled={!mcpSkillPolicy.allowedTransports.includes(t.id)}>
                    {t.label}
                    {!mcpSkillPolicy.allowedTransports.includes(t.id) ? ' (blocked by policy)' : ''}
                  </option>
                ))}
              </select>
            </label>
          </div>

          <label className="field">
            <span className="field-cap">Description</span>
            <input
              className="input"
              maxLength={280}
              placeholder="What tools this MCP server provides"
              value={draft.description}
              onChange={(e) => patch({ description: e.target.value })}
            />
          </label>

          {draft.transport === 'stdio' ? (
            <div className="form-grid three">
              <label className="field">
                <span className="field-cap">Command *</span>
                <input
                  className="input mono"
                  required
                  maxLength={500}
                  placeholder="npx"
                  value={draft.command}
                  onChange={(e) => patch({ command: e.target.value })}
                />
              </label>
              <label className="field">
                <span className="field-cap">Arguments</span>
                <input
                  className="input mono"
                  placeholder="-y @acme/mcp-server"
                  value={argsText}
                  onChange={(e) => setArgsText(e.target.value)}
                />
              </label>
              <label className="field">
                <span className="field-cap">Working directory</span>
                <input
                  className="input mono"
                  maxLength={500}
                  placeholder="(optional)"
                  value={draft.cwd}
                  onChange={(e) => patch({ cwd: e.target.value })}
                />
              </label>
            </div>
          ) : (
            <label className="field">
              <span className="field-cap">Endpoint URL *</span>
              <input
                className="input mono"
                required
                type="url"
                maxLength={500}
                placeholder="https://mcp.corp.example/v1"
                value={draft.url}
                onChange={(e) => patch({ url: e.target.value })}
              />
              {mcpSkillPolicy.allowedRemoteHosts.length > 0 && (
                <span className="field-hint">
                  Allowed hosts: {mcpSkillPolicy.allowedRemoteHosts.join(', ')}
                </span>
              )}
            </label>
          )}

          <fieldset className="field ws-fieldset">
            <div className="between">
              <legend className="field-cap">
                {draft.transport === 'stdio' ? 'Environment variables & vault secrets' : 'HTTP headers & vault secrets'}
              </legend>
              <button type="button" className="btn btn-sm" onClick={addKvRow}>
                Add {draft.transport === 'stdio' ? 'variable' : 'header'}
              </button>
            </div>
            {kvList.length === 0 ? (
              <span className="field-hint">
                None configured. Use vault secret references for API keys and tokens.
              </span>
            ) : (
              <div className="stack sm-gap">
                {kvList.map((kv, idx) => (
                  <div key={idx} className="row tight">
                    <input
                      className="input mono"
                      aria-label="Key"
                      placeholder={draft.transport === 'stdio' ? 'GITHUB_TOKEN' : 'Authorization'}
                      value={kv.k}
                      onChange={(e) => updateKvRow(idx, { k: e.target.value })}
                    />
                    <input
                      className="input mono grow"
                      aria-label={kv.secret ? 'Vault secret name' : 'Value'}
                      placeholder={kv.secret ? 'vault-secret-name' : 'literal value'}
                      value={kv.v}
                      onChange={(e) => updateKvRow(idx, { v: e.target.value })}
                    />
                    {kv.secret && (
                      <input
                        className="input mono"
                        aria-label="Prefix"
                        placeholder="Prefix (e.g. Bearer )"
                        value={kv.pre ?? ''}
                        onChange={(e) => updateKvRow(idx, { pre: e.target.value })}
                      />
                    )}
                    <label className="check">
                      <input
                        type="checkbox"
                        checked={Boolean(kv.secret)}
                        onChange={(e) => updateKvRow(idx, { secret: e.target.checked })}
                      />
                      <span>Vault secret</span>
                    </label>
                    <button
                      type="button"
                      className="btn btn-ghost btn-sm"
                      onClick={() => removeKvRow(idx)}
                      aria-label={`Remove row ${idx + 1}`}
                    >
                      ×
                    </button>
                  </div>
                ))}
              </div>
            )}
          </fieldset>

          <fieldset className="field ws-fieldset">
            <legend className="field-cap">Agent providers (empty = all)</legend>
            <div className="row">
              {AGENT_PROVIDERS.map((prov) => (
                <label key={prov.id} className="check">
                  <input
                    type="checkbox"
                    checked={draft.providers.includes(prov.id)}
                    onChange={(e) => toggleProvider(prov.id, e.target.checked)}
                  />
                  <span>{prov.label}</span>
                </label>
              ))}
            </div>
          </fieldset>

          <div className="form-grid three">
            <label className="field">
              <span className="field-cap">Bot targeting</span>
              <select
                className="select"
                value={botsMode}
                onChange={(e) => setBotsMode(e.target.value as 'all' | 'none' | 'specific')}
              >
                <option value="all">All bots & human threads</option>
                <option value="none">Human threads only (no bots)</option>
                <option value="specific">Specific bots only</option>
              </select>
            </label>
            {botsMode === 'specific' && (
              <label className="field">
                <span className="field-cap">Bot handles</span>
                <input
                  className="input mono"
                  placeholder="dfm-review, bom-buyer"
                  value={botsText}
                  onChange={(e) => setBotsText(e.target.value)}
                />
              </label>
            )}
            <label className="field">
              <span className="field-cap">Project IDs (optional)</span>
              <input
                className="input mono"
                placeholder="Empty = all projects"
                value={projectsText}
                onChange={(e) => setProjectsText(e.target.value)}
              />
            </label>
          </div>

          <div className="form-grid two">
            <label className="field">
              <span className="field-cap">Disabled tools (blocked)</span>
              <input
                className="input mono"
                placeholder="place_live_order, delete_repo"
                value={disabledToolsText}
                onChange={(e) => setDisabledToolsText(e.target.value)}
              />
            </label>
            <label className="field">
              <span className="field-cap">Allowed tools (optional allowlist)</span>
              <input
                className="input mono"
                placeholder="Empty = all except disabled"
                value={allowedToolsText}
                onChange={(e) => setAllowedToolsText(e.target.value)}
              />
            </label>
          </div>

          {draft.scope === 'org' && (
            <RolePicker
              value={draft.allowedRoles}
              onChange={(allowedRoles) => patch({ allowedRoles })}
              legend="Available to roles"
              hint="Leave empty to share with every member who can use agents."
            />
          )}

          {formError && (
            <div className="note error" role="alert">
              {formError}
            </div>
          )}

          <div className="row tight">
            <button type="submit" className="btn btn-primary btn-sm" disabled={busy}>
              {busy ? 'Saving…' : editing === 'new' ? 'Register MCP server' : 'Save changes'}
            </button>
            <button type="button" className="btn btn-sm" onClick={() => setEditing(null)}>
              Cancel
            </button>
          </div>
        </form>
      )}

      {servers.error ? (
        <LoadError text={servers.error} onRetry={() => void servers.reload()} />
      ) : list.length === 0 && editing === null ? (
        <Empty
          title={mode === 'admin' ? 'No org MCP servers yet' : 'No MCP servers configured'}
          variant="compact"
          actions={
            canCreate ? (
              <button type="button" className="btn btn-primary btn-sm" onClick={openNew}>
                {mode === 'admin' ? 'Add org MCP server' : 'Add personal MCP server'}
              </button>
            ) : undefined
          }
        >
          {mode === 'admin'
            ? 'Publish org-approved MCP servers here so every hub receives them automatically.'
            : mcpSkillPolicy.allowUserMcpServers
              ? 'Register a personal MCP server or use org-approved servers published by an admin.'
              : 'Your organization manages MCP servers centrally in Admin → MCP & Skills.'}
        </Empty>
      ) : (
        <div className="tbl-wrap">
          <table className="tbl">
            <thead>
              <tr>
                <th>Server</th>
                <th>Transport & target</th>
                <th>Scope & targeting</th>
                <th>Status</th>
                <th className="r">Actions</th>
              </tr>
            </thead>
            <tbody>
              {list.map((s) => {
                const st = itemTone(s.status, s.enabled, s.policyBlocked);
                const target =
                  s.transport === 'stdio'
                    ? `${s.command}${s.args.length ? ` ${s.args.join(' ')}` : ''}`
                    : s.url;
                return (
                  <React.Fragment key={s.id}>
                    <tr>
                      <td>
                        <div className="cell-main">
                          {s.name} <span className="dim mono">{s.slug}</span>
                        </div>
                        {s.description && <div className="cell-sub">{s.description}</div>}
                        {s.secretNames.length > 0 && (
                          <div className="cell-sub">
                            Vault secrets: <span className="mono">{s.secretNames.join(', ')}</span>
                          </div>
                        )}
                      </td>
                      <td>
                        <div className="row tight">
                          <Tag>{s.transport}</Tag>
                        </div>
                        <div className="cell-sub mono break">{target}</div>
                      </td>
                      <td>
                        <div className="row tight">
                          <Tag tone={s.scope === 'org' ? 'accent' : 'plain'}>
                            {s.scope === 'org' ? 'Org catalog' : 'Personal'}
                          </Tag>
                          {s.providers.length > 0 && <Tag>{s.providers.join(', ')}</Tag>}
                          {s.bots !== null && (
                            <Tag>{s.bots.length === 0 ? 'human threads' : `bots: ${s.bots.join(', ')}`}</Tag>
                          )}
                          {s.disabledTools.length > 0 && (
                            <Tag tone="warn">{s.disabledTools.length} blocked tools</Tag>
                          )}
                        </div>
                        {s.scope === 'org' && s.allowedRoles.length > 0 && (
                          <div className="cell-sub">Roles: {s.allowedRoles.map(roleLabel).join(', ')}</div>
                        )}
                        <div className="cell-sub">rev {s.revision} · {fmtTime(s.updatedAt)}</div>
                      </td>
                      <td className="shrink">
                        <Status tone={st.tone}>{st.label}</Status>
                        {s.policyBlocked && <div className="cell-sub">{s.policyBlocked}</div>}
                      </td>
                      <td className="r shrink">
                        {s.canManage ? (
                          <div className="row tight nowrap end">
                            {s.status === 'pending_approval' && (
                              <>
                                <button
                                  type="button"
                                  className="btn btn-sm"
                                  onClick={() => void handleCheckApproval(s)}
                                >
                                  Check approval
                                </button>
                                {isAdmin && (
                                  <button
                                    type="button"
                                    className="btn btn-ghost btn-sm"
                                    onClick={() => navigate('admin', 'gates')}
                                  >
                                    Approvals
                                  </button>
                                )}
                              </>
                            )}
                            <button type="button" className="btn btn-sm" onClick={() => void openEdit(s)}>
                              Edit
                            </button>
                            <button type="button" className="btn btn-sm" onClick={() => void handleToggle(s)}>
                              {s.enabled && s.status !== 'disabled' ? 'Disable' : 'Enable'}
                            </button>
                            {confirming === s.id ? (
                              <>
                                <button
                                  type="button"
                                  className="btn btn-danger btn-sm"
                                  onClick={() => void handleDelete(s)}
                                >
                                  Confirm
                                </button>
                                <button
                                  type="button"
                                  className="btn btn-ghost btn-sm"
                                  onClick={() => setConfirming(null)}
                                >
                                  Cancel
                                </button>
                              </>
                            ) : (
                              <button
                                type="button"
                                className="btn btn-ghost btn-sm"
                                onClick={() => setConfirming(s.id)}
                              >
                                Remove
                              </button>
                            )}
                          </div>
                        ) : (
                          <span className="dim sm">Org managed</span>
                        )}
                      </td>
                    </tr>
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

// =========================================================== Skills Panel

const EMPTY_SKILL: SkillDraft = {
  scope: 'user',
  slug: '',
  name: '',
  description: '',
  sourceKind: 'inline',
  content: '',
  files: {},
  gitUrl: '',
  gitRef: '',
  subpath: '',
  providers: [],
  projects: [],
  bots: null,
  modelPattern: '',
  allowedRoles: [],
  userInvocable: true,
  disableModelInvocation: false,
  enabled: true,
};

interface FileEntry {
  path: string;
  body: string;
}

export const SkillsPanel: React.FC<PanelModeProps> = ({ mode }) => {
  const { principal, mcpSkillPolicy, notify, recordAudit, navigate } = useSession();
  const ws = useWorkspaceApi();
  const isAdmin = hasPermission(principal, 'AdminManage');
  const defaultScope: RegistryScope = mode === 'admin' ? 'org' : 'user';
  const canCreate = mode === 'admin' ? isAdmin : mcpSkillPolicy.allowUserSkills;

  const skills = useLoad(
    () => ws.listSkills(mode === 'admin' ? 'org' : undefined),
    'Could not load custom skills',
  );
  const list = skills.data ?? [];

  const [editing, setEditing] = useState<'new' | string | null>(null);
  const [viewing, setViewing] = useState<Skill | null>(null);
  const [draft, setDraft] = useState<SkillDraft>({ ...EMPTY_SKILL, scope: defaultScope });
  const [extraFiles, setExtraFiles] = useState<FileEntry[]>([]);
  const [projectsText, setProjectsText] = useState('');
  const [botsMode, setBotsMode] = useState<'all' | 'none' | 'specific'>('all');
  const [botsText, setBotsText] = useState('');
  const [formError, setFormError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [confirming, setConfirming] = useState<string | null>(null);

  const patch = (p: Partial<SkillDraft>) => setDraft((d) => ({ ...d, ...p }));

  const openNew = () => {
    setDraft({ ...EMPTY_SKILL, scope: defaultScope });
    setExtraFiles([]);
    setProjectsText('');
    setBotsMode('all');
    setBotsText('');
    setFormError(null);
    setViewing(null);
    setEditing('new');
  };

  const openEdit = async (s: Skill) => {
    setFormError(null);
    setViewing(null);
    try {
      const full = await ws.getSkill(s.id);
      setDraft({
        scope: full.scope,
        slug: full.slug,
        name: full.name,
        description: full.description,
        sourceKind: full.sourceKind,
        content: full.content ?? '',
        files: full.files ?? {},
        gitUrl: full.gitUrl,
        gitRef: full.gitRef,
        subpath: full.subpath,
        providers: full.providers,
        projects: full.projects,
        bots: full.bots,
        modelPattern: full.modelPattern,
        allowedRoles: full.allowedRoles,
        userInvocable: full.userInvocable,
        disableModelInvocation: full.disableModelInvocation,
        enabled: full.enabled,
      });
      setExtraFiles(Object.entries(full.files ?? {}).map(([path, body]) => ({ path, body })));
      setProjectsText(full.projects.join(', '));
      setBotsMode(botsModeFrom(full.bots));
      setBotsText((full.bots ?? []).join(', '));
      setEditing(full.id);
    } catch (err) {
      notify('error', errText(err, 'Could not open skill'));
    }
  };

  const openView = async (s: Skill) => {
    if (viewing?.id === s.id) {
      setViewing(null);
      return;
    }
    try {
      const full = await ws.getSkill(s.id);
      setViewing(full);
    } catch (err) {
      notify('error', errText(err, 'Could not read skill'));
    }
  };

  const replace = (saved: Skill) =>
    skills.setData((prev) => {
      const rest = (prev ?? []).filter((x) => x.id !== saved.id);
      const { content: _c, files: _f, ...meta } = saved;
      return [...rest, meta].sort((a, b) => a.scope.localeCompare(b.scope) || a.name.localeCompare(b.name));
    });

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    const slug = draft.slug.trim();
    if (editing === 'new' && !SKILL_SLUG_RE.test(slug)) {
      setFormError('Slug must be 1–64 lowercase letters, digits, “-”, or “_”.');
      return;
    }
    const filesMap: Record<string, string> = {};
    for (const f of extraFiles) {
      const p = f.path.trim();
      if (p) filesMap[p] = f.body;
    }
    const body: SkillDraft = {
      ...draft,
      slug,
      name: draft.name.trim(),
      description: draft.description.trim(),
      content: draft.sourceKind === 'inline' ? draft.content : '',
      files: draft.sourceKind === 'inline' ? filesMap : {},
      gitUrl: draft.sourceKind === 'git' ? draft.gitUrl.trim() : '',
      gitRef: draft.sourceKind === 'git' ? draft.gitRef.trim() : '',
      subpath: draft.sourceKind === 'git' ? draft.subpath.trim() : '',
      projects: splitTokens(projectsText),
      bots: botsValueFrom(botsMode, botsText),
      modelPattern: draft.modelPattern.trim(),
      allowedRoles: draft.scope === 'org' ? draft.allowedRoles : [],
    };
    setBusy(true);
    setFormError(null);
    try {
      let saved: Skill;
      if (editing === 'new') {
        saved = await ws.createSkill(body);
      } else {
        const { scope: _scope, slug: _slug, ...changes } = body;
        saved = await ws.updateSkill(editing as string, changes);
      }
      replace(saved);
      recordAudit(editing === 'new' ? 'skill.created' : 'skill.updated', saved.slug);
      notify(
        saved.status === 'pending_approval' ? 'info' : 'success',
        saved.status === 'pending_approval'
          ? `${saved.name} saved and waits for script-execution approval before hubs load it.`
          : `${saved.name} ${editing === 'new' ? 'published' : 'updated'}.`,
      );
      setEditing(null);
    } catch (err) {
      setFormError(errText(err, 'Could not save skill'));
    } finally {
      setBusy(false);
    }
  };

  const handleToggle = async (s: Skill) => {
    try {
      const updated = s.enabled && s.status !== 'disabled' ? await ws.disableSkill(s.id) : await ws.activateSkill(s.id);
      replace(updated);
      recordAudit('skill.status_changed', `${s.slug} -> ${updated.status}`);
      notify('success', `${s.name} is now ${updated.status.replace('_', ' ')}.`);
    } catch (err) {
      notify('error', errText(err, 'Could not update skill'));
    }
  };

  const handleCheckApproval = async (s: Skill) => {
    try {
      const updated = await ws.activateSkill(s.id);
      replace(updated);
      notify(
        updated.status === 'active' ? 'success' : 'info',
        updated.status === 'active'
          ? `${s.name} is approved and active.`
          : `${s.name} is still waiting for an approver.`,
      );
    } catch (err) {
      notify('error', errText(err, 'Could not check approval'));
    }
  };

  const handleDelete = async (s: Skill) => {
    try {
      await ws.deleteSkill(s.id);
      skills.setData((prev) => (prev ?? []).filter((x) => x.id !== s.id));
      if (viewing?.id === s.id) setViewing(null);
      recordAudit('skill.deleted', s.slug);
      notify('success', `${s.name} removed.`);
    } catch (err) {
      notify('error', errText(err, 'Could not remove skill'));
    } finally {
      setConfirming(null);
    }
  };

  const toggleProvider = (id: string, checked: boolean) => {
    patch({
      providers: checked ? [...draft.providers, id] : draft.providers.filter((p) => p !== id),
    });
  };

  return (
    <Panel
      title={mode === 'admin' ? 'Org custom skills' : 'Custom skills'}
      meta={list.length || undefined}
      actions={
        canCreate &&
        list.length > 0 &&
        editing === null && (
          <button type="button" className="btn btn-sm" onClick={openNew}>
            {mode === 'admin' ? 'Publish org skill' : 'Add personal skill'}
          </button>
        )
      }
    >
      <div className="panel-note">
        {mode === 'admin'
          ? 'Reusable SKILL.md workflows and Git-hosted skills delivered to every in-scope provider and Cloud Hub. Skills containing executable scripts or hooks go through the script approval gate.'
          : 'Org skills and your personal custom skills indexed for $skill autocomplete and agent prompts.'}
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
                placeholder="DFM Sign-off Checklist"
                value={draft.name}
                onChange={(e) => patch({ name: e.target.value })}
              />
            </label>
            <label className="field">
              <span className="field-cap">Slug *</span>
              <input
                className="input mono"
                required
                maxLength={64}
                spellCheck={false}
                disabled={editing !== 'new'}
                placeholder="dfm-signoff-checklist"
                value={draft.slug}
                onChange={(e) => patch({ slug: e.target.value })}
              />
              <span className="field-hint">
                {editing === 'new' ? 'Invoked via $<slug>.' : 'Cannot be changed.'}
              </span>
            </label>
            <label className="field">
              <span className="field-cap">Source *</span>
              <select
                className="select"
                value={draft.sourceKind}
                onChange={(e) => patch({ sourceKind: e.target.value as SkillSourceKind })}
              >
                <option value="inline">Inline SKILL.md</option>
                <option value="git" disabled={!mcpSkillPolicy.allowGitSkills}>
                  Git repository{!mcpSkillPolicy.allowGitSkills ? ' (blocked by policy)' : ''}
                </option>
              </select>
            </label>
          </div>

          <label className="field">
            <span className="field-cap">Trigger description</span>
            <input
              className="input"
              maxLength={300}
              placeholder="Use when reviewing 4+ layer boards prior to fabrication."
              value={draft.description}
              onChange={(e) => patch({ description: e.target.value })}
            />
          </label>

          {draft.sourceKind === 'inline' ? (
            <>
              <label className="field">
                <span className="field-cap">SKILL.md content</span>
                <textarea
                  className="textarea mono"
                  rows={6}
                  placeholder="# Instructions&#10;Write clear, actionable steps. YAML frontmatter is added automatically if omitted."
                  value={draft.content}
                  onChange={(e) => patch({ content: e.target.value })}
                />
              </label>

              <fieldset className="field ws-fieldset">
                <div className="between">
                  <legend className="field-cap">Supporting files (optional)</legend>
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={() => setExtraFiles((prev) => [...prev, { path: '', body: '' }])}
                  >
                    Add file
                  </button>
                </div>
                {extraFiles.length === 0 ? (
                  <span className="field-hint">
                    Add references (e.g. references/spec.md) or helper scripts (e.g. scripts/check.py).
                  </span>
                ) : (
                  <div className="stack sm-gap">
                    {extraFiles.map((file, idx) => (
                      <div key={idx} className="stack sm-gap">
                        <div className="row tight">
                          <input
                            className="input mono grow"
                            aria-label="Relative file path"
                            placeholder="references/checklist.md or scripts/helper.py"
                            value={file.path}
                            onChange={(e) =>
                              setExtraFiles((prev) =>
                                prev.map((x, i) => (i === idx ? { ...x, path: e.target.value } : x)),
                              )
                            }
                          />
                          <button
                            type="button"
                            className="btn btn-ghost btn-sm"
                            onClick={() => setExtraFiles((prev) => prev.filter((_, i) => i !== idx))}
                          >
                            Remove
                          </button>
                        </div>
                        <textarea
                          className="textarea mono"
                          rows={3}
                          aria-label={`File contents for ${file.path || idx + 1}`}
                          value={file.body}
                          onChange={(e) =>
                            setExtraFiles((prev) =>
                              prev.map((x, i) => (i === idx ? { ...x, body: e.target.value } : x)),
                            )
                          }
                        />
                      </div>
                    ))}
                  </div>
                )}
              </fieldset>
            </>
          ) : (
            <div className="form-grid three">
              <label className="field">
                <span className="field-cap">Git HTTPS URL *</span>
                <input
                  className="input mono"
                  required
                  type="url"
                  maxLength={500}
                  placeholder="https://github.com/org/hardware-skills.git"
                  value={draft.gitUrl}
                  onChange={(e) => patch({ gitUrl: e.target.value })}
                />
              </label>
              <label className="field">
                <span className="field-cap">Git ref (optional)</span>
                <input
                  className="input mono"
                  maxLength={120}
                  placeholder="main or v1.2.0"
                  value={draft.gitRef}
                  onChange={(e) => patch({ gitRef: e.target.value })}
                />
              </label>
              <label className="field">
                <span className="field-cap">Subpath (optional)</span>
                <input
                  className="input mono"
                  maxLength={240}
                  placeholder="skills/dfm-review"
                  value={draft.subpath}
                  onChange={(e) => patch({ subpath: e.target.value })}
                />
              </label>
            </div>
          )}

          <fieldset className="field ws-fieldset">
            <legend className="field-cap">Agent providers (empty = all)</legend>
            <div className="row">
              {AGENT_PROVIDERS.map((prov) => (
                <label key={prov.id} className="check">
                  <input
                    type="checkbox"
                    checked={draft.providers.includes(prov.id)}
                    onChange={(e) => toggleProvider(prov.id, e.target.checked)}
                  />
                  <span>{prov.label}</span>
                </label>
              ))}
            </div>
          </fieldset>

          <div className="form-grid three">
            <label className="field">
              <span className="field-cap">Model pattern (optional)</span>
              <input
                className="input mono"
                maxLength={120}
                placeholder="claude-* or gpt-*"
                value={draft.modelPattern}
                onChange={(e) => patch({ modelPattern: e.target.value })}
              />
            </label>
            <label className="field">
              <span className="field-cap">Bot targeting</span>
              <select
                className="select"
                value={botsMode}
                onChange={(e) => setBotsMode(e.target.value as 'all' | 'none' | 'specific')}
              >
                <option value="all">All bots & human threads</option>
                <option value="none">Human threads only (no bots)</option>
                <option value="specific">Specific bots only</option>
              </select>
            </label>
            <label className="field">
              <span className="field-cap">Project IDs (optional)</span>
              <input
                className="input mono"
                placeholder="Empty = all projects"
                value={projectsText}
                onChange={(e) => setProjectsText(e.target.value)}
              />
            </label>
          </div>

          {botsMode === 'specific' && (
            <label className="field">
              <span className="field-cap">Bot handles</span>
              <input
                className="input mono"
                placeholder="dfm-review, bom-buyer"
                value={botsText}
                onChange={(e) => setBotsText(e.target.value)}
              />
            </label>
          )}

          <div className="row">
            <label className="check">
              <input
                type="checkbox"
                checked={draft.userInvocable}
                onChange={(e) => patch({ userInvocable: e.target.checked })}
              />
              <span>Show in $skill composer autocomplete</span>
            </label>
            <label className="check">
              <input
                type="checkbox"
                checked={draft.disableModelInvocation}
                onChange={(e) => patch({ disableModelInvocation: e.target.checked })}
              />
              <span>Disable automatic model invocation</span>
            </label>
          </div>

          {draft.scope === 'org' && (
            <RolePicker
              value={draft.allowedRoles}
              onChange={(allowedRoles) => patch({ allowedRoles })}
              legend="Available to roles"
              hint="Leave empty to share with every member who can use agents."
            />
          )}

          {formError && (
            <div className="note error" role="alert">
              {formError}
            </div>
          )}

          <div className="row tight">
            <button type="submit" className="btn btn-primary btn-sm" disabled={busy}>
              {busy ? 'Saving…' : editing === 'new' ? 'Publish skill' : 'Save changes'}
            </button>
            <button type="button" className="btn btn-sm" onClick={() => setEditing(null)}>
              Cancel
            </button>
          </div>
        </form>
      )}

      {skills.error ? (
        <LoadError text={skills.error} onRetry={() => void skills.reload()} />
      ) : list.length === 0 && editing === null ? (
        <Empty
          title={mode === 'admin' ? 'No org custom skills yet' : 'No custom skills configured'}
          variant="compact"
          actions={
            canCreate ? (
              <button type="button" className="btn btn-primary btn-sm" onClick={openNew}>
                {mode === 'admin' ? 'Publish org skill' : 'Add personal skill'}
              </button>
            ) : undefined
          }
        >
          {mode === 'admin'
            ? 'Publish org-wide SKILL.md workflows or Git-hosted skills here.'
            : mcpSkillPolicy.allowUserSkills
              ? 'Add a personal skill or use org skills published by your team.'
              : 'Your organization manages custom skills centrally in Admin → MCP & Skills.'}
        </Empty>
      ) : (
        <div className="tbl-wrap">
          <table className="tbl">
            <thead>
              <tr>
                <th>Skill</th>
                <th>Source & scripts</th>
                <th>Targeting</th>
                <th>Status</th>
                <th className="r">Actions</th>
              </tr>
            </thead>
            <tbody>
              {list.map((s) => {
                const st = itemTone(s.status, s.enabled, s.policyBlocked);
                const isOpen = viewing?.id === s.id;
                return (
                  <React.Fragment key={s.id}>
                    <tr>
                      <td>
                        <div className="cell-main">
                          {s.name} <span className="dim mono">${s.slug}</span>
                        </div>
                        {s.description && <div className="cell-sub">{s.description}</div>}
                      </td>
                      <td>
                        <div className="row tight">
                          <Tag>{s.sourceKind === 'git' ? 'Git' : 'Inline'}</Tag>
                          {s.scripts.length > 0 && (
                            <Tag tone="warn">{s.scripts.length} executable</Tag>
                          )}
                        </div>
                        {s.sourceKind === 'git' && (
                          <div className="cell-sub mono break">
                            {s.gitUrl}
                            {s.gitRef ? `@${s.gitRef}` : ''}
                            {s.subpath ? ` (${s.subpath})` : ''}
                          </div>
                        )}
                        {s.scripts.length > 0 && (
                          <div className="cell-sub mono">{s.scripts.join(', ')}</div>
                        )}
                      </td>
                      <td>
                        <div className="row tight">
                          <Tag tone={s.scope === 'org' ? 'accent' : 'plain'}>
                            {s.scope === 'org' ? 'Org catalog' : 'Personal'}
                          </Tag>
                          {s.providers.length > 0 && <Tag>{s.providers.join(', ')}</Tag>}
                          {s.modelPattern && <Tag>{s.modelPattern}</Tag>}
                          {s.bots !== null && (
                            <Tag>{s.bots.length === 0 ? 'human threads' : `bots: ${s.bots.join(', ')}`}</Tag>
                          )}
                        </div>
                        {s.scope === 'org' && s.allowedRoles.length > 0 && (
                          <div className="cell-sub">Roles: {s.allowedRoles.map(roleLabel).join(', ')}</div>
                        )}
                        <div className="cell-sub">rev {s.revision} · {fmtTime(s.updatedAt)}</div>
                      </td>
                      <td className="shrink">
                        <Status tone={st.tone}>{st.label}</Status>
                        {s.policyBlocked && <div className="cell-sub">{s.policyBlocked}</div>}
                      </td>
                      <td className="r shrink">
                        <div className="row tight nowrap end">
                          {s.sourceKind === 'inline' && (
                            <button type="button" className="btn btn-ghost btn-sm" onClick={() => void openView(s)}>
                              {isOpen ? 'Hide' : 'Inspect'}
                            </button>
                          )}
                          {s.canManage && (
                            <>
                              {s.status === 'pending_approval' && (
                                <>
                                  <button
                                    type="button"
                                    className="btn btn-sm"
                                    onClick={() => void handleCheckApproval(s)}
                                  >
                                    Check approval
                                  </button>
                                  {isAdmin && (
                                    <button
                                      type="button"
                                      className="btn btn-ghost btn-sm"
                                      onClick={() => navigate('admin', 'gates')}
                                    >
                                      Approvals
                                    </button>
                                  )}
                                </>
                              )}
                              <button type="button" className="btn btn-sm" onClick={() => void openEdit(s)}>
                                Edit
                              </button>
                              <button type="button" className="btn btn-sm" onClick={() => void handleToggle(s)}>
                                {s.enabled && s.status !== 'disabled' ? 'Disable' : 'Enable'}
                              </button>
                              {confirming === s.id ? (
                                <>
                                  <button
                                    type="button"
                                    className="btn btn-danger btn-sm"
                                    onClick={() => void handleDelete(s)}
                                  >
                                    Confirm
                                  </button>
                                  <button
                                    type="button"
                                    className="btn btn-ghost btn-sm"
                                    onClick={() => setConfirming(null)}
                                  >
                                    Cancel
                                  </button>
                                </>
                              ) : (
                                <button
                                  type="button"
                                  className="btn btn-ghost btn-sm"
                                  onClick={() => setConfirming(s.id)}
                                >
                                  Remove
                                </button>
                              )}
                            </>
                          )}
                        </div>
                      </td>
                    </tr>
                    {isOpen && viewing && (
                      <tr className="ws-detail">
                        <td colSpan={5}>
                          <div className="stack sm-gap">
                            <span className="field-cap">SKILL.md</span>
                            <pre className="code ws-doc">{viewing.content || '(empty)'}</pre>
                            {viewing.files && Object.keys(viewing.files).length > 0 && (
                              <div className="stack sm-gap">
                                <span className="field-cap">
                                  Supporting files ({Object.keys(viewing.files).length})
                                </span>
                                {Object.entries(viewing.files).map(([filePath, body]) => (
                                  <div key={filePath} className="stack sm-gap">
                                    <span className="mono sm">{filePath}</span>
                                    <pre className="code">{body}</pre>
                                  </div>
                                ))}
                              </div>
                            )}
                          </div>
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
