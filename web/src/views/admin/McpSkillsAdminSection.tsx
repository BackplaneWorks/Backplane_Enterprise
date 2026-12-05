import React, { useState } from 'react';
import { api } from '../../api/endpoints';
import { Panel } from '../../components/ui';
import { useSession } from '../../context/SessionContext';
import type { McpSkillPolicy } from '../../types/domain';
import { McpServersPanel, SkillsPanel } from '../workspace/McpSkillEditors';

const ALL_TRANSPORTS: Array<{ id: string; label: string }> = [
  { id: 'stdio', label: 'Stdio' },
  { id: 'http', label: 'HTTP' },
  { id: 'sse', label: 'SSE' },
];

/**
 * Admin → MCP & Skills: org-wide governance rules for MCP servers and custom skills,
 * plus the org-approved MCP catalog and org-published skills.
 */
export const McpSkillsAdminSection: React.FC = () => {
  const { sandboxMode, mcpSkillPolicy, setMcpSkillPolicy, notify, recordAudit } = useSession();
  const [busy, setBusy] = useState(false);
  const [newHost, setNewHost] = useState('');
  const [newBundled, setNewBundled] = useState('');

  const save = async (next: McpSkillPolicy, detail: string, done?: string): Promise<boolean> => {
    setBusy(true);
    try {
      const saved = sandboxMode ? next : await api.updateMcpSkillPolicy(next);
      setMcpSkillPolicy(saved);
      recordAudit('mcp_skill_policy.updated', detail);
      if (done) notify('success', done);
      return true;
    } catch (err) {
      notify('error', err instanceof Error ? err.message : 'Could not update MCP & skill policy');
      return false;
    } finally {
      setBusy(false);
    }
  };

  const toggleTransport = (id: string, checked: boolean) => {
    const allowedTransports = checked
      ? Array.from(new Set([...mcpSkillPolicy.allowedTransports, id]))
      : mcpSkillPolicy.allowedTransports.filter((t) => t !== id);
    void save({ ...mcpSkillPolicy, allowedTransports }, `transports=${allowedTransports.join(',') || 'none'}`);
  };

  const addHost = async (e: React.FormEvent) => {
    e.preventDefault();
    const host = newHost.trim().toLowerCase();
    if (!host) return;
    const allowedRemoteHosts = Array.from(new Set([...mcpSkillPolicy.allowedRemoteHosts, host])).sort();
    if (await save({ ...mcpSkillPolicy, allowedRemoteHosts }, `host+=${host}`)) {
      setNewHost('');
    }
  };

  const removeHost = (host: string) => {
    const allowedRemoteHosts = mcpSkillPolicy.allowedRemoteHosts.filter((h) => h !== host);
    void save({ ...mcpSkillPolicy, allowedRemoteHosts }, `host-=${host}`);
  };

  const addDisabledBundled = async (e: React.FormEvent) => {
    e.preventDefault();
    const slug = newBundled.trim().toLowerCase();
    if (!slug) return;
    const disabledBundledSkills = Array.from(new Set([...mcpSkillPolicy.disabledBundledSkills, slug])).sort();
    if (await save({ ...mcpSkillPolicy, disabledBundledSkills }, `bundled-=${slug}`)) {
      setNewBundled('');
    }
  };

  const removeDisabledBundled = (slug: string) => {
    const disabledBundledSkills = mcpSkillPolicy.disabledBundledSkills.filter((s) => s !== slug);
    void save({ ...mcpSkillPolicy, disabledBundledSkills }, `bundled+=${slug}`);
  };

  return (
    <div className="stack lg-gap">
      <Panel title="MCP & skill governance">
        <dl className="kv flush wide">
          <dt>Personal MCP servers</dt>
          <dd className="between">
            <span>
              {mcpSkillPolicy.allowUserMcpServers
                ? 'Members may register personal MCP servers alongside the org catalog'
                : 'Restricted to the org-approved MCP catalog only'}
            </span>
            <button
              type="button"
              role="switch"
              aria-checked={mcpSkillPolicy.allowUserMcpServers}
              className="switch sm"
              disabled={busy}
              onClick={() =>
                void save(
                  { ...mcpSkillPolicy, allowUserMcpServers: !mcpSkillPolicy.allowUserMcpServers },
                  `allowUserMcpServers=${String(!mcpSkillPolicy.allowUserMcpServers)}`,
                )
              }
            >
              {mcpSkillPolicy.allowUserMcpServers ? 'Allowed' : 'Org catalog only'}
            </button>
          </dd>

          <dt>Approval for personal MCPs</dt>
          <dd className="between">
            <span>
              {mcpSkillPolicy.requireApprovalForUserMcp
                ? 'Personal MCP servers wait for the External MCP approval gate before hubs connect'
                : 'Personal MCP servers activate immediately without approval'}
            </span>
            <button
              type="button"
              role="switch"
              aria-checked={mcpSkillPolicy.requireApprovalForUserMcp}
              className="switch sm"
              disabled={busy || !mcpSkillPolicy.allowUserMcpServers}
              onClick={() =>
                void save(
                  { ...mcpSkillPolicy, requireApprovalForUserMcp: !mcpSkillPolicy.requireApprovalForUserMcp },
                  `requireApprovalForUserMcp=${String(!mcpSkillPolicy.requireApprovalForUserMcp)}`,
                )
              }
            >
              {mcpSkillPolicy.requireApprovalForUserMcp ? 'Required' : 'Not required'}
            </button>
          </dd>

          <dt>Allowed transports</dt>
          <dd>
            <div className="row">
              {ALL_TRANSPORTS.map((t) => (
                <label key={t.id} className="check">
                  <input
                    type="checkbox"
                    disabled={busy}
                    checked={mcpSkillPolicy.allowedTransports.includes(t.id)}
                    onChange={(e) => toggleTransport(t.id, e.target.checked)}
                  />
                  <span>{t.label}</span>
                </label>
              ))}
            </div>
          </dd>

          <dt>Remote MCP host allowlist</dt>
          <dd className="stack sm-gap">
            <div className="row tight">
              {mcpSkillPolicy.allowedRemoteHosts.length === 0 ? (
                <span className="dim">Any valid HTTP/HTTPS MCP host is allowed</span>
              ) : (
                mcpSkillPolicy.allowedRemoteHosts.map((host) => (
                  <span key={host} className="tag tag-x mono">
                    {host}
                    <button
                      type="button"
                      aria-label={`Remove allowed host ${host}`}
                      disabled={busy}
                      onClick={() => removeHost(host)}
                    >
                      ×
                    </button>
                  </span>
                ))
              )}
            </div>
            <form className="row tight" onSubmit={(e) => void addHost(e)}>
              <input
                className="input mono"
                aria-label="Allowed remote MCP host pattern"
                placeholder="mcp.corp.example or *.corp.example"
                value={newHost}
                onChange={(e) => setNewHost(e.target.value)}
              />
              <button type="submit" className="btn btn-sm" disabled={busy || !newHost.trim()}>
                Add host
              </button>
            </form>
          </dd>

          <dt>Personal custom skills</dt>
          <dd className="between">
            <span>
              {mcpSkillPolicy.allowUserSkills
                ? 'Members may author personal SKILL.md workflows in their workspace'
                : 'Members only receive org-published skills'}
            </span>
            <button
              type="button"
              role="switch"
              aria-checked={mcpSkillPolicy.allowUserSkills}
              className="switch sm"
              disabled={busy}
              onClick={() =>
                void save(
                  { ...mcpSkillPolicy, allowUserSkills: !mcpSkillPolicy.allowUserSkills },
                  `allowUserSkills=${String(!mcpSkillPolicy.allowUserSkills)}`,
                )
              }
            >
              {mcpSkillPolicy.allowUserSkills ? 'Allowed' : 'Org skills only'}
            </button>
          </dd>

          <dt>Git-hosted skills</dt>
          <dd className="between">
            <span>
              {mcpSkillPolicy.allowGitSkills
                ? 'Skills may reference external HTTPS Git repositories'
                : 'Only inline SKILL.md definitions are permitted'}
            </span>
            <button
              type="button"
              role="switch"
              aria-checked={mcpSkillPolicy.allowGitSkills}
              className="switch sm"
              disabled={busy}
              onClick={() =>
                void save(
                  { ...mcpSkillPolicy, allowGitSkills: !mcpSkillPolicy.allowGitSkills },
                  `allowGitSkills=${String(!mcpSkillPolicy.allowGitSkills)}`,
                )
              }
            >
              {mcpSkillPolicy.allowGitSkills ? 'Allowed' : 'Blocked'}
            </button>
          </dd>

          <dt>Script execution approval</dt>
          <dd className="between">
            <span>
              {mcpSkillPolicy.requireApprovalForScriptSkills
                ? 'Skills containing executable scripts, hooks, or inline shell commands require approval'
                : 'Skills with scripts activate without approval'}
            </span>
            <button
              type="button"
              role="switch"
              aria-checked={mcpSkillPolicy.requireApprovalForScriptSkills}
              className="switch sm"
              disabled={busy}
              onClick={() =>
                void save(
                  {
                    ...mcpSkillPolicy,
                    requireApprovalForScriptSkills: !mcpSkillPolicy.requireApprovalForScriptSkills,
                  },
                  `requireApprovalForScriptSkills=${String(!mcpSkillPolicy.requireApprovalForScriptSkills)}`,
                )
              }
            >
              {mcpSkillPolicy.requireApprovalForScriptSkills ? 'Approval required' : 'Auto-approved'}
            </button>
          </dd>

          <dt>Disabled bundled skills</dt>
          <dd className="stack sm-gap">
            <div className="row tight">
              {mcpSkillPolicy.disabledBundledSkills.length === 0 ? (
                <span className="dim">All bundled Backplane skills enabled</span>
              ) : (
                mcpSkillPolicy.disabledBundledSkills.map((slug) => (
                  <span key={slug} className="tag tag-x mono">
                    {slug}
                    <button
                      type="button"
                      aria-label={`Re-enable bundled skill ${slug}`}
                      disabled={busy}
                      onClick={() => removeDisabledBundled(slug)}
                    >
                      ×
                    </button>
                  </span>
                ))
              )}
            </div>
            <form className="row tight" onSubmit={(e) => void addDisabledBundled(e)}>
              <input
                className="input mono"
                aria-label="Bundled skill slug to disable"
                placeholder="e.g. kicad-sim or sendcutsend"
                value={newBundled}
                onChange={(e) => setNewBundled(e.target.value)}
              />
              <button type="submit" className="btn btn-sm" disabled={busy || !newBundled.trim()}>
                Disable bundled
              </button>
            </form>
          </dd>
        </dl>
      </Panel>

      <McpServersPanel mode="admin" />
      <SkillsPanel mode="admin" />
    </div>
  );
};
