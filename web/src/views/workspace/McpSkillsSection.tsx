import React, { useState } from 'react';
import { Panel, Status, Tag } from '../../components/ui';
import { useSession } from '../../context/SessionContext';
import { shortHash } from '../../lib/format';
import { hasPermission } from '../../lib/rbac';
import { McpServersPanel, SkillsPanel } from './McpSkillEditors';
import { copyText, useLoad, useWorkspaceApi } from './shared';

/** Workspace → MCP & Skills: member's MCP servers, custom skills, and hub config sync summary. */
export const McpSkillsSection: React.FC = () => {
  const { principal, mcpSkillPolicy, navigate } = useSession();
  const ws = useWorkspaceApi();
  const isAdmin = hasPermission(principal, 'AdminManage');
  const sync = useLoad(() => ws.getHubConfig(), 'Could not load hub sync summary');
  const [showJson, setShowJson] = useState(false);
  const [copied, setCopied] = useState(false);

  const activeServers = sync.data?.mcpServers?.length ?? 0;
  const activeSkills = sync.data?.skills?.length ?? 0;

  return (
    <div className="stack lg-gap">
      <Panel
        title="Hub sync & org policy"
        actions={
          <div className="row tight nowrap">
            <button type="button" className="btn btn-sm" onClick={() => void sync.reload()}>
              Refresh sync
            </button>
            <button
              type="button"
              className="btn btn-ghost btn-sm"
              onClick={() => setShowJson((v) => !v)}
            >
              {showJson ? 'Hide payload' : 'Inspect payload'}
            </button>
            {isAdmin && (
              <button
                type="button"
                className="btn btn-ghost btn-sm"
                onClick={() => navigate('admin', 'mcp')}
              >
                Org governance
              </button>
            )}
          </div>
        }
      >
        <dl className="kv flush wide">
          <dt>Delivered to your hubs</dt>
          <dd className="row tight">
            <Status tone="ok">
              {activeServers} active MCP {activeServers === 1 ? 'server' : 'servers'} · {activeSkills} active{' '}
              {activeSkills === 1 ? 'skill' : 'skills'}
            </Status>
            {sync.data?.fingerprint && (
              <Tag>fingerprint {shortHash(sync.data.fingerprint)}</Tag>
            )}
          </dd>
          <dt>Sync endpoint</dt>
          <dd className="between">
            <span className="mono sm">GET /v1/hub/config</span>
            <button
              type="button"
              className="btn btn-ghost btn-sm"
              onClick={() =>
                void copyText('/v1/hub/config').then((ok) => {
                  if (ok) setCopied(true);
                })
              }
            >
              {copied ? 'Copied' : 'Copy path'}
            </button>
          </dd>
          <dt>Org rules</dt>
          <dd className="row tight">
            <Tag tone={mcpSkillPolicy.allowUserMcpServers ? 'ok' : 'warn'}>
              {mcpSkillPolicy.allowUserMcpServers
                ? mcpSkillPolicy.requireApprovalForUserMcp
                  ? 'Personal MCPs: approval required'
                  : 'Personal MCPs: allowed'
                : 'Personal MCPs: disabled'}
            </Tag>
            <Tag tone={mcpSkillPolicy.allowUserSkills ? 'ok' : 'warn'}>
              {mcpSkillPolicy.allowUserSkills ? 'Personal skills: allowed' : 'Personal skills: disabled'}
            </Tag>
            <Tag>
              Transports: {mcpSkillPolicy.allowedTransports.join(', ') || 'none'}
            </Tag>
            {mcpSkillPolicy.requireApprovalForScriptSkills && (
              <Tag tone="warn">Script skills require approval</Tag>
            )}
          </dd>
        </dl>
        {showJson && sync.data && (
          <div className="panel-body">
            <pre className="code ws-doc">{JSON.stringify(sync.data, null, 2)}</pre>
          </div>
        )}
      </Panel>

      <McpServersPanel mode="workspace" />
      <SkillsPanel mode="workspace" />
    </div>
  );
};
