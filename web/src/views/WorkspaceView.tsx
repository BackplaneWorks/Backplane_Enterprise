import React, { useEffect, useState } from 'react';
import { PageHead } from '../components/ui';
import { useSession } from '../context/SessionContext';
import { hasPermission } from '../lib/rbac';
import { useActiveInView } from '../lib/scrollActive';
import { AccessSection } from './workspace/AccessSection';
import { AccountSection } from './workspace/AccountSection';
import { BotsSection } from './workspace/BotsSection';
import { MachinesSection } from './workspace/MachinesSection';
import { McpSkillsSection } from './workspace/McpSkillsSection';
import { SettingsSection } from './workspace/SettingsSection';
import { VaultSection } from './workspace/VaultSection';

export type WorkspaceSection = 'machines' | 'bots' | 'mcp' | 'vault' | 'settings' | 'account';

const SECTIONS: Array<{ id: WorkspaceSection; label: string }> = [
  { id: 'machines', label: 'Cloud Hubs' },
  { id: 'bots', label: 'Shared bots' },
  { id: 'mcp', label: 'MCP & Skills' },
  { id: 'vault', label: 'Vault' },
  { id: 'settings', label: 'Settings sync' },
  { id: 'account', label: 'Account' },
];

/** `#/workspace/vault` -> `vault`. Legacy `#/admin/vms` -> `machines`. */
function sectionFromHash(): WorkspaceSection | null {
  if (typeof window === 'undefined') return null;
  const [tab, raw] = window.location.hash.replace(/^#\/?/, '').split('/');
  if (tab === 'admin' && raw === 'vms') return 'machines';
  if (tab !== 'workspace') return null;
  // Access tokens used to be a tab of their own; they are part of Account now.
  if (raw === 'access') return 'account';
  return SECTIONS.find((s) => s.id === raw)?.id ?? null;
}

/** The team's agent + hardware workspace: where it runs, what it runs, and what it may use. */
export const WorkspaceView: React.FC<{ initialSection?: WorkspaceSection }> = ({ initialSection }) => {
  const { principal } = useSession();
  const [wanted, setWanted] = useState<WorkspaceSection>(() => initialSection ?? sectionFromHash() ?? 'machines');

  // Sections are linkable: `#/workspace/vault` opens the vault, and switching keeps the address in step.
  useEffect(() => {
    const onHash = () => {
      const next = sectionFromHash();
      if (next) setWanted(next);
    };
    window.addEventListener('hashchange', onHash);
    return () => window.removeEventListener('hashchange', onHash);
  }, []);

  const choose = (next: WorkspaceSection) => {
    setWanted(next);
    window.history.replaceState(null, '', `#/workspace/${next}`);
  };
  const tabsRef = useActiveInView<HTMLDivElement>(wanted);
  if (!principal) return null;

  const can: Record<WorkspaceSection, boolean> = {
    machines: hasPermission(principal, 'VmUse') || hasPermission(principal, 'VmManage'),
    bots: hasPermission(principal, 'LlmUse') || hasPermission(principal, 'BotsManage'),
    mcp: hasPermission(principal, 'LlmUse') || hasPermission(principal, 'AdminManage'),
    vault: hasPermission(principal, 'SecretsRead'),
    settings: true,
    account: true,
  };
  const sections = SECTIONS.filter((s) => can[s.id]);
  const section = can[wanted] ? wanted : sections[0].id;

  return (
    <>
      <PageHead title="Workspace" />
      <div className="tabs" role="tablist" aria-label="Workspace sections" ref={tabsRef}>
        {sections.map((s) => (
          <button
            key={s.id}
            type="button"
            role="tab"
            aria-selected={section === s.id}
            className={`tab${section === s.id ? ' on' : ''}`}
            onClick={() => choose(s.id)}
          >
            {s.label}
          </button>
        ))}
      </div>
      <div role="tabpanel" aria-label={SECTIONS.find((s) => s.id === section)?.label}>
        {section === 'machines' && <MachinesSection />}
        {section === 'bots' && <BotsSection />}
        {section === 'mcp' && <McpSkillsSection />}
        {section === 'vault' && <VaultSection />}
        {section === 'settings' && <SettingsSection />}
        {section === 'account' && (
          <div className="stack lg-gap">
            <AccessSection />
            <AccountSection />
          </div>
        )}
      </div>
    </>
  );
};
