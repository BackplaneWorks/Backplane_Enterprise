import React, { useEffect, useState } from 'react';
import { PageHead } from '../components/ui';
import { useSession } from '../context/SessionContext';
import { hasPermission } from '../lib/rbac';
import { AccessSection } from './workspace/AccessSection';
import { BotsSection } from './workspace/BotsSection';
import { MachinesSection } from './workspace/MachinesSection';
import { SettingsSection } from './workspace/SettingsSection';
import { VaultSection } from './workspace/VaultSection';

export type WorkspaceSection = 'machines' | 'bots' | 'vault' | 'settings' | 'access';

const SECTIONS: Array<{ id: WorkspaceSection; label: string }> = [
  { id: 'machines', label: 'Machines' },
  { id: 'bots', label: 'Shared bots' },
  { id: 'vault', label: 'Vault' },
  { id: 'settings', label: 'Settings sync' },
  { id: 'access', label: 'Access tokens' },
];

/** `#/workspace/vault` -> `vault`. */
function sectionFromHash(): WorkspaceSection | null {
  if (typeof window === 'undefined') return null;
  const [tab, raw] = window.location.hash.replace(/^#\/?/, '').split('/');
  if (tab !== 'workspace') return null;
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
  if (!principal) return null;

  const can: Record<WorkspaceSection, boolean> = {
    machines: hasPermission(principal, 'VmUse') || hasPermission(principal, 'VmManage'),
    bots: hasPermission(principal, 'LlmUse') || hasPermission(principal, 'BotsManage'),
    vault: hasPermission(principal, 'SecretsRead'),
    settings: true,
    access: true,
  };
  const sections = SECTIONS.filter((s) => can[s.id]);
  const section = can[wanted] ? wanted : sections[0].id;

  return (
    <>
      <PageHead
        num="04"
        eyebrow="Workspace"
        title="Agents, Machines & Secrets"
        sub="Where your team’s Backplane runs, the bots it shares, the secrets they use, and your own settings on every machine."
      />
      <div className="tabs" role="tablist" aria-label="Workspace sections">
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
        {section === 'vault' && <VaultSection />}
        {section === 'settings' && <SettingsSection />}
        {section === 'access' && <AccessSection />}
      </div>
    </>
  );
};
