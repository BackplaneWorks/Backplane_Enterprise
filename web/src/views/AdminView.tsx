import React, { useEffect, useState } from 'react';
import { billingApi } from '../api/billing';
import { api } from '../api/endpoints';
import { BillingPlans } from '../components/BillingPlans';
import { BridgesPanel } from '../components/BridgesPanel';
import { Empty, PageHead, Panel, Stat, Status, Tag } from '../components/ui';
import { useSession } from '../context/SessionContext';
import { fmtTime, humanize, usd } from '../lib/format';
import { sanitizeExternalUrl } from '../lib/safeUrl';
import type { AdminSection, BoatVm } from '../types/domain';

const SECTIONS: Array<[AdminSection, string]> = [
  ['llm', 'LLM Policy & ZDR'],
  ['sso', 'SSO & RBAC'],
  ['vms', 'Remote VMs'],
  ['gates', 'Approval Gates'],
  ['bridges', 'External Bridges'],
  ['billing', 'Mail & Stripe Billing'],
  ['audit', 'KMS & Audit Log'],
];

type ChainState = 'unchecked' | 'valid' | 'broken';

import { ApprovalQueue, GatesPanel } from './admin/Approvals';
import { AuditLogPanel } from './admin/AuditSection';
import { IdentitySection } from './admin/IdentitySection';
import { LlmPolicySection } from './admin/LlmPolicySection';

export const AdminView: React.FC = () => {
  const {
    adminSection: subTab,
    navigate,
    sandboxMode,
    boatVms,
    setBoatVms,
    mailConnectors,
    billing,
    auditLogs,
    keyInfo,
    setKeyInfo,
    notify,
    recordAudit,
  } = useSession();

  const [chain, setChain] = useState<{ state: ChainState; count?: number }>({ state: 'unchecked' });
  const [unlinking, setUnlinking] = useState<string | null>(null);
  // Whether this server bills at all: one that does not has no subscription to manage.
  const [billed, setBilled] = useState(true);
  useEffect(() => {
    if (sandboxMode) return;
    billingApi
      .status()
      .then((st) => setBilled(st.enforced))
      .catch(() => setBilled(true));
  }, [sandboxMode]);

  const handleUnlinkDesktop = async (vm: BoatVm) => {
    try {
      if (!sandboxMode) await api.unlinkDesktopHub(vm.id);
      setBoatVms((prev) => prev.filter((v) => v.id !== vm.id));
      recordAudit('desktop_machine.unlinked', vm.name);
      notify(
        'success',
        `${vm.name} unlinked. It stays unlinked until its owner links it again there, or, if it is not yours, until an admin allows it again.`,
      );
    } catch (err) {
      notify('error', err instanceof Error ? err.message : 'Could not unlink desktop hub');
    } finally {
      setUnlinking(null);
    }
  };

  const handleToggleVm = async (vmId: string, action: 'wake' | 'stop') => {
    try {
      if (!sandboxMode) {
        // The server's answer is the truth: a woken VM is `waking` until its tunnel dials in.
        const updated = action === 'wake' ? await api.wakeBoatVm(vmId) : await api.stopBoatVm(vmId);
        setBoatVms((prev) => prev.map((vm) => (vm.id === vmId ? { ...vm, ...updated } : vm)));
        recordAudit(`vm.${action}`, vmId);
        notify(
          'success',
          action === 'wake'
            ? `Wake requested for ${updated.name ?? vmId}.`
            : `VM ${updated.name ?? vmId} stopped.`,
        );
        return;
      }
      setBoatVms((prev) =>
        prev.map((vm) =>
          vm.id === vmId
            ? {
                ...vm,
                tunnelState: action === 'wake' ? 'connected_mtls' : 'stopped',
                idleMinutes: action === 'wake' ? 0 : vm.idleMinutes,
              }
            : vm,
        ),
      );
      recordAudit(`vm.${action}`, vmId);
      notify('success', `VM ${vmId} ${action === 'wake' ? 'woken' : 'stopped'}.`);
    } catch (err) {
      notify('error', err instanceof Error ? err.message : 'VM action failed');
    }
  };

  const handleVerifyAuditChain = async () => {
    try {
      if (sandboxMode) {
        setChain({ state: 'valid', count: auditLogs.length });
        notify('success', 'Hash-chain integrity verified.');
        return;
      }
      const res = await api.verifyAuditChain();
      const valid = res.ok ?? res.valid ?? false;
      setChain({ state: valid ? 'valid' : 'broken', count: res.entries ?? res.count ?? auditLogs.length });
      notify(
        valid ? 'success' : 'error',
        valid
          ? 'Audit hash chain verified.'
          : `Audit chain verification failed${res.error ? `: ${res.error}` : '.'}`,
      );
    } catch (err) {
      notify('error', err instanceof Error ? err.message : 'Audit verification failed');
    }
  };

  const handleRotateDek = async () => {
    try {
      const updated = sandboxMode
        ? {
            ...keyInfo,
            activeVersion: keyInfo.activeVersion + 1,
            lastRotatedAt: 'just now',
            wrappedDekFingerprint: `sha256:rotated-v${keyInfo.activeVersion + 1}`,
          }
        : await api.rotateTenantDek();
      setKeyInfo(updated);
      recordAudit('kms.dek.rotated', `v${updated.activeVersion}`);
      notify('success', `Tenant DEK rotated to version ${updated.activeVersion}.`);
    } catch (err) {
      notify('error', err instanceof Error ? err.message : 'Key rotation failed');
    }
  };

  const handleOpenBillingPortal = async () => {
    if (sandboxMode) {
      notify('info', 'Sandbox: Stripe Customer Billing Portal ready.');
      return;
    }
    try {
      const res = await api.openBillingPortal();
      const safe = sanitizeExternalUrl(res.checkoutUrl);
      if (!safe) throw new Error('Blocked unsafe Stripe Billing Portal URL');
      window.location.assign(safe);
    } catch (err) {
      notify('error', err instanceof Error ? err.message : 'Failed to open billing portal');
    }
  };

  const vmsUp = boatVms.filter((vm) => vm.tunnelState === 'connected_mtls').length;
  // The server says `none` (or nothing) until a subscription exists.
  const subscribed = Boolean(billing.subscriptionStatus) && billing.subscriptionStatus !== 'none';
  // A cancelled or never-completed subscription can start a new checkout.
  const canCheckout = !subscribed || ['canceled', 'incomplete'].includes(billing.subscriptionStatus ?? '');
  const seatsOver = billing.seatsIncluded > 0 && billing.seatsActive > billing.seatsIncluded;

  return (
    <>
      <PageHead title="Admin" />

      <div className="tabs" role="tablist">
        {SECTIONS.map(([id, label]) => (
          <button
            key={id}
            type="button"
            role="tab"
            aria-selected={subTab === id}
            className={`tab${subTab === id ? ' on' : ''}`}
            onClick={() => navigate('admin', id)}
          >
            {label}
          </button>
        ))}
      </div>

      {subTab === 'sso' && <IdentitySection />}

      {subTab === 'vms' && (
        <>
          <div className="stats">
            <Stat label="Enrolled" value={boatVms.length} sub="Remote VMs" />
            <Stat
              label="Connected"
              value={vmsUp}
              tone={vmsUp > 0 ? 'ok' : 'plain'}
              sub="online"
            />
            <Stat
              label="Metered this month"
              value={
                <>
                  {boatVms
                    .filter((vm) => vm.kind !== 'desktop')
                    .reduce((acc, vm) => acc + vm.meteredHoursMonth, 0)
                    .toFixed(1)}
                  <small> h</small>
                </>
              }
              sub="across the fleet"
            />
            <Stat label="Cert TTL" value="≤ 24 h" sub="auto-renewed" />
          </div>

          <Panel title="Managed VM fleet">
            {boatVms.length === 0 ? (
              <Empty title="No remote VMs enrolled" icon="vm" variant="canvas">
                Enrolled remote VMs appear here with their status and usage.
              </Empty>
            ) : (
              <div className="tbl-wrap">
                <table className="tbl">
                  <thead>
                    <tr>
                      <th>VM</th>
                      <th>Assigned to</th>
                      <th>KiCad</th>
                      <th>Tunnel</th>
                      <th>Cert expires</th>
                      <th className="r">Idle</th>
                      <th className="r">Metered</th>
                      <th className="r">Control</th>
                    </tr>
                  </thead>
                  <tbody>
                    {boatVms.map((vm) => {
                      const desktop = vm.kind === 'desktop';
                      return (
                        <tr key={vm.id}>
                          <td>
                            <div className="cell-main">
                              {vm.name}
                              {desktop && (
                                <>
                                  {' '}
                                  <Tag>Desktop hub</Tag>
                                </>
                              )}
                            </div>
                            <div className="cell-sub">{desktop ? 'Linked on sign-in' : vm.region}</div>
                          </td>
                          <td className="dim">{vm.assignedUserEmail || <span className="faint">unassigned</span>}</td>
                          <td>{desktop ? <span className="faint">—</span> : vm.kicadVersion}</td>
                          <td>
                            {desktop ? (
                              <Status tone={vm.tunnelState === 'connected_mtls' ? 'ok' : 'idle'}>
                                {vm.tunnelState === 'connected_mtls' ? 'connected' : 'away'}
                              </Status>
                            ) : (
                              <Status
                                tone={
                                  vm.tunnelState === 'connected_mtls'
                                    ? 'ok'
                                    : vm.tunnelState === 'waking'
                                      ? 'accent'
                                      : 'idle'
                                }
                                pulse={vm.tunnelState === 'waking'}
                              >
                                {vm.tunnelState}
                              </Status>
                            )}
                          </td>
                          <td className="faint nowrap">{fmtTime(vm.certExpiresAt)}</td>
                          <td className="num r">{desktop ? <span className="faint">—</span> : `${vm.idleMinutes} min`}</td>
                          <td className="num r">
                            {desktop ? (
                              <span className="faint">Unmetered</span>
                            ) : (
                              `${vm.meteredHoursMonth.toFixed(1)} h`
                            )}
                          </td>
                          <td className="r shrink">
                            {desktop ? (
                              unlinking === vm.id ? (
                                <div className="row tight nowrap">
                                  <button
                                    type="button"
                                    className="btn btn-danger btn-sm"
                                    onClick={() => void handleUnlinkDesktop(vm)}
                                  >
                                    Unlink desktop hub
                                  </button>
                                  <button type="button" className="btn btn-sm" onClick={() => setUnlinking(null)}>
                                    Cancel
                                  </button>
                                </div>
                              ) : (
                                <button
                                  type="button"
                                  className="btn btn-ghost btn-sm"
                                  aria-label={`Unlink ${vm.name}`}
                                  onClick={() => setUnlinking(vm.id)}
                                >
                                  Unlink
                                </button>
                              )
                            ) : vm.tunnelState === 'stopped' ? (
                              <button
                                type="button"
                                className="btn btn-sm"
                                onClick={() => void handleToggleVm(vm.id, 'wake')}
                              >
                                Wake VM
                              </button>
                            ) : (
                              <button
                                type="button"
                                className="btn btn-sm"
                                onClick={() => void handleToggleVm(vm.id, 'stop')}
                              >
                                Stop VM
                              </button>
                            )}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </Panel>
        </>
      )}

      {subTab === 'llm' && <LlmPolicySection />}

      {subTab === 'gates' && (
        <div className="cols-2">
          <GatesPanel />
          <ApprovalQueue />
        </div>
      )}

      {subTab === 'bridges' && <BridgesPanel />}

      {subTab === 'billing' && (
        <>
          <div className="stats">
            <Stat
              label="Plan"
              value={<span className="stat-text">{billed ? billing.planName : 'Not billed'}</span>}
              sub={!billed ? 'this server does not bill' : subscribed ? humanize(billing.subscriptionStatus ?? '') : 'no subscription yet'}
            />
            <Stat
              label="Seats"
              value={
                <>
                  {billing.seatsActive}
                  {billed && <small> / {billing.seatsIncluded} included</small>}
                </>
              }
              tone={billed && seatsOver ? 'warn' : 'plain'}
              sub={billed && seatsOver ? 'over the included count' : 'active members'}
            />
            <Stat
              label="VM hours"
              value={
                <>
                  {billing.vmHoursThisCycle}
                  <small> h</small>
                </>
              }
              sub="this cycle"
            />
            <Stat
              label="Est. invoice"
              value={usd(billing.estimatedInvoiceUsd)}
              sub={
                billing.currentPeriodEnd
                  ? `period ends ${fmtTime(billing.currentPeriodEnd)}`
                  : 'this cycle'
              }
            />
          </div>

          {billed ? (
            <Panel
              title="Subscription"
              meta="Stripe"
              actions={
                <button
                  type="button"
                  className="btn btn-primary btn-sm"
                  onClick={() => void handleOpenBillingPortal()}
                >
                  Open Stripe Billing Portal
                </button>
              }
            >
              <dl className="kv flush wide">
                <dt>Stripe customer</dt>
                <dd className={billing.stripeCustomerLinked ? 'c-ok' : 'faint'}>
                  {billing.stripeCustomerLinked ? 'linked' : 'not linked'}
                </dd>
                <dt>Subscription</dt>
                <dd>{subscribed ? humanize(billing.subscriptionStatus ?? '') : 'none'}</dd>
                <dt>Plan</dt>
                <dd>
  <BillingPlans
                    sandboxMode={sandboxMode}
                    subscribed={!canCheckout}
                    seatsActive={billing.seatsActive}
                    notify={notify}
                  />
                </dd>
                <dt>Order mailboxes</dt>
                <dd>
                  {mailConnectors.length === 0
                    ? 'none connected'
                    : mailConnectors.map((m) => m.mailboxEmail).join(', ')}
                </dd>
              </dl>
            </Panel>
          ) : (
            <Panel title="Subscription">
              <div className="panel-note">
                This server does not bill, so there is no subscription to manage and nothing is charged. VM hours are
                still counted, and the monthly VM-minute limit still applies.
              </div>
              <dl className="kv flush wide">
                <dt>Order mailboxes</dt>
                <dd>
                  {mailConnectors.length === 0
                    ? 'none connected'
                    : mailConnectors.map((m) => m.mailboxEmail).join(', ')}
                </dd>
              </dl>
            </Panel>
          )}
        </>
      )}

      {subTab === 'audit' && (
        <>
          <Panel
            title="Tenant encryption key"
            actions={
              <button
                type="button"
                className="btn btn-primary btn-sm"
                onClick={() => void handleRotateDek()}
              >
                Rotate Tenant DEK
              </button>
            }
          >
            <dl className="kv flush wide">
              <dt>Active DEK</dt>
              <dd>{keyInfo.activeVersion > 0 ? `v${keyInfo.activeVersion}` : '—'}</dd>
              <dt>Key provider</dt>
              <dd>
                {keyInfo.provider}
                {keyInfo.kekId ? ` · ${keyInfo.kekId}` : ''}
              </dd>
              <dt>Wrapped DEK fingerprint</dt>
              <dd>{keyInfo.wrappedDekFingerprint || '—'}</dd>
              <dt>Last rotated</dt>
              <dd>{fmtTime(keyInfo.lastRotatedAt)}</dd>
            </dl>
          </Panel>

          <AuditLogPanel
            actions={
              <>
                <Status
                  tone={chain.state === 'valid' ? 'ok' : chain.state === 'broken' ? 'bad' : 'idle'}
                >
                  {chain.state === 'valid'
                    ? `chain verified · ${chain.count ?? auditLogs.length} entries`
                    : chain.state === 'broken'
                      ? 'chain mismatch'
                      : 'not verified this session'}
                </Status>
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={() => void handleVerifyAuditChain()}
                >
                  Verify Chain
                </button>
              </>
            }
          />
        </>
      )}
    </>
  );
};
