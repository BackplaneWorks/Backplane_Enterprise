import React, { useState } from 'react';
import { api } from '../api/endpoints';
import { BridgesPanel } from '../components/BridgesPanel';
import { Empty, PageHead, Panel, Stat, Status } from '../components/ui';
import { useSession } from '../context/SessionContext';
import { fmtTime, humanize, usd } from '../lib/format';
import { sanitizeExternalUrl } from '../lib/safeUrl';
import type { AdminSection } from '../types/domain';

const SECTIONS: Array<[AdminSection, string]> = [
  ['llm', 'LLM Policy & ZDR'],
  ['sso', 'SSO & RBAC'],
  ['vms', 'Boat VMs'],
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
            ? `Wake requested for ${updated.name ?? vmId}. It connects over outbound mTLS once booted.`
            : `Boat VM ${updated.name ?? vmId} stopped.`,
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
      notify('success', `Boat VM ${vmId} ${action === 'wake' ? 'connected via outbound mTLS' : 'stopped'}.`);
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
  const [seatCount, setSeatCount] = useState<number | null>(null);
  const seatsWanted = seatCount ?? Math.max(billing.seatsActive, billing.seatsIncluded, 1);

  const handleSeatsCheckout = async (e: React.FormEvent) => {
    e.preventDefault();
    if (sandboxMode) {
      notify('info', `Sandbox: Stripe Checkout would open for ${seatsWanted} seats.`);
      return;
    }
    try {
      const res = await api.startSeatsCheckout(seatsWanted);
      const safe = sanitizeExternalUrl(res.checkoutUrl);
      if (!safe) throw new Error('Blocked unsafe Stripe Checkout URL');
      window.location.assign(safe);
    } catch (err) {
      notify('error', err instanceof Error ? err.message : 'Could not start checkout');
    }
  };

  // The server says `none` (or nothing) until a subscription exists.
  const subscribed = Boolean(billing.subscriptionStatus) && billing.subscriptionStatus !== 'none';
  const seatsOver = billing.seatsIncluded > 0 && billing.seatsActive > billing.seatsIncluded;

  return (
    <>
      <PageHead
        num="05"
        eyebrow="Admin"
        title="Enterprise Admin Console"
        sub="Identity and roles, the Boat VM fleet, LLM routing policy, human approval gates, bridges, billing, tenant keys and the hash-chained audit log."
      />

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
            <Stat label="Enrolled" value={boatVms.length} sub="managed KiCad seats" />
            <Stat
              label="On mTLS"
              value={vmsUp}
              tone={vmsUp > 0 ? 'ok' : 'plain'}
              sub="outbound tunnels up"
            />
            <Stat
              label="Metered this month"
              value={
                <>
                  {boatVms.reduce((acc, vm) => acc + vm.meteredHoursMonth, 0).toFixed(1)}
                  <small> h</small>
                </>
              }
              sub="across the fleet"
            />
            <Stat label="Client cert TTL" value="≤ 24 h" sub="auto-renewed by the VM" />
          </div>

          <Panel title="Managed VM fleet" meta="outbound mTLS relay · no inbound ports">
            {boatVms.length === 0 ? (
              <Empty title="No Boat VMs enrolled" icon="vm" variant="canvas">
                A Boat VM is a managed KiCad seat that dials out to the relay over mTLS, so nothing
                listens on your network. Once the operator enrolls one for a member it appears here
                with its tunnel state, certificate expiry and metered hours.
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
                    {boatVms.map((vm) => (
                      <tr key={vm.id}>
                        <td>
                          <div className="cell-main">{vm.name}</div>
                          <div className="cell-sub">{vm.region}</div>
                        </td>
                        <td className="dim">{vm.assignedUserEmail}</td>
                        <td>{vm.kicadVersion}</td>
                        <td>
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
                        </td>
                        <td className="faint nowrap">{fmtTime(vm.certExpiresAt)}</td>
                        <td className="num r">{vm.idleMinutes} min</td>
                        <td className="num r">{vm.meteredHoursMonth.toFixed(1)} h</td>
                        <td className="r shrink">
                          {vm.tunnelState === 'stopped' ? (
                            <button
                              type="button"
                              className="btn btn-success btn-sm"
                              onClick={() => void handleToggleVm(vm.id, 'wake')}
                            >
                              Wake VM
                            </button>
                          ) : (
                            <button
                              type="button"
                              className="btn btn-danger btn-sm"
                              onClick={() => void handleToggleVm(vm.id, 'stop')}
                            >
                              Stop VM
                            </button>
                          )}
                        </td>
                      </tr>
                    ))}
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
              value={<span className="stat-text">{billing.planName}</span>}
              sub={subscribed ? humanize(billing.subscriptionStatus ?? '') : 'no subscription yet'}
            />
            <Stat
              label="Seats"
              value={
                <>
                  {billing.seatsActive}
                  <small> / {billing.seatsIncluded} included</small>
                </>
              }
              tone={seatsOver ? 'warn' : 'plain'}
              sub={seatsOver ? 'over the included count' : 'active members'}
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
              <dt>Seats</dt>
              <dd>
                <form className="row tight" onSubmit={(e) => void handleSeatsCheckout(e)}>
                  <input
                    className="input mono w-qty"
                    type="number"
                    min={1}
                    max={10000}
                    aria-label="Seats to subscribe"
                    value={seatsWanted}
                    onChange={(e) => setSeatCount(Math.min(10000, Math.max(1, Number(e.target.value) || 1)))}
                  />
                  <button type="submit" className="btn btn-sm">
                    {subscribed ? 'Change seats' : 'Subscribe'}
                  </button>
                  <span className="dim">
                    {billing.seatsActive} active member{billing.seatsActive === 1 ? '' : 's'} · opens Stripe Checkout
                  </span>
                </form>
              </dd>
              <dt>Order mailboxes</dt>
              <dd>
                {mailConnectors.length === 0
                  ? 'none connected'
                  : mailConnectors.map((m) => m.mailboxEmail).join(', ')}
              </dd>
            </dl>
          </Panel>
        </>
      )}

      {subTab === 'audit' && (
        <>
          <Panel
            title="Tenant encryption key"
            meta="envelope encryption"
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
