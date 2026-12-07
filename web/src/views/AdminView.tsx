import React, { useEffect, useState } from 'react';
import { billingApi } from '../api/billing';
import { api } from '../api/endpoints';
import { BillingPlans } from '../components/BillingPlans';
import { BridgesPanel } from '../components/BridgesPanel';
import { PageHead, Panel, Stat, Status } from '../components/ui';
import { useSession } from '../context/SessionContext';
import { fmtTime, humanize, usd } from '../lib/format';
import { normalizeSeatTier } from '../lib/permissions';
import { useActiveInView } from '../lib/scrollActive';
import { sanitizeExternalUrl } from '../lib/safeUrl';
import type { AdminSection } from '../types/domain';

const SECTIONS: Array<[AdminSection, string]> = [
  ['sso', 'Members & SSO'],
  ['permissions', 'Permissions'],
  ['llm', 'Models'],
  ['mcp', 'MCP & Skills'],
  ['gates', 'Approvals'],
  ['bridges', 'Bridges'],
  ['billing', 'Billing'],
  ['audit', 'Audit & keys'],
];

type ChainState = 'unchecked' | 'valid' | 'broken';

import { ApprovalQueue, GatesPanel } from './admin/Approvals';
import { AuditLogPanel } from './admin/AuditSection';
import { IdentitySection } from './admin/IdentitySection';
import { LlmPolicySection } from './admin/LlmPolicySection';
import { McpSkillsAdminSection } from './admin/McpSkillsAdminSection';
import { PermissionsSection } from './admin/PermissionsSection';

export const AdminView: React.FC = () => {
  const {
    adminSection: subTab,
    navigate,
    sandboxMode,
    users,
    billing,
    auditLogs,
    keyInfo,
    setKeyInfo,
    notify,
    recordAudit,
  } = useSession();

  const tabsRef = useActiveInView<HTMLDivElement>(subTab);
  const [chain, setChain] = useState<{ state: ChainState; count?: number }>({ state: 'unchecked' });
  // Whether this server bills at all: one that does not has no subscription to manage.
  const [billed, setBilled] = useState(true);
  useEffect(() => {
    if (sandboxMode) return;
    billingApi
      .status()
      .then((st) => setBilled(st.enforced))
      .catch(() => setBilled(true));
  }, [sandboxMode]);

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

  // The server says `none` (or nothing) until a subscription exists.
  const subscribed = Boolean(billing.subscriptionStatus) && billing.subscriptionStatus !== 'none';
  // A cancelled or never-completed subscription can start a new checkout.
  const canCheckout = !subscribed || ['canceled', 'incomplete'].includes(billing.subscriptionStatus ?? '');
  const seatsOver = billing.seatsIncluded > 0 && billing.seatsActive > billing.seatsIncluded;
  const fullSeatCount = users.filter((u) => u.status !== 'suspended' && normalizeSeatTier(u.seatTier) === 'enterprise_full').length;
  const botOnlySeatCount = users.filter((u) => u.status !== 'suspended' && normalizeSeatTier(u.seatTier) === 'bot_only').length;
  const seatBreakdown =
    users.length > 0
      ? `${fullSeatCount} full ($49/mo) · ${botOnlySeatCount} bot-only ($5/mo)`
      : 'active members';

  return (
    <>
      <PageHead title="Admin" />

      <div className="tabs" role="tablist" aria-label="Admin sections" ref={tabsRef}>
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

      {subTab === 'permissions' && <PermissionsSection />}

      {subTab === 'llm' && <LlmPolicySection />}

      {subTab === 'mcp' && <McpSkillsAdminSection />}

      {subTab === 'gates' && (
        <div className="cols-2">
          <ApprovalQueue />
          <GatesPanel />
        </div>
      )}

      {subTab === 'bridges' && <BridgesPanel />}

      {subTab === 'billing' && (
        <>
          <div className="stats">
            <Stat
              label="Plan"
              value={<span className="stat-text">{billed ? billing.planName : 'Not billed'}</span>}
              sub={
                !billed
                  ? 'this server does not bill'
                  : subscribed
                    ? humanize(billing.subscriptionStatus ?? '')
                    : 'no subscription yet'
              }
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
              sub={billed && seatsOver ? `over the included count · ${seatBreakdown}` : seatBreakdown}
            />
            <Stat
              label="Cloud Hub hours"
              value={
                <>
                  {billing.vmHoursThisCycle}
                  <small> h</small>
                </>
              }
              sub="this cycle"
            />
            {billed && (
              <Stat
                label="Est. invoice"
                value={usd(billing.estimatedInvoiceUsd)}
                sub={
                  billing.currentPeriodEnd
                    ? `period ends ${fmtTime(billing.currentPeriodEnd)}`
                    : 'this cycle'
                }
              />
            )}
          </div>

          {/* One job per state: subscribe when there is nothing, otherwise manage it in Stripe. */}
          {!billed ? (
            <Panel title="Subscription">
              <div className="panel-note">
                Nothing is charged. Cloud Hub hours are still counted, and the monthly limit still applies.
              </div>
            </Panel>
          ) : canCheckout ? (
            <Panel title="Subscribe" meta="Stripe Checkout">
              <div className="panel-body">
                <BillingPlans
                  sandboxMode={sandboxMode}
                  subscribed={false}
                  seatsActive={billing.seatsActive}
                  notify={notify}
                />
              </div>
              {billing.stripeCustomerLinked && (
                <div className="panel-foot">
                  <span>Past invoices and cards</span>
                  <button type="button" className="btn btn-ghost btn-sm" onClick={() => void handleOpenBillingPortal()}>
                    Open Stripe Billing Portal
                  </button>
                </div>
              )}
            </Panel>
          ) : (
            <Panel
              title="Subscription"
              actions={
                <button type="button" className="btn btn-primary btn-sm" onClick={() => void handleOpenBillingPortal()}>
                  Open Stripe Billing Portal
                </button>
              }
            >
              <div className="panel-note">Change plan or seats, update cards and download invoices in Stripe.</div>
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
                className="btn btn-sm"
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
