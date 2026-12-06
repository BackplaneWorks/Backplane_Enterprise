import React from 'react';
import { Status, Tag } from '../../components/ui';
import {
  CATEGORY_META,
  SEAT_TIER_LABELS,
} from '../../lib/permissions';
import { personName } from '../../lib/format';
import { roleLabel } from '../../lib/rbac';
import type {
  CapabilityDefinition,
  EffectiveCapability,
  OrgUser,
  OverrideState,
  UserPermissionRecord,
} from '../../types/domain';

interface EffectiveInspectorProps {
  user: OrgUser;
  record: UserPermissionRecord;
  capability: CapabilityDefinition;
  effective: EffectiveCapability;
  isLockedLastAdmin: boolean;
  onSetOverride: (state: OverrideState) => void;
  onClose: () => void;
}

/**
 * Precedence chain inspector: explains exactly why a user is Allowed or Denied
 * for a capability, showing all 4 evaluation layers in fail-closed order.
 */
export const EffectiveInspector: React.FC<EffectiveInspectorProps> = ({
  user,
  record,
  capability,
  effective,
  isLockedLastAdmin,
  onSetOverride,
  onClose,
}) => {
  const layers = [
    {
      step: '01',
      name: 'Org Hard-Deny Policy',
      active: effective.source === 'org_hard_deny',
      status: effective.orgHardDenied ? 'DENY (LOCKED)' : 'No hard-deny',
      tone: effective.orgHardDenied ? ('bad' as const) : ('idle' as const),
      detail: effective.orgHardDenied
        ? `${effective.orgHardDenyReason ?? 'Disabled organization-wide.'} Per-user allow overrides cannot bypass this rule.`
        : 'This capability is not hard-blocked at the organization level.',
    },
    {
      step: '02',
      name: `Seat Tier (${SEAT_TIER_LABELS[record.seatTier].badge})`,
      active: effective.source === 'seat_tier',
      status: effective.seatTierAllowed ? 'Permitted by tier' : 'DENY (BOT TIER)',
      tone: effective.seatTierAllowed ? ('idle' as const) : ('warn' as const),
      detail: effective.seatTierAllowed
        ? record.seatTier === 'full'
          ? 'Full Enterprise seat ($49/mo) supports all workspace capabilities.'
          : 'This capability is included in the Persistent Bot tier ($5/mo).'
        : 'Requires a Full Enterprise seat ($49/mo). Upgrade the user tier to unlock.',
    },
    {
      step: '03',
      name: 'Per-User Override',
      active: effective.source === 'user_override',
      status:
        effective.state === 'inherit'
          ? 'Not set (inherit)'
          : effective.state === 'allow'
            ? 'ALLOW OVERRIDE'
            : 'DENY OVERRIDE',
      tone:
        effective.state === 'allow'
          ? ('ok' as const)
          : effective.state === 'deny'
            ? ('bad' as const)
            : ('idle' as const),
      detail:
        effective.state === 'inherit'
          ? 'No per-user override is active; evaluation falls through to role default.'
          : `Explicitly set to ${effective.state.toUpperCase()}${
              effective.updatedBy ? ` by ${effective.updatedBy}` : ''
            }${effective.updatedAt ? ` on ${effective.updatedAt}` : ''}${
              effective.overrideReason ? ` — "${effective.overrideReason}"` : ''
            }.`,
    },
    {
      step: '04',
      name: `Role Default (${roleLabel(record.role)})`,
      active: effective.source === 'role_default',
      status: effective.roleDefault ? 'ALLOW (DEFAULT)' : 'DENY (DEFAULT)',
      tone: effective.roleDefault ? ('ok' as const) : ('idle' as const),
      detail: `${roleLabel(record.role)} ${
        effective.roleDefault ? 'grants' : 'does not grant'
      } ${capability.key} by default. Unknown capabilities fail closed.`,
    },
  ];

  const cannotAllow = effective.orgHardDenied || !effective.seatTierAllowed;
  const cannotDeny = isLockedLastAdmin && capability.key === 'admin:manage';

  return (
    <div
      className="modal-backdrop"
      role="dialog"
      aria-modal="true"
      aria-label={`Effective permission inspector for ${capability.label}`}
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div className="modal perm-modal">
        <header className="modal-head">
          <div>
            <div className="eyebrow">Effective Permission Inspector</div>
            <h2 className="modal-title">
              {capability.label}{' '}
              <code className="perm-code-inline">{capability.key}</code>
            </h2>
          </div>
          <button type="button" className="btn btn-ghost btn-sm" onClick={onClose}>
            Close
          </button>
        </header>

        <div className="modal-body stack">
          <div className="perm-inspect-summary">
            <div className="perm-inspect-who">
              <span className="dim">Member</span>
              <strong>{personName(user.displayName, user.email)}</strong>
              <span className="faint mono sm">{user.email}</span>
            </div>
            <div className="perm-inspect-verdict">
              <span className="dim">Effective decision</span>
              <div className="row tight">
                <Status tone={effective.allowed ? 'ok' : 'bad'}>
                  {effective.allowed ? 'Allowed' : 'Denied'}
                </Status>
                <Tag tone={effective.source === 'user_override' ? 'accent' : effective.source === 'org_hard_deny' ? 'bad' : 'plain'}>
                  {effective.source.replace(/_/g, ' ')}
                </Tag>
              </div>
            </div>
          </div>

          <p className="prose dim">{effective.reason}</p>

          <div className="perm-ladder" aria-label="Evaluation precedence chain">
            <div className="field-cap">Fail-closed precedence order (first match wins)</div>
            {layers.map((layer) => (
              <div
                key={layer.step}
                className={`perm-ladder-row${layer.active ? ' winning' : ''}`}
              >
                <span className="perm-ladder-step mono">{layer.step}</span>
                <div className="perm-ladder-main">
                  <div className="perm-ladder-top">
                    <span className="cell-main">{layer.name}</span>
                    <div className="row tight">
                      {layer.active && <Tag tone="accent">Deciding rule</Tag>}
                      <Status tone={layer.tone}>{layer.status}</Status>
                    </div>
                  </div>
                  <div className="cell-sub">{layer.detail}</div>
                </div>
              </div>
            ))}
          </div>

          {!effective.allowed && (
            <div className="perm-denial-preview" role="region" aria-label="User-facing denial message">
              <div className="field-cap">What {personName(user.displayName, user.email)} sees if attempted</div>
              <div className="perm-denial-box">
                <Status tone="bad">Blocked by policy</Status>
                <p className="prose">{capability.denialHint}</p>
                <span className="mono sm faint">
                  capability={capability.key} · source={effective.source} · category={CATEGORY_META[capability.category].shortLabel}
                </span>
              </div>
            </div>
          )}

          <div className="perm-inspect-actions">
            <span className="field-cap">Quick override</span>
            <div className="seg" role="group" aria-label={`Set override for ${capability.key}`}>
              <button
                type="button"
                className={effective.state === 'inherit' ? 'on' : ''}
                onClick={() => onSetOverride('inherit')}
              >
                Inherit ({effective.roleDefault ? 'Allow' : 'Deny'})
              </button>
              <button
                type="button"
                className={effective.state === 'allow' ? 'on' : ''}
                disabled={cannotAllow}
                title={
                  effective.orgHardDenied
                    ? 'Cannot override an org hard-deny'
                    : !effective.seatTierAllowed
                      ? 'Upgrade to Full Enterprise Seat ($49/mo) first'
                      : undefined
                }
                onClick={() => onSetOverride('allow')}
              >
                Allow
              </button>
              <button
                type="button"
                className={effective.state === 'deny' ? 'on' : ''}
                disabled={cannotDeny}
                title={cannotDeny ? 'Cannot revoke admin:manage from the last active Org Admin' : undefined}
                onClick={() => onSetOverride('deny')}
              >
                Deny
              </button>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};
