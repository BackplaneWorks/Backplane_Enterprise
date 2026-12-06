import React, { useState } from 'react';
import { Status, Tag } from '../../components/ui';
import type { PermissionDiffItem } from '../../lib/permissions';

interface PermissionDiffModalProps {
  title: string;
  subtitle: string;
  diffs: PermissionDiffItem[];
  busy: boolean;
  onConfirm: (reason: string) => Promise<void>;
  onCancel: () => void;
}

/**
 * Confirmation modal before persisting permission or quota changes.
 * Displays exact before -> after diffs, flags sensitive escalations,
 * warns when API tokens will be revoked, and captures an audit reason.
 */
export const PermissionDiffModal: React.FC<PermissionDiffModalProps> = ({
  title,
  subtitle,
  diffs,
  busy,
  onConfirm,
  onCancel,
}) => {
  const [reason, setReason] = useState('');
  const hasSensitive = diffs.some((d) => d.sensitive);
  const hasPrivilegeDrop = diffs.some((d) => d.privilegeDrop);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    await onConfirm(reason.trim());
  };

  return (
    <div
      className="modal-backdrop"
      role="dialog"
      aria-modal="true"
      aria-label={title}
      onClick={(e) => {
        if (e.target === e.currentTarget && !busy) onCancel();
      }}
    >
      <form className="modal perm-modal" onSubmit={(e) => void handleSubmit(e)}>
        <header className="modal-head">
          <div className="perm-modal-head-text">
            <div className="eyebrow">Review Permission Changes</div>
            <h2 className="modal-title break-soft">{title}</h2>
            <div className="cell-sub break">{subtitle}</div>
          </div>
          <button type="button" className="btn btn-ghost btn-sm" disabled={busy} onClick={onCancel}>
            Cancel
          </button>
        </header>

        <div className="modal-body stack">
          {hasSensitive && (
            <div className="perm-alert warn" role="alert">
              <Status tone="warn">Sensitive privilege escalation</Status>
              <p className="prose">
                This update grants one or more high-impact capabilities (such as admin, secrets,
                shell execution, or part/order approval). Verify the target member and record an
                audit reason below.
              </p>
            </div>
          )}

          {hasPrivilegeDrop && (
            <div className="perm-alert info">
              <Status tone="accent">Immediate enforcement</Status>
              <p className="prose">
                Reducing permissions revokes the member’s active API tokens and pushes an updated
                policy snapshot to connected clients immediately.
              </p>
            </div>
          )}

          <div className="tbl-wrap perm-diff-table-wrap">
            <table className="tbl">
              <thead>
                <tr>
                  <th>Setting / Capability</th>
                  <th>Before</th>
                  <th>After</th>
                </tr>
              </thead>
              <tbody>
                {diffs.map((d) => (
                  <tr key={d.id}>
                    <td>
                      <div className="row tight">
                        <span className="cell-main">{d.label}</span>
                        {d.sensitive && <Tag tone="warn">Sensitive</Tag>}
                      </div>
                      <div className="cell-sub">{d.category}</div>
                    </td>
                    <td className="mono sm dim">{d.before}</td>
                    <td className={`mono sm ${d.privilegeDrop ? 'c-bad' : d.privilegeGain ? 'c-ok' : 'c-accent'}`}>
                      {d.after}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          <label className="field">
            <span className="field-cap">
              Audit reason {hasSensitive ? '(recommended for sensitive changes)' : '(optional)'}
            </span>
            <input
              className="input"
              maxLength={240}
              placeholder="e.g. Grant part release access for rev4 tapeout window"
              value={reason}
              onChange={(e) => setReason(e.target.value)}
            />
            <span className="field-hint">
              Written to the tamper-evident, hash-chained organization audit log.
            </span>
          </label>
        </div>

        <footer className="modal-foot">
          <button type="button" className="btn btn-sm" disabled={busy} onClick={onCancel}>
            Back to editor
          </button>
          <button type="submit" className="btn btn-primary btn-sm" disabled={busy}>
            {busy ? 'Applying…' : `Apply ${diffs.length} change${diffs.length === 1 ? '' : 's'}`}
          </button>
        </footer>
      </form>
    </div>
  );
};
