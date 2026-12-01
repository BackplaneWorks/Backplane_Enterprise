import React, { useState } from 'react';
import { apiRequest } from '../../api/client';
import { Panel } from '../../components/ui';
import { useSession } from '../../context/SessionContext';
import { errText } from './shared';

interface DeleteResult {
  deleted: boolean;
  workspaceClosed: boolean;
  tombstone: boolean;
}

/** Workspace → Account: download your data, or delete your account. */
export const AccountSection: React.FC = () => {
  const { principal, notify, signOut, sandboxMode } = useSession();
  const [exporting, setExporting] = useState(false);
  const [deleting, setDeleting] = useState(false);
  const [confirm, setConfirm] = useState('');
  const [busy, setBusy] = useState(false);
  const [problem, setProblem] = useState<string | null>(null);

  if (!principal) return null;
  const matches = confirm.trim().toLowerCase() === principal.email.toLowerCase();

  const handleExport = async () => {
    if (sandboxMode) {
      notify('info', 'Data export is not available in the sandbox.');
      return;
    }
    setExporting(true);
    try {
      const doc = await apiRequest<unknown>('/v1/me/export');
      const blob = new Blob([JSON.stringify(doc, null, 2)], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = 'backplane-account-export.json';
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
    } catch (err) {
      notify('error', errText(err, 'Could not export your data'));
    } finally {
      setExporting(false);
    }
  };

  const handleDelete = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!matches || sandboxMode) return;
    setBusy(true);
    setProblem(null);
    try {
      const res = await apiRequest<DeleteResult>('/v1/me', { method: 'DELETE', body: { confirm: confirm.trim() } });
      notify('success', res.workspaceClosed ? 'Your account and workspace are deleted.' : 'Your account is deleted.');
      await signOut();
    } catch (err) {
      setProblem(errText(err, 'Could not delete your account'));
    } finally {
      setBusy(false);
    }
  };

  return (
    <>
      <Panel title="Your data">
        <div className="panel-note">
          Download a copy of your profile, organisation membership, sign-in credentials (names and dates, never the
          secrets), settings backup, devices and your own activity.
        </div>
        <div className="panel-body row">
          <button type="button" className="btn btn-sm" disabled={exporting} onClick={() => void handleExport()}>
            {exporting ? 'Preparing…' : 'Download my data'}
          </button>
        </div>
      </Panel>

      <Panel title="Delete account">
        <div className="panel-note">
          Deletes your account, sessions, tokens, devices and settings backup. This cannot be undone. Records your
          organisation keeps (orders, parts, reviews) stay with the organisation without your name or address. If
          you are the only member, your workspace is deleted too; cancel any subscription and stop your remote hubs
          first. If you are the only admin of a team, make someone else an admin first.
        </div>
        {!deleting ? (
          <div className="panel-body row">
            <button type="button" className="btn btn-sm btn-danger" onClick={() => setDeleting(true)}>
              Delete my account…
            </button>
          </div>
        ) : (
          <form className="panel-body stack inset-form" onSubmit={(e) => void handleDelete(e)}>
            <label className="field">
              <span className="field-cap">Type {principal.email} to confirm</span>
              <input
                className="input"
                autoComplete="off"
                spellCheck={false}
                value={confirm}
                onChange={(e) => setConfirm(e.target.value)}
                aria-invalid={confirm.length > 0 && !matches}
              />
            </label>
            {problem && (
              <div className="field-hint" role="alert">
                {problem}
              </div>
            )}
            <div className="row">
              <button type="submit" className="btn btn-sm btn-danger" disabled={busy || !matches || sandboxMode}>
                {busy ? 'Deleting…' : 'Delete my account permanently'}
              </button>
              <button
                type="button"
                className="btn btn-sm"
                onClick={() => {
                  setDeleting(false);
                  setConfirm('');
                  setProblem(null);
                }}
              >
                Cancel
              </button>
            </div>
          </form>
        )}
      </Panel>
    </>
  );
};
