import React, { useEffect, useState } from 'react';
import type { RevealedSecret, SecretScope, VaultSecret } from '../../api/workspace';
import { Empty, Panel, Tag } from '../../components/ui';
import { useSession } from '../../context/SessionContext';
import { fmtTime } from '../../lib/format';
import { hasPermission, roleLabel } from '../../lib/rbac';
import type { Role } from '../../types/domain';
import { copyText, errText, LoadError, RolePicker, useLoad, useWorkspaceApi } from './shared';

/** Seconds a revealed value stays on screen. */
const REVEAL_SECONDS = 30;
const NAME_RE = /^[a-z0-9][a-z0-9._-]{0,63}$/;

type RowMode = { id: string; kind: 'rotate' | 'share' | 'delete' } | null;

/** Workspace → Vault: org secrets shared by role, and personal secrets only their owner can read. */
export const VaultSection: React.FC = () => {
  const { principal, notify, recordAudit } = useSession();
  const ws = useWorkspaceApi();
  const canManageOrg = hasPermission(principal, 'SecretsManage');

  const secrets = useLoad(() => ws.listSecrets(), 'Could not load the vault');
  const list = secrets.data ?? [];
  const org = list.filter((s) => s.scope === 'org');
  const mine = list.filter((s) => s.scope === 'user');

  // ---- reveal: one value at a time, hidden again after a short while --------
  const [revealed, setRevealed] = useState<RevealedSecret | null>(null);
  const [secondsLeft, setSecondsLeft] = useState(0);
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    if (!revealed) return;
    if (secondsLeft <= 0) {
      setRevealed(null);
      return;
    }
    const t = window.setTimeout(() => setSecondsLeft((s) => s - 1), 1000);
    return () => window.clearTimeout(t);
  }, [revealed, secondsLeft]);

  const hide = () => {
    setRevealed(null);
    setCopied(false);
  };

  const handleReveal = async (secret: VaultSecret) => {
    if (revealed?.id === secret.id) {
      hide();
      return;
    }
    try {
      const value = await ws.revealSecret(secret.id);
      setCopied(false);
      setRevealed(value);
      setSecondsLeft(REVEAL_SECONDS);
      secrets.setData((prev) =>
        (prev ?? []).map((s) =>
          s.id === secret.id ? { ...s, revealCount: s.revealCount + 1, lastRevealedAt: new Date().toISOString() } : s,
        ),
      );
      recordAudit('vault.secret_revealed', secret.name);
    } catch (err) {
      notify('error', errText(err, 'Could not reveal the secret'));
    }
  };

  // ---- add -----------------------------------------------------------------
  const [adding, setAdding] = useState(false);
  const [scope, setScope] = useState<SecretScope>('user');
  const [name, setName] = useState('');
  const [value, setValue] = useState('');
  const [description, setDescription] = useState('');
  const [roles, setRoles] = useState<Role[]>([]);
  const [formError, setFormError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const openAdd = (initial: SecretScope) => {
    setScope(initial);
    setName('');
    setValue('');
    setDescription('');
    setRoles([]);
    setFormError(null);
    setAdding(true);
  };

  const handleAdd = async (e: React.FormEvent) => {
    e.preventDefault();
    const cleanName = name.trim();
    if (!NAME_RE.test(cleanName)) {
      setFormError('Names are lowercase letters, digits, “.”, “_” and “-”, starting with a letter or digit.');
      return;
    }
    setBusy(true);
    setFormError(null);
    try {
      const created = await ws.createSecret({
        scope,
        name: cleanName,
        value,
        description: description.trim(),
        allowedRoles: scope === 'org' ? roles : undefined,
      });
      secrets.setData((prev) => [...(prev ?? []), created]);
      recordAudit('vault.secret_created', `${scope}:${created.name}`);
      notify('success', `${created.name} stored. The value is sealed and will not be shown unless revealed.`);
      setAdding(false);
    } catch (err) {
      setFormError(errText(err, 'Could not store the secret'));
    } finally {
      // The value never outlives the request in page state.
      setValue('');
      setBusy(false);
    }
  };

  // ---- row actions ---------------------------------------------------------
  const [mode, setMode] = useState<RowMode>(null);
  const [rotateValue, setRotateValue] = useState('');
  const [shareRoles, setShareRoles] = useState<Role[]>([]);

  const closeMode = () => {
    setMode(null);
    setRotateValue('');
  };

  const handleRotate = async (secret: VaultSecret, e: React.FormEvent) => {
    e.preventDefault();
    try {
      const updated = await ws.updateSecret(secret.id, { value: rotateValue });
      secrets.setData((prev) => (prev ?? []).map((s) => (s.id === secret.id ? updated : s)));
      if (revealed?.id === secret.id) hide();
      recordAudit('vault.secret_rotated', secret.name);
      notify('success', `${secret.name} rotated to version ${updated.version}.`);
    } catch (err) {
      notify('error', errText(err, 'Could not rotate the secret'));
    } finally {
      closeMode();
    }
  };

  const handleShare = async (secret: VaultSecret) => {
    try {
      const updated = await ws.updateSecret(secret.id, { allowedRoles: shareRoles });
      secrets.setData((prev) => (prev ?? []).map((s) => (s.id === secret.id ? updated : s)));
      recordAudit('vault.secret_updated', secret.name);
      notify('success', `Access to ${secret.name} updated.`);
    } catch (err) {
      notify('error', errText(err, 'Could not change who has access'));
    } finally {
      closeMode();
    }
  };

  const handleDelete = async (secret: VaultSecret) => {
    try {
      await ws.deleteSecret(secret.id);
      secrets.setData((prev) => (prev ?? []).filter((s) => s.id !== secret.id));
      if (revealed?.id === secret.id) hide();
      recordAudit('vault.secret_deleted', secret.name);
      notify('success', `${secret.name} deleted.`);
    } catch (err) {
      notify('error', errText(err, 'Could not delete the secret'));
    } finally {
      closeMode();
    }
  };

  const addForm = (forScope: SecretScope) =>
    adding &&
    scope === forScope && (
      <form className="panel-body stack inset-form" onSubmit={(e) => void handleAdd(e)}>
        <div className="form-grid three">
          <label className="field">
            <span className="field-cap">Name *</span>
            <input
              className="input mono"
              required
              maxLength={64}
              autoComplete="off"
              spellCheck={false}
              placeholder="distributor-api-key"
              value={name}
              onChange={(e) => setName(e.target.value)}
            />
          </label>
          <label className="field span-2">
            <span className="field-cap">What it is for</span>
            <input
              className="input"
              maxLength={280}
              value={description}
              onChange={(e) => setDescription(e.target.value)}
            />
          </label>
        </div>
        <label className="field">
          <span className="field-cap">Value *</span>
          <textarea
            className="textarea mono ws-secret-input"
            required
            rows={2}
            autoComplete="off"
            spellCheck={false}
            value={value}
            onChange={(e) => setValue(e.target.value)}
          />
          <span className="field-hint">
            Write-only: sealed with the org key. Reading it back is a reveal, and every reveal is in the audit log.
          </span>
        </label>
        {forScope === 'org' && (
          <RolePicker
            legend="Shared with"
            value={roles}
            onChange={setRoles}
            hint="Org admins can always reveal an org secret. Leave all unticked to keep it to admins."
          />
        )}
        {formError && (
          <div className="note error" role="alert">
            {formError}
          </div>
        )}
        <div className="row">
          <button type="submit" className="btn btn-primary btn-sm" disabled={busy}>
            Store secret
          </button>
          <button type="button" className="btn btn-sm" onClick={() => setAdding(false)}>
            Cancel
          </button>
        </div>
      </form>
    );

  const rows = (items: VaultSecret[]) => (
    <div className="tbl-wrap">
      <table className="tbl">
        <thead>
          <tr>
            <th>Name</th>
            <th>{items[0]?.scope === 'org' ? 'Shared with' : 'Value'}</th>
            <th>Version</th>
            <th>Last revealed</th>
            <th className="shrink" aria-label="Actions" />
          </tr>
        </thead>
        <tbody>
          {items.map((secret) => {
            const shown = revealed?.id === secret.id ? revealed : null;
            const rowMode = mode?.id === secret.id ? mode.kind : null;
            return (
              <React.Fragment key={secret.id}>
                <tr className={shown ? 'sel' : undefined}>
                  <td>
                    <div className="cell-main mono">{secret.name}</div>
                    {secret.description && <div className="cell-sub">{secret.description}</div>}
                  </td>
                  <td>
                    {secret.scope === 'org' ? (
                      <span className="row tight">
                        <Tag>Org Admin</Tag>
                        {secret.allowedRoles.map((r) => (
                          <Tag key={r} tone="accent">
                            {roleLabel(r)}
                          </Tag>
                        ))}
                      </span>
                    ) : (
                      <span className="mono faint">{'•'.repeat(Math.min(secret.valueLength, 16))}</span>
                    )}
                  </td>
                  <td className="mono">
                    <div>v{secret.version}</div>
                    <div className="cell-sub">{fmtTime(secret.updatedAt)}</div>
                  </td>
                  <td className="mono">
                    <div>{fmtTime(secret.lastRevealedAt, 'never')}</div>
                    <div className="cell-sub">
                      {secret.revealCount} reveal{secret.revealCount === 1 ? '' : 's'}
                    </div>
                  </td>
                  <td className="shrink">
                    <div className="row tight nowrap">
                      <button
                        type="button"
                        className="btn btn-sm"
                        aria-pressed={Boolean(shown)}
                        onClick={() => void handleReveal(secret)}
                      >
                        {shown ? 'Hide' : 'Reveal'}
                      </button>
                      {secret.canManage && (
                        <>
                          <button
                            type="button"
                            className="btn btn-sm"
                            onClick={() => {
                              setRotateValue('');
                              setMode({ id: secret.id, kind: 'rotate' });
                            }}
                          >
                            Rotate
                          </button>
                          {secret.scope === 'org' && (
                            <button
                              type="button"
                              className="btn btn-ghost btn-sm"
                              onClick={() => {
                                setShareRoles(secret.allowedRoles);
                                setMode({ id: secret.id, kind: 'share' });
                              }}
                            >
                              Access
                            </button>
                          )}
                          <button
                            type="button"
                            className="btn btn-ghost btn-sm"
                            onClick={() => setMode({ id: secret.id, kind: 'delete' })}
                          >
                            Delete
                          </button>
                        </>
                      )}
                    </div>
                  </td>
                </tr>
                {shown && (
                  <tr className="ws-detail">
                    <td colSpan={5}>
                      <div className="note secret stack sm-gap" role="status">
                        <div className="between">
                          <span className="field-cap">
                            {secret.name} · v{shown.version} · hides in {secondsLeft}s
                          </span>
                          <div className="row tight nowrap">
                            <button
                              type="button"
                              className="btn btn-sm"
                              onClick={() => void copyText(shown.value).then((ok) => setCopied(ok))}
                            >
                              {copied ? 'Copied' : 'Copy'}
                            </button>
                            <button type="button" className="btn btn-ghost btn-sm" onClick={hide}>
                              Hide now
                            </button>
                          </div>
                        </div>
                        <code className="ws-secret-value">{shown.value}</code>
                      </div>
                    </td>
                  </tr>
                )}
                {rowMode === 'rotate' && (
                  <tr className="ws-detail">
                    <td colSpan={5}>
                      <form className="stack sm-gap" onSubmit={(e) => void handleRotate(secret, e)}>
                        <label className="field">
                          <span className="field-cap">New value for {secret.name} *</span>
                          <textarea
                            className="textarea mono ws-secret-input"
                            required
                            rows={2}
                            autoComplete="off"
                            spellCheck={false}
                            value={rotateValue}
                            onChange={(e) => setRotateValue(e.target.value)}
                          />
                          <span className="field-hint">
                            The old value is replaced. Agents and Boats get the new one on their next lookup.
                          </span>
                        </label>
                        <div className="row">
                          <button type="submit" className="btn btn-primary btn-sm">
                            Rotate to v{secret.version + 1}
                          </button>
                          <button type="button" className="btn btn-sm" onClick={closeMode}>
                            Cancel
                          </button>
                        </div>
                      </form>
                    </td>
                  </tr>
                )}
                {rowMode === 'share' && (
                  <tr className="ws-detail">
                    <td colSpan={5}>
                      <div className="stack sm-gap">
                        <RolePicker legend={`Who can reveal ${secret.name}`} value={shareRoles} onChange={setShareRoles} />
                        <div className="row">
                          <button type="button" className="btn btn-primary btn-sm" onClick={() => void handleShare(secret)}>
                            Save access
                          </button>
                          <button type="button" className="btn btn-sm" onClick={closeMode}>
                            Cancel
                          </button>
                        </div>
                      </div>
                    </td>
                  </tr>
                )}
                {rowMode === 'delete' && (
                  <tr className="ws-detail">
                    <td colSpan={5}>
                      <div className="between">
                        <span>
                          Delete <b className="mono">{secret.name}</b>? Bots and scripts that look it up by name will
                          stop working. This cannot be undone.
                        </span>
                        <div className="row tight nowrap">
                          <button type="button" className="btn btn-danger btn-sm" onClick={() => void handleDelete(secret)}>
                            Delete secret
                          </button>
                          <button type="button" className="btn btn-sm" onClick={closeMode}>
                            Cancel
                          </button>
                        </div>
                      </div>
                    </td>
                  </tr>
                )}
              </React.Fragment>
            );
          })}
        </tbody>
      </table>
    </div>
  );

  if (secrets.error) {
    return (
      <Panel title="Vault">
        <LoadError text={secrets.error} onRetry={() => void secrets.reload()} />
      </Panel>
    );
  }

  return (
    <div className="stack lg-gap">
      <Panel
        title="Org secrets"
        meta={org.length || undefined}
        actions={
          canManageOrg &&
          !(adding && scope === 'org') && (
            <button type="button" className="btn btn-sm" onClick={() => openAdd('org')}>
              Add org secret
            </button>
          )
        }
      >
        <div className="panel-note">
          API keys and tokens the team shares, by role. Agents and Boats look them up by name; nothing is
          ever stored in settings or on a board. Every reveal is recorded in the audit log.
        </div>
        {addForm('org')}
        {org.length === 0
          ? !(adding && scope === 'org') &&
            !secrets.loading && (
              <Empty
                title={canManageOrg ? 'No org secrets yet' : 'Nothing is shared with your role'}
                icon="key"
                variant="compact"
                actions={
                  canManageOrg && (
                    <button type="button" className="btn btn-primary btn-sm" onClick={() => openAdd('org')}>
                      Add org secret
                    </button>
                  )
                }
              >
                {canManageOrg
                  ? 'Store a distributor or fab key once and share it with the roles that need it.'
                  : 'An org admin decides which roles can use each org secret.'}
              </Empty>
            )
          : rows(org)}
      </Panel>

      <Panel
        title="My secrets"
        meta={mine.length || undefined}
        actions={
          !(adding && scope === 'user') && (
            <button type="button" className="btn btn-sm" onClick={() => openAdd('user')}>
              Add secret
            </button>
          )
        }
      >
        <div className="panel-note">
          Private to you. Nobody else can list or reveal these, org admins included. A personal secret
          wins over an org secret of the same name when your agents look it up.
        </div>
        {addForm('user')}
        {mine.length === 0
          ? !(adding && scope === 'user') &&
            !secrets.loading && (
              <Empty
                title="No personal secrets"
                icon="key"
                variant="compact"
                actions={
                  <button type="button" className="btn btn-primary btn-sm" onClick={() => openAdd('user')}>
                    Add secret
                  </button>
                }
              >
                Keep your own tokens here instead of in a dotfile on each machine.
              </Empty>
            )
          : rows(mine)}
      </Panel>
    </div>
  );
};
