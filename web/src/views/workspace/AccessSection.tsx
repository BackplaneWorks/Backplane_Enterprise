import React, { useState } from 'react';
import type { AccessToken } from '../../api/workspace';
import { Empty, Panel, Status, Tag } from '../../components/ui';
import { useSession } from '../../context/SessionContext';
import { fmtTime } from '../../lib/format';
import { grantableScopes } from '../../lib/rbac';
import { errText, LoadError, OneTimeValue, useLoad, useWorkspaceApi } from './shared';

const KIND_LABEL: Record<AccessToken['kind'], string> = {
  session: 'Browser session',
  user_token: 'Access token',
  device_token: 'KiCad library token',
};

const TTL_OPTIONS: Array<[number, string]> = [
  [30, '30 days'],
  [90, '90 days'],
  [180, '180 days'],
  [365, '1 year'],
];

/** Workspace → Access: the caller's own sessions and API tokens. */
export const AccessSection: React.FC = () => {
  const { principal, notify, recordAudit } = useSession();
  const ws = useWorkspaceApi();
  const tokens = useLoad(() => ws.listTokens(), 'Could not load your credentials');
  const list = tokens.data ?? [];

  const [adding, setAdding] = useState(false);
  const [name, setName] = useState('');
  const [ttl, setTtl] = useState(90);
  const [limited, setLimited] = useState(false);
  const [scopes, setScopes] = useState<string[]>([]);
  const [busy, setBusy] = useState(false);
  const [created, setCreated] = useState<string | null>(null);
  const [confirming, setConfirming] = useState<string | null>(null);

  // What the server said this account may do: a token can be narrowed to any of it.
  const grantable = grantableScopes(principal);

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    const clean = name.trim();
    if (!clean) return;
    setBusy(true);
    try {
      const res = await ws.createToken({
        name: clean,
        ttlDays: ttl,
        scopes: limited ? scopes : undefined,
      });
      setCreated(res.token);
      await tokens.reload();
      recordAudit('token.created', clean);
      setName('');
      setScopes([]);
      setLimited(false);
      setAdding(false);
    } catch (err) {
      notify('error', errText(err, 'Could not create the token'));
    } finally {
      setBusy(false);
    }
  };

  const handleRevoke = async (token: AccessToken) => {
    try {
      await ws.revokeToken(token.id);
      tokens.setData((prev) => (prev ?? []).filter((t) => t.id !== token.id));
      recordAudit('token.revoked', token.name);
      notify('success', `${token.name || KIND_LABEL[token.kind]} revoked. Anything using it is signed out now.`);
    } catch (err) {
      notify('error', errText(err, 'Could not revoke the credential'));
    } finally {
      setConfirming(null);
    }
  };

  return (
    <Panel
      title="Sessions & access tokens"
      meta={list.length || undefined}
      actions={
        !adding && (
          <button type="button" className="btn btn-sm" onClick={() => setAdding(true)}>
            New access token
          </button>
        )
      }
    >
      <div className="panel-note">
        Access tokens sign in your desktop app, Boats, phone and scripts as you. A token can do less than
        you, never more, and stops working when your role changes or you are suspended.
      </div>

      {created && (
        <div className="panel-body">
          <OneTimeValue
            label="New access token"
            value={created}
            note="Shown once. Store it in the app or a 0600 file now; it cannot be read again, only revoked."
            onDone={() => setCreated(null)}
          />
        </div>
      )}

      {adding && (
        <form className="panel-body stack inset-form" onSubmit={(e) => void handleCreate(e)}>
          <div className="form-grid three">
            <label className="field span-2">
              <span className="field-cap">Name *</span>
              <input
                className="input"
                required
                maxLength={100}
                placeholder="desktop-hub, ci-bom-export"
                value={name}
                onChange={(e) => setName(e.target.value)}
              />
            </label>
            <label className="field">
              <span className="field-cap">Expires after</span>
              <select className="select" value={ttl} onChange={(e) => setTtl(Number(e.target.value))}>
                {TTL_OPTIONS.map(([days, label]) => (
                  <option key={days} value={days}>
                    {label}
                  </option>
                ))}
              </select>
            </label>
          </div>
          <fieldset className="field ws-fieldset">
            <legend className="field-cap">What it may do</legend>
            <div className="seg" role="group" aria-label="Token scope">
              <button type="button" className={limited ? '' : 'on'} aria-pressed={!limited} onClick={() => setLimited(false)}>
                Everything my role allows
              </button>
              <button type="button" className={limited ? 'on' : ''} aria-pressed={limited} onClick={() => setLimited(true)}>
                Only selected scopes
              </button>
            </div>
            {limited && (
              <div className="row">
                {grantable.map((scope) => (
                  <label key={scope} className="check mono">
                    <input
                      type="checkbox"
                      checked={scopes.includes(scope)}
                      onChange={(e) =>
                        setScopes(e.target.checked ? [...scopes, scope] : scopes.filter((s) => s !== scope))
                      }
                    />
                    <span>{scope}</span>
                  </label>
                ))}
              </div>
            )}
            <span className="field-hint">
              {limited
                ? 'A scoped token cannot reach your settings backups or phones; give it secrets:read to use the vault.'
                : 'Use a full token for the desktop app and Boats; narrow it for scripts and CI.'}
            </span>
          </fieldset>
          <div className="row">
            <button type="submit" className="btn btn-primary btn-sm" disabled={busy || (limited && scopes.length === 0)}>
              Create token
            </button>
            <button type="button" className="btn btn-sm" onClick={() => setAdding(false)}>
              Cancel
            </button>
          </div>
        </form>
      )}

      {tokens.error ? (
        <LoadError text={tokens.error} onRetry={() => void tokens.reload()} />
      ) : list.length === 0 ? (
        !tokens.loading && (
          <Empty title="No credentials" icon="key" variant="compact">
            Create an access token to sign in the desktop app or a script.
          </Empty>
        )
      ) : (
        <div className="tbl-wrap">
          <table className="tbl">
            <thead>
              <tr>
                <th>Credential</th>
                <th>Scopes</th>
                <th>Last used</th>
                <th>Expires</th>
                <th className="shrink" aria-label="Actions" />
              </tr>
            </thead>
            <tbody>
              {list.map((t) => (
                <tr key={t.id}>
                  <td>
                    <div className="cell-main">{t.name || KIND_LABEL[t.kind]}</div>
                    <div className="cell-sub row tight">
                      <span>{KIND_LABEL[t.kind]}</span>
                      {t.current && <Status tone="ok">this session</Status>}
                    </div>
                  </td>
                  <td>
                    {t.scopes.includes('*') ? (
                      <span className="dim">Everything the role allows</span>
                    ) : (
                      <span className="row tight">
                        {t.scopes.map((s) => (
                          <Tag key={s}>{s}</Tag>
                        ))}
                      </span>
                    )}
                  </td>
                  <td className="mono">{fmtTime(t.lastUsedAt, 'never')}</td>
                  <td className="mono">{fmtTime(t.expiresAt)}</td>
                  <td className="shrink">
                    {t.current ? (
                      <span className="faint">—</span>
                    ) : confirming === t.id ? (
                      <div className="row tight nowrap">
                        <button type="button" className="btn btn-danger btn-sm" onClick={() => void handleRevoke(t)}>
                          Revoke now
                        </button>
                        <button type="button" className="btn btn-sm" onClick={() => setConfirming(null)}>
                          Cancel
                        </button>
                      </div>
                    ) : (
                      <button type="button" className="btn btn-ghost btn-sm" onClick={() => setConfirming(t.id)}>
                        Revoke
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
  );
};
