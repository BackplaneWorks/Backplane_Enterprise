import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { apiRequest } from '../../api/client';
import { Empty, Panel, Status } from '../../components/ui';
import { useSession } from '../../context/SessionContext';
import { fmtTime } from '../../lib/format';

interface LiveCredential {
  id: string;
  userId: string;
  kind: 'session' | 'user_token' | 'device_token';
  name: string;
  scopes: string[];
  createdAt: string;
  expiresAt: string;
  lastUsedAt: string | null;
  /** The credential this very request was made with. */
  current: boolean;
}

const KIND: Record<LiveCredential['kind'], string> = {
  session: 'Browser session',
  user_token: 'API token',
  device_token: 'KiCad device token',
};

const PAGE = 12;

/** What a row adds to its kind: the credential's own name, unless it only repeats the kind. */
function detail(cred: LiveCredential): string {
  const named = cred.name.trim().toLowerCase() !== KIND[cred.kind].toLowerCase();
  return [named ? cred.name : '', cred.current ? 'this session' : ''].filter(Boolean).join(' · ');
}

/**
 * Admin → SSO & RBAC: every live credential in the organization (browser sessions, API
 * tokens, KiCad device tokens) and the way to end one. Token values are never shown.
 */
export const CredentialsPanel: React.FC = () => {
  const { sandboxMode, principal, users, notify, recordAudit } = useSession();
  const [rows, setRows] = useState<LiveCredential[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [kind, setKind] = useState<'all' | LiveCredential['kind']>('all');
  const [limit, setLimit] = useState(PAGE);
  const [confirming, setConfirming] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const load = useCallback(() => {
    if (sandboxMode) {
      // Demo: one session per active member, the admin's own first.
      setRows(
        users
          .filter((u) => u.status === 'active')
          .map((u, i) => ({
            id: `cred-${u.id}`,
            userId: u.id,
            kind: i % 3 === 2 ? 'user_token' : 'session',
            name: i % 3 === 2 ? 'ci-bom-export' : 'browser session',
            scopes: i % 3 === 2 ? ['boards:read', 'orders:read'] : ['*'],
            createdAt: '2026-11-23T08:00:00Z',
            expiresAt: '2026-12-23T08:00:00Z',
            lastUsedAt: u.lastLoginAt,
            current: u.id === principal?.userId,
          })),
      );
      return;
    }
    apiRequest<LiveCredential[]>('/v1/admin/tokens').then(
      (list) => {
        setRows(list);
        setError(null);
      },
      (err: unknown) => setError(err instanceof Error ? err.message : 'request failed'),
    );
  }, [sandboxMode, users, principal]);

  useEffect(() => {
    load();
    // Loaded once per visit: the member list changing must not refetch it.
  }, [sandboxMode]);

  const owner = useMemo(() => new Map(users.map((u) => [u.id, u.email])), [users]);
  const shown = (rows ?? []).filter((r) => kind === 'all' || r.kind === kind);

  const revoke = async (cred: LiveCredential) => {
    setBusy(true);
    try {
      if (!sandboxMode) await apiRequest<void>(`/v1/admin/tokens/${encodeURIComponent(cred.id)}`, { method: 'DELETE' });
      setRows((prev) => (prev ?? []).filter((r) => r.id !== cred.id));
      recordAudit('token.revoked_by_admin', cred.id);
      notify('success', `${KIND[cred.kind]} of ${owner.get(cred.userId) ?? 'a member'} ended. It stops working at once.`);
    } catch (err) {
      notify('error', err instanceof Error ? err.message : 'Could not revoke the credential');
    } finally {
      setBusy(false);
      setConfirming(null);
    }
  };

  return (
    <Panel
      title="Live credentials"
      meta={rows ? `${shown.length}${kind === 'all' ? '' : ` of ${rows.length}`} · sessions and tokens` : undefined}
      actions={
        rows &&
        rows.length > 0 && (
          <select
            aria-label="Filter credentials"
            className="select auto"
            value={kind}
            onChange={(e) => {
              setKind(e.target.value as typeof kind);
              setLimit(PAGE);
            }}
          >
            <option value="all">All kinds</option>
            {(Object.keys(KIND) as Array<LiveCredential['kind']>).map((k) => (
              <option key={k} value={k}>
                {KIND[k]}s
              </option>
            ))}
          </select>
        )
      }
    >
      {error ? (
        <div className="panel-body">
          <div className="note error" role="alert">
            <span>Could not list credentials: {error}</span>
          </div>
        </div>
      ) : rows === null ? (
        <Empty title="Loading credentials…" variant="compact" />
      ) : shown.length === 0 ? (
        <Empty title="No live credentials of this kind" icon="key" variant="compact" />
      ) : (
        <>
          <div className="tbl-wrap">
            <table className="tbl">
              <thead>
                <tr>
                  <th>Member</th>
                  <th>Credential</th>
                  <th>Scopes</th>
                  <th>Last used</th>
                  <th>Expires</th>
                  <th className="r">
                    <span className="sr-only">Actions</span>
                  </th>
                </tr>
              </thead>
              <tbody>
                {shown.slice(0, limit).map((cred) => (
                  <tr key={cred.id}>
                    <td className="cell-main">
                      <div className="break-soft">
                        {owner.get(cred.userId) ?? <span className="dim">former member</span>}
                      </div>
                    </td>
                    <td>
                      <div>{KIND[cred.kind]}</div>
                      {detail(cred) && <div className="cell-sub">{detail(cred)}</div>}
                    </td>
                    <td className="mono sm">
                      {cred.scopes.includes('*') ? (
                        <span className="dim">everything the role allows</span>
                      ) : (
                        <div className="clip" title={cred.scopes.join(', ')}>
                          {cred.scopes.join(', ')}
                        </div>
                      )}
                    </td>
                    <td className="dim nowrap">
                      <span className="phone-only">used </span>
                      {fmtTime(cred.lastUsedAt, 'never')}
                    </td>
                    <td className="dim nowrap">
                      <span className="phone-only">expires </span>
                      {fmtTime(cred.expiresAt)}
                    </td>
                    <td className="r shrink">
                      {cred.current ? (
                        <Status tone="ok">in use</Status>
                      ) : confirming === cred.id ? (
                        <span className="row tight nowrap end">
                          <button type="button" className="btn btn-danger btn-sm" disabled={busy} onClick={() => void revoke(cred)}>
                            End it
                          </button>
                          <button type="button" className="btn btn-sm" onClick={() => setConfirming(null)}>
                            Keep
                          </button>
                        </span>
                      ) : (
                        <button
                          type="button"
                          className="btn btn-ghost btn-sm"
                          aria-label={`Revoke ${KIND[cred.kind]} of ${owner.get(cred.userId) ?? 'a member'}`}
                          onClick={() => setConfirming(cred.id)}
                        >
                          Revoke
                        </button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          {shown.length > limit && (
            <div className="panel-foot">
              <span>
                {limit} of {shown.length} shown
              </span>
              <button type="button" className="btn btn-sm" onClick={() => setLimit((n) => n + 40)}>
                Show more
              </button>
            </div>
          )}
        </>
      )}
    </Panel>
  );
};
