import React, { useMemo, useState } from 'react';
import { apiRequest } from '../../api/client';
import { Empty, Panel } from '../../components/ui';
import { useSession } from '../../context/SessionContext';
import { actorLabel, auditAction, fmtTime, shortHash } from '../../lib/format';
import { escapeCsvCell } from '../../lib/safeUrl';
import type { AuditEntry } from '../../types/domain';

const PAGE = 100;

const actorOf = (e: AuditEntry) => e.actorEmail ?? e.actor ?? 'system';

/** Human-readable actor line: bots render `<botName> (for <person>) · <machine>`, never a UUID or token prefix. */
export function auditActorDisplay(e: AuditEntry): string {
  if (e.actorKind === 'bot') {
    const d = e.details && typeof e.details === 'object' ? (e.details as Record<string, unknown>) : null;
    const str = (k: string) => (d && typeof d[k] === 'string' && (d[k] as string).trim() ? (d[k] as string).trim() : null);
    const botName = str('botName') ?? str('botHandle') ?? 'Bot';
    const onBehalfOf = str('onBehalfOfName') ?? str('onBehalfOfEmail');
    const machine = str('machineName');
    const head = onBehalfOf ? `${botName} (for ${onBehalfOf})` : botName;
    return machine ? `${head} · ${machine}` : head;
  }
  return actorLabel(actorOf(e));
}

/**
 * The hash-chained audit log: newest first, older pages on demand (`?before=<seq>`),
 * a filter over what is loaded, the details of an entry, and a CSV of the rows shown.
 */
export const AuditLogPanel: React.FC<{ actions?: React.ReactNode }> = ({ actions }) => {
  const { sandboxMode, auditLogs, setAuditLogs, notify } = useSession();
  const [query, setQuery] = useState('');
  const [open, setOpen] = useState<number | null>(null);
  const [busy, setBusy] = useState(false);
  // Nothing older exists once a page comes back short, or the first entry is on screen.
  const [exhausted, setExhausted] = useState(false);

  const oldest = auditLogs.length > 0 ? auditLogs[auditLogs.length - 1].seq : null;
  const more = !sandboxMode && !exhausted && oldest !== null && oldest > 1 && auditLogs.length >= PAGE;

  const shown = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return auditLogs;
    return auditLogs.filter(
      (e) =>
        e.action.toLowerCase().includes(q) ||
        e.target.toLowerCase().includes(q) ||
        actorOf(e).toLowerCase().includes(q) ||
        auditActorDisplay(e).toLowerCase().includes(q) ||
        String(e.seq) === q.replace(/^#/, ''),
    );
  }, [auditLogs, query]);

  const loadOlder = async () => {
    if (oldest === null) return;
    setBusy(true);
    try {
      const older = await apiRequest<AuditEntry[]>(`/v1/admin/audit?before=${oldest}&limit=${PAGE}`);
      if (older.length < PAGE) setExhausted(true);
      setAuditLogs((prev) => {
        const have = new Set(prev.map((e) => e.seq));
        return [...prev, ...older.filter((e) => !have.has(e.seq))];
      });
    } catch (err) {
      notify('error', err instanceof Error ? err.message : 'Could not load older entries');
    } finally {
      setBusy(false);
    }
  };

  const exportCsv = () => {
    const header = ['seq', 'timestamp', 'actor', 'action', 'target', 'prev_hash', 'entry_hash'];
    const rows = shown.map((e) =>
      [e.seq, e.timestamp, actorOf(e), e.action, e.target, e.prevHash, e.entryHash].map((v) => escapeCsvCell(v)).join(','),
    );
    const blob = new Blob([[header.join(','), ...rows].join('\n') + '\n'], { type: 'text/csv;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `audit-${shown[shown.length - 1]?.seq ?? 0}-${shown[0]?.seq ?? 0}.csv`;
    link.click();
    URL.revokeObjectURL(url);
  };

  return (
    <Panel
      title="Audit log"
      meta={`${query.trim() ? `${shown.length} of ` : ''}${auditLogs.length} loaded`}
      actions={actions}
    >
      {auditLogs.length === 0 ? (
        <Empty title="No audit entries" variant="compact">
          Activity in this organization is recorded here.
        </Empty>
      ) : (
        <>
          <div className="panel-body row nowrap">
            <input
              aria-label="Filter audit entries"
              className="input"
              placeholder="Filter by action, actor, target or #seq…"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
            />
            <button type="button" className="btn btn-sm" disabled={shown.length === 0} onClick={exportCsv}>
              Export CSV
            </button>
          </div>
          {shown.length === 0 ? (
            <Empty title="Nothing loaded matches" variant="compact">
              {more ? 'Older entries are not loaded yet: load them below and the filter applies to those too.' : undefined}
            </Empty>
          ) : (
            <div className="tbl-wrap">
              <table className="tbl">
                <thead>
                  <tr>
                    <th className="shrink">Seq</th>
                    <th>Timestamp</th>
                    <th>Actor</th>
                    <th>Action</th>
                    <th className="audit-target-col">Target</th>
                    <th className="shrink">Prev → Entry</th>
                  </tr>
                </thead>
                <tbody>
                  {shown.map((entry) => {
                    const hasDetails =
                      entry.details !== undefined &&
                      entry.details !== null &&
                      !(typeof entry.details === 'object' && Object.keys(entry.details as object).length === 0);
                    const expanded = open === entry.seq;
                    return (
                      <React.Fragment key={entry.seq}>
                        <tr
                          className={hasDetails ? `click${expanded ? ' sel' : ''}` : undefined}
                          tabIndex={hasDetails ? 0 : undefined}
                          aria-expanded={hasDetails ? expanded : undefined}
                          onClick={hasDetails ? () => setOpen(expanded ? null : entry.seq) : undefined}
                          onKeyDown={
                            hasDetails
                              ? (e) => {
                                  if (e.key === 'Enter' || e.key === ' ') {
                                    e.preventDefault();
                                    setOpen(expanded ? null : entry.seq);
                                  }
                                }
                              : undefined
                          }
                        >
                          <td className="num dim shrink">#{entry.seq}</td>
                          <td className="dim nowrap">{fmtTime(entry.timestamp)}</td>
                          <td className="dim">
                            <div
                              className={entry.actorKind === 'bot' ? 'break' : 'clip'}
                              title={auditActorDisplay(entry)}
                            >
                              {auditActorDisplay(entry)}
                            </div>
                          </td>
                          <td className="cell-main">{auditAction(entry.action)}</td>
                          <td className="audit-target-col">
                            <div className="clip audit-target" title={entry.target}>
                              {entry.target}
                            </div>
                          </td>
                          <td className="nowrap shrink audit-hash">
                            <span className="faint" title={entry.prevHash}>
                              {entry.prevHash.slice(0, 6)}… →{' '}
                            </span>
                            <span title={entry.entryHash}>{shortHash(entry.entryHash).slice(0, 6)}…</span>
                          </td>
                        </tr>
                        {expanded && (
                          <tr className="detail">
                            <td colSpan={6}>
                              <pre className="detail-pre">{JSON.stringify(entry.details, null, 2)}</pre>
                            </td>
                          </tr>
                        )}
                      </React.Fragment>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
          {(more || busy) && (
            <div className="panel-foot">
              <span>
                Showing #{auditLogs[0].seq} back to #{oldest}
              </span>
              <button type="button" className="btn btn-sm" disabled={busy} onClick={() => void loadOlder()}>
                {busy ? 'Loading…' : `Load ${PAGE} older`}
              </button>
            </div>
          )}
        </>
      )}
    </Panel>
  );
};
