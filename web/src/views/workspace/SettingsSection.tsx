import React, { useRef, useState } from 'react';
import type { SettingsDocument, SettingsSnapshot, SettingsSnapshotFull } from '../../api/workspace';
import { Empty, Panel, Stat, Status, Tag } from '../../components/ui';
import { useSession } from '../../context/SessionContext';
import { fmtTime, shortHash } from '../../lib/format';
import { hasPermission } from '../../lib/rbac';
import { bytes, errText, isStatus, LoadError, useLoad, useWorkspaceApi } from './shared';

const ORIGIN_LABEL: Record<SettingsSnapshot['origin'], string> = {
  backup: 'backup',
  restore: 'restore',
  baseline: 'baseline',
};

/** Parse pasted settings: a JSON object, nothing else. */
function parseDocument(raw: string): { doc: SettingsDocument | null; error: string | null } {
  const text = raw.trim();
  if (!text) return { doc: null, error: 'Paste a settings export or choose a file.' };
  try {
    const parsed: unknown = JSON.parse(text);
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      return { doc: null, error: 'Settings must be a JSON object.' };
    }
    return { doc: parsed as SettingsDocument, error: null };
  } catch (err) {
    return { doc: null, error: `Not valid JSON: ${errText(err, 'parse error')}` };
  }
}

const pretty = (doc: unknown) => JSON.stringify(doc, null, 2);

function download(name: string, doc: unknown) {
  const url = URL.createObjectURL(new Blob([pretty(doc)], { type: 'application/json' }));
  const a = document.createElement('a');
  a.href = url;
  a.download = name;
  a.click();
  URL.revokeObjectURL(url);
}

/** Workspace → Settings sync: backup history, restore, and the org baseline. */
export const SettingsSection: React.FC = () => {
  const { principal, notify, recordAudit } = useSession();
  const ws = useWorkspaceApi();
  const canPublish = hasPermission(principal, 'AdminManage');

  const snapshots = useLoad(() => ws.listSnapshots(), 'Could not load the snapshot history');
  const baseline = useLoad<SettingsSnapshotFull | null>(async () => {
    try {
      return await ws.getBaseline();
    } catch (err) {
      if (isStatus(err, 404)) return null;
      throw err;
    }
  }, 'Could not load the org baseline');

  const [open, setOpen] = useState<SettingsSnapshotFull | null>(null);
  const [confirming, setConfirming] = useState<string | null>(null);
  const [busy, setBusy] = useState<string | null>(null);

  // ---- back up from the console ------------------------------------------
  const [adding, setAdding] = useState(false);
  const [draft, setDraft] = useState('');
  const [device, setDevice] = useState('');
  const [note, setNote] = useState('');
  const [formError, setFormError] = useState<string | null>(null);
  const fileRef = useRef<HTMLInputElement>(null);

  const list = snapshots.data ?? [];
  const head = list[0] ?? null;

  const handleFile = async (file: File | undefined) => {
    if (!file) return;
    setDraft(await file.text());
    if (!device) setDevice(file.name.replace(/\.json$/i, ''));
  };

  const handleBackup = async (e: React.FormEvent) => {
    e.preventDefault();
    const { doc, error } = parseDocument(draft);
    if (!doc) {
      setFormError(error);
      return;
    }
    setBusy('backup');
    setFormError(null);
    try {
      const res = await ws.createSnapshot({
        settings: doc,
        deviceLabel: device.trim() || 'Web console',
        note: note.trim(),
      });
      await snapshots.reload();
      if (res.created) {
        recordAudit('settings.backed_up', res.snapshot.id);
        notify('success', 'Settings backed up. Your other devices pick it up on their next sync.');
      } else {
        notify('info', 'Nothing to back up: this is identical to your latest snapshot.');
      }
      setDraft('');
      setNote('');
      setAdding(false);
    } catch (err) {
      // 422 carries the path of a credential that does not belong in settings.
      setFormError(errText(err, 'Could not back up the settings'));
    } finally {
      setBusy(null);
    }
  };

  const handleView = async (snap: SettingsSnapshot) => {
    if (open?.id === snap.id) {
      setOpen(null);
      return;
    }
    setBusy(snap.id);
    try {
      setOpen(await ws.getSnapshot(snap.id));
    } catch (err) {
      notify('error', errText(err, 'Could not open the snapshot'));
    } finally {
      setBusy(null);
    }
  };

  const handleRestore = async (snap: SettingsSnapshot) => {
    setBusy(snap.id);
    try {
      const restored = await ws.restoreSnapshot(snap.id);
      await snapshots.reload();
      setOpen(restored);
      recordAudit('settings.restored', snap.id);
      notify('success', `Restored the snapshot from ${fmtTime(snap.createdAt)}. It is now the latest on every device.`);
    } catch (err) {
      notify('error', errText(err, 'Could not restore the snapshot'));
    } finally {
      setBusy(null);
      setConfirming(null);
    }
  };

  const handlePin = async (snap: SettingsSnapshot) => {
    try {
      const updated = await ws.updateSnapshot(snap.id, { pinned: !snap.pinned });
      snapshots.setData((prev) => (prev ?? []).map((s) => (s.id === snap.id ? updated : s)));
    } catch (err) {
      notify('error', errText(err, 'Could not change the pin'));
    }
  };

  const handleDelete = async (snap: SettingsSnapshot) => {
    try {
      await ws.deleteSnapshot(snap.id);
      snapshots.setData((prev) => (prev ?? []).filter((s) => s.id !== snap.id));
      if (open?.id === snap.id) setOpen(null);
      recordAudit('settings.snapshot_deleted', snap.id);
      notify('success', 'Snapshot deleted.');
    } catch (err) {
      notify('error', errText(err, 'Could not delete the snapshot'));
    } finally {
      setConfirming(null);
    }
  };

  // ---- org baseline --------------------------------------------------------
  const [editingBase, setEditingBase] = useState(false);
  const [baseDraft, setBaseDraft] = useState('');
  const [baseLocked, setBaseLocked] = useState('');
  const [baseNote, setBaseNote] = useState('');
  const [baseError, setBaseError] = useState<string | null>(null);

  const startBaselineEdit = () => {
    setBaseDraft(baseline.data ? pretty(baseline.data.settings) : '{\n  \n}');
    setBaseLocked(baseline.data?.lockedKeys.join(', ') ?? '');
    setBaseNote('');
    setBaseError(null);
    setEditingBase(true);
  };

  const handlePublish = async (e: React.FormEvent) => {
    e.preventDefault();
    const { doc, error } = parseDocument(baseDraft);
    if (!doc) {
      setBaseError(error);
      return;
    }
    const lockedKeys = baseLocked
      .split(/[\s,]+/)
      .map((k) => k.trim())
      .filter(Boolean);
    setBusy('baseline');
    setBaseError(null);
    try {
      await ws.putBaseline({ settings: doc, lockedKeys, note: baseNote.trim() });
      await baseline.reload();
      recordAudit('settings.baseline_published', `${lockedKeys.length} locked`);
      notify('success', 'Org baseline published. Members get it on their next sync.');
      setEditingBase(false);
    } catch (err) {
      setBaseError(errText(err, 'Could not publish the baseline'));
    } finally {
      setBusy(null);
    }
  };

  const handleRemoveBaseline = async () => {
    try {
      await ws.deleteBaseline();
      await baseline.reload();
      recordAudit('settings.baseline_removed', 'org');
      notify('success', 'Org baseline removed. Members keep their own settings.');
    } catch (err) {
      notify('error', errText(err, 'Could not remove the baseline'));
    } finally {
      setConfirming(null);
    }
  };

  const base = baseline.data;

  return (
    <div className="stack lg-gap">
      <div className="stats">
        <Stat
          label="Latest backup"
          value={<span className="stat-text">{head ? fmtTime(head.createdAt) : 'None yet'}</span>}
          sub={head ? head.deviceLabel || 'unnamed device' : 'Sign in from the desktop app to start'}
        />
        <Stat label="Snapshots kept" value={list.length} sub="30 newest, plus pinned" />
        <Stat
          label="Org baseline"
          value={<span className="stat-text">{base ? `${base.lockedKeys.length} locked` : 'Not set'}</span>}
          sub={base ? `published ${fmtTime(base.createdAt)}` : 'Members use their own settings'}
          tone={base ? 'accent' : undefined}
        />
      </div>

      <div>
        <Panel
          title="Snapshot history"
          meta={list.length || undefined}
          actions={
            !adding && (
              <button type="button" className="btn btn-sm" onClick={() => setAdding(true)}>
                Back up settings
              </button>
            )
          }
        >
          <div className="panel-note">
            The desktop app and Boats back up here on their own and restore on a new machine. Settings
            are encrypted with your org’s key; only you can read your snapshots. Credentials are refused:
            they belong in the vault.
          </div>

          {adding && (
            <form className="panel-body stack inset-form" onSubmit={(e) => void handleBackup(e)}>
              <label className="field">
                <span className="field-cap">Settings export (JSON) *</span>
                <textarea
                  className="textarea mono"
                  rows={7}
                  spellCheck={false}
                  placeholder={'{\n  "appearance": { "theme": "dark" }\n}'}
                  value={draft}
                  onChange={(e) => setDraft(e.target.value)}
                />
              </label>
              <div className="form-grid three">
                <label className="field">
                  <span className="field-cap">Device</span>
                  <input
                    className="input"
                    maxLength={120}
                    placeholder="Web console"
                    value={device}
                    onChange={(e) => setDevice(e.target.value)}
                  />
                </label>
                <label className="field span-2">
                  <span className="field-cap">Note</span>
                  <input
                    className="input"
                    maxLength={280}
                    placeholder="Why this backup matters"
                    value={note}
                    onChange={(e) => setNote(e.target.value)}
                  />
                </label>
              </div>
              {formError && (
                <div className="note error" role="alert">
                  {formError}
                </div>
              )}
              <div className="row">
                <button type="submit" className="btn btn-primary btn-sm" disabled={busy === 'backup'}>
                  Back up
                </button>
                <input
                  ref={fileRef}
                  type="file"
                  accept="application/json,.json"
                  hidden
                  aria-label="Settings export file"
                  onChange={(e) => void handleFile(e.target.files?.[0])}
                />
                <button type="button" className="btn btn-sm" onClick={() => fileRef.current?.click()}>
                  Choose file
                </button>
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={() => {
                    setAdding(false);
                    setFormError(null);
                  }}
                >
                  Cancel
                </button>
              </div>
            </form>
          )}

          {snapshots.error ? (
            <LoadError text={snapshots.error} onRetry={() => void snapshots.reload()} />
          ) : list.length === 0 ? (
            !adding &&
            !snapshots.loading && (
              <Empty
                title="No settings backed up yet"
                icon="key"
                variant="compact"
                actions={
                  <button type="button" className="btn btn-primary btn-sm" onClick={() => setAdding(true)}>
                    Back up settings
                  </button>
                }
              >
                Add this Enterprise server in the desktop app’s settings and it backs up on every change.
                You can also paste an export here.
              </Empty>
            )
          ) : (
            <div className="tbl-wrap">
              <table className="tbl">
                <thead>
                  <tr>
                    <th>Taken</th>
                    <th>Device</th>
                    <th className="r">Size</th>
                    <th>Digest</th>
                    <th className="shrink" aria-label="Actions" />
                  </tr>
                </thead>
                <tbody>
                  {list.map((snap, i) => (
                    <React.Fragment key={snap.id}>
                    <tr className={open?.id === snap.id ? 'sel' : undefined}>
                      <td>
                        <div className="cell-main mono ws-nowrap">{fmtTime(snap.createdAt)}</div>
                        <div className="cell-sub row tight">
                          {i === 0 && <Status tone="ok">latest</Status>}
                          {snap.origin !== 'backup' && <Tag tone="accent">{ORIGIN_LABEL[snap.origin]}</Tag>}
                          {snap.pinned && <Tag>pinned</Tag>}
                          {snap.note && <span className="trunc">{snap.note}</span>}
                        </div>
                      </td>
                      <td>
                        <div className="cell-main">{snap.deviceLabel || '—'}</div>
                        {snap.clientVersion && <div className="cell-sub mono">v{snap.clientVersion}</div>}
                      </td>
                      <td className="r mono ws-nowrap">
                        <div>{bytes(snap.sizeBytes)}</div>
                        <div className="cell-sub">{snap.keyCount} keys</div>
                      </td>
                      <td className="mono ws-nowrap" title={snap.sha256}>
                        {shortHash(snap.sha256)}
                      </td>
                      <td className="shrink">
                        {confirming === `restore:${snap.id}` ? (
                          <div className="row tight nowrap">
                            <button
                              type="button"
                              className="btn btn-primary btn-sm"
                              disabled={busy === snap.id}
                              onClick={() => void handleRestore(snap)}
                            >
                              Restore on all devices
                            </button>
                            <button type="button" className="btn btn-sm" onClick={() => setConfirming(null)}>
                              Cancel
                            </button>
                          </div>
                        ) : confirming === `delete:${snap.id}` ? (
                          <div className="row tight nowrap">
                            <button type="button" className="btn btn-danger btn-sm" onClick={() => void handleDelete(snap)}>
                              Delete snapshot
                            </button>
                            <button type="button" className="btn btn-sm" onClick={() => setConfirming(null)}>
                              Cancel
                            </button>
                          </div>
                        ) : (
                          <div className="row tight nowrap">
                            <button
                              type="button"
                              className="btn btn-sm"
                              aria-pressed={open?.id === snap.id}
                              disabled={busy === snap.id}
                              onClick={() => void handleView(snap)}
                            >
                              {open?.id === snap.id ? 'Close' : 'View'}
                            </button>
                            {i > 0 && (
                              <button
                                type="button"
                                className="btn btn-sm"
                                onClick={() => setConfirming(`restore:${snap.id}`)}
                              >
                                Restore
                              </button>
                            )}
                            <button type="button" className="btn btn-ghost btn-sm" onClick={() => void handlePin(snap)}>
                              {snap.pinned ? 'Unpin' : 'Pin'}
                            </button>
                            <button
                              type="button"
                              className="btn btn-ghost btn-sm"
                              onClick={() => setConfirming(`delete:${snap.id}`)}
                            >
                              Delete
                            </button>
                          </div>
                        )}
                      </td>
                    </tr>
                    {open?.id === snap.id && (
                      <tr className="ws-detail">
                        <td colSpan={5}>
                          <div className="stack sm-gap">
                            <div className="between">
                              <span className="field-cap">
                                {open.deviceLabel || 'unnamed device'} · {open.keyCount} keys · sha256 {shortHash(open.sha256)}
                              </span>
                              <button
                                type="button"
                                className="btn btn-sm"
                                onClick={() =>
                                  download(`backplane-settings-${open.createdAt.slice(0, 10)}.json`, open.settings)
                                }
                              >
                                Download JSON
                              </button>
                            </div>
                            <pre className="code" tabIndex={0} aria-label="Snapshot contents">
                              {pretty(open.settings)}
                            </pre>
                          </div>
                        </td>
                      </tr>
                    )}
                    </React.Fragment>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Panel>

      </div>

      <Panel
        title="Org baseline"
        meta={base ? `published ${fmtTime(base.createdAt)}` : undefined}
        actions={
          canPublish &&
          !editingBase && (
            <>
              <button type="button" className="btn btn-sm" onClick={startBaselineEdit}>
                {base ? 'Edit baseline' : 'Set baseline'}
              </button>
              {base &&
                (confirming === 'baseline' ? (
                  <>
                    <button type="button" className="btn btn-danger btn-sm" onClick={() => void handleRemoveBaseline()}>
                      Remove for everyone
                    </button>
                    <button type="button" className="btn btn-sm" onClick={() => setConfirming(null)}>
                      Cancel
                    </button>
                  </>
                ) : (
                  <button type="button" className="btn btn-ghost btn-sm" onClick={() => setConfirming('baseline')}>
                    Remove
                  </button>
                ))}
            </>
          )
        }
      >
        <div className="panel-note">
          Defaults every member starts from. A member’s own settings win, except the locked keys: those
          always take the org’s value.
        </div>

        {editingBase && (
          <form className="panel-body stack inset-form" onSubmit={(e) => void handlePublish(e)}>
            <label className="field">
              <span className="field-cap">Baseline settings (JSON) *</span>
              <textarea
                className="textarea mono"
                rows={9}
                spellCheck={false}
                value={baseDraft}
                onChange={(e) => setBaseDraft(e.target.value)}
              />
            </label>
            <div className="form-grid two">
              <label className="field">
                <span className="field-cap">Locked keys</span>
                <input
                  className="input mono"
                  placeholder="kicad.runtime, telemetry.share"
                  value={baseLocked}
                  onChange={(e) => setBaseLocked(e.target.value)}
                />
                <span className="field-hint">Dotted paths that must be set above. Members cannot override them.</span>
              </label>
              <label className="field">
                <span className="field-cap">Note</span>
                <input
                  className="input"
                  maxLength={280}
                  placeholder="What changed"
                  value={baseNote}
                  onChange={(e) => setBaseNote(e.target.value)}
                />
              </label>
            </div>
            {baseError && (
              <div className="note error" role="alert">
                {baseError}
              </div>
            )}
            <div className="row">
              <button type="submit" className="btn btn-primary btn-sm" disabled={busy === 'baseline'}>
                Publish to the org
              </button>
              <button type="button" className="btn btn-sm" onClick={() => setEditingBase(false)}>
                Cancel
              </button>
            </div>
          </form>
        )}

        {baseline.error ? (
          <LoadError text={baseline.error} onRetry={() => void baseline.reload()} />
        ) : base ? (
          <div className="cols-2 ws-flush">
            <dl className="kv flush">
              <dt>Published by</dt>
              <dd>{base.publishedBy || '—'}</dd>
              <dt>Note</dt>
              <dd>{base.note || '—'}</dd>
              <dt>Digest</dt>
              <dd title={base.sha256}>{shortHash(base.sha256)}</dd>
              <dt>Locked keys</dt>
              <dd>
                {base.lockedKeys.length === 0 ? (
                  'none'
                ) : (
                  <span className="row tight">
                    {base.lockedKeys.map((k) => (
                      <Tag key={k} tone="accent">
                        {k}
                      </Tag>
                    ))}
                  </span>
                )}
              </dd>
            </dl>
            <pre className="code ws-doc ws-doc-side" tabIndex={0} aria-label="Baseline contents">
              {pretty(base.settings)}
            </pre>
          </div>
        ) : (
          !editingBase &&
          !baseline.loading && (
            <Empty title="No org baseline" icon="gate" variant="compact">
              {canPublish
                ? 'Publish defaults for the team, and lock the keys the org decides: the KiCad runtime, telemetry, the default model.'
                : 'Your org has not published default settings. Your own settings apply as they are.'}
            </Empty>
          )
        )}
      </Panel>
    </div>
  );
};
