import React, { useState } from 'react';
import { apiRequest } from '../../api/client';
import { useSession } from '../../context/SessionContext';
import { sanitizeExternalUrl } from '../../lib/safeUrl';
import type { LibraryPart } from '../../types/domain';

type Pending = { status: 'pending_approval'; requestId: string };
const isPending = (v: unknown): v is Pending =>
  typeof v === 'object' && v !== null && (v as { status?: string }).status === 'pending_approval';

const partPath = (id: string) => `/v1/librarian/parts/${encodeURIComponent(id)}`;
const message = (err: unknown, fallback: string) => (err instanceof Error ? err.message : fallback);

/**
 * Edit, clone or delete the selected part. Changing or deleting a Released part goes through
 * the `modify_released_part` gate: the server answers 202 and the change waits for an approver.
 */
export const PartActions: React.FC<{
  part: LibraryPart;
  onSelect: (id: string) => void;
  /** What sits at the left of the row: the part's lifecycle step. */
  lead?: React.ReactNode;
}> = ({ part, onSelect, lead }) => {
  const { sandboxMode, setParts, notify, recordAudit } = useSession();
  const [mode, setMode] = useState<'idle' | 'edit' | 'clone' | 'delete'>('idle');
  const [busy, setBusy] = useState(false);

  const [value, setValue] = useState('');
  const [description, setDescription] = useState('');
  const [price, setPrice] = useState('');
  const [datasheet, setDatasheet] = useState('');
  const [clonePn, setClonePn] = useState('');
  const [cloneMpn, setCloneMpn] = useState('');

  const open = (next: 'edit' | 'clone' | 'delete') => {
    if (next === 'edit') {
      setValue(part.value);
      setDescription(part.description);
      setPrice(part.unitPriceUsd ? String(part.unitPriceUsd) : '');
      setDatasheet(part.datasheetUrl);
    }
    if (next === 'clone') {
      setClonePn('');
      setCloneMpn('');
    }
    setMode(next);
  };

  const waits = () =>
    notify('info', `${part.mpn} is Released: the change waits for an approver before it takes effect.`);

  const handleEdit = async (e: React.FormEvent) => {
    e.preventDefault();
    const amount = price.trim() === '' ? 0 : Number(price);
    if (!Number.isFinite(amount) || amount < 0) {
      notify('error', 'Unit price must be a positive number, or empty.');
      return;
    }
    const url = datasheet.trim();
    if (url && !sanitizeExternalUrl(url)) {
      notify('error', 'Datasheet URL must be a valid public https:// URL.');
      return;
    }
    const body = { value: value.trim(), description: description.trim(), unitPriceUsd: amount, datasheetUrl: url };
    setBusy(true);
    try {
      const res = sandboxMode ? { ...part, ...body } : await apiRequest<LibraryPart | Pending>(partPath(part.id), { method: 'PUT', body });
      if (isPending(res)) waits();
      else {
        setParts((prev) => prev.map((p) => (p.id === part.id ? { ...p, ...res } : p)));
        recordAudit('librarian.part.updated', part.mpn);
        notify('success', `${part.mpn} updated.`);
      }
      setMode('idle');
    } catch (err) {
      notify('error', message(err, 'Could not update the part'));
    } finally {
      setBusy(false);
    }
  };

  const handleClone = async (e: React.FormEvent) => {
    e.preventDefault();
    const partNumber = clonePn.trim();
    if (!partNumber) return;
    const mpn = cloneMpn.trim();
    setBusy(true);
    try {
      const created: LibraryPart = sandboxMode
        ? { ...part, id: `prt-${Date.now().toString(36)}`, partNumber, mpn: mpn || part.mpn, lifecycle: 'Draft', whereUsed: [] }
        : await apiRequest<LibraryPart>(`${partPath(part.id)}/clone`, {
            method: 'POST',
            body: mpn ? { partNumber, mpn } : { partNumber },
          });
      setParts((prev) => [created, ...prev]);
      recordAudit('librarian.part.cloned', `${part.partNumber} -> ${created.partNumber}`);
      notify('success', `${created.partNumber} created from ${part.partNumber} as a Draft.`);
      onSelect(created.id);
      setMode('idle');
    } catch (err) {
      notify('error', message(err, 'Could not clone the part'));
    } finally {
      setBusy(false);
    }
  };

  const handleDelete = async () => {
    setBusy(true);
    try {
      const res = sandboxMode ? undefined : await apiRequest<Pending | undefined>(partPath(part.id), { method: 'DELETE' });
      if (isPending(res)) waits();
      else {
        setParts((prev) => prev.filter((p) => p.id !== part.id));
        recordAudit('librarian.part.deleted', part.mpn);
        notify('success', `${part.mpn} (${part.partNumber}) deleted from the library.`);
      }
      setMode('idle');
    } catch (err) {
      notify('error', message(err, 'Could not delete the part'));
    } finally {
      setBusy(false);
    }
  };

  if (mode === 'edit') {
    return (
      <form className="panel-body stack inset-form top" onSubmit={(e) => void handleEdit(e)}>
        <div className="form-grid two">
          <label className="field">
            <span className="field-cap">Value / spec</span>
            <input className="input" maxLength={200} value={value} onChange={(e) => setValue(e.target.value)} />
          </label>
          <label className="field">
            <span className="field-cap">Unit price (USD)</span>
            <input className="input mono" inputMode="decimal" value={price} onChange={(e) => setPrice(e.target.value)} />
          </label>
        </div>
        <label className="field">
          <span className="field-cap">Description</span>
          <input className="input" maxLength={500} value={description} onChange={(e) => setDescription(e.target.value)} />
        </label>
        <label className="field">
          <span className="field-cap">Datasheet URL (https only)</span>
          <input className="input" type="url" placeholder="https://" value={datasheet} onChange={(e) => setDatasheet(e.target.value)} />
        </label>
        <div className="row tight">
          <button type="submit" className="btn btn-primary btn-sm" disabled={busy}>
            Save part
          </button>
          <button type="button" className="btn btn-sm" onClick={() => setMode('idle')}>
            Cancel
          </button>
          {part.lifecycle === 'Released' && <span className="field-hint">Released: the change waits for an approver.</span>}
        </div>
      </form>
    );
  }

  if (mode === 'clone') {
    return (
      <form className="panel-foot attach" onSubmit={(e) => void handleClone(e)}>
        <input
          className="input mono"
          aria-label="New internal part number"
          required
          autoFocus
          maxLength={64}
          placeholder="New internal part #"
          value={clonePn}
          onChange={(e) => setClonePn(e.target.value)}
        />
        <input
          className="input mono"
          aria-label="New MPN"
          maxLength={200}
          placeholder={`MPN (keeps ${part.mpn})`}
          value={cloneMpn}
          onChange={(e) => setCloneMpn(e.target.value)}
        />
        <button type="submit" className="btn btn-primary btn-sm" disabled={busy || !clonePn.trim()}>
          Clone as Draft
        </button>
        <button type="button" className="btn btn-sm" onClick={() => setMode('idle')}>
          Cancel
        </button>
      </form>
    );
  }

  return (
    <div className="panel-foot">
      {lead || <span />}
      {mode === 'delete' ? (
        <div className="row tight">
          <span className="dim">
            {part.whereUsed.length > 0 ? `Used on ${part.whereUsed.length} board revision${part.whereUsed.length === 1 ? '' : 's'}. ` : ''}
            Delete for every seat?
          </span>
          <button type="button" className="btn btn-danger btn-sm" disabled={busy} onClick={() => void handleDelete()}>
            Delete part
          </button>
          <button type="button" className="btn btn-sm" onClick={() => setMode('idle')}>
            Keep
          </button>
        </div>
      ) : (
        <div className="row tight">
          <button type="button" className="btn btn-sm" onClick={() => open('edit')}>
            Edit
          </button>
          <button type="button" className="btn btn-sm" onClick={() => open('clone')}>
            Clone
          </button>
          <button type="button" className="btn btn-ghost btn-sm" onClick={() => open('delete')}>
            Delete
          </button>
        </div>
      )}
    </div>
  );
};
