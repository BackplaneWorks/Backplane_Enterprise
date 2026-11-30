import React, { useState } from 'react';
import { api } from '../../api/endpoints';
import { Panel } from '../../components/ui';
import { useSession } from '../../context/SessionContext';
import type { BoardProject } from '../../types/domain';

const slugify = (name: string) =>
  name
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 60);

/** Register a board so revisions can be pushed to it from Backplane or KiCad. */
export const NewBoardPanel: React.FC<{
  onCreated: (board: BoardProject) => void;
  onCancel: () => void;
}> = ({ onCreated, onCancel }) => {
  const { sandboxMode, setBoards, notify, recordAudit } = useSession();
  const [name, setName] = useState('');
  const [slug, setSlug] = useState('');
  const [slugEdited, setSlugEdited] = useState(false);
  const [widthMm, setWidthMm] = useState(100);
  const [heightMm, setHeightMm] = useState(80);
  const [layerCount, setLayerCount] = useState(4);
  const [busy, setBusy] = useState(false);

  const effectiveSlug = slugEdited ? slug : slugify(name);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!name.trim() || !effectiveSlug) return;
    setBusy(true);
    try {
      const payload = { name: name.trim(), slug: effectiveSlug, description: '', widthMm, heightMm, layerCount };
      const created: BoardProject = sandboxMode
        ? {
            id: `board-${Date.now().toString(36)}`,
            name: payload.name,
            slug: payload.slug,
            widthMm,
            heightMm,
            layerCount,
            revisions: [],
            components: [],
            comments: [],
            diffs: [],
            ecos: [],
          }
        : await api.createBoard(payload);
      setBoards((prev) => [created, ...prev]);
      recordAudit('board.created', created.slug);
      notify('success', `${created.name} created. Push its first revision from Backplane or KiCad.`);
      onCreated(created);
    } catch (err) {
      notify('error', err instanceof Error ? err.message : 'Could not create the board');
    } finally {
      setBusy(false);
    }
  };

  return (
    <Panel title="New board">
      <form className="panel-body stack" onSubmit={(e) => void handleSubmit(e)}>
        <div className="form-grid two">
          <label className="field">
            <span className="field-cap">Name *</span>
            <input
              className="input"
              required
              autoFocus
              maxLength={120}
              placeholder="Motor controller rev C"
              value={name}
              onChange={(e) => setName(e.target.value)}
            />
          </label>
          <label className="field">
            <span className="field-cap">Slug *</span>
            <input
              className="input mono"
              required
              pattern="[a-z0-9][a-z0-9\-]*"
              maxLength={60}
              placeholder="motor-controller-rev-c"
              value={effectiveSlug}
              onChange={(e) => {
                setSlugEdited(true);
                setSlug(e.target.value.toLowerCase());
              }}
            />
            <span className="field-hint">Lowercase letters, digits and dashes. Used in links and KiCad paths.</span>
          </label>
        </div>
        <div className="form-grid three">
          <label className="field">
            <span className="field-cap">Width (mm)</span>
            <input
              className="input mono"
              type="number"
              min={1}
              max={2000}
              step="0.1"
              value={widthMm}
              onChange={(e) => setWidthMm(Number(e.target.value) || 0)}
            />
          </label>
          <label className="field">
            <span className="field-cap">Height (mm)</span>
            <input
              className="input mono"
              type="number"
              min={1}
              max={2000}
              step="0.1"
              value={heightMm}
              onChange={(e) => setHeightMm(Number(e.target.value) || 0)}
            />
          </label>
          <label className="field">
            <span className="field-cap">Copper layers</span>
            <select
              className="select"
              value={layerCount}
              onChange={(e) => setLayerCount(Number(e.target.value))}
            >
              {[1, 2, 4, 6, 8, 10, 12, 16].map((n) => (
                <option key={n} value={n}>
                  {n}
                </option>
              ))}
            </select>
          </label>
        </div>
        <div className="row">
          <button type="submit" className="btn btn-primary btn-sm" disabled={busy || !name.trim() || !effectiveSlug}>
            Create board
          </button>
          <button type="button" className="btn btn-sm" onClick={onCancel}>
            Cancel
          </button>
        </div>
      </form>
    </Panel>
  );
};
