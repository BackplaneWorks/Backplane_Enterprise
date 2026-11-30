import React, { useCallback, useEffect, useState } from 'react';
import { api } from '../api/endpoints';
import { BoardViewport, type ViewportMode } from '../components/BoardViewport';
import { useSession } from '../context/SessionContext';
import { Empty, PageHead, Panel, Status, Tag, type Tone } from '../components/ui';
import { fmtTime, humanize } from '../lib/format';
import { canAccessTab, hasPermission } from '../lib/rbac';
import { buildKiCadDeepLink } from '../lib/safeUrl';
import type { BoardDiffEntry, EcoStatus } from '../types/domain';
import { NewBoardPanel } from './codev/NewBoardPanel';
import { RevisionFiles } from './codev/RevisionFiles';
import { artifactUrl, listArtifacts, releaseRevision, type RevisionArtifact } from './codev/artifacts';

const ECO_TONE: Record<EcoStatus, Tone> = {
  draft: 'plain',
  in_review: 'accent',
  approved: 'ok',
  rejected: 'bad',
  implemented: 'ok',
};

// What an ECO may become next (the server's `eco_transition_allowed`). Approving or
// rejecting is four-eyes: the author cannot decide their own change.
const ECO_NEXT: Record<EcoStatus, Array<{ to: EcoStatus; label: string; decides?: boolean; primary?: boolean }>> = {
  draft: [{ to: 'in_review', label: 'Submit for review', primary: true }],
  in_review: [
    { to: 'approved', label: 'Approve', decides: true, primary: true },
    { to: 'rejected', label: 'Reject', decides: true },
    { to: 'draft', label: 'Back to draft' },
  ],
  rejected: [{ to: 'draft', label: 'Reopen as draft' }],
  approved: [{ to: 'implemented', label: 'Mark implemented', primary: true }],
  implemented: [],
};

const MODES: Array<[ViewportMode, string]> = [
  ['pcb', 'PCB Layout'],
  ['schematic', 'Schematic'],
  ['files', 'CAD & files'],
];

const LAYERS = ['F.Cu', 'B.Cu', 'F.SilkS', 'Edge.Cuts'] as const;

export const CoDevView: React.FC = () => {
  const { principal, sandboxMode, boards, setBoards, notify, recordAudit, navigate, boardFocus, clearBoardFocus } =
    useSession();
  const [selectedBoardId, setSelectedBoardId] = useState(boards[0]?.id ?? '');
  const [mode, setMode] = useState<ViewportMode>('pcb');
  const [activeLayer, setActiveLayer] = useState<'F.Cu' | 'B.Cu' | 'F.SilkS' | 'Edge.Cuts'>('F.Cu');
  const [selectedCommentId, setSelectedCommentId] = useState<string | null>(null);
  const [pendingPin, setPendingPin] = useState<{
    layer: string;
    xMm: number;
    yMm: number;
    refdes?: string;
  } | null>(null);
  const [commentBody, setCommentBody] = useState('');
  const [ecoTitle, setEcoTitle] = useState('');
  const [ecoRationale, setEcoRationale] = useState('');
  const [kicadTarget, setKicadTarget] = useState<'local' | 'boat_vm'>('boat_vm');
  const [creatingBoard, setCreatingBoard] = useState(false);

  // Arriving from a link to one board (Overview): show that board, once.
  useEffect(() => {
    if (!boardFocus) return;
    if (boards.some((b) => b.id === boardFocus)) {
      setSelectedBoardId(boardFocus);
      setSelectedRevisionId('');
    }
    clearBoardFocus();
  }, [boardFocus, boards, clearBoardFocus]);

  const board = boards.find((b) => b.id === selectedBoardId) ?? boards[0];
  const [selectedRevisionId, setSelectedRevisionId] = useState(board?.revisions[0]?.id ?? '');

  // The selected revision's design files (renders, models, gerbers). Sandbox boards have none to fetch.
  const revisionForFiles = board ? (board.revisions.find((r) => r.id === selectedRevisionId) ?? board.revisions[0]) : undefined;
  const filesBoardId = board?.id ?? '';
  const filesRevisionId = revisionForFiles?.id ?? '';
  // Keyed by revision: a list fetched for another board is never applied to this one.
  const filesKey = `${filesBoardId}:${filesRevisionId}`;
  const [artifactStore, setArtifactStore] = useState<{ key: string; list: RevisionArtifact[] }>({ key: '', list: [] });
  const artifacts = artifactStore.key === filesKey ? artifactStore.list : [];
  const [artifactsState, setArtifactsState] = useState<{ loading: boolean; error: string | null }>({
    loading: false,
    error: null,
  });
  const [artifactsTick, setArtifactsTick] = useState(0);
  const reloadArtifacts = useCallback(() => setArtifactsTick((n) => n + 1), []);
  useEffect(() => {
    if (sandboxMode || !filesBoardId || !filesRevisionId) {
      setArtifactStore({ key: '', list: [] });
      setArtifactsState({ loading: false, error: null });
      return;
    }
    let live = true;
    setArtifactsState({ loading: true, error: null });
    listArtifacts(filesBoardId, filesRevisionId).then(
      (list) => {
        if (!live) return;
        setArtifactStore({ key: `${filesBoardId}:${filesRevisionId}`, list });
        setArtifactsState({ loading: false, error: null });
      },
      (err: unknown) => {
        if (!live) return;
        setArtifactStore({ key: '', list: [] });
        setArtifactsState({ loading: false, error: err instanceof Error ? err.message : 'request failed' });
      },
    );
    return () => {
      live = false;
    };
  }, [sandboxMode, filesBoardId, filesRevisionId, artifactsTick]);

  // Changes of the selected revision against the one before it. The board carries the newest
  // revision's diff; an older selection is fetched.
  const revIndex = board ? board.revisions.findIndex((r) => r.id === filesRevisionId) : -1;
  const prevRevisionId = board && revIndex >= 0 ? (board.revisions[revIndex + 1]?.id ?? '') : '';
  const diffKey = revIndex > 0 && prevRevisionId ? `${filesBoardId}:${prevRevisionId}:${filesRevisionId}` : '';
  const [olderDiff, setOlderDiff] = useState<{ key: string; rows: BoardDiffEntry[]; error: string | null }>({
    key: '',
    rows: [],
    error: null,
  });
  useEffect(() => {
    if (sandboxMode || !diffKey) return;
    let live = true;
    api.diffRevisions(filesBoardId, prevRevisionId, filesRevisionId).then(
      (rows) => live && setOlderDiff({ key: diffKey, rows, error: null }),
      (err: unknown) =>
        live && setOlderDiff({ key: diffKey, rows: [], error: err instanceof Error ? err.message : 'request failed' }),
    );
    return () => {
      live = false;
    };
  }, [sandboxMode, diffKey, filesBoardId, prevRevisionId, filesRevisionId]);

  if (!principal) return null;

  if (!board) {
    return (
      <>
        <PageHead
          num="01"
          eyebrow="Boards"
          title="Co-Development & Design Review"
          sub="Review KiCad renders and placement in the browser, pin comments to coordinates, keep each revision's CAD files, read diffs and run ECOs without a local KiCad."
        />
        {creatingBoard && (
          <NewBoardPanel
            onCancel={() => setCreatingBoard(false)}
            onCreated={(created) => {
              setSelectedBoardId(created.id);
              setCreatingBoard(false);
            }}
          />
        )}
        <section className="panel">
          <Empty
            title="No boards in this organization yet"
            icon="board"
            variant="canvas"
            actions={
              <>
                {hasPermission(principal, 'BoardsWrite') && !creatingBoard && (
                  <button type="button" className="btn btn-primary" onClick={() => setCreatingBoard(true)}>
                    New board
                  </button>
                )}
                {canAccessTab(principal, 'librarian') && (
                  <button type="button" className="btn" onClick={() => navigate('librarian')}>
                    Set up the part library
                  </button>
                )}
                {canAccessTab(principal, 'admin') && (
                  <button type="button" className="btn" onClick={() => navigate('admin', 'vms')}>
                    Enroll a Boat VM
                  </button>
                )}
              </>
            }
          >
            A board shows up here when its first revision is pushed from Backplane or from KiCad on
            a Boat VM. Reviewers can then drop pin comments on the layout and open ECOs against it.
          </Empty>
        </section>
      </>
    );
  }

  const canComment = hasPermission(principal, 'BoardsComment');
  const canWriteBoard = hasPermission(principal, 'BoardsWrite');
  const currentRevision =
    board.revisions.find((r) => r.id === selectedRevisionId) ?? board.revisions[0];

  const handleSubmitPinComment = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!pendingPin || !commentBody.trim()) return;
    if (!currentRevision) {
      notify('error', 'This board has no revision yet. Push one from KiCad before pinning comments.');
      return;
    }

    const payload = {
      revisionId: currentRevision.id,
      layer: pendingPin.layer,
      xMm: pendingPin.xMm,
      yMm: pendingPin.yMm,
      refdes: pendingPin.refdes,
      body: commentBody.trim(),
    };

    try {
      const created = sandboxMode
        ? {
            id: `cmt-${Date.now()}`,
            boardId: board.id,
            authorEmail: principal.email,
            resolved: false,
            createdAt: 'just now',
            ...payload,
          }
        : await api.addPinComment(board.id, payload);

      setBoards((prev) =>
        prev.map((b) =>
          b.id === board.id ? { ...b, comments: [created, ...b.comments] } : b,
        ),
      );
      setSelectedCommentId(created.id);
      setPendingPin(null);
      setCommentBody('');
      recordAudit('board.comment.created', `${board.slug} (${payload.layer} ${payload.xMm},${payload.yMm})`);
      notify('success', 'Spatial review comment pinned.');
    } catch (err) {
      notify('error', err instanceof Error ? err.message : 'Failed to create comment');
    }
  };

  const handleResolveComment = async (commentId: string) => {
    const target = board.comments.find((c) => c.id === commentId);
    if (!target) return;
    try {
      if (!sandboxMode) {
        if (target.resolved) {
          await api.reopenPinComment(board.id, commentId);
        } else {
          await api.resolvePinComment(board.id, commentId);
        }
      }
      setBoards((prev) =>
        prev.map((b) =>
          b.id === board.id
            ? {
                ...b,
                comments: b.comments.map((c) =>
                  c.id === commentId ? { ...c, resolved: !c.resolved } : c,
                ),
              }
            : b,
        ),
      );
      recordAudit('board.comment.toggled', commentId);
    } catch (err) {
      notify('error', err instanceof Error ? err.message : 'Failed to update comment');
    }
  };

  const handleTransitionEco = async (ecoId: string, code: string, to: EcoStatus) => {
    try {
      const updated = sandboxMode ? null : await api.transitionEco(board.id, ecoId, to);
      setBoards((prev) =>
        prev.map((b) =>
          b.id === board.id
            ? { ...b, ecos: b.ecos.map((x) => (x.id === ecoId ? { ...x, ...(updated ?? {}), status: to } : x)) }
            : b,
        ),
      );
      recordAudit('board.eco.status_changed', `${code} -> ${to}`);
      notify('success', `${code} is now ${humanize(to)}.`);
    } catch (err) {
      notify('error', err instanceof Error ? err.message : 'Could not change the ECO');
    }
  };

  const handleCreateEco = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!ecoTitle.trim() || !ecoRationale.trim()) return;
    try {
      const created = sandboxMode
        ? {
            id: `eco-${Date.now()}`,
            code: `ECO-2026-${Math.floor(110 + Math.random() * 880)}`,
            title: ecoTitle.trim(),
            rationale: ecoRationale.trim(),
            status: 'in_review' as const,
            createdBy: principal.email,
            createdAt: 'just now',
          }
        : await api.createEco(board.id, {
            title: ecoTitle.trim(),
            rationale: ecoRationale.trim(),
          });

      setBoards((prev) =>
        prev.map((b) => (b.id === board.id ? { ...b, ecos: [created, ...b.ecos] } : b)),
      );
      setEcoTitle('');
      setEcoRationale('');
      recordAudit('board.eco.created', created.code);
      notify('success', `${created.code} opened for engineering review.`);
    } catch (err) {
      notify('error', err instanceof Error ? err.message : 'Failed to create ECO');
    }
  };

  const deepLink = buildKiCadDeepLink({
    tenantSlug: principal.tenantSlug,
    target: kicadTarget,
    boardId: board.id,
    vmId: kicadTarget === 'boat_vm' ? principal.assignedVmId : undefined,
  });

  const openCount = board.comments.filter((c) => !c.resolved).length;
  const diffRows: BoardDiffEntry[] =
    sandboxMode || revIndex <= 0 ? board.diffs : diffKey && olderDiff.key === diffKey ? olderDiff.rows : [];

  // The render for the view on screen: the active layer's own SVG when one was pushed, else the board's.
  const pcbRenders = artifacts.filter((a) => a.kind === 'pcb_svg');
  const pcbRender = pcbRenders.find((a) => a.name === activeLayer) ?? pcbRenders.find((a) => a.name === '') ?? pcbRenders[0];
  const schRender = artifacts.find((a) => a.kind === 'schematic_svg');
  const shown = mode === 'schematic' ? schRender : pcbRender;
  const renderUrl = shown && currentRevision ? artifactUrl(board.id, currentRevision.id, shown.kind, shown.name) : null;
  const isNewestRevision = !currentRevision || currentRevision.id === board.revisions[0]?.id;
  const revisionStatus = (currentRevision as { status?: string } | undefined)?.status;

  const sharedExternally = Boolean((board as { externalAccess?: boolean }).externalAccess);
  const handleToggleShare = async () => {
    const next = !sharedExternally;
    try {
      const updated = sandboxMode ? null : await api.setBoardExternalAccess(board.id, next);
      setBoards((prev) =>
        prev.map((b) => (b.id === board.id ? { ...b, ...(updated ?? {}), externalAccess: next } : b)),
      );
      recordAudit(next ? 'board.shared_externally' : 'board.unshared', board.slug);
      notify(
        'success',
        next
          ? `${board.name} is now visible to external reviewers: they can read it and pin comments.`
          : `${board.name} is hidden from external reviewers again.`,
      );
    } catch (err) {
      notify('error', err instanceof Error ? err.message : 'Could not change sharing');
    }
  };

  const handleReleaseRevision = async () => {
    if (!currentRevision) return;
    try {
      if (!sandboxMode) await releaseRevision(board.id, currentRevision.id);
      setBoards((prev) =>
        prev.map((b) =>
          b.id === board.id
            ? { ...b, revisions: b.revisions.map((r) => (r.id === currentRevision.id ? { ...r, status: 'released' } : r)) }
            : b,
        ),
      );
      recordAudit('board.revision_released', `${board.slug} ${currentRevision.tag}`);
      notify('success', `${currentRevision.tag} released. Changes to it now go through the approval gate.`);
    } catch (err) {
      notify('error', err instanceof Error ? err.message : 'Could not release the revision');
    }
  };

  return (
    <>
      <PageHead
        num="01"
        eyebrow="Boards"
        title="Co-Development & Design Review"
        sub="Review KiCad renders and placement in the browser, pin comments to coordinates, keep each revision's CAD files, read diffs and run ECOs without a local KiCad."
      >
        <select
          aria-label="Select Board"
          className="select auto"
          value={board.id}
          onChange={(e) => {
            const next = boards.find((b) => b.id === e.target.value);
            setSelectedBoardId(e.target.value);
            setSelectedRevisionId(next?.revisions[0]?.id ?? '');
            setPendingPin(null);
          }}
        >
          {boards.map((b) => (
            <option key={b.id} value={b.id}>
              {b.name} ({b.layerCount}L)
            </option>
          ))}
        </select>

        {canWriteBoard && (
          <button
            type="button"
            role="switch"
            aria-checked={sharedExternally}
            className="switch"
            title="External reviewers (a contract manufacturer, a customer) see only boards shared with them."
            onClick={() => void handleToggleShare()}
          >
            {sharedExternally ? 'Shared with reviewers' : 'Internal only'}
          </button>
        )}

        {canWriteBoard && (
          <button type="button" className="btn" onClick={() => setCreatingBoard((v) => !v)}>
            New board
          </button>
        )}

        <select
          aria-label="KiCad Launch Target"
          className="select auto"
          value={kicadTarget}
          onChange={(e) => setKicadTarget(e.target.value as 'local' | 'boat_vm')}
        >
          <option value="boat_vm">Boat VM (Zero-Tailscale)</option>
          <option value="local">Local KiCad</option>
        </select>

        <a className="btn btn-primary" href={deepLink}>
          Open in KiCad
        </a>
      </PageHead>

      {creatingBoard && (
        <NewBoardPanel
          onCancel={() => setCreatingBoard(false)}
          onCreated={(created) => {
            setSelectedBoardId(created.id);
            setSelectedRevisionId('');
            setPendingPin(null);
            setCreatingBoard(false);
          }}
        />
      )}

      <div className="split">
        <div className="stack lg-gap">
          <Panel
            title={board.slug}
            meta={currentRevision ? `${currentRevision.tag} · ${currentRevision.commitSha.slice(0, 8)}` : undefined}
            actions={
              <>
                {mode === 'pcb' && (
                  <select
                    aria-label="PCB Layer"
                    className="select auto"
                    value={activeLayer}
                    onChange={(e) => setActiveLayer(e.target.value as (typeof LAYERS)[number])}
                  >
                    {LAYERS.map((layer) => (
                      <option key={layer} value={layer}>
                        {layer}
                      </option>
                    ))}
                  </select>
                )}
                <div className="seg">
                  {MODES.map(([id, label]) => (
                    <button
                      key={id}
                      type="button"
                      className={mode === id ? 'on' : ''}
                      aria-pressed={mode === id}
                      onClick={() => setMode(id)}
                    >
                      {label}
                    </button>
                  ))}
                </div>
              </>
            }
          >
            {mode === 'files' ? (
              <RevisionFiles
                boardId={board.id}
                revisionId={currentRevision?.id ?? null}
                artifacts={artifacts}
                loading={artifactsState.loading}
                error={artifactsState.error}
                canWrite={canWriteBoard}
                offline={sandboxMode}
                onChanged={reloadArtifacts}
                notify={notify}
              />
            ) : (
              <>
                <BoardViewport
                  board={board}
                  mode={mode}
                  activeLayer={activeLayer}
                  renderUrl={renderUrl}
                  showPlacement={isNewestRevision}
                  selectedCommentId={selectedCommentId}
                  onSelectComment={setSelectedCommentId}
                  onPlacePin={(coords) => {
                    if (canComment) setPendingPin(coords);
                  }}
                  onOpenFiles={() => setMode('files')}
                />
                <div className="panel-foot">
                  <span>
                    {mode === 'schematic' ? (
                      renderUrl ? 'schematic sheet · KiCad render' : 'no render'
                    ) : (
                      <>
                        {board.widthMm > 0 && board.heightMm > 0 ? `${board.widthMm} × ${board.heightMm} mm · ` : ''}
                        {board.layerCount} layers · {board.components.length} components ·{' '}
                        {renderUrl ? 'KiCad render' : 'placement view'}
                      </>
                    )}
                  </span>
                  <span>{canComment ? 'click the canvas to pin a comment' : 'read-only'}</span>
                </div>
              </>
            )}
          </Panel>

          <Panel
            title="Revisions & diff"
            actions={
              <select
                aria-label="Git Revision"
                className="select auto"
                value={currentRevision?.id ?? ''}
                onChange={(e) => setSelectedRevisionId(e.target.value)}
              >
                {board.revisions.map((rev) => (
                  <option key={rev.id} value={rev.id}>
                    {rev.tag} ({rev.commitSha.slice(0, 8)})
                  </option>
                ))}
              </select>
            }
          >
            {currentRevision && (
              <div className="panel-note row">
                <span className="grow">
                  {currentRevision.summary || 'No summary'}
                  <span className="faint">
                    {' '}
                    — {currentRevision.author}, {fmtTime(currentRevision.createdAt)}
                  </span>
                </span>
                {revisionStatus === 'released' ? (
                  <Tag tone="ok">released</Tag>
                ) : (
                  canWriteBoard && (
                    <button type="button" className="btn btn-sm" onClick={() => void handleReleaseRevision()}>
                      Release revision
                    </button>
                  )
                )}
              </div>
            )}
            {board.revisions.length === 0 && (
              <Empty title="No revisions pushed" variant="compact">
                Push the first revision from Backplane or from KiCad on a Boat VM.
              </Empty>
            )}
            {diffKey && !sandboxMode && olderDiff.key === diffKey && olderDiff.error && (
              <div className="panel-body">
                <div className="note error" role="alert">
                  <span>Could not compare these revisions: {olderDiff.error}</span>
                </div>
              </div>
            )}
            {board.revisions.length === 0 ? null : diffRows.length === 0 ? (
              <Empty
                title={
                  !prevRevisionId
                    ? 'First revision: nothing to compare yet'
                    : diffKey && !sandboxMode && olderDiff.key !== diffKey
                      ? 'Comparing…'
                      : 'No changes against the previous revision'
                }
                variant="compact"
              />
            ) : (
              <div className="tbl-wrap">
                <table className="tbl">
                  <thead>
                    <tr>
                      <th className="shrink">Change</th>
                      <th className="shrink">Scope</th>
                      <th>Target</th>
                      <th>Detail</th>
                    </tr>
                  </thead>
                  <tbody>
                    {diffRows.map((diff, idx) => (
                      <tr key={idx}>
                        <td className="shrink">
                          <Status
                            tone={
                              diff.kind === 'added' ? 'ok' : diff.kind === 'removed' ? 'bad' : 'warn'
                            }
                          >
                            {diff.kind}
                          </Status>
                        </td>
                        <td className="shrink dim">{diff.scope}</td>
                        <td className="cell-main">{diff.target}</td>
                        <td className="dim prose">{diff.detail}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </Panel>
        </div>

        <div className="stack lg-gap">
          <Panel
            title="Pin comments"
            meta={`${openCount} open · ${board.comments.length} total`}
          >
            {pendingPin && canComment && (
              <form className="item form" onSubmit={(e) => void handleSubmitPinComment(e)}>
                <div className="item-id c-accent">
                  New pin: {pendingPin.layer} @ ({pendingPin.xMm}, {pendingPin.yMm}) mm
                  {pendingPin.refdes ? ` · ${pendingPin.refdes}` : ''}
                </div>
                <textarea
                  className="textarea"
                  rows={2}
                  placeholder="Write review feedback for this coordinate or refdes..."
                  value={commentBody}
                  onChange={(e) => setCommentBody(e.target.value)}
                />
                <div className="row tight">
                  <button type="submit" className="btn btn-primary btn-sm">
                    Post Pin Comment
                  </button>
                  <button type="button" className="btn btn-sm" onClick={() => setPendingPin(null)}>
                    Cancel
                  </button>
                </div>
              </form>
            )}

            {board.comments.length === 0 && !pendingPin ? (
              <Empty title="No review comments" variant="compact">
                {canComment
                  ? 'Click anywhere on the board to pin the first comment to a coordinate or refdes.'
                  : 'Nothing has been flagged on this board.'}
              </Empty>
            ) : (
              board.comments.map((cmt, idx) => (
                <div
                  key={cmt.id}
                  className={`item${cmt.id === selectedCommentId ? ' sel' : ''}${
                    cmt.resolved ? ' done' : ''
                  }`}
                >
                  <div className="item-head">
                    <button
                      type="button"
                      className="pin-ref"
                      onClick={() => setSelectedCommentId(cmt.id)}
                    >
                      <span className={`pin-num${cmt.resolved ? ' ok' : ''}`}>{idx + 1}</span>
                      <span className="item-id">
                        {cmt.layer} ({cmt.xMm}, {cmt.yMm}){cmt.refdes ? ` · ${cmt.refdes}` : ''}
                      </span>
                    </button>
                    {canComment && (
                      <button
                        type="button"
                        className="btn btn-ghost btn-sm"
                        onClick={() => void handleResolveComment(cmt.id)}
                      >
                        {cmt.resolved ? 'Reopen' : 'Resolve'}
                      </button>
                    )}
                  </div>
                  <div className="prose">{cmt.body}</div>
                  <div className="item-meta">
                    {cmt.authorEmail} · {fmtTime(cmt.createdAt)}
                  </div>
                </div>
              ))
            )}
          </Panel>

          <Panel title="Engineering change orders" meta={board.ecos.length || undefined}>
            {board.ecos.length === 0 && (
              <Empty title="No ECOs on this board" variant="compact">
                {canWriteBoard
                  ? 'Open one below to put a change through engineering review.'
                  : 'Changes under review are listed here.'}
              </Empty>
            )}
            {board.ecos.map((eco) => (
              <div key={eco.id} className="item">
                <div className="item-head">
                  <strong className="item-id">{eco.code}</strong>
                  <Tag tone={ECO_TONE[eco.status]}>{humanize(eco.status)}</Tag>
                </div>
                <div className="cell-main">{eco.title}</div>
                <div className="dim prose">{eco.rationale}</div>
                {canWriteBoard && ECO_NEXT[eco.status].length > 0 && (
                  <div className="item-actions">
                    {ECO_NEXT[eco.status].map((step) => {
                      const ownChange = Boolean(step.decides) && eco.createdBy === principal.email;
                      return (
                        <button
                          key={step.to}
                          type="button"
                          className={`btn btn-sm${step.primary ? ' btn-primary' : ''}`}
                          disabled={ownChange}
                          title={ownChange ? 'Four eyes: someone other than the author decides.' : undefined}
                          onClick={() => void handleTransitionEco(eco.id, eco.code, step.to)}
                        >
                          {step.label}
                        </button>
                      );
                    })}
                    {ECO_NEXT[eco.status].some((x) => x.decides) && eco.createdBy === principal.email && (
                      <span className="faint sm">waiting for another reviewer</span>
                    )}
                  </div>
                )}
              </div>
            ))}

            {canWriteBoard && (
              <form className="item form" onSubmit={(e) => void handleCreateEco(e)}>
                <input
                  className="input"
                  placeholder="New ECO title..."
                  value={ecoTitle}
                  onChange={(e) => setEcoTitle(e.target.value)}
                />
                <input
                  className="input"
                  placeholder="Engineering rationale..."
                  value={ecoRationale}
                  onChange={(e) => setEcoRationale(e.target.value)}
                />
                <div>
                  <button type="submit" className="btn btn-primary btn-sm">
                    Open ECO
                  </button>
                </div>
              </form>
            )}
          </Panel>
        </div>
      </div>
    </>
  );
};
