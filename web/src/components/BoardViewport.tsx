import React, { useEffect, useRef, useState } from 'react';
import type { BoardProject, PinComment } from '../types/domain';
import { Empty } from './ui';

export type ViewportMode = 'pcb' | 'schematic' | 'files';

// Drawn in Backplane's palette. KiCad's own layer colours belong to KiCad renders only.
const INK = 'var(--text)';
const BONE = 'var(--bone)';
const DIM = 'var(--dim)';
const RULE = 'var(--rule)';
const ACCENT = 'var(--accent)';
const OK = 'var(--ok)';
const WARN = 'var(--warn)';

interface BoardViewportProps {
  board: BoardProject;
  mode: 'pcb' | 'schematic';
  activeLayer: 'F.Cu' | 'B.Cu' | 'F.SilkS' | 'Edge.Cuts';
  /** The uploaded KiCad render for this revision and mode, when there is one. */
  renderUrl?: string | null;
  /** Placement is known for the newest revision only. */
  showPlacement: boolean;
  selectedCommentId: string | null;
  onSelectComment: (commentId: string) => void;
  onPlacePin: (coords: { layer: string; xMm: number; yMm: number; refdes?: string }) => void;
  /** Where to send someone who wants to add a render. */
  onOpenFiles?: () => void;
}

/** The drawing area in millimetres: the board's own size, or the parts' extent when it has none. */
export function boardExtent(board: Pick<BoardProject, 'widthMm' | 'heightMm' | 'components'>): { w: number; h: number } {
  const sane = (v: number) => Number.isFinite(v) && v > 0;
  if (sane(board.widthMm) && sane(board.heightMm)) return { w: board.widthMm, h: board.heightMm };
  let w = 0;
  let h = 0;
  for (const c of board.components) {
    w = Math.max(w, c.xMm + c.widthMm / 2);
    h = Math.max(h, c.yMm + c.heightMm / 2);
  }
  return { w: sane(w) ? Math.ceil(w + 5) : 100, h: sane(h) ? Math.ceil(h + 5) : 80 };
}

export const BoardViewport: React.FC<BoardViewportProps> = ({
  board,
  mode,
  activeLayer,
  renderUrl,
  showPlacement,
  selectedCommentId,
  onSelectComment,
  onPlacePin,
  onOpenFiles,
}) => {
  const svgRef = useRef<SVGSVGElement | null>(null);
  const [renderFailed, setRenderFailed] = useState(false);
  useEffect(() => setRenderFailed(false), [renderUrl]);

  // A schematic sheet has its own proportions: take them from the render once it has loaded.
  const [sheet, setSheet] = useState<{ url: string; w: number; h: number } | null>(null);
  useEffect(() => {
    if (mode !== 'schematic' || !renderUrl) return;
    const probe = new Image();
    probe.onload = () => {
      if (probe.naturalWidth > 0 && probe.naturalHeight > 0) {
        setSheet({ url: renderUrl, w: probe.naturalWidth, h: probe.naturalHeight });
      }
    };
    probe.src = renderUrl;
    return () => {
      probe.onload = null;
    };
  }, [mode, renderUrl]);

  const extent = boardExtent(board);
  // Until the sheet's size is known, an A4 landscape frame.
  const { w, h } =
    mode === 'schematic' ? (sheet && sheet.url === renderUrl ? sheet : { w: 297, h: 210 }) : extent;
  // Line weights and labels follow the board's size, so a 20 mm and a 400 mm board read alike.
  const u = Math.max(w, h) / 100;
  const render = renderUrl && !renderFailed ? renderUrl : null;

  const handleSvgClick = (e: React.MouseEvent<SVGSVGElement>) => {
    const svg = svgRef.current;
    if (!svg) return;
    // The drawing is letterboxed inside the element: map the click through the SVG's own transform.
    let x: number;
    let y: number;
    const ctm = typeof svg.getScreenCTM === 'function' ? svg.getScreenCTM() : null;
    if (ctm && typeof svg.createSVGPoint === 'function') {
      const pt = svg.createSVGPoint();
      pt.x = e.clientX;
      pt.y = e.clientY;
      const local = pt.matrixTransform(ctm.inverse());
      x = local.x;
      y = local.y;
    } else {
      const rect = svg.getBoundingClientRect();
      if (rect.width <= 0 || rect.height <= 0) return;
      x = ((e.clientX - rect.left) / rect.width) * w;
      y = ((e.clientY - rect.top) / rect.height) * h;
    }
    if (x < 0 || y < 0 || x > w || y > h) return;
    const xMm = Math.round(x * 10) / 10;
    const yMm = Math.round(y * 10) / 10;

    const hit =
      mode === 'pcb' && showPlacement
        ? board.components.find(
            (comp) =>
              Math.abs(comp.xMm - xMm) <= comp.widthMm / 2 + u &&
              Math.abs(comp.yMm - yMm) <= comp.heightMm / 2 + u,
          )
        : undefined;

    onPlacePin({ layer: mode === 'schematic' ? 'Schematic' : activeLayer, xMm, yMm, refdes: hit?.refdes });
  };

  // A pin belongs to the view it was dropped on.
  const pins: Array<[PinComment, number]> = board.comments
    .map((c, idx): [PinComment, number] => [c, idx])
    .filter(([c]) => (c.layer === 'Schematic') === (mode === 'schematic'));

  if (mode === 'schematic' && !render) {
    return (
      <div className="viewport">
        <Empty
          title="No schematic render for this revision"
          icon="board"
          variant="canvas"
          actions={
            onOpenFiles && (
              <button type="button" className="btn" onClick={onOpenFiles}>
                Open CAD &amp; files
              </button>
            )
          }
        >
          Backplane uploads the schematic as an SVG when a revision is pushed from KiCad. One can also be
          attached by hand under CAD &amp; files.
        </Empty>
      </div>
    );
  }

  const copperLayer = activeLayer === 'B.Cu' ? 'B.Cu' : 'F.Cu';

  return (
    <div className="viewport board">
      <svg
        ref={svgRef}
        viewBox={`0 0 ${w} ${h}`}
        role="img"
        aria-label={`${board.name} ${mode} viewport`}
        onClick={handleSvgClick}
      >
        {render ? (
          <image
            href={render}
            x={0}
            y={0}
            width={w}
            height={h}
            preserveAspectRatio="xMidYMid meet"
            onError={() => setRenderFailed(true)}
          />
        ) : (
          <g>
            <rect
              x={u}
              y={u}
              width={w - 2 * u}
              height={h - 2 * u}
              fill="var(--bg)"
              fillOpacity={0.86}
              stroke={activeLayer === 'Edge.Cuts' ? ACCENT : RULE}
              strokeWidth={(activeLayer === 'Edge.Cuts' ? 0.45 : 0.3) * u}
            />
            {showPlacement &&
              board.components.map((c) => {
                // Parts on the other copper side are drawn as ghosts.
                const lit = !c.layer || c.layer === copperLayer || activeLayer === 'F.SilkS' || activeLayer === 'Edge.Cuts';
                const label = Math.min(2.3 * u, Math.max(c.widthMm, 1) * 0.42, Math.max(c.heightMm, 1) * 0.8);
                return (
                  <g key={c.refdes} opacity={lit ? 1 : 0.38}>
                    <rect
                      x={c.xMm - c.widthMm / 2}
                      y={c.yMm - c.heightMm / 2}
                      width={Math.max(c.widthMm, 0.4 * u)}
                      height={Math.max(c.heightMm, 0.4 * u)}
                      fill={lit ? 'var(--raise)' : 'none'}
                      stroke={activeLayer === 'F.SilkS' ? BONE : lit ? ACCENT : DIM}
                      strokeWidth={0.25 * u}
                      strokeDasharray={lit ? undefined : `${0.8 * u} ${0.6 * u}`}
                    />
                    {label >= 0.9 * u && (
                      <text
                        className="svg-label"
                        x={c.xMm}
                        y={c.yMm + label * 0.35}
                        textAnchor="middle"
                        fontSize={label}
                        fill={INK}
                      >
                        {c.refdes}
                      </text>
                    )}
                  </g>
                );
              })}
            {(!showPlacement || board.components.length === 0) && (
              <text className="svg-label" x={w / 2} y={h / 2} textAnchor="middle" fontSize={2.6 * u} fill={DIM}>
                {showPlacement ? 'no placement pushed yet' : 'no render for this revision'}
              </text>
            )}
          </g>
        )}

        {pins.map(([cmt, idx]) => {
          const selected = cmt.id === selectedCommentId;
          const tone = cmt.resolved ? OK : WARN;
          return (
            <g
              key={cmt.id}
              className="pin-marker"
              transform={`translate(${cmt.xMm}, ${cmt.yMm}) scale(${u})`}
              onClick={(e) => {
                e.stopPropagation();
                onSelectComment(cmt.id);
              }}
            >
              {selected && <rect x={-3.4} y={-3.4} width={6.8} height={6.8} fill="none" stroke={BONE} strokeWidth={0.3} />}
              <rect x={-2.3} y={-2.3} width={4.6} height={4.6} fill={tone} />
              <text className="svg-label" x={0} y={0.95} textAnchor="middle" fontSize={2.6} fontWeight="700" fill="var(--bg)">
                {idx + 1}
              </text>
            </g>
          );
        })}
      </svg>
    </div>
  );
};
