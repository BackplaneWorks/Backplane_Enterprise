// Per-revision design files: KiCad renders (SVG), exchange models (STEP, GLB…),
// SolidCraft designs, gerbers. `/v1/boards/{b}/revisions/{r}/artifacts[/{kind}?name=]`.
import { ApiError, apiRequest } from '../../api/client';

export type ArtifactKind =
  | 'pcb_svg'
  | 'schematic_svg'
  | 'model_glb'
  | 'model_step'
  | 'solidcraft'
  | 'model_stl'
  | 'model_3mf'
  | 'model_iges'
  | 'model_obj'
  | 'gerbers_zip'
  | 'bom_csv'
  | 'kicad_pcb'
  | 'kicad_sch'
  | 'pdf';

export interface RevisionArtifact {
  id: string;
  kind: ArtifactKind;
  /** Distinguishes several files of one kind, e.g. the layer `F.Cu`. May be empty. */
  name: string;
  sizeBytes: number;
  sha256: string;
  createdAt: string;
}

export const ARTIFACT_KINDS: Array<{ kind: ArtifactKind; label: string; group: string; accept: string }> = [
  { kind: 'pcb_svg', label: 'PCB render (SVG)', group: 'KiCad', accept: '.svg' },
  { kind: 'schematic_svg', label: 'Schematic render (SVG)', group: 'KiCad', accept: '.svg' },
  { kind: 'kicad_pcb', label: 'KiCad board (.kicad_pcb)', group: 'KiCad', accept: '.kicad_pcb' },
  { kind: 'kicad_sch', label: 'KiCad schematic (.kicad_sch)', group: 'KiCad', accept: '.kicad_sch' },
  { kind: 'gerbers_zip', label: 'Gerbers (ZIP)', group: 'Fabrication', accept: '.zip' },
  { kind: 'bom_csv', label: 'BOM (CSV)', group: 'Fabrication', accept: '.csv' },
  { kind: 'pdf', label: 'Drawing (PDF)', group: 'Fabrication', accept: '.pdf' },
  { kind: 'solidcraft', label: 'SolidCraft design (.sc)', group: 'Mechanical', accept: '.sc,.solidcraft' },
  { kind: 'model_step', label: 'STEP model', group: 'Mechanical', accept: '.step,.stp' },
  { kind: 'model_glb', label: 'GLB model', group: 'Mechanical', accept: '.glb' },
  { kind: 'model_stl', label: 'STL mesh', group: 'Mechanical', accept: '.stl' },
  { kind: 'model_3mf', label: '3MF model', group: 'Mechanical', accept: '.3mf' },
  { kind: 'model_iges', label: 'IGES model', group: 'Mechanical', accept: '.iges,.igs' },
  { kind: 'model_obj', label: 'OBJ mesh', group: 'Mechanical', accept: '.obj' },
];

export const MAX_ARTIFACT_BYTES = 16 * 1024 * 1024;

export function artifactLabel(kind: string): string {
  return ARTIFACT_KINDS.find((k) => k.kind === kind)?.label ?? kind;
}

const base = (boardId: string, revisionId: string) =>
  `/v1/boards/${encodeURIComponent(boardId)}/revisions/${encodeURIComponent(revisionId)}`;

/** Same-origin URL of an artifact's bytes (session cookie; safe in `<img>` and as a download). */
export function artifactUrl(boardId: string, revisionId: string, kind: string, name: string): string {
  return `${base(boardId, revisionId)}/artifacts/${encodeURIComponent(kind)}?name=${encodeURIComponent(name)}`;
}

/** The server accepts letters, digits, dot, dash and underscore, up to 80 characters. */
export function artifactNameFor(fileName: string): string {
  return fileName
    .replace(/\.[^.]+$/, '')
    .replace(/[^A-Za-z0-9._-]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 80);
}

export const listArtifacts = (boardId: string, revisionId: string) =>
  apiRequest<RevisionArtifact[]>(`${base(boardId, revisionId)}/artifacts`);

export const releaseRevision = (boardId: string, revisionId: string) =>
  apiRequest<{ id: string; status: string }>(`${base(boardId, revisionId)}/release`, { method: 'POST' });

/**
 * Upload (or replace) a file. The bytes go up as the request body and are sealed with the
 * tenant key server-side. Changing a released revision answers 202: it waits for approval.
 */
export async function uploadArtifact(
  boardId: string,
  revisionId: string,
  kind: ArtifactKind,
  name: string,
  file: Blob,
): Promise<'stored' | 'pending_approval'> {
  const response = await fetch(artifactUrl(boardId, revisionId, kind, name), {
    method: 'PUT',
    credentials: 'include',
    headers: { Accept: 'application/json', 'Content-Type': 'application/octet-stream', 'X-BP-CSRF': '1' },
    body: file,
  });
  if (!response.ok) {
    let code = `http_${response.status}`;
    let message = response.statusText || 'Upload failed';
    try {
      const parsed = (await response.json()) as { error?: { code?: string; message?: string } };
      if (parsed.error?.code) code = parsed.error.code;
      if (parsed.error?.message) message = parsed.error.message;
    } catch {
      // keep the HTTP fallback
    }
    throw new ApiError(response.status, code, message);
  }
  return response.status === 202 ? 'pending_approval' : 'stored';
}

export function formatBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(n < 10 * 1024 ? 1 : 0)} kB`;
  return `${(n / (1024 * 1024)).toFixed(1)} MB`;
}
