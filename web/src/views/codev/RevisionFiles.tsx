import React, { useRef, useState } from 'react';
import { Empty, Status } from '../../components/ui';
import { fmtTime } from '../../lib/format';
import {
  ARTIFACT_KINDS,
  MAX_ARTIFACT_BYTES,
  artifactLabel,
  artifactNameFor,
  artifactUrl,
  formatBytes,
  uploadArtifact,
  type ArtifactKind,
  type RevisionArtifact,
} from './artifacts';

interface RevisionFilesProps {
  boardId: string;
  revisionId: string | null;
  artifacts: RevisionArtifact[];
  loading: boolean;
  error: string | null;
  canWrite: boolean;
  /** Sandbox: the list is demo data and there is nothing to download or upload to. */
  offline: boolean;
  onChanged: () => void;
  notify: (kind: 'info' | 'success' | 'error', text: string) => void;
}

const GROUPS = ['KiCad', 'Fabrication', 'Mechanical'];

/** The design files of one revision: renders, KiCad sources, gerbers, STEP and SolidCraft models. */
export const RevisionFiles: React.FC<RevisionFilesProps> = ({
  boardId,
  revisionId,
  artifacts,
  loading,
  error,
  canWrite,
  offline,
  onChanged,
  notify,
}) => {
  const [kind, setKind] = useState<ArtifactKind>('model_step');
  const [busy, setBusy] = useState(false);
  const fileRef = useRef<HTMLInputElement | null>(null);

  if (!revisionId) {
    return (
      <Empty title="No revision yet" icon="board" variant="canvas">
        Files attach to a revision. Push the first one from Backplane or from KiCad on a Boat VM.
      </Empty>
    );
  }

  const accept = ARTIFACT_KINDS.find((k) => k.kind === kind)?.accept;

  const handleUpload = async (e: React.FormEvent) => {
    e.preventDefault();
    const file = fileRef.current?.files?.[0];
    if (!file) {
      notify('error', 'Choose a file to attach.');
      return;
    }
    if (file.size === 0 || file.size > MAX_ARTIFACT_BYTES) {
      notify('error', `A file must be between 1 byte and ${formatBytes(MAX_ARTIFACT_BYTES)}.`);
      return;
    }
    setBusy(true);
    try {
      if (offline) {
        notify('info', 'Sandbox preview: nothing was uploaded.');
        return;
      }
      const outcome = await uploadArtifact(boardId, revisionId, kind, artifactNameFor(file.name), file);
      notify(
        outcome === 'stored' ? 'success' : 'info',
        outcome === 'stored'
          ? `${file.name} attached as ${artifactLabel(kind)}.`
          : 'This revision is released: the change waits for approval before it is stored.',
      );
      if (fileRef.current) fileRef.current.value = '';
      onChanged();
    } catch (err) {
      notify('error', err instanceof Error ? err.message : 'Upload failed');
    } finally {
      setBusy(false);
    }
  };

  return (
    <>
      {error ? (
        <div className="panel-body">
          <div className="note error" role="alert">
            <span>Could not list this revision&apos;s files: {error}</span>
          </div>
        </div>
      ) : artifacts.length === 0 ? (
        <Empty title={loading ? 'Loading files…' : 'No files on this revision'} icon="board" variant="compact">
          {!loading &&
            'KiCad renders, gerbers and STEP or SolidCraft models pushed with a revision are kept here, sealed with the tenant key.'}
        </Empty>
      ) : (
        <div className="tbl-wrap">
          <table className="tbl">
            <thead>
              <tr>
                <th>File</th>
                <th>Name</th>
                <th className="r">Size</th>
                <th>SHA-256</th>
                <th>Stored</th>
                <th className="r">
                  <span className="sr-only">Download</span>
                </th>
              </tr>
            </thead>
            <tbody>
              {GROUPS.flatMap((group) =>
                artifacts
                  .filter((a) => (ARTIFACT_KINDS.find((k) => k.kind === a.kind)?.group ?? 'KiCad') === group)
                  .map((a) => (
                    <tr key={a.id}>
                      <td>
                        <div className="cell-main">{artifactLabel(a.kind)}</div>
                        <div className="cell-sub">{group}</div>
                      </td>
                      <td className="mono">
                        {a.name ? (
                          <div className="clip" title={a.name}>
                            {a.name}
                          </div>
                        ) : (
                          <span className="faint">—</span>
                        )}
                      </td>
                      <td className="r num nowrap">{formatBytes(a.sizeBytes)}</td>
                      <td className="mono faint" title={a.sha256}>
                        {a.sha256.slice(0, 12)}
                      </td>
                      <td className="faint nowrap">{fmtTime(a.createdAt)}</td>
                      <td className="r shrink">
                        {offline ? (
                          <Status tone="idle">demo</Status>
                        ) : (
                          <a
                            className="btn btn-sm"
                            href={artifactUrl(boardId, revisionId, a.kind, a.name)}
                            download={`${a.name || a.kind}`}
                          >
                            Download
                          </a>
                        )}
                      </td>
                    </tr>
                  )),
              )}
            </tbody>
          </table>
        </div>
      )}

      {canWrite && (
        <form className="panel-foot attach" onSubmit={(e) => void handleUpload(e)}>
          <select
            aria-label="File type"
            className="select fit"
            value={kind}
            onChange={(e) => setKind(e.target.value as ArtifactKind)}
          >
            {GROUPS.map((group) => (
              <optgroup key={group} label={group}>
                {ARTIFACT_KINDS.filter((k) => k.group === group).map((k) => (
                  <option key={k.kind} value={k.kind}>
                    {k.label}
                  </option>
                ))}
              </optgroup>
            ))}
          </select>
          <input ref={fileRef} className="file" type="file" aria-label="File to attach" accept={accept} />
          <button type="submit" className="btn btn-primary btn-sm" disabled={busy}>
            {busy ? 'Attaching…' : 'Attach file'}
          </button>
        </form>
      )}
    </>
  );
};
