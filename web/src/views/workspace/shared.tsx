import React, { useCallback, useEffect, useRef, useState } from 'react';
import { ApiError } from '../../api/client';
import { workspaceApi } from '../../api/workspace';
import { useSession } from '../../context/SessionContext';
import { sandboxWorkspaceApi } from '../../data/workspaceSandbox';
import type { Role } from '../../types/domain';

/** The live API, or its in-memory stand-in while previewing the sandbox. */
export function useWorkspaceApi(): typeof workspaceApi {
  const { sandboxMode } = useSession();
  return sandboxMode ? sandboxWorkspaceApi : workspaceApi;
}

export const errText = (err: unknown, fallback: string): string =>
  err instanceof Error && err.message ? err.message : fallback;

export const isStatus = (err: unknown, status: number): boolean =>
  err instanceof ApiError && err.status === status;

export interface Loaded<T> {
  data: T | null;
  loading: boolean;
  error: string | null;
  reload: () => Promise<void>;
  setData: React.Dispatch<React.SetStateAction<T | null>>;
}

/** Load once on mount; `reload` refetches. A late answer after unmount is dropped. */
export function useLoad<T>(loader: () => Promise<T>, fallback: string): Loaded<T> {
  const [data, setData] = useState<T | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const alive = useRef(true);
  const loaderRef = useRef(loader);
  loaderRef.current = loader;

  const reload = useCallback(async () => {
    setLoading(true);
    try {
      const next = await loaderRef.current();
      if (!alive.current) return;
      setData(next);
      setError(null);
    } catch (err) {
      if (!alive.current) return;
      setError(errText(err, fallback));
    } finally {
      if (alive.current) setLoading(false);
    }
  }, [fallback]);

  useEffect(() => {
    alive.current = true;
    void reload();
    return () => {
      alive.current = false;
    };
  }, [reload]);

  return { data, loading, error, reload, setData };
}

/** Roles something can be shared with. External reviewers are guests and never listed. */
export const SHARE_ROLES: Array<[Role, string]> = [
  ['engineer', 'Engineer'],
  ['librarian', 'Librarian'],
  ['purchasing', 'Purchasing'],
];

export const RolePicker: React.FC<{
  value: Role[];
  onChange: (next: Role[]) => void;
  legend: string;
  hint?: string;
}> = ({ value, onChange, legend, hint }) => (
  <fieldset className="field ws-fieldset">
    <legend className="field-cap">{legend}</legend>
    <div className="row">
      {SHARE_ROLES.map(([id, label]) => (
        <label key={id} className="check">
          <input
            type="checkbox"
            checked={value.includes(id)}
            onChange={(e) => onChange(e.target.checked ? [...value, id] : value.filter((r) => r !== id))}
          />
          <span>{label}</span>
        </label>
      ))}
    </div>
    {hint && <span className="field-hint">{hint}</span>}
  </fieldset>
);

export function bytes(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KiB`;
  return `${(n / 1024 / 1024).toFixed(1)} MiB`;
}

/** Copy to the clipboard; false when the browser refuses (insecure origin, denied permission). */
export async function copyText(text: string): Promise<boolean> {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    return false;
  }
}

/** A value shown once (a new token, an enrollment token) with a copy button. */
export const OneTimeValue: React.FC<{
  label: string;
  value: string;
  note: string;
  onDone: () => void;
}> = ({ label, value, note, onDone }) => {
  const [copied, setCopied] = useState(false);
  return (
    <div className="note secret stack sm-gap" role="status">
      <div className="between">
        <span className="field-cap">{label}</span>
        <div className="row tight nowrap">
          <button
            type="button"
            className="btn btn-sm"
            onClick={() => void copyText(value).then((ok) => setCopied(ok))}
          >
            {copied ? 'Copied' : 'Copy'}
          </button>
          <button type="button" className="btn btn-ghost btn-sm" onClick={onDone}>
            Done
          </button>
        </div>
      </div>
      <code className="ws-secret-value">{value}</code>
      <span className="field-hint">{note}</span>
    </div>
  );
};

export const LoadError: React.FC<{ text: string; onRetry: () => void }> = ({ text, onRetry }) => (
  <div className="panel-body">
    <div className="note error between" role="alert">
      <span>{text}</span>
      <button type="button" className="btn btn-sm" onClick={onRetry}>
        Retry
      </button>
    </div>
  </div>
);
