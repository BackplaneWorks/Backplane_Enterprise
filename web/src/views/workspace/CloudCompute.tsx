import { useEffect, useId, useRef, useState } from 'react';
import { ApiError } from '../../api/client';
import { cloudComputeApi, type CloudComputeStatus, type ComputeAction, type WorkspacePhase } from '../../api/cloudCompute';
import { sandboxAction, sandboxAdvance, sandboxCompute } from '../../data/cloudComputeSandbox';

const phaseCopy: Record<WorkspacePhase, [string, string]> = {
  asleep: ['Asleep', 'Compute is off. Your confirmed files are available on the next wake.'],
  restoring: ['Restoring', 'Loading confirmed files and checking tools. 0 credits while restoring.'],
  resume_fallback: ['Restoring from checkpoint', 'The previous session couldn’t resume. We’re restoring your last confirmed files at 0 credits. Open windows and processes from the previous session were cleared.'],
  reconnecting: ['Reconnecting', 'Meter paused. 0 credits until your tools are ready again.'],
  ready: ['Ready', 'One meter covers you and your bots when you work together.'],
  idle_grace: ['Idle grace', '0 credits during the 10-minute idle grace. The workspace sleeps when grace ends.'],
  save_drain: ['Saving before sleep', 'New work is paused while files are saved. Up to 60 seconds, at 0 credits.'],
};

const intervalLabels = { idle_grace: 'Idle grace', outage: 'Connection paused', save_drain: 'Save before sleep' };
const creditsFormat = new Intl.NumberFormat('en', { maximumFractionDigits: 2 });
const dollarsFormat = new Intl.NumberFormat('en-US', { style: 'currency', currency: 'USD' });
const formatCredits = (amount: number) => creditsFormat.format(amount);

function duration(seconds: number) {
  return `${Math.floor(seconds / 60)}m ${String(seconds % 60).padStart(2, '0')}s`;
}

/** Why an action did not go through, in words the person can act on. */
function actionError(cause: unknown, action: ComputeAction['action']): string {
  if (!(cause instanceof ApiError)) return 'The workspace could not be updated. Check your connection and try again.';
  // The server's 403 carries no reason. For a wake it is the billing gate or a lost permission.
  if (cause.status === 403) {
    return action === 'wake'
      ? 'This workspace can’t be started right now. Check that your organization’s billing is active, or ask an admin.'
      : 'You no longer have access to this workspace. Ask an admin.';
  }
  if (cause.status === 404) return 'This Cloud Workspace is no longer available.';
  if (cause.status >= 500) return 'The server could not update the workspace. Try again in a moment.';
  return cause.message;
}

export function CloudCompute({ sandbox }: { sandbox: boolean }) {
  const [status, setStatus] = useState<CloudComputeStatus | null>(() => sandbox ? sandboxCompute() : null);
  const [error, setError] = useState('');
  const [unavailable, setUnavailable] = useState(false);
  const [stale, setStale] = useState(false);
  const [busy, setBusy] = useState(false);
  const [confirm, setConfirm] = useState<'wake' | 'handoff' | 'sleep' | null>(null);
  const [confirmedRevision, setConfirmedRevision] = useState('');
  const [cap, setCap] = useState('20');
  const [sponsorId, setSponsorId] = useState('');
  const readEpoch = useRef(0);
  const capInput = useId();
  const [now, setNow] = useState(Date.now);

  useEffect(() => {
    if (sandbox) return;
    const controller = new AbortController();
    let timer: ReturnType<typeof setTimeout>;
    async function refresh() {
      const epoch = readEpoch.current;
      try {
        const data = await cloudComputeApi.status(controller.signal);
        if (controller.signal.aborted) return;
        if (epoch === readEpoch.current) {
          setStatus(data);
          setUnavailable(false);
          setStale(false);
        }
      } catch (cause) {
        if (controller.signal.aborted) return;
        if (epoch === readEpoch.current) {
          // 404: this server has no cloud compute. 403: this person may not use it. Neither will
          // change by asking again, so the card goes away instead of saying "temporarily".
          const gone = cause instanceof ApiError && (cause.status === 404 || cause.status === 403);
          setUnavailable(gone);
          setStale(true);
          if (gone) return;
        }
      }
      timer = setTimeout(refresh, 4_000);
    }
    void refresh();
    return () => {
      controller.abort();
      clearTimeout(timer);
    };
  }, [sandbox]);

  const workspace = status?.workspace;
  const phase = workspace?.phase;
  const updating = stale || workspace?.billing === 'updating';
  useEffect(() => {
    if (!sandbox || (phase !== 'restoring' && phase !== 'save_drain')) return;
    const timer = setTimeout(() => setStatus((current) => current && sandboxAdvance(current)), 4_000);
    return () => clearTimeout(timer);
  }, [sandbox, phase]);

  const freeUntil = workspace?.freeUntil;
  useEffect(() => {
    if (!freeUntil) return;
    setNow(Date.now());
    const timer = setInterval(() => setNow(Date.now()), 1_000);
    return () => clearInterval(timer);
  }, [freeUntil]);

  const proposedSponsor = workspace?.eligibleSponsors.find((entry) => entry.id === sponsorId);
  const maxCap = confirm === 'handoff' ? proposedSponsor?.balanceCredits ?? 0 : workspace?.viewerBalanceCredits ?? 0;
  const validCap = Number.isSafeInteger(Number(cap)) && Number(cap) >= 1 && Number(cap) <= maxCap;
  const revisionChanged = confirm !== null && confirmedRevision !== workspace?.revision;
  const canConfirm = !revisionChanged && (confirm === 'wake' ? workspace?.canWake && validCap
    : confirm === 'handoff' ? workspace?.canHandoff && proposedSponsor && validCap
    : workspace?.canSleep);
  const remainingSeconds = freeUntil ? Math.max(0, Math.ceil((Date.parse(freeUntil) - now) / 1_000)) : null;

  async function apply(action: ComputeAction) {
    if (!status || !workspace || busy || updating || !canConfirm) return;
    readEpoch.current += 1;
    setBusy(true);
    setError('');
    try {
      const result = sandbox ? sandboxAction(status, action) : await cloudComputeApi.act(action, confirmedRevision);
      readEpoch.current += 1;
      setStatus(result);
      setConfirm(null);
    } catch (cause) {
      setError(actionError(cause, action.action));
      setStale(true);
    } finally {
      setBusy(false);
    }
  }

  async function exportFiles() {
    if (!workspace?.canExport || busy || updating) return;
    setBusy(true);
    setError('');
    try {
      const archive = await cloudComputeApi.exportFiles(workspace.revision);
      const url = URL.createObjectURL(archive);
      const link = document.createElement('a');
      link.href = url;
      link.download = 'cloud-workspace-unsaved-files.tar.gz';
      link.click();
      setTimeout(() => URL.revokeObjectURL(url), 1_000);
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : 'The export failed. Try again.');
    } finally {
      setBusy(false);
    }
  }

  function open(action: NonNullable<typeof confirm>) {
    setCap('20');
    setSponsorId('');
    setConfirm(action);
    setConfirmedRevision(workspace?.revision ?? '');
    setError('');
  }

  if (unavailable) return null;
  if (!status) return <p role="status">{stale ? 'Cloud compute status is temporarily unavailable.' : 'Loading cloud compute…'}</p>;

  return (
    <section className="compute-grid" aria-label="Cloud compute">
      <article className="compute-card">
        <header><h2>Bot Home</h2><span className="compute-status">Included in your seat</span></header>
        <p>Chat, notifications, and routines keep running while your Cloud Workspace sleeps.</p>
        {status.home ? <dl className="compute-facts">
          <div><dt>Home</dt><dd>{status.home.online ? 'Online' : 'Offline'}</dd></div>
          <div><dt>Architecture</dt><dd>{status.home.arch === 'arm64' ? 'Arm64' : 'x86-64'}</dd></div>
          <div><dt>Bot lease</dt><dd>{status.home.lease === 'active' ? 'Active' : 'Standby'}</dd></div>
        </dl> : <p>Bot Home is being set up.</p>}
      </article>
      <article className="compute-card">
        <header><h2>Cloud Workspace</h2>{phase && <span className="compute-status" role="status">{workspace?.checkpointFailed && phase === 'save_drain' ? 'Save failed' : phaseCopy[phase][0]}</span>}</header>
        <p><strong>40 credits / ready hour</strong> ($0.40), billed by the second. 5 GB storage included, then $0.05/GB per month.</p>
        {updating && <p role="status">Updating billing status. Actions are paused.</p>}
        {!workspace || !phase ? <p>No Cloud Workspace is available for this account.</p> : <>
          <p>{!updating && workspace.billing === 'charging' && <strong>Meter running. </strong>}{workspace.checkpointFailed && phase === 'save_drain'
            ? `Billing is paused. Retry to save changes${workspace.manifestRev === null ? '.' : ` since checkpoint #${workspace.manifestRev}.`}`
            : phaseCopy[phase][1]} {remainingSeconds !== null && <strong>{duration(remainingSeconds)} left</strong>}</p>
          <dl className="compute-facts">
            {!updating && <div><dt>Your balance</dt><dd>{formatCredits(workspace.viewerBalanceCredits)} credits</dd></div>}
            {!updating && workspace.currentSponsor && <div><dt>Current sponsor</dt><dd>{workspace.currentSponsor.name}</dd></div>}
            {!updating && workspace.capCredits !== null && <div><dt>Session cap</dt><dd>{formatCredits(workspace.capCredits)} credits</dd></div>}
            {!updating && workspace.remainingCredits !== null && <div><dt>Cap remaining</dt><dd>{formatCredits(workspace.remainingCredits)} credits</dd></div>}
            {workspace.manifestRev !== null && <div><dt>Last confirmed save</dt><dd>Checkpoint #{workspace.manifestRev}</dd></div>}
          </dl>
          {workspace.saveReason === 'cap_reached' && phase === 'save_drain' && <p className="compute-notice">Spend cap reached. Paid time has ended.</p>}
          {workspace.saveReason === 'access_revoked' && phase === 'save_drain' && <p className="compute-notice">Access ended. Paid time has ended.</p>}
          {workspace.checkpointFailed && <div className="compute-notice" role="alert">
            <strong>{workspace.manifestRev === null ? 'Latest save failed' : `Latest save failed · checkpoint #${workspace.manifestRev} confirmed`}</strong>
            <p>Changes made after the last confirmed save may be missing on the next wake.</p>
          </div>}
          <div className="compute-actions">
            {!updating && workspace.canWake && <button className="btn btn-primary" disabled={busy || updating} onClick={() => open('wake')}>Wake workspace</button>}
            {!updating && workspace.canSleep && <button className="btn" disabled={busy || updating} onClick={() => open('sleep')}>{workspace.checkpointFailed ? 'Retry save' : 'Sleep workspace'}</button>}
            {!updating && workspace.canExport && <button className="btn" disabled={busy} onClick={() => void exportFiles()}>Export unsaved files</button>}
            {!updating && workspace.canHandoff && <button className="btn" disabled={busy || updating} onClick={() => open('handoff')}>Change sponsor</button>}
          </div>
          {error && <p role="alert">{error}</p>}
          {confirm && !updating && <form className="compute-form" aria-label="Confirm workspace action" onSubmit={(event) => {
            event.preventDefault();
            if (confirm === 'wake') void apply({ action: 'wake', capCredits: Number(cap) });
            if (confirm === 'sleep') void apply({ action: 'sleep' });
            if (confirm === 'handoff' && proposedSponsor) {
              void apply({ action: 'handoff', sponsorId: proposedSponsor.id, capCredits: Number(cap) });
            }
          }}>
            <h3>{confirm === 'wake' ? 'Set a spending limit' : confirm === 'handoff' ? 'Hand off sponsorship' : 'Save and sleep'}</h3>
            {confirm === 'wake' && <p>You sponsor this session. We reserve the spend cap from your balance. Startup is free and billing begins once your tools are usable.</p>}
            {confirm === 'sleep' && <p>{workspace.checkpointFailed ? 'Billing stays paused while you retry. Open windows may close when the workspace sleeps.' : 'Billing stops when saving begins. Open windows may close when the workspace sleeps.'}</p>}
            {confirm === 'handoff' && <>
              <p>The current sponsor pays through the handoff. The new sponsor pays for ready time afterward.</p>
              <fieldset className="compute-sponsors">
                <legend>New sponsor</legend>
                {workspace.eligibleSponsors.filter((entry) => entry.id !== workspace.currentSponsor?.id).map((entry) => (
                  <label key={entry.id}>
                    <input type="radio" name={`${capInput}-sponsor`} checked={sponsorId === entry.id} onChange={() => setSponsorId(entry.id)} />
                    <span>{entry.name}{entry.balanceCredits !== undefined && <small>{formatCredits(entry.balanceCredits)} credits available</small>}</span>
                  </label>
                ))}
              </fieldset>
            </>}
            {confirm !== 'sleep' && <div className="compute-field">
              <label htmlFor={capInput}>Spend cap (credits)</label>
              <input id={capInput} aria-describedby={`${capInput}-hint`} className="input" value={cap} onChange={(event) => setCap(event.target.value)} type="number" min="1" step="1" max={Math.floor(maxCap)} required />
              <small id={`${capInput}-hint`}>{validCap ? `${duration(Number(cap) * 90)} of ready time at this rate` : 'Enter a whole number within the available balance.'}</small>
            </div>}
            <div className="compute-actions">
              <button className="btn btn-primary" type="submit" disabled={!canConfirm || busy || updating}>
                {confirm === 'wake' ? 'Confirm wake' : confirm === 'handoff' ? 'Confirm handoff' : 'Confirm sleep'}
              </button>
              <button className="btn" type="button" disabled={busy} onClick={() => setConfirm(null)}>Cancel</button>
            </div>
            {revisionChanged && <p role="status">The session changed. Cancel and reopen this action to review the current terms.</p>}
          </form>}
          {workspace.receipt && <div className="compute-receipt">
            <h3>Session receipt</h3>
            <p>Session #{workspace.receipt.generation}</p>
            <dl className="compute-facts">
              <div><dt>Ready compute</dt><dd>{duration(workspace.receipt.readySeconds)}</dd></div>
              {workspace.receipt.free.map((entry) => <div key={entry.kind}>
                <dt>{intervalLabels[entry.kind]}</dt><dd>{duration(entry.seconds)} · 0 credits</dd>
              </div>)}
              <div><dt>Session total</dt><dd>{formatCredits(workspace.receipt.charges)} credits ({dollarsFormat.format(workspace.receipt.charges / 100)})</dd></div>
              {workspace.receipt.viewerCharges !== undefined && <div><dt>Your charge</dt><dd>{formatCredits(workspace.receipt.viewerCharges)} credits ({dollarsFormat.format(workspace.receipt.viewerCharges / 100)})</dd></div>}
            </dl>
          </div>}
        </>}
      </article>
    </section>
  );
}
