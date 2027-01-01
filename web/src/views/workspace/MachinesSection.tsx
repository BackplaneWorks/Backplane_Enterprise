import React, { useEffect, useState } from 'react';
import { CloudCompute } from './CloudCompute';
import { api } from '../../api/endpoints';
import type { PushDevice, VaultSecret, VmCredential } from '../../api/workspace';
import { Empty, Panel, Status, Tag, type Tone } from '../../components/ui';
import { useSession } from '../../context/SessionContext';
import { fmtTime } from '../../lib/format';
import { hasPermission } from '../../lib/rbac';
import type { BoatVm } from '../../types/domain';
import { copyText, errText, LoadError, OneTimeValue, useLoad, useWorkspaceApi, type Loaded } from './shared';

const TUNNEL: Record<BoatVm['tunnelState'], { tone: Tone; label: string }> = {
  connected_mtls: { tone: 'ok', label: 'connected' },
  waking: { tone: 'warn', label: 'waking' },
  stopped: { tone: 'idle', label: 'stopped' },
};

/**
 * What to run on a workstation to reach a Cloud Hub: sign in once in the
 * browser (no token to copy, no file to edit), then connect.
 */
export function connectCommands(origin: string, orgSlug: string): string {
  return [
    `bp-ent-relay login --url ${origin} --org ${orgSlug} --home <your Backplane home>`,
    'bp-ent-relay connect --home <your Backplane home> --pair',
  ].join('\n');
}

const CREDENTIAL: Record<VmCredential['status'], { tone: Tone; label: string; hint: string }> = {
  delivered: { tone: 'ok', label: 'delivered', hint: 'The Cloud Hub holds the current value.' },
  pending: { tone: 'warn', label: 'pending', hint: 'Arrives the next time the Cloud Hub checks in (within a minute while it runs).' },
  blocked: {
    tone: 'bad',
    label: 'not delivered',
    hint: 'Whoever gave it can no longer use this Cloud Hub or read this secret, or a personal secret of the same name takes its place.',
  },
};

/** The credentials one Cloud Hub was given from the vault: give, see whether they arrived, take back. */
const VmCredentials: React.FC<{ vmId: string; vmName: string; running: boolean; given: Loaded<VmCredential[]> }> = ({
  vmId,
  vmName,
  running,
  given: givenLoad,
}) => {
  const { notify, recordAudit } = useSession();
  const ws = useWorkspaceApi();
  const vault = useLoad(() => ws.listSecrets(), 'Could not load the vault');
  const load = {
    loading: givenLoad.loading || vault.loading,
    error: givenLoad.error ?? vault.error,
    reload: async () => {
      await Promise.all([givenLoad.reload(), vault.reload()]);
    },
  };
  const [pick, setPick] = useState('');
  const [busy, setBusy] = useState<string | null>(null);

  const given = givenLoad.data ?? [];
  const available: VaultSecret[] = (vault.data ?? []).filter((s) => !given.some((g) => g.secretId === s.id));

  const give = async (e: React.FormEvent) => {
    e.preventDefault();
    const secret = available.find((s) => s.id === pick);
    if (!secret) return;
    setBusy('give');
    try {
      await ws.grantVmCredential(vmId, secret.id);
      recordAudit('vault.secret_granted_to_vm', `${secret.name} → ${vmName}`);
      notify('success', `${vmName} can now use ${secret.name}.`);
      setPick('');
      await load.reload();
    } catch (err) {
      notify('error', errText(err, 'Could not give the credential'));
    } finally {
      setBusy(null);
    }
  };

  const takeBack = async (c: VmCredential) => {
    setBusy(c.secretId);
    try {
      await ws.revokeVmCredential(vmId, c.secretId);
      recordAudit('vault.secret_revoked_from_vm', `${c.name} ← ${vmName}`);
      notify('success', `${c.name} taken back from ${vmName}. It is removed there at its next check-in.`);
      await load.reload();
    } catch (err) {
      notify('error', errText(err, 'Could not take the credential back'));
    } finally {
      setBusy(null);
    }
  };

  if (load.error) return <LoadError text={load.error} onRetry={() => void load.reload()} />;

  return (
    <div className="stack sm-gap">
      <span className="field-hint">
        Agents on {vmName} get each one as an environment variable. Values stay encrypted in the vault; a change there
        arrives here by itself.
      </span>
      {!running && given.some((c) => c.status === 'pending') && (
        <span className="field-hint" role="note">
          {vmName} is stopped: pending credentials arrive when it next runs. Wake it to deliver them now.
        </span>
      )}
      {/* Rows, not a nested table: a table inside a detail row inherits the detail row's cell rules. */}
      {given.length > 0 && (
        <ul className="ws-cred-list" aria-label={`Credentials on ${vmName}`}>
          {given.map((c) => {
            const st = CREDENTIAL[c.status] ?? CREDENTIAL.pending;
            return (
              <li key={c.secretId} className="ws-cred">
                <div className="grow">
                  <div className="cell-main mono">{c.envName}</div>
                  <div className="cell-sub">
                    from {c.scope === 'org' ? 'shared' : 'personal'} secret <span className="mono">{c.name}</span>
                    {c.grantedBy ? ` · given by ${c.grantedBy}` : ''}
                    {c.syncedAt ? ` · fetched ${fmtTime(c.syncedAt)}` : ''}
                  </div>
                </div>
                <span title={st.hint}>
                  <Status tone={st.tone}>{st.label}</Status>
                </span>
                <button
                  type="button"
                  className="btn btn-ghost btn-sm"
                  aria-label={`Take back ${c.name}`}
                  disabled={busy === c.secretId}
                  onClick={() => void takeBack(c)}
                >
                  Take back
                </button>
              </li>
            );
          })}
        </ul>
      )}
      {!load.loading && given.length === 0 && (
        <span className="faint">Nothing given yet: agents here cannot sign in to a model provider or use your API keys.</span>
      )}
      {available.length > 0 ? (
        <form className="row nowrap" onSubmit={(e) => void give(e)}>
          <select
            className="input grow"
            aria-label={`Secret to give ${vmName}`}
            value={pick}
            onChange={(e) => setPick(e.target.value)}
          >
            <option value="">Choose a secret from the vault…</option>
            {available.map((s) => (
              <option key={s.id} value={s.id}>
                {s.name} ({s.scope === 'org' ? 'shared' : 'personal'})
              </option>
            ))}
          </select>
          <button type="submit" className="btn btn-primary btn-sm" disabled={!pick || busy === 'give'}>
            Give
          </button>
        </form>
      ) : (
        !load.loading && (
          <span className="field-hint">
            {given.length > 0
              ? 'Everything in your vault is already here.'
              : 'Add a secret under Vault first (for example anthropic-api-key or gh-token), then give it here.'}
          </span>
        )
      )}
    </div>
  );
};

// What counts as idle is traffic from a connected device, not agent work: the server stops a hub that
// is not always on 15 minutes after the last device goes, even in the middle of an agent's turn.
const STOPS_WHEN_IDLE =
  'it stops 15 minutes after the last device disconnects or goes quiet, even if an agent is still working, and starts again when you wake it';
const ALWAYS_ON_HINT = `Always on keeps a Cloud Hub running with no device connected: pick it when agents, persistent bots, schedules or phone alerts should keep working while you are away. Off: ${STOPS_WHEN_IDLE}.`;

interface HubRowProps {
  vm: BoatVm;
  canManage: boolean;
  mine: boolean;
  busy: boolean;
  enrollmentToken: string | null;
  onPower: (vm: BoatVm, action: 'wake' | 'stop') => void;
  onAlwaysOn: (vm: BoatVm, on: boolean) => void;
  onEnroll: (vm: BoatVm) => void;
  onEnrollDone: () => void;
  onUnlink: (vm: BoatVm) => Promise<void>;
  onDelete: (vm: BoatVm) => Promise<void>;
}

/** One hub: what it is, whether it is up, the one thing to do next, and the rest behind Credentials and Details. */
const HubRow: React.FC<HubRowProps> = ({
  vm,
  canManage,
  mine,
  busy,
  enrollmentToken,
  onPower,
  onAlwaysOn,
  onEnroll,
  onEnrollDone,
  onUnlink,
  onDelete,
}) => {
  const ws = useWorkspaceApi();
  const desktop = vm.kind === 'desktop';
  // Only its own person can hand a Cloud Hub credentials (an unassigned one: whoever manages them).
  // The server refuses everyone else.
  const canCreds = !desktop && (vm.assignedUserEmail ? mine : canManage);
  const given = useLoad<VmCredential[]>(
    async () => (canCreds ? ws.listVmCredentials(vm.id) : []),
    'Could not load the credentials',
  );
  const [open, setOpen] = useState<'creds' | 'details' | null>(null);
  const [unlinking, setUnlinking] = useState(false);
  const [confirmDelete, setConfirmDelete] = useState(false);

  // A desktop hub is never woken or stopped from here: it is up, or its computer is away.
  const tunnel = desktop
    ? vm.tunnelState === 'connected_mtls'
      ? TUNNEL.connected_mtls
      : { tone: 'idle' as Tone, label: 'away' }
    : (TUNNEL[vm.tunnelState] ?? TUNNEL.stopped);

  const facts: string[] = [mine ? 'yours' : vm.assignedUserEmail || 'unassigned'];
  if (desktop) {
    facts.push('linked by signing in on that computer');
    if (canManage) facts.push('Unmetered');
  } else {
    if (vm.region) facts.push(vm.region);
    const creds = given.data ?? [];
    if (canCreds && creds.length > 0) {
      const pending = creds.filter((c) => c.status === 'pending').length;
      const blocked = creds.filter((c) => c.status === 'blocked').length;
      facts.push(
        `${creds.length} credential${creds.length === 1 ? '' : 's'}` +
          (pending ? `, ${pending} pending` : '') +
          (blocked ? `, ${blocked} not delivered` : ''),
      );
    }
    if (canManage) {
      if (vm.tunnelState === 'connected_mtls' && vm.idleMinutes > 0) facts.push(`idle ${vm.idleMinutes} min`);
      facts.push(`${vm.meteredHoursMonth.toFixed(1)} h this month`);
    }
  }

  const toggle = (which: 'creds' | 'details') => setOpen(open === which ? null : which);

  return (
    <li className="ws-hub" aria-label={vm.name}>
      <div className="ws-hub-row">
        <div className="ws-hub-what">
          <div className="ws-hub-name">
            <span className="cell-main">{vm.name}</span>
            <Status tone={tunnel.tone} pulse={!desktop && vm.tunnelState === 'waking'}>
              {tunnel.label}
            </Status>
            {desktop && <Tag>Desktop hub</Tag>}
            {vm.alwaysOn && (
              <span title={ALWAYS_ON_HINT}>
                <Tag>Always on</Tag>
              </span>
            )}
          </div>
          <div className="cell-sub">{facts.join(' · ')}</div>
        </div>

        <div className="ws-hub-actions">
          {desktop ? (
            (mine || canManage) &&
            (unlinking ? (
              <>
                <button
                  type="button"
                  className="btn btn-danger btn-sm"
                  disabled={busy}
                  onClick={() => void onUnlink(vm).finally(() => setUnlinking(false))}
                >
                  Unlink desktop hub
                </button>
                <button type="button" className="btn btn-sm" onClick={() => setUnlinking(false)}>
                  Cancel
                </button>
              </>
            ) : (
              <button
                type="button"
                className="btn btn-ghost btn-sm"
                aria-label={`Unlink ${vm.name}`}
                onClick={() => setUnlinking(true)}
              >
                Unlink
              </button>
            ))
          ) : (
            <>
              {/* The server lets only a hub's own person, or whoever manages hubs, start and stop it. */}
              {(mine || canManage) &&
                (vm.tunnelState === 'stopped' ? (
                  <button type="button" className="btn btn-primary btn-sm" disabled={busy} onClick={() => onPower(vm, 'wake')}>
                    Wake
                  </button>
                ) : (
                  <button type="button" className="btn btn-sm" disabled={busy} onClick={() => onPower(vm, 'stop')}>
                    Stop
                  </button>
                ))}
              {canCreds && (
                <button type="button" className="btn btn-sm" aria-expanded={open === 'creds'} onClick={() => toggle('creds')}>
                  Credentials
                </button>
              )}
              <button
                type="button"
                className="btn btn-ghost btn-sm"
                aria-expanded={open === 'details'}
                aria-label={`Details of ${vm.name}`}
                onClick={() => toggle('details')}
              >
                Details
              </button>
            </>
          )}
        </div>
      </div>

      {open === 'creds' && (
        <div className="ws-hub-detail">
          <VmCredentials vmId={vm.id} vmName={vm.name} running={vm.tunnelState !== 'stopped'} given={given} />
        </div>
      )}

      {open === 'details' && (
        <div className="ws-hub-detail stack sm-gap">
          <dl className="kv">
            <dt>Hub ID</dt>
            <dd>{vm.id}</dd>
            <dt>KiCad</dt>
            <dd>{vm.kicadVersion || '—'}</dd>
            <dt>Certificate</dt>
            <dd>{vm.certExpiresAt ? `valid to ${fmtTime(vm.certExpiresAt)}` : '—'}</dd>
          </dl>
          {canManage && (
            <div className="row">
              <button
                type="button"
                role="switch"
                className="switch sm"
                aria-checked={Boolean(vm.alwaysOn)}
                disabled={busy}
                onClick={() => onAlwaysOn(vm, !vm.alwaysOn)}
              >
                Always on
              </button>
              {/* A machine the server launches enrolls itself; a token is only for one you bring. */}
              {!vm.managed && (
                <button type="button" className="btn btn-sm" disabled={busy} onClick={() => onEnroll(vm)}>
                  Enroll
                </button>
              )}
            </div>
          )}
          {canManage ? (
            <span className="field-hint">{ALWAYS_ON_HINT}</span>
          ) : (
            !desktop && (
              <span className="field-hint">
                {vm.alwaysOn
                  ? 'Always on: it keeps running with no device connected, so agents work while you are away.'
                  : `Not always on: ${STOPS_WHEN_IDLE}. Ask an admin for Always on if agents should work while you are away.`}
              </span>
            )
          )}
          {enrollmentToken && (
            <OneTimeValue
              label={`Enrollment token for ${vm.name}`}
              value={enrollmentToken}
              note="Single-use, expires in 15 minutes. Pass as ENROLLMENT_TOKEN with VM_ID."
              onDone={onEnrollDone}
            />
          )}
          {!desktop && (mine || canManage) && (
            confirmDelete ? (
              <div className="stack sm-gap" role="alertdialog" aria-label={`Confirm deletion of ${vm.name}`}>
                <span className="field-hint">
                  Permanently delete <strong>{vm.name}</strong>
                  {vm.region ? ` (${vm.region})` : ''}? This terminates its cloud VM and cannot be undone.
                </span>
                <div className="row tight">
                  <button
                    type="button"
                    className="btn btn-danger btn-sm"
                    disabled={busy}
                    onClick={() => void onDelete(vm).finally(() => setConfirmDelete(false))}
                  >
                    Delete Cloud Hub
                  </button>
                  <button type="button" className="btn btn-sm" disabled={busy} onClick={() => setConfirmDelete(false)}>
                    Cancel
                  </button>
                </div>
              </div>
            ) : (
              <div className="row">
                <button
                  type="button"
                  className="btn btn-danger btn-sm"
                  aria-label={`Delete ${vm.name}`}
                  disabled={busy}
                  onClick={() => setConfirmDelete(true)}
                >
                  Delete
                </button>
              </div>
            )
          )}
        </div>
      )}
    </li>
  );
};

const WAKING_REFRESH_MS = 3_000;
const IDLE_REFRESH_MS = 20_000;

/** Workspace → Cloud Hubs: the hubs, what each was given, and the one place that says how a desktop or phone connects. */
export const MachinesSection: React.FC = () => {
  const { principal, sandboxMode, boatVms, setBoatVms, notify, recordAudit } = useSession();
  const ws = useWorkspaceApi();
  const canManage = hasPermission(principal, 'VmManage');
  const origin = typeof window === 'undefined' ? '' : window.location.origin;
  const myEmail = (principal?.email ?? '').toLowerCase();
  const isMine = (vm: BoatVm) => !!vm.assignedUserEmail && vm.assignedUserEmail.toLowerCase() === myEmail;

  const [adding, setAdding] = useState(false);
  const [name, setName] = useState('');
  const [alwaysOn, setAlwaysOn] = useState(false);
  const [busy, setBusy] = useState<string | null>(null);
  const [enrollment, setEnrollment] = useState<{ vmId: string; token: string } | null>(null);
  const [device, setDevice] = useState<'desktop' | 'phone'>('desktop');
  const [copied, setCopied] = useState(false);
  const orgSlug = principal?.tenantSlug || '<your workspace>';
  // People an admin stopped from linking desktop hubs in this visit, so the unlink can be undone here.
  const [blocked, setBlocked] = useState<{ userId: string; who: string }[]>([]);

  // A hub changes without anyone clicking here: a wake finishes, the idle stop fires, a desktop
  // links or goes away. Ask again while this page is open, sooner while something is on its way up.
  const anyWaking = boatVms.some((vm) => vm.kind !== 'desktop' && vm.tunnelState === 'waking');
  const actionRunning = busy !== null;
  useEffect(() => {
    if (sandboxMode || actionRunning) return;
    let live = true;
    const timer = setInterval(
      () => {
        if (typeof document !== 'undefined' && document.hidden) return;
        api.listBoatVms().then(
          (list) => {
            if (live) setBoatVms(list);
          },
          () => {
            // Keep what is shown: a dropped poll is not news, and a 401 ends the session by itself.
          },
        );
      },
      anyWaking ? WAKING_REFRESH_MS : IDLE_REFRESH_MS,
    );
    return () => {
      live = false;
      clearInterval(timer);
    };
  }, [sandboxMode, anyWaking, actionRunning, setBoatVms]);

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    const clean = name.trim();
    if (!clean) return;
    setBusy('create');
    try {
      // A hub made here is its maker's: only its own person can connect to it and hand it credentials.
      const created = await ws.createBoat(clean, { assignedUserId: principal?.userId, alwaysOn });
      setBoatVms((prev) => [...prev, created]);
      recordAudit('boat_vm.created', created.name);
      notify(
        'success',
        created.managed
          ? `${created.name} created. Wake it to start it.`
          : `${created.name} created. Enroll it (under Details) to bring it online.`,
      );
      setName('');
      setAlwaysOn(false);
      setAdding(false);
    } catch (err) {
      notify('error', errText(err, 'Could not create the Cloud Hub'));
    } finally {
      setBusy(null);
    }
  };

  const handlePower = async (vm: BoatVm, action: 'wake' | 'stop') => {
    setBusy(vm.id);
    try {
      if (sandboxMode) {
        setBoatVms((prev) =>
          prev.map((v) => (v.id === vm.id ? { ...v, tunnelState: action === 'wake' ? 'connected_mtls' : 'stopped' } : v)),
        );
      } else {
        // The server's answer is the truth: a woken hub is `waking` until its tunnel dials in.
        const updated = action === 'wake' ? await api.wakeBoatVm(vm.id) : await api.stopBoatVm(vm.id);
        setBoatVms((prev) => prev.map((v) => (v.id === vm.id ? { ...v, ...updated } : v)));
      }
      recordAudit(`vm.${action}`, vm.name);
      notify('success', action === 'wake' ? `Wake requested for ${vm.name}.` : `${vm.name} stopped.`);
    } catch (err) {
      notify('error', errText(err, `Could not ${action} the Cloud Hub`));
    } finally {
      setBusy(null);
    }
  };

  const handleAlwaysOn = async (vm: BoatVm, on: boolean) => {
    setBusy(vm.id);
    try {
      const updated = await ws.setBoatAlwaysOn(vm.id, on);
      setBoatVms((prev) => prev.map((v) => (v.id === vm.id ? { ...v, alwaysOn: updated.alwaysOn ?? on } : v)));
      recordAudit('boat_vm.always_on_changed', vm.name);
      notify(
        'success',
        on ? `${vm.name} now keeps running with nobody connected.` : `${vm.name} stops again after 15 idle minutes.`,
      );
    } catch (err) {
      notify('error', errText(err, 'Could not change always-on'));
    } finally {
      setBusy(null);
    }
  };

  const handleUnlink = async (vm: BoatVm) => {
    setBusy(vm.id);
    try {
      if (!sandboxMode) await api.unlinkDesktopHub(vm.id);
      // An admin unlinking someone else's desktop hub retires all of that person's desktop hubs
      // and refuses them new ones until an admin allows it again.
      const byAdmin = !isMine(vm);
      const owner = vm.assignedUserId;
      setBoatVms((prev) =>
        prev.filter((v) => v.id !== vm.id && !(byAdmin && owner && v.kind === 'desktop' && v.assignedUserId === owner)),
      );
      if (byAdmin && owner) {
        setBlocked((prev) => [
          ...prev.filter((b) => b.userId !== owner),
          { userId: owner, who: vm.assignedUserEmail || 'That person' },
        ]);
      }
      recordAudit('desktop_machine.unlinked', vm.name);
      notify(
        'success',
        isMine(vm)
          ? `${vm.name} unlinked. It stays unlinked until you link it again in Backplane on that computer.`
          : `${vm.name} unlinked. ${vm.assignedUserEmail || 'Its owner'} cannot link a desktop hub until an admin allows it again (Allow again, above the list).`,
      );
    } catch (err) {
      notify('error', errText(err, 'Could not unlink the desktop hub'));
    } finally {
      setBusy(null);
    }
  };

  const handleAllow = async (entry: { userId: string; who: string }) => {
    setBusy(`allow:${entry.userId}`);
    try {
      if (!sandboxMode) await api.allowDesktopHubs(entry.userId);
      setBlocked((prev) => prev.filter((b) => b.userId !== entry.userId));
      recordAudit('desktop_machine.allowed', entry.who);
      notify('success', `${entry.who} can link a desktop hub again by signing in to Backplane on that computer.`);
    } catch (err) {
      notify('error', errText(err, 'Could not allow desktop hubs again'));
    } finally {
      setBusy(null);
    }
  };

  const handleDelete = async (vm: BoatVm) => {
    setBusy(vm.id);
    try {
      if (!sandboxMode) await api.deleteCloudHub(vm.id);
      setBoatVms((prev) => prev.filter((v) => v.id !== vm.id));
      if (enrollment?.vmId === vm.id) setEnrollment(null);
      recordAudit('cloud_hub.deleted', vm.name);
      notify('success', `${vm.name} deleted.`);
    } catch (err) {
      notify('error', errText(err, 'Could not delete the Cloud Hub'));
    } finally {
      setBusy(null);
    }
  };

  const handleEnroll = async (vm: BoatVm) => {
    setBusy(vm.id);
    try {
      const res = await ws.enrollBoat(vm.id);
      setEnrollment({ vmId: vm.id, token: res.enrollmentToken });
      recordAudit('boat_vm.enrollment_token_minted', vm.name);
    } catch (err) {
      notify('error', errText(err, 'Could not mint an enrollment token'));
    } finally {
      setBusy(null);
    }
  };

  // ---- push devices --------------------------------------------------------
  const push = useLoad(async () => {
    const [status, devices] = await Promise.all([ws.pushStatus(), ws.listPushDevices()]);
    return { status, devices };
  }, 'Could not load your devices');
  const devices = push.data?.devices ?? [];
  const [confirming, setConfirming] = useState<string | null>(null);

  const handleRemoveDevice = async (d: PushDevice) => {
    try {
      await ws.deletePushDevice(d.id);
      push.setData((prev) => (prev ? { ...prev, devices: prev.devices.filter((x) => x.id !== d.id) } : prev));
      recordAudit('push.device_deleted', d.handle);
      notify('success', `${d.deviceName || d.handle} will no longer get alerts.`);
    } catch (err) {
      notify('error', errText(err, 'Could not remove the device'));
    } finally {
      setConfirming(null);
    }
  };

  const handleTestPush = async () => {
    setBusy('push');
    try {
      const res = await ws.sendTestPush();
      notify(
        res.sent > 0 ? 'success' : 'info',
        res.sent > 0
          ? `Test alert sent to ${res.sent} device${res.sent === 1 ? '' : 's'}.`
          : res.failed > 0
            ? 'The push gateway refused the alert. Check the APNs configuration.'
            : 'No device took the alert (all muted, or none registered for alerts).',
      );
      if (res.retired > 0) await push.reload();
    } catch (err) {
      notify('error', errText(err, 'Could not send the test alert'));
    } finally {
      setBusy(null);
    }
  };

  const cloud = boatVms.filter((vm) => vm.kind !== 'desktop');
  const meteredMonth = cloud.reduce((acc, vm) => acc + (vm.meteredHoursMonth || 0), 0);
  const hubMeta =
    boatVms.length === 0
      ? undefined
      : canManage && cloud.length > 0
        ? `${boatVms.length} · ${meteredMonth.toFixed(1)} h this month`
        : boatVms.length;

  return (
    <div className="stack lg-gap">
      <CloudCompute sandbox={sandboxMode} />
      <Panel
        title="Cloud Hubs"
        meta={hubMeta}
        actions={
          canManage &&
          !adding &&
          boatVms.length > 0 && (
            <button type="button" className="btn btn-sm" onClick={() => setAdding(true)}>
              New Cloud Hub
            </button>
          )
        }
      >
        {adding && (
          <form className="panel-foot inset-form" onSubmit={(e) => void handleCreate(e)}>
            <input
              className="input"
              required
              maxLength={80}
              aria-label="Cloud Hub name"
              placeholder="Name, e.g. layout-seat-2"
              value={name}
              onChange={(e) => setName(e.target.value)}
            />
            <label className="check">
              <input type="checkbox" checked={alwaysOn} onChange={(e) => setAlwaysOn(e.target.checked)} />
              <span>Always on</span>
            </label>
            <button type="submit" className="btn btn-primary btn-sm" disabled={busy === 'create'}>
              Create
            </button>
            <button type="button" className="btn btn-sm" onClick={() => setAdding(false)}>
              Cancel
            </button>
            <span className="field-hint ws-form-hint">
              Tick Always on if agents should keep working while you are away. Without it, {STOPS_WHEN_IDLE}.
            </span>
          </form>
        )}

        {blocked.map((entry) => (
          <div key={entry.userId} className="panel-foot" role="status">
            <span>
              <strong>{entry.who}</strong> cannot link a desktop hub until you allow it again.
            </span>
            <button
              type="button"
              className="btn btn-sm"
              disabled={busy === `allow:${entry.userId}`}
              onClick={() => void handleAllow(entry)}
            >
              Allow again
            </button>
          </div>
        ))}

        {boatVms.length === 0 ? (
          !adding && (
            <Empty
              title={canManage ? 'No Cloud Hubs yet' : 'No Cloud Hub assigned'}
              icon="vm"
              variant="compact"
              actions={
                canManage && (
                  <button type="button" className="btn btn-primary btn-sm" onClick={() => setAdding(true)}>
                    New Cloud Hub
                  </button>
                )
              }
            >
              {canManage
                ? 'A managed machine with Backplane, KiCad and SolidCraft that keeps working when your desktop is off. Make it always on to host persistent bots.'
                : 'Ask an admin to assign a Cloud Hub to you.'}
            </Empty>
          )
        ) : (
          <ul className="ws-hubs" aria-label="Cloud Hubs">
            {boatVms.map((vm) => (
              <HubRow
                key={vm.id}
                vm={vm}
                canManage={canManage}
                mine={isMine(vm)}
                busy={busy === vm.id}
                enrollmentToken={enrollment?.vmId === vm.id ? enrollment.token : null}
                onPower={(v, action) => void handlePower(v, action)}
                onAlwaysOn={(v, on) => void handleAlwaysOn(v, on)}
                onEnroll={(v) => void handleEnroll(v)}
                onEnrollDone={() => setEnrollment(null)}
                onUnlink={handleUnlink}
                onDelete={handleDelete}
              />
            ))}
          </ul>
        )}
      </Panel>

      <Panel
        title="Connect a device"
        actions={
          <>
            {device === 'desktop' && (
              <button
                type="button"
                className="btn btn-sm"
                onClick={() => void copyText(connectCommands(origin, orgSlug)).then((ok) => setCopied(ok))}
              >
                {copied ? 'Copied' : 'Copy commands'}
              </button>
            )}
            <div className="seg seg-sm" role="group" aria-label="Device to connect">
            {(['desktop', 'phone'] as const).map((id) => (
              <button
                key={id}
                type="button"
                className={device === id ? 'on' : ''}
                aria-pressed={device === id}
                onClick={() => setDevice(id)}
              >
                {id === 'desktop' ? 'Desktop' : 'Phone'}
              </button>
            ))}
            </div>
          </>
        }
      >
        {device === 'desktop' ? (
          <div className="ws-connect stack sm-gap">
            <ol className="ws-steps">
              {connectCommands(origin, orgSlug)
                .split('\n')
                .map((command, i) => (
                  <li key={command}>
                    <span className="field-cap">
                      {i === 0 ? '1 · Sign in (opens your browser)' : '2 · Pair this computer with your Cloud Hub'}
                    </span>
                    <pre className="code">
                      {command.split(/ (?=--)/).map((part, n) => (
                        <React.Fragment key={part}>
                          {n > 0 && ' '}
                          <span className="ws-arg">{part}</span>
                        </React.Fragment>
                      ))}
                    </pre>
                  </li>
                ))}
            </ol>
            <span className="field-hint">
              Runs through this server: no VPN, no open ports. After the first time, leave out --pair.
            </span>
          </div>
        ) : (
          <>
            <div className="ws-connect stack sm-gap">
              <span className="field-hint">
                In the Backplane app choose Sign in with Backplane Enterprise and enter this server and organization.
                Your Cloud Hubs are listed there (Wake, then Connect) and the phone registers for alerts by itself.
              </span>
              <dl className="kv">
                <dt>Server</dt>
                <dd>{origin}</dd>
                <dt>Organization</dt>
                <dd>{orgSlug}</dd>
              </dl>
            </div>
            {push.error ? (
              <LoadError text={push.error} onRetry={() => void push.reload()} />
            ) : (
              devices.length > 0 && (
                <div className="tbl-wrap ws-connect-devices">
                  <table className="tbl">
                    <thead>
                      <tr>
                        <th>Registered phone</th>
                        <th>App</th>
                        <th>Alerts</th>
                        <th>Last seen</th>
                        <th className="shrink" aria-label="Actions" />
                      </tr>
                    </thead>
                    <tbody>
                      {devices.map((d) => (
                        <tr key={d.id}>
                          <td>
                            <div className="cell-main">{d.deviceName || 'Unnamed device'}</div>
                            <div className="cell-sub mono">{d.handle}</div>
                          </td>
                          <td className="mono">
                            <div>{d.bundle}</div>
                            <div className="cell-sub">
                              {d.platform} · {d.env}
                            </div>
                          </td>
                          <td>{d.muted ? <Tag>muted</Tag> : <Status tone="ok">{d.kind}</Status>}</td>
                          <td className="mono">{fmtTime(d.updatedAt)}</td>
                          <td className="shrink">
                            {confirming === d.id ? (
                              <div className="row tight nowrap">
                                <button
                                  type="button"
                                  className="btn btn-danger btn-sm"
                                  onClick={() => void handleRemoveDevice(d)}
                                >
                                  Remove device
                                </button>
                                <button type="button" className="btn btn-sm" onClick={() => setConfirming(null)}>
                                  Cancel
                                </button>
                              </div>
                            ) : (
                              <button type="button" className="btn btn-ghost btn-sm" onClick={() => setConfirming(d.id)}>
                                Remove
                              </button>
                            )}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )
            )}
            {push.data && (devices.length > 0 || !push.data.status.configured) && (
              <div className="panel-foot">
                {push.data.status.configured ? (
                  <span>Alerts reach {devices.length === 1 ? 'this phone' : 'these phones'} only. Private to you.</span>
                ) : (
                  <Status tone="warn">Alerts are off: this server has no push gateway configured.</Status>
                )}
                {devices.length > 0 && push.data.status.configured && (
                  <button type="button" className="btn btn-sm" disabled={busy === 'push'} onClick={() => void handleTestPush()}>
                    Send test alert
                  </button>
                )}
              </div>
            )}
          </>
        )}
      </Panel>
    </div>
  );
};
