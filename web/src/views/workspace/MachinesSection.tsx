import React, { useState } from 'react';
import { api } from '../../api/endpoints';
import type { PushDevice, VaultSecret, VmCredential } from '../../api/workspace';
import { Empty, Panel, Status, Tag, type Tone } from '../../components/ui';
import { useSession } from '../../context/SessionContext';
import { fmtTime } from '../../lib/format';
import { hasPermission } from '../../lib/rbac';
import type { BoatVm } from '../../types/domain';
import { copyText, errText, LoadError, OneTimeValue, useLoad, useWorkspaceApi } from './shared';

const TUNNEL: Record<BoatVm['tunnelState'], { tone: Tone; label: string }> = {
  connected_mtls: { tone: 'ok', label: 'connected' },
  waking: { tone: 'warn', label: 'waking' },
  stopped: { tone: 'idle', label: 'stopped' },
};

/**
 * What to run on a workstation to reach a remote hub: sign in once in the
 * browser (no token to copy, no file to edit), then connect.
 */
export function connectCommands(origin: string, orgSlug: string): string {
  return [
    `bp-ent-relay login --url ${origin} --org ${orgSlug} --home <your Backplane home>`,
    'bp-ent-relay connect --home <your Backplane home> --pair',
  ].join('\n');
}

const CREDENTIAL: Record<VmCredential['status'], { tone: Tone; label: string; hint: string }> = {
  delivered: { tone: 'ok', label: 'delivered', hint: 'The remote hub holds the current value.' },
  pending: { tone: 'warn', label: 'pending', hint: 'Arrives the next time the remote hub checks in (within a minute while it runs).' },
  blocked: {
    tone: 'bad',
    label: 'not delivered',
    hint: 'Whoever gave it can no longer use this remote hub or read this secret, or a personal secret of the same name takes its place.',
  },
};

/** The credentials one remote hub was given from the vault: give, see whether they arrived, take back. */
const VmCredentials: React.FC<{ vmId: string; vmName: string; running: boolean }> = ({ vmId, vmName, running }) => {
  const { notify, recordAudit } = useSession();
  const ws = useWorkspaceApi();
  const load = useLoad(async () => {
    const [given, vault] = await Promise.all([ws.listVmCredentials(vmId), ws.listSecrets()]);
    return { given, vault };
  }, 'Could not load the credentials');
  const [pick, setPick] = useState('');
  const [busy, setBusy] = useState<string | null>(null);

  const given = load.data?.given ?? [];
  const available: VaultSecret[] = (load.data?.vault ?? []).filter((s) => !given.some((g) => g.secretId === s.id));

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
      <span className="field-cap">Credentials on {vmName}</span>
      <span className="field-hint">
        Agents on this remote hub get each one as an environment variable. Values stay encrypted in the vault and are
        fetched only by this machine. Changing a secret in the vault updates it here.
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

/** Workspace → Machines: remote hubs, how a desktop reaches them, what they were given, and phones that get alerts. */
export const MachinesSection: React.FC = () => {
  const { principal, sandboxMode, boatVms, setBoatVms, notify, recordAudit } = useSession();
  const ws = useWorkspaceApi();
  const canManage = hasPermission(principal, 'VmManage');
  const origin = typeof window === 'undefined' ? '' : window.location.origin;

  const [adding, setAdding] = useState(false);
  const [name, setName] = useState('');
  const [alwaysOn, setAlwaysOn] = useState(false);
  const [busy, setBusy] = useState<string | null>(null);
  const [enrollment, setEnrollment] = useState<{ vmId: string; token: string } | null>(null);
  const [bridgeFor, setBridgeFor] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);
  const [credsFor, setCredsFor] = useState<string | null>(null);
  const orgSlug = principal?.tenantSlug || '<your workspace>';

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
          : `${created.name} created. Enroll it to bring it online.`,
      );
      setName('');
      setAlwaysOn(false);
      setAdding(false);
    } catch (err) {
      notify('error', errText(err, 'Could not create the remote hub'));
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
      notify(
        'success',
        action === 'wake' ? `Wake requested for ${vm.name}.` : `${vm.name} stopped.`,
      );
    } catch (err) {
      notify('error', errText(err, `Could not ${action} the remote hub`));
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
        on
          ? `${vm.name} now keeps running with nobody connected.`
          : `${vm.name} stops again after 15 idle minutes.`,
      );
    } catch (err) {
      notify('error', errText(err, 'Could not change always-on'));
    } finally {
      setBusy(null);
    }
  };

  const [unlinking, setUnlinking] = useState<string | null>(null);
  const handleUnlink = async (vm: BoatVm) => {
    setBusy(vm.id);
    try {
      if (!sandboxMode) await api.unlinkDesktopHub(vm.id);
      setBoatVms((prev) => prev.filter((v) => v.id !== vm.id));
      recordAudit('desktop_machine.unlinked', vm.name);
      const own = !!vm.assignedUserEmail && vm.assignedUserEmail.toLowerCase() === (principal?.email ?? '').toLowerCase();
      notify(
        'success',
        own
          ? `${vm.name} unlinked. It stays unlinked until you link it again in Backplane on that computer.`
          : `${vm.name} unlinked. ${vm.assignedUserEmail || 'Its owner'} cannot link a desktop hub until an admin allows it again.`,
      );
    } catch (err) {
      notify('error', errText(err, 'Could not unlink the desktop hub'));
    } finally {
      setBusy(null);
      setUnlinking(null);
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

  const handleRemoveDevice = async (device: PushDevice) => {
    try {
      await ws.deletePushDevice(device.id);
      push.setData((prev) => (prev ? { ...prev, devices: prev.devices.filter((d) => d.id !== device.id) } : prev));
      recordAudit('push.device_deleted', device.handle);
      notify('success', `${device.deviceName || device.handle} will no longer get alerts.`);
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

  return (
    <div className="stack lg-gap">
      <Panel
        title="Remote hubs"
        meta={boatVms.length || undefined}
        actions={
          canManage &&
          !adding && (
            <button type="button" className="btn btn-sm" onClick={() => setAdding(true)}>
              New remote hub
            </button>
          )
        }
      >
        <div className="panel-note">Managed machines with Backplane, KiCad and SolidCraft that keep working when your desktop is off.</div>

        {adding && (
          <form className="panel-foot inset-form" onSubmit={(e) => void handleCreate(e)}>
            <input
              className="input"
              required
              maxLength={80}
              aria-label="Remote hub name"
              placeholder="Name, e.g. layout-seat-2"
              value={name}
              onChange={(e) => setName(e.target.value)}
            />
            <label
              className="check"
              title="Keeps running with nobody connected, for an Uberbot, schedules and phone alerts. Otherwise it stops after 15 idle minutes and starts again when you wake it."
            >
              <input type="checkbox" checked={alwaysOn} onChange={(e) => setAlwaysOn(e.target.checked)} />
              <span>Always on</span>
            </label>
            <button type="submit" className="btn btn-primary btn-sm" disabled={busy === 'create'}>
              Create
            </button>
            <button type="button" className="btn btn-sm" onClick={() => setAdding(false)}>
              Cancel
            </button>
          </form>
        )}

        {boatVms.length === 0 ? (
          !adding && (
            <Empty
              title={canManage ? 'No remote hubs yet' : 'No remote hub assigned'}
              icon="vm"
              variant="compact"
              actions={
                canManage && (
                  <button type="button" className="btn btn-primary btn-sm" onClick={() => setAdding(true)}>
                    New remote hub
                  </button>
                )
              }
            >
              {canManage
                ? 'Create a remote hub, then wake it. Make it always on to host your Uberbot.'
                : 'Ask an admin to assign a remote hub to you.'}
            </Empty>
          )
        ) : (
          <div className="tbl-wrap">
            <table className="tbl">
              <thead>
                <tr>
                  <th>Remote hub</th>
                  <th>Tunnel</th>
                  <th>Runtime</th>
                  <th>Assigned to</th>
                  <th className="shrink" aria-label="Actions" />
                </tr>
              </thead>
              <tbody>
                {boatVms.map((vm) => {
                  const desktop = vm.kind === 'desktop';
                  const mine =
                    !!vm.assignedUserEmail && vm.assignedUserEmail.toLowerCase() === (principal?.email ?? '').toLowerCase();
                  // A desktop hub is never woken or stopped from here: it is up, or its computer is away.
                  const tunnel = desktop
                    ? vm.tunnelState === 'connected_mtls'
                      ? TUNNEL.connected_mtls
                      : { tone: 'idle' as Tone, label: 'away' }
                    : (TUNNEL[vm.tunnelState] ?? TUNNEL.stopped);
                  if (desktop) {
                    return (
                      <tr key={vm.id}>
                        <td>
                          <div className="cell-main">
                            {vm.name} <Tag>Desktop hub</Tag>
                          </div>
                          <div className="cell-sub mono">{vm.id}</div>
                        </td>
                        <td>
                          <Status tone={tunnel.tone}>{tunnel.label}</Status>
                          {vm.certExpiresAt && <div className="cell-sub mono">cert to {fmtTime(vm.certExpiresAt)}</div>}
                        </td>
                        <td>
                          <div className="cell-sub">Linked by signing in on that computer</div>
                        </td>
                        <td>{vm.assignedUserEmail || <span className="faint">unassigned</span>}</td>
                        <td className="shrink">
                          {(mine || canManage) &&
                            (unlinking === vm.id ? (
                              <div className="row tight nowrap">
                                <button
                                  type="button"
                                  className="btn btn-danger btn-sm"
                                  disabled={busy === vm.id}
                                  onClick={() => void handleUnlink(vm)}
                                >
                                  Unlink desktop hub
                                </button>
                                <button type="button" className="btn btn-sm" onClick={() => setUnlinking(null)}>
                                  Cancel
                                </button>
                              </div>
                            ) : (
                              <button
                                type="button"
                                className="btn btn-ghost btn-sm"
                                aria-label={`Unlink ${vm.name}`}
                                onClick={() => setUnlinking(vm.id)}
                              >
                                Unlink
                              </button>
                            ))}
                        </td>
                      </tr>
                    );
                  }
                  return (
                    <React.Fragment key={vm.id}>
                      <tr>
                        <td>
                          <div className="cell-main">
                            {vm.name}
                            {vm.alwaysOn && (
                              <>
                                {' '}
                                <Tag>Always on</Tag>
                              </>
                            )}
                          </div>
                          <div className="cell-sub mono">{vm.id}</div>
                        </td>
                        <td>
                          <Status tone={tunnel.tone} pulse={vm.tunnelState === 'waking'}>
                            {tunnel.label}
                          </Status>
                          {vm.certExpiresAt && <div className="cell-sub mono">cert to {fmtTime(vm.certExpiresAt)}</div>}
                        </td>
                        <td className="mono">
                          <div>{vm.kicadVersion ? `KiCad ${vm.kicadVersion}` : '—'}</div>
                          <div className="cell-sub">{vm.region || '—'}</div>
                        </td>
                        <td>{vm.assignedUserEmail || <span className="faint">unassigned</span>}</td>
                        <td className="shrink">
                          <div className="row tight nowrap">
                            {vm.tunnelState === 'stopped' ? (
                              <button
                                type="button"
                                className="btn btn-sm"
                                disabled={busy === vm.id}
                                onClick={() => void handlePower(vm, 'wake')}
                              >
                                Wake
                              </button>
                            ) : (
                              <button
                                type="button"
                                className="btn btn-sm"
                                disabled={busy === vm.id}
                                onClick={() => void handlePower(vm, 'stop')}
                              >
                                Stop
                              </button>
                            )}
                            <button
                              type="button"
                              className="btn btn-sm"
                              aria-expanded={bridgeFor === vm.id}
                              onClick={() => {
                                setCopied(false);
                                setBridgeFor(bridgeFor === vm.id ? null : vm.id);
                              }}
                            >
                              Connect
                            </button>
                            {/* Only its own person can hand a remote hub credentials (an unassigned
                                one: whoever manages them). The server refuses everyone else. */}
                            {(vm.assignedUserEmail
                              ? vm.assignedUserEmail.toLowerCase() === (principal?.email ?? '').toLowerCase()
                              : canManage) && (
                              <button
                                type="button"
                                className="btn btn-sm"
                                aria-expanded={credsFor === vm.id}
                                onClick={() => setCredsFor(credsFor === vm.id ? null : vm.id)}
                              >
                                Credentials
                              </button>
                            )}
                            {canManage && (
                              <button
                                type="button"
                                className="btn btn-ghost btn-sm"
                                disabled={busy === vm.id}
                                title={
                                  vm.alwaysOn
                                    ? 'Stop it again after 15 idle minutes'
                                    : 'Keep it running with nobody connected (for an Uberbot, schedules and phone alerts)'
                                }
                                onClick={() => void handleAlwaysOn(vm, !vm.alwaysOn)}
                              >
                                {vm.alwaysOn ? 'Stop when idle' : 'Keep running'}
                              </button>
                            )}
                            {/* A machine the server launches enrolls itself; a token is only for one you bring. */}
                            {canManage && !vm.managed && (
                              <button
                                type="button"
                                className="btn btn-ghost btn-sm"
                                disabled={busy === vm.id}
                                onClick={() => void handleEnroll(vm)}
                              >
                                Enroll
                              </button>
                            )}
                          </div>
                        </td>
                      </tr>
                      {enrollment?.vmId === vm.id && (
                        <tr className="ws-detail">
                          <td colSpan={5}>
                            <OneTimeValue
                              label={`Enrollment token for ${vm.name}`}
                              value={enrollment.token}
                              note="Single-use, expires in 15 minutes. Pass as ENROLLMENT_TOKEN with VM_ID."
                              onDone={() => setEnrollment(null)}
                            />
                          </td>
                        </tr>
                      )}
                      {bridgeFor === vm.id && (
                        <tr className="ws-detail">
                          <td colSpan={5}>
                            <div className="stack sm-gap">
                              <div className="between">
                                <span className="field-cap">Connect your desktop to {vm.name}</span>
                                <button
                                  type="button"
                                  className="btn btn-sm"
                                  onClick={() => void copyText(connectCommands(origin, orgSlug)).then((ok) => setCopied(ok))}
                                >
                                  {copied ? 'Copied' : 'Copy commands'}
                                </button>
                              </div>
                              <pre className="code">{connectCommands(origin, orgSlug)}</pre>
                              <span className="field-hint">
                                Run on your workstation. The first opens your browser to sign in (nothing to copy or
                                edit). The second reaches {vm.name} through this server, with no VPN or open ports, and
                                pairs your desktop with it; nobody has to be at the remote hub. After the first time you
                                can leave out --pair.
                              </span>
                              <span className="field-cap">From your phone</span>
                              <span className="field-hint">
                                In the Backplane app choose Sign in with Backplane Enterprise, enter{' '}
                                <span className="mono">{origin}</span> as the server address and{' '}
                                <span className="mono">{orgSlug}</span> as the organization. {vm.name} is then listed
                                under Cloud Hubs: Wake it if it is stopped, then Connect. Only the person it is assigned
                                to sees it there.
                              </span>
                            </div>
                          </td>
                        </tr>
                      )}
                      {credsFor === vm.id && (
                        <tr className="ws-detail">
                          <td colSpan={5}>
                            <VmCredentials vmId={vm.id} vmName={vm.name} running={vm.tunnelState !== 'stopped'} />
                          </td>
                        </tr>
                      )}
                    </React.Fragment>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </Panel>

      <Panel
        title="Phones & alerts"
        meta={devices.length || undefined}
        actions={
          devices.length > 0 && (
            <button type="button" className="btn btn-sm" disabled={busy === 'push'} onClick={() => void handleTestPush()}>
              Send test alert
            </button>
          )
        }
      >
        <div className="panel-note">
          Devices registered to your account for agent alerts. Private to you.
        </div>
        {push.error ? (
          <LoadError text={push.error} onRetry={() => void push.reload()} />
        ) : devices.length === 0 ? (
          !push.loading && (
            <Empty title="No phone registered" icon="mail" variant="compact">
              Sign in with Backplane Enterprise in the Backplane app on your phone: it registers for alerts by itself.
            </Empty>
          )
        ) : (
          <div className="tbl-wrap">
            <table className="tbl">
              <thead>
                <tr>
                  <th>Device</th>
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
                          <button type="button" className="btn btn-danger btn-sm" onClick={() => void handleRemoveDevice(d)}>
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
        )}
        {push.data && (
          <div className="panel-foot">
            <span>push gateway</span>
            <Status tone={push.data.status.configured ? 'ok' : 'warn'}>
              {push.data.status.configured ? push.data.status.mode : 'not configured'}
            </Status>
          </div>
        )}
      </Panel>
    </div>
  );
};
