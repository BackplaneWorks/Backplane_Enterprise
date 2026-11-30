import React, { useState } from 'react';
import { api } from '../../api/endpoints';
import type { PushDevice } from '../../api/workspace';
import { Empty, Panel, Status, Tag, type Tone } from '../../components/ui';
import { useSession } from '../../context/SessionContext';
import { fmtTime } from '../../lib/format';
import { hasPermission } from '../../lib/rbac';
import type { BoatVm } from '../../types/domain';
import { copyText, errText, LoadError, OneTimeValue, useLoad, useWorkspaceApi } from './shared';

const TUNNEL: Record<BoatVm['tunnelState'], { tone: Tone; label: string }> = {
  connected_mtls: { tone: 'ok', label: 'connected · mTLS' },
  waking: { tone: 'warn', label: 'waking' },
  stopped: { tone: 'idle', label: 'stopped' },
};

/** The command that links this workstation's Backplane to a Boat through the relay. */
function bridgeCommand(origin: string, vmId: string): string {
  return [
    'bp-ent-relay desktop-bridge \\',
    `  --api-url ${origin} \\`,
    `  --vm-id ${vmId} \\`,
    '  --token-file ~/.backplane-enterprise/user.token \\',
    '  --local-hub http://127.0.0.1:3797 \\',
    '  --peer-listen 127.0.0.1:3796',
  ].join('\n');
}

/** Workspace → Machines: Boats, the desktop bridge that reaches them, and phones that get alerts. */
export const MachinesSection: React.FC = () => {
  const { principal, sandboxMode, boatVms, setBoatVms, notify, recordAudit } = useSession();
  const ws = useWorkspaceApi();
  const canManage = hasPermission(principal, 'VmManage');
  const origin = typeof window === 'undefined' ? '' : window.location.origin;

  const [adding, setAdding] = useState(false);
  const [name, setName] = useState('');
  const [busy, setBusy] = useState<string | null>(null);
  const [enrollment, setEnrollment] = useState<{ vmId: string; token: string } | null>(null);
  const [bridgeFor, setBridgeFor] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    const clean = name.trim();
    if (!clean) return;
    setBusy('create');
    try {
      const created = await ws.createBoat(clean);
      setBoatVms((prev) => [...prev, created]);
      recordAudit('boat_vm.created', created.name);
      notify('success', `${created.name} created. Enroll it to bring it online.`);
      setName('');
      setAdding(false);
    } catch (err) {
      notify('error', errText(err, 'Could not create the Boat'));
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
        // The server's answer is the truth: a woken Boat is `waking` until its tunnel dials in.
        const updated = action === 'wake' ? await api.wakeBoatVm(vm.id) : await api.stopBoatVm(vm.id);
        setBoatVms((prev) => prev.map((v) => (v.id === vm.id ? { ...v, ...updated } : v)));
      }
      recordAudit(`vm.${action}`, vm.name);
      notify(
        'success',
        action === 'wake' ? `Wake requested for ${vm.name}. It connects over outbound mTLS once it is up.` : `${vm.name} stopped.`,
      );
    } catch (err) {
      notify('error', errText(err, `Could not ${action} the Boat`));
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
        title="Boats"
        meta={boatVms.length || undefined}
        actions={
          canManage &&
          !adding && (
            <button type="button" className="btn btn-sm" onClick={() => setAdding(true)}>
              New Boat
            </button>
          )
        }
      >
        <div className="panel-note">
          A Boat is a managed Backplane machine with KiCad and SolidCraft, reached through this server’s
          relay over outbound mTLS: no VPN, no open ports. Your desktop app links to it with the bridge
          command below.
        </div>

        {adding && (
          <form className="panel-foot inset-form" onSubmit={(e) => void handleCreate(e)}>
            <input
              className="input"
              required
              maxLength={80}
              aria-label="Boat name"
              placeholder="Boat name, e.g. layout-seat-2"
              value={name}
              onChange={(e) => setName(e.target.value)}
            />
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
              title={canManage ? 'No Boats yet' : 'No Boat is assigned to you'}
              icon="vm"
              variant="compact"
              actions={
                canManage && (
                  <button type="button" className="btn btn-primary btn-sm" onClick={() => setAdding(true)}>
                    New Boat
                  </button>
                )
              }
            >
              {canManage
                ? 'Create one, enroll the container or VM with a single-use token, and it dials in on its own.'
                : 'An org admin assigns Boats. Once you have one it appears here with its connect command.'}
            </Empty>
          )
        ) : (
          <div className="tbl-wrap">
            <table className="tbl">
              <thead>
                <tr>
                  <th>Boat</th>
                  <th>Tunnel</th>
                  <th>Runtime</th>
                  <th>Assigned to</th>
                  <th className="shrink" aria-label="Actions" />
                </tr>
              </thead>
              <tbody>
                {boatVms.map((vm) => {
                  const tunnel = TUNNEL[vm.tunnelState] ?? TUNNEL.stopped;
                  return (
                    <React.Fragment key={vm.id}>
                      <tr>
                        <td>
                          <div className="cell-main">{vm.name}</div>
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
                            {canManage && (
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
                              note="Single use, valid 15 minutes. Pass it to the Boat as ENROLLMENT_TOKEN together with VM_ID; it trades it for its mTLS certificate and is never needed again."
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
                                <span className="field-cap">Link your desktop app to {vm.name}</span>
                                <button
                                  type="button"
                                  className="btn btn-sm"
                                  onClick={() => void copyText(bridgeCommand(origin, vm.id)).then((ok) => setCopied(ok))}
                                >
                                  {copied ? 'Copied' : 'Copy command'}
                                </button>
                              </div>
                              <pre className="code">{bridgeCommand(origin, vm.id)}</pre>
                              <span className="field-hint">
                                Runs on your workstation, loopback only. The token file holds an access token
                                from the Access section. Then pair the two apps as usual: projects, threads
                                and bots sync through the relay.
                              </span>
                            </div>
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
          Phones signed in to this server get your agents’ alerts. A device belongs to one account: nobody
          else, admins included, can see it or send to it.
        </div>
        {push.error ? (
          <LoadError text={push.error} onRetry={() => void push.reload()} />
        ) : devices.length === 0 ? (
          !push.loading && (
            <Empty title="No phone registered" icon="mail" variant="compact">
              In the Backplane iOS app open Settings → Notifications → Enterprise Push, enter this server’s
              address and an access token, and sign in.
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
