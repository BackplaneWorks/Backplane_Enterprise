import { expect, test } from '@playwright/test';
import { execFileSync, spawn, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import http from 'node:http';
import https from 'node:https';
import { apiFetch, BASE_URL } from '../lib/api-client.mjs';

const ADMIN_TOKEN = process.env.BP_ADMIN_TOKEN;
const ENG_TOKEN = process.env.BP_ENGINEER_TOKEN;
const BETA_TOKEN = process.env.BP_TENANT_B_TOKEN;
const SESSION_COOKIE = process.env.BP_SESSION_COOKIE;
const ADMIN_TOKEN_FILE = process.env.BP_ADMIN_TOKEN_FILE;
const MTLS_URL = process.env.BP_MTLS_URL;
const MTLS_API_URL = process.env.BP_MTLS_API_URL;
const RELAY_BIN = process.env.BP_RELAY_BIN;
const HUB_BIN = process.env.BP_HUB_BIN;
const AGENT_SCRIPT = process.env.BP_VM_AGENT_SCRIPT;
const E2E_TMP = process.env.BP_E2E_TMP;

function getFreePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.unref();
    srv.on('error', reject);
    srv.listen(0, '127.0.0.1', () => {
      const addr = srv.address();
      const port = typeof addr === 'object' && addr ? addr.port : 0;
      srv.close((err) => (err ? reject(err) : resolve(port)));
    });
  });
}

async function waitForHttp(url, { timeoutMs = 15_000, expectStatus = 200 } = {}) {
  const deadline = Date.now() + timeoutMs;
  let lastErr = '';
  while (Date.now() < deadline) {
    try {
      const res = await fetch(url);
      if (res.status === expectStatus) {
        return res;
      }
      lastErr = `HTTP ${res.status}`;
    } catch (e) {
      lastErr = String(e);
    }
    await new Promise((r) => setTimeout(r, 150));
  }
  throw new Error(`Timed out waiting for ${url} (${lastErr})`);
}

async function waitForVmTunnel(vmId, token, expectedState, timeoutMs = 15_000) {
  const deadline = Date.now() + timeoutMs;
  let lastState = '';
  while (Date.now() < deadline) {
    const res = await apiFetch(`/v1/vms/${vmId}`, { token });
    if (res.status === 200 && res.json) {
      lastState = res.json.tunnelState;
      if (lastState === expectedState) {
        return res.json;
      }
    }
    await new Promise((r) => setTimeout(r, 200));
  }
  throw new Error(`Timed out waiting for VM ${vmId} tunnelState=${expectedState} (last=${lastState})`);
}

function childEnv(homeDir, extra = {}) {
  return {
    PATH: process.env.PATH || '/usr/local/bin:/usr/bin:/bin',
    HOME: homeDir,
    TMPDIR: E2E_TMP,
    RUST_LOG: process.env.RUST_LOG || 'info',
    ...extra,
  };
}

function spawnProc(cmd, args, { homeDir, env = {}, logPath } = {}) {
  const logStream = logPath ? fs.openSync(logPath, 'a') : 'ignore';
  const child = spawn(cmd, args, {
    env: childEnv(homeDir, env),
    stdio: ['ignore', logStream, logStream],
  });
  return {
    child,
    async stop() {
      if (child.exitCode !== null || child.killed) return;
      child.kill('SIGTERM');
      await new Promise((resolve) => {
        const timer = setTimeout(() => {
          if (child.exitCode === null) {
            try {
              child.kill('SIGKILL');
            } catch {
              // ignore
            }
          }
          resolve();
        }, 3000);
        child.once('exit', () => {
          clearTimeout(timer);
          resolve();
        });
      });
    },
  };
}

async function mtlsJsonPost(urlStr, { caPem, certPem, keyPem, body }) {
  const u = new URL(urlStr);
  const payload = JSON.stringify(body);
  return new Promise((resolve, reject) => {
    const req = https.request(
      {
        hostname: u.hostname,
        port: Number(u.port || 443),
        path: u.pathname,
        method: 'POST',
        ca: caPem,
        cert: certPem,
        key: keyPem,
        minVersion: 'TLSv1.3',
        headers: {
          'Content-Type': 'application/json',
          'Content-Length': Buffer.byteLength(payload),
        },
      },
      (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => {
          const text = Buffer.concat(chunks).toString('utf8');
          let json = null;
          try {
            json = text ? JSON.parse(text) : null;
          } catch {
            json = null;
          }
          resolve({ status: res.statusCode || 0, text, json });
        });
      },
    );
    req.on('error', reject);
    req.write(payload);
    req.end();
  });
}

const CBOR_KEYS = [
  '$', 't', 'id', 'm', 'p', 'ok', 'error', 'items', 'thread', 'msg', 'role', 'text', 'at', 'state',
  'project', 'title', 'kind', 'summary', 'tone', 'act', 'session', 'model', 'provider', 'runtime',
  'interaction', 'since', 'seq', 'version', 'info', 'path', 'value', 'key', 'task', 'parent', 'child',
  'depth', 'branch', 'env', 'worktree', 'root', 'pinned', 'settled', 'name', 'result', 'content',
  'type', 'cid', 'count', 'manual', 'archived',
];

const CBOR_WORDS = [
  'MessagePosted', 'TurnChanged', 'ActivityLogged', 'changes', 'delta', 'reply', 'user', 'assistant',
  'running', 'completed', 'idle', 'info', 'tool', 'error', 'log', 'update', 'view', 'hello', 'system',
  'interrupted', 'failed', 'PendingChanged', 'ThreadSettled', 'ThreadUnsettled', 'ProjectCreated',
  'ProjectRemoved', 'ThreadCreated', 'ThreadRenamed', 'ThreadArchived', 'ThreadPinned',
  'ThreadDeleted', 'WorktreeSet', 'SessionSet', 'ModesSet', 'TaskDelegated', 'TaskStateSet',
  'TaskDelivered', 'SettingSet', 'local', 'worktree', 'approval-required', 'auto-accept-edits',
  'auto', 'full-access', 'default', 'plan', 'queued', 'done', 'cancelled', 'AskOpened', 'AskClosed',
  'device.register', 'device.drop', 'DeviceRegistered', 'DeviceDropped', 'ios', 'android', 'alert',
  'activity', 'sandbox', 'production',
];

function decodeHubCbor(bytes) {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const utf8 = new TextDecoder('utf-8', { fatal: true });
  let at = 0;

  function byte() {
    if (at >= bytes.length) throw new Error('truncated CBOR');
    return bytes[at++];
  }

  function arg(ai) {
    if (ai < 24) return ai;
    if (ai === 24) return byte();
    if (ai === 25) {
      if (at + 2 > bytes.length) throw new Error('truncated CBOR u16');
      const v = view.getUint16(at, false);
      at += 2;
      return v;
    }
    if (ai === 26) {
      if (at + 4 > bytes.length) throw new Error('truncated CBOR u32');
      const v = view.getUint32(at, false);
      at += 4;
      return v;
    }
    if (ai === 27) {
      if (at + 8 > bytes.length) throw new Error('truncated CBOR u64');
      const v = view.getBigUint64(at, false);
      at += 8;
      return v;
    }
    throw new Error(`unsupported CBOR width ${ai}`);
  }

  function item() {
    const h = byte();
    const major = h >> 5;
    const ai = h & 31;
    if (major === 7) {
      if (ai === 20) return false;
      if (ai === 21) return true;
      if (ai === 22) return null;
      throw new Error(`unsupported CBOR scalar ${ai}`);
    }
    if (major === 6) {
      const v = item();
      if (ai === 6) {
        const idx = typeof v === 'bigint' ? Number(v) : v;
        if (typeof idx !== 'number' || !(idx in CBOR_WORDS)) throw new Error(`unknown CBOR word ${v}`);
        return CBOR_WORDS[idx];
      }
      if (ai === 7) {
        const num = Number(v);
        if (!Number.isFinite(num)) throw new Error(`bad CBOR tag-7 number ${v}`);
        return num;
      }
      throw new Error(`unknown CBOR tag ${ai}`);
    }
    const rawN = arg(ai);
    const n = typeof rawN === 'bigint' ? Number(rawN) : rawN;
    if (major === 0) return typeof rawN === 'bigint' && rawN <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(rawN) : rawN;
    if (major === 1) {
      if (typeof rawN === 'bigint') return Number(-1n - rawN);
      return -1 - rawN;
    }
    if (major === 2) {
      const slice = bytes.subarray(at, at + n);
      if (slice.length !== n) throw new Error('truncated CBOR bytes');
      at += n;
      return slice;
    }
    if (major === 3) {
      const slice = bytes.subarray(at, at + n);
      if (slice.length !== n) throw new Error('truncated CBOR text');
      at += n;
      return utf8.decode(slice);
    }
    if (major === 4) {
      const out = [];
      for (let i = 0; i < n; i++) out.push(item());
      return out;
    }
    if (major === 5) {
      const out = {};
      for (let i = 0; i < n; i++) {
        const rawK = item();
        let k;
        if (typeof rawK === 'string') {
          k = rawK;
        } else if (typeof rawK === 'number' || typeof rawK === 'bigint') {
          const idx = Number(rawK);
          if (!(idx in CBOR_KEYS)) throw new Error(`unknown CBOR key ${rawK}`);
          k = CBOR_KEYS[idx];
        } else {
          throw new Error(`bad CBOR map key type ${typeof rawK}`);
        }
        out[k] = item();
      }
      return out;
    }
    throw new Error(`unsupported CBOR major type ${major}`);
  }

  const val = item();
  if (at !== bytes.length) throw new Error('trailing CBOR bytes');
  return val;
}

let hubRpcSeq = 100;

async function hubRpc(port, hubHome, method, params = {}, timeoutMs = 15_000) {
  const tokPath = path.join(hubHome, 'token');
  const deadline = Date.now() + timeoutMs;
  while (!fs.existsSync(tokPath) && Date.now() < deadline) {
    await new Promise((r) => setTimeout(r, 100));
  }
  const hubToken = fs.readFileSync(tokPath, 'utf8').trim();
  const wsUrl = `ws://127.0.0.1:${port}/ws?token=${encodeURIComponent(hubToken)}`;
  const reqId = ++hubRpcSeq;

  return new Promise((resolve, reject) => {
    const ws = new WebSocket(wsUrl);
    ws.binaryType = 'arraybuffer';
    const timer = setTimeout(() => {
      try {
        ws.close();
      } catch {
        // ignore
      }
      reject(new Error(`hubRpc(${method}) timed out`));
    }, timeoutMs);

    ws.addEventListener('open', () => {
      ws.send(JSON.stringify({ id: reqId, m: method, p: params }));
    });
    ws.addEventListener('message', (ev) => {
      try {
        const msg =
          typeof ev.data === 'string'
            ? JSON.parse(ev.data)
            : decodeHubCbor(new Uint8Array(ev.data));
        if (msg && msg.t === 'reply' && Number(msg.id) === reqId) {
          clearTimeout(timer);
          ws.close();
          resolve(msg);
        }
      } catch (err) {
        clearTimeout(timer);
        try {
          ws.close();
        } catch {
          // ignore
        }
        reject(new Error(`hubRpc(${method}) decode error: ${err?.message || err}`));
      }
    });
    ws.addEventListener('error', (err) => {
      clearTimeout(timer);
      reject(new Error(`hubRpc(${method}) websocket error: ${err?.message || err}`));
    });
  });
}

test.describe('Enterprise Remote Hub (VM) Native Full-Stack E2E', () => {
  test.beforeAll(() => {
    expect(ADMIN_TOKEN, 'BP_ADMIN_TOKEN must be set').toBeTruthy();
    expect(ENG_TOKEN, 'BP_ENGINEER_TOKEN must be set').toBeTruthy();
    expect(BETA_TOKEN, 'BP_TENANT_B_TOKEN must be set').toBeTruthy();
    expect(RELAY_BIN, 'BP_RELAY_BIN must be set').toBeTruthy();
    expect(HUB_BIN, 'BP_HUB_BIN must be set').toBeTruthy();
    expect(AGENT_SCRIPT, 'BP_VM_AGENT_SCRIPT must be set').toBeTruthy();
    expect(E2E_TMP, 'BP_E2E_TMP must be set').toBeTruthy();
  });

  test('Pillars 1-4: VM mTLS enroll, remote hub relay, resilience, vault & isolation', async () => {
    test.setTimeout(120_000);
    const runDir = fs.mkdtempSync(path.join(E2E_TMP, 'vm-e2e-'));
    const procs = [];

    try {
      // ------------------------------------------------------------------
      // Pillar 1: Create + wake VM A, enroll <=24h mTLS cert via CSR,
      //           verify single-use enrollment token replay is rejected.
      // ------------------------------------------------------------------
      const createA = await apiFetch('/v1/vms', {
        token: ADMIN_TOKEN,
        method: 'POST',
        body: { name: `vm-alpha-${Date.now()}`, region: 'local', kicadVersion: '10.99' },
      });
      expect(createA.status).toBe(200);
      const vmAId = createA.json.id;
      expect(vmAId).toBeTruthy();

      const wakeA = await apiFetch(`/v1/vms/${vmAId}/wake`, {
        token: ADMIN_TOKEN,
        method: 'POST',
      });
      expect(wakeA.status).toBe(200);

      const enrollTokRes = await apiFetch(`/v1/vms/${vmAId}/enroll`, {
        token: ADMIN_TOKEN,
        method: 'POST',
      });
      expect(enrollTokRes.status).toBe(200);
      const enrollToken = enrollTokRes.json.enrollmentToken;
      expect(enrollToken).toBeTruthy();

      const certDirA = path.join(runDir, 'vm-a-certs');
      const hubHomeA = path.join(runDir, 'vm-a-hub');
      const agentHomeA = path.join(runDir, 'vm-a-agent');
      fs.mkdirSync(hubHomeA, { recursive: true, mode: 0o700 });
      fs.mkdirSync(agentHomeA, { recursive: true, mode: 0o700 });

      execFileSync('bash', [AGENT_SCRIPT, 'enroll'], {
        env: childEnv(agentHomeA, {
          CERT_DIR: certDirA,
          VM_ID: vmAId,
          ENROLLMENT_TOKEN: enrollToken,
          RELAY_API_URL: BASE_URL,
          RELAY_MTLS_URL: MTLS_URL,
        }),
        stdio: 'pipe',
      });
      expect(fs.existsSync(path.join(certDirA, 'device.crt'))).toBe(true);
      expect(fs.existsSync(path.join(certDirA, 'device.key'))).toBe(true);
      expect(fs.existsSync(path.join(certDirA, 'ca.pem'))).toBe(true);

      // Single-use enrollment token replay MUST fail with 401.
      const replayRes = await apiFetch('/v1/relay/boat/enroll', {
        method: 'POST',
        body: {
          enrollmentToken: enrollToken,
          csrPem: '-----BEGIN CERTIFICATE REQUEST-----\nINVALID\n-----END CERTIFICATE REQUEST-----',
        },
      });
      expect(replayRes.status).toBe(401);

      // Start real remote backplane-hub for VM A (loopback, no tailscale).
      const hubPortA = await getFreePort();
      const hubProcA = spawnProc(
        HUB_BIN,
        ['--home', hubHomeA, '--port', String(hubPortA), '--host', '127.0.0.1', '--no-tailscale', '--foreground'],
        { homeDir: hubHomeA, logPath: path.join(runDir, 'hub-a.log') },
      );
      procs.push(hubProcA);
      await waitForHttp(`http://127.0.0.1:${hubPortA}/healthz`);

      // Start outbound mTLS agent (bp-ent-relay boat-agent) for VM A.
      const agentPeerPortA = await getFreePort();
      const agentArgsA = [
        'boat-agent',
        '--relay-url', MTLS_URL,
        '--ca-cert', path.join(certDirA, 'ca.pem'),
        '--client-cert', path.join(certDirA, 'device.crt'),
        '--client-key', path.join(certDirA, 'device.key'),
        '--local-hub', `http://127.0.0.1:${hubPortA}`,
        '--peer-listen', `127.0.0.1:${agentPeerPortA}`,
      ];
      let agentProcA = spawnProc(RELAY_BIN, agentArgsA, {
        homeDir: agentHomeA,
        logPath: path.join(runDir, 'agent-a.log'),
      });
      procs.push(agentProcA);

      const vmAConnected = await waitForVmTunnel(vmAId, ADMIN_TOKEN, 'connected_mtls');
      expect(vmAConnected.tunnelState).toBe('connected_mtls');

      // Start desktop-bridge pointing at VM A.
      const deskHubHome = path.join(runDir, 'desk-hub');
      fs.mkdirSync(deskHubHome, { recursive: true, mode: 0o700 });
      const deskHubPort = await getFreePort();
      const deskHubProc = spawnProc(
        HUB_BIN,
        ['--home', deskHubHome, '--port', String(deskHubPort), '--host', '127.0.0.1', '--no-tailscale', '--foreground'],
        { homeDir: deskHubHome, logPath: path.join(runDir, 'desk-hub.log') },
      );
      procs.push(deskHubProc);
      await waitForHttp(`http://127.0.0.1:${deskHubPort}/healthz`);

      const bridgePeerPort = await getFreePort();
      const bridgeProc = spawnProc(
        RELAY_BIN,
        [
          'desktop-bridge',
          '--api-url', BASE_URL,
          '--vm-id', vmAId,
          '--token-file', ADMIN_TOKEN_FILE,
          '--local-hub', `http://127.0.0.1:${deskHubPort}`,
          '--peer-listen', `127.0.0.1:${bridgePeerPort}`,
        ],
        { homeDir: deskHubHome, logPath: path.join(runDir, 'desktop-bridge.log') },
      );
      procs.push(bridgeProc);

      // Verify Desktop -> Bridge -> Relay -> mTLS Agent -> Remote Hub forwarding!
      const bridgeBase = `http://127.0.0.1:${bridgePeerPort}`;
      const helloRes = await waitForHttp(`${bridgeBase}/hello`, { timeoutMs: 15_000, expectStatus: 200 });
      const helloText = await helloRes.text();
      expect(helloText.length).toBeGreaterThan(0);

      const healthRes = await fetch(`${bridgeBase}/healthz`);
      expect(healthRes.status).toBe(200);

      // Verify bridge allowlist rejects query strings and disallowed paths.
      expect((await fetch(`${bridgeBase}/hello?injected=1`)).status).toBe(403);
      expect((await fetch(`${bridgeBase}/v1/admin/users`)).status).toBe(403);
      expect((await fetch(`${bridgeBase}/../../etc/passwd`)).status).toBe(403);

      // Verify CSR mTLS cert renewal works while VM is running (with RELAY_MTLS_API_URL).
      execFileSync('bash', [AGENT_SCRIPT, 'renew'], {
        env: childEnv(agentHomeA, {
          CERT_DIR: certDirA,
          VM_ID: vmAId,
          RELAY_API_URL: BASE_URL,
          RELAY_MTLS_API_URL: MTLS_API_URL,
          RELAY_MTLS_URL: MTLS_URL,
        }),
        stdio: 'pipe',
      });

      // ------------------------------------------------------------------
      // Pillar 2: Settings backup + Vault encryption/audit + per-VM grants
      // ------------------------------------------------------------------
      const badBackup = await apiFetch('/v1/me/settings-backup', {
        token: ADMIN_TOKEN,
        method: 'PUT',
        body: {
          v: 1,
          entries: { 'secrets.openai_key': { value: 'sk-test', at: 1700000001 } },
        },
      });
      expect(badBackup.status).toBe(422);

      const goodBackup = await apiFetch('/v1/me/settings-backup', {
        token: ADMIN_TOKEN,
        method: 'PUT',
        body: {
          v: 1,
          entries: { 'ui.theme': { value: 'dark', at: 1700000002 } },
        },
      });
      expect(goodBackup.status).toBe(200);
      expect(goodBackup.json.entries['ui.theme']?.value).toBe('dark');

      const getBackup = await apiFetch('/v1/me/settings-backup', { token: ADMIN_TOKEN });
      expect(getBackup.status).toBe(200);
      expect(getBackup.json.entries['ui.theme']?.value).toBe('dark');

      const delBackup = await apiFetch('/v1/me/settings-backup', {
        token: ADMIN_TOKEN,
        method: 'DELETE',
      });
      expect(delBackup.status).toBe(204);

      const secName = `e2e_vm_cred_${Date.now()}`;
      const secVal = `sk-e2e-never-leak-${Date.now()}`;
      const secCreate = await apiFetch('/v1/vault/secrets', {
        token: ADMIN_TOKEN,
        method: 'POST',
        body: { scope: 'user', name: secName, value: secVal, description: 'VM E2E secret' },
      });
      expect(secCreate.status).toBe(201);
      const secId = secCreate.json.id;
      expect(secCreate.json.value).toBeUndefined();

      const secReveal = await apiFetch(`/v1/vault/secrets/${secId}/reveal`, {
        token: ADMIN_TOKEN,
        method: 'POST',
      });
      expect(secReveal.status).toBe(200);
      expect(secReveal.json.value).toBe(secVal);

      // Audit log recorded reveal and NEVER contains plaintext secret.
      const auditRes = await apiFetch('/v1/admin/audit?limit=30', { token: ADMIN_TOKEN });
      expect(auditRes.status).toBe(200);
      expect(auditRes.json.some((e) => e.action === 'vault.secret_revealed' && e.target === `vault_secret:${secId}`)).toBe(true);
      expect(JSON.stringify(auditRes.json)).not.toContain(secVal);

      // Personal secret is isolated from same-tenant engineer and Tenant B.
      expect((await apiFetch(`/v1/vault/secrets/${secId}`, { token: ENG_TOKEN })).status).toBe(404);
      expect((await apiFetch(`/v1/vault/secrets/${secId}`, { token: BETA_TOKEN })).status).toBe(404);

      // Per-VM vault grant API: test full grant -> mTLS pull -> cross-VM isolation -> revoke!
      const vmSecretsProbe = await apiFetch(`/v1/vms/${vmAId}/secrets`, { token: ADMIN_TOKEN });
      expect(vmSecretsProbe.status).toBe(200);
      const putGrant = await apiFetch(`/v1/vms/${vmAId}/secrets/${secId}`, {
        token: ADMIN_TOKEN,
        method: 'PUT',
      });
      expect([200, 204]).toContain(putGrant.status);

      const listPending = await apiFetch(`/v1/vms/${vmAId}/secrets`, { token: ADMIN_TOKEN });
      expect(listPending.status).toBe(200);
      expect(listPending.json.some((g) => g.secretId === secId && g.status === 'pending')).toBe(true);

      const caPem = fs.readFileSync(path.join(certDirA, 'ca.pem'));
      const certPem = fs.readFileSync(path.join(certDirA, 'device.crt'));
      const keyPem = fs.readFileSync(path.join(certDirA, 'device.key'));
      const pullRes = await mtlsJsonPost(`${MTLS_API_URL}/v1/relay/vm/secrets`, {
        caPem,
        certPem,
        keyPem,
        body: { have: {} },
      });
      expect(pullRes.status).toBe(200);
      const pulledItem = pullRes.json.secrets.find((s) => s.id === secId);
      expect(pulledItem).toBeTruthy();
      expect(pulledItem.value).toBe(secVal);

      // Second sync reporting we already hold version 1 omits plaintext value.
      const pullHave = await mtlsJsonPost(`${MTLS_API_URL}/v1/relay/vm/secrets`, {
        caPem,
        certPem,
        keyPem,
        body: { have: { [secId]: 1 } },
      });
      expect(pullHave.status).toBe(200);
      const haveItem = pullHave.json.secrets.find((s) => s.id === secId);
      expect(haveItem).toBeTruthy();
      expect(haveItem.value).toBeUndefined();

      const listDelivered = await apiFetch(`/v1/vms/${vmAId}/secrets`, { token: ADMIN_TOKEN });
      expect(listDelivered.status).toBe(200);
      expect(listDelivered.json.some((g) => g.secretId === secId && g.status === 'delivered')).toBe(true);

      // Cross-VM isolation: another running VM in the same tenant cannot see VM A's secret.
      const otherVmRes = await apiFetch('/v1/vms', {
        token: ADMIN_TOKEN,
        method: 'POST',
        body: { name: `vm-iso-${Date.now()}`, region: 'local' },
      });
      expect(otherVmRes.status).toBe(200);
      const otherVmId = otherVmRes.json.id;
      expect((await apiFetch(`/v1/vms/${otherVmId}/wake`, { token: ADMIN_TOKEN, method: 'POST' })).status).toBe(200);
      const otherEnroll = await apiFetch(`/v1/vms/${otherVmId}/enroll`, { token: ADMIN_TOKEN, method: 'POST' });
      expect(otherEnroll.status).toBe(200);
      const otherCertDir = path.join(runDir, 'vm-iso-certs');
      execFileSync('bash', [AGENT_SCRIPT, 'enroll'], {
        env: childEnv(agentHomeA, {
          CERT_DIR: otherCertDir,
          VM_ID: otherVmId,
          ENROLLMENT_TOKEN: otherEnroll.json.enrollmentToken,
          RELAY_API_URL: BASE_URL,
          RELAY_MTLS_URL: MTLS_URL,
        }),
        stdio: 'pipe',
      });
      const isoPull = await mtlsJsonPost(`${MTLS_API_URL}/v1/relay/vm/secrets`, {
        caPem: fs.readFileSync(path.join(otherCertDir, 'ca.pem')),
        certPem: fs.readFileSync(path.join(otherCertDir, 'device.crt')),
        keyPem: fs.readFileSync(path.join(otherCertDir, 'device.key')),
        body: { have: {} },
      });
      expect(isoPull.status).toBe(200);
      expect(isoPull.json.secrets).toEqual([]);
      expect(JSON.stringify(isoPull.json)).not.toContain(secVal);
      expect((await apiFetch(`/v1/vms/${otherVmId}`, { token: ADMIN_TOKEN, method: 'DELETE' })).status).toBe(200);

      const delGrant = await apiFetch(`/v1/vms/${vmAId}/secrets/${secId}`, {
        token: ADMIN_TOKEN,
        method: 'DELETE',
      });
      expect([200, 204]).toContain(delGrant.status);

      const afterRevoke = await mtlsJsonPost(`${MTLS_API_URL}/v1/relay/vm/secrets`, {
        caPem,
        certPem,
        keyPem,
        body: { have: {} },
      });
      expect(afterRevoke.status).toBe(200);
      expect(afterRevoke.json.secrets.some((s) => s.id === secId)).toBe(false);

      // ------------------------------------------------------------------
      // Pillar 3: Tunnel drop/reconnect + remote hub restart resilience
      // ------------------------------------------------------------------
      await agentProcA.stop();
      await waitForVmTunnel(vmAId, ADMIN_TOKEN, 'waking');

      // Restart boat-agent and verify automatic recovery without restarting desktop-bridge.
      agentProcA = spawnProc(RELAY_BIN, agentArgsA, {
        homeDir: agentHomeA,
        logPath: path.join(runDir, 'agent-a.log'),
      });
      procs.push(agentProcA);
      await waitForVmTunnel(vmAId, ADMIN_TOKEN, 'connected_mtls');
      await waitForHttp(`${bridgeBase}/hello`, { timeoutMs: 15_000, expectStatus: 200 });

      // Restart remote hub A and verify bridge forwarding recovers cleanly.
      await hubProcA.stop();
      const hubProcA2 = spawnProc(
        HUB_BIN,
        ['--home', hubHomeA, '--port', String(hubPortA), '--host', '127.0.0.1', '--no-tailscale', '--foreground'],
        { homeDir: hubHomeA, logPath: path.join(runDir, 'hub-a.log') },
      );
      procs.push(hubProcA2);
      await waitForHttp(`http://127.0.0.1:${hubPortA}/healthz`);
      await waitForHttp(`${bridgeBase}/hello`, { timeoutMs: 15_000, expectStatus: 200 });

      // ------------------------------------------------------------------
      // Pillar 4: Cross-tenant isolation, stopped VM 403, cert revocation
      // ------------------------------------------------------------------
      const createB = await apiFetch('/v1/vms', {
        token: BETA_TOKEN,
        method: 'POST',
        body: { name: `vm-beta-${Date.now()}`, region: 'local' },
      });
      expect(createB.status).toBe(200);
      const vmBId = createB.json.id;

      // Tenant B must receive 404 on every Tenant A VM management route.
      for (const [method, p] of [
        ['GET', `/v1/vms/${vmAId}`],
        ['POST', `/v1/vms/${vmAId}/wake`],
        ['POST', `/v1/vms/${vmAId}/stop`],
        ['POST', `/v1/vms/${vmAId}/enroll`],
        ['POST', `/v1/vms/${vmAId}/cert/revoke`],
        ['DELETE', `/v1/vms/${vmAId}`],
      ]) {
        const r = await apiFetch(p, { token: BETA_TOKEN, method });
        expect(r.status, `Tenant B leaked on ${method} ${p}`).toBe(404);
      }

      // Same-tenant engineer not assigned to VM A also receives 404.
      expect((await apiFetch(`/v1/vms/${vmAId}`, { token: ENG_TOKEN })).status).toBe(404);

      // Cross-tenant WebSocket relay connect attempt must be rejected (404).
      const crossWsStatus = await new Promise((resolve, reject) => {
        const u = new URL(`${BASE_URL}/v1/relay/desktop/connect/${vmAId}`);
        const req = http.request({
          hostname: u.hostname,
          port: Number(u.port || 80),
          path: u.pathname,
          method: 'GET',
          headers: {
            Authorization: `Bearer ${BETA_TOKEN}`,
            Connection: 'Upgrade',
            Upgrade: 'websocket',
            'Sec-WebSocket-Key': 'dGhlIHNhbXBsZSBub25jZQ==',
            'Sec-WebSocket-Version': '13',
          },
        });
        req.on('response', (res) => {
          res.resume();
          resolve(res.statusCode || 0);
        });
        req.on('upgrade', (_res, socket) => {
          socket.destroy();
          resolve(101);
        });
        req.on('error', reject);
        req.end();
      });
      expect([403, 404]).toContain(crossWsStatus);

      // Stop VM A: active tunnel must drop, and stopped VM cannot renew cert (403).
      const stopA = await apiFetch(`/v1/vms/${vmAId}/stop`, {
        token: ADMIN_TOKEN,
        method: 'POST',
      });
      expect(stopA.status).toBe(200);
      await waitForVmTunnel(vmAId, ADMIN_TOKEN, 'stopped');

      let stoppedRenewFailed = false;
      try {
        execFileSync('bash', [AGENT_SCRIPT, 'renew'], {
          env: childEnv(agentHomeA, {
            CERT_DIR: certDirA,
            VM_ID: vmAId,
            RELAY_API_URL: BASE_URL,
            RELAY_MTLS_API_URL: MTLS_API_URL,
            RELAY_MTLS_URL: MTLS_URL,
          }),
          stdio: 'pipe',
        });
      } catch {
        stoppedRenewFailed = true;
      }
      expect(stoppedRenewFailed).toBe(true);

      // Wake VM A, revoke its cert, and verify revoked cert cannot renew.
      expect((await apiFetch(`/v1/vms/${vmAId}/wake`, { token: ADMIN_TOKEN, method: 'POST' })).status).toBe(200);
      const revokeRes = await apiFetch(`/v1/vms/${vmAId}/cert/revoke`, {
        token: ADMIN_TOKEN,
        method: 'POST',
      });
      expect(revokeRes.status).toBe(200);

      let revokedRenewFailed = false;
      try {
        execFileSync('bash', [AGENT_SCRIPT, 'renew'], {
          env: childEnv(agentHomeA, {
            CERT_DIR: certDirA,
            VM_ID: vmAId,
            RELAY_API_URL: BASE_URL,
            RELAY_MTLS_API_URL: MTLS_API_URL,
            RELAY_MTLS_URL: MTLS_URL,
          }),
          stdio: 'pipe',
        });
      } catch {
        revokedRenewFailed = true;
      }
      expect(revokedRenewFailed).toBe(true);

      // Clean up secret & VMs.
      expect((await apiFetch(`/v1/vault/secrets/${secId}`, { token: ADMIN_TOKEN, method: 'DELETE' })).status).toBe(204);
      expect((await apiFetch(`/v1/vms/${vmAId}`, { token: ADMIN_TOKEN, method: 'DELETE' })).status).toBe(200);
      expect((await apiFetch(`/v1/vms/${vmBId}`, { token: BETA_TOKEN, method: 'DELETE' })).status).toBe(200);
    } finally {
      for (const p of procs.reverse()) {
        await p.stop();
      }
      fs.rmSync(runDir, { recursive: true, force: true });
    }
  });

  test('Enterprise Web Portal smoke in headless Chromium (no page/console errors)', async ({ page }) => {
    const pageErrors = [];
    const consoleErrors = [];
    const httpFailures = [];
    page.on('pageerror', (err) => pageErrors.push(String(err)));
    page.on('console', (msg) => {
      if (msg.type() !== 'error') return;
      const text = msg.text();
      if (text.includes('401') && (msg.location()?.url || '').endsWith('/v1/me')) return;
      consoleErrors.push(text);
    });
    page.on('response', (res) => {
      if (res.status() >= 400) {
        if (res.status() === 401 && res.url().endsWith('/v1/me')) return;
        httpFailures.push(`${res.status()} ${res.request().method()} ${res.url()}`);
      }
    });

    await page.goto(BASE_URL, { waitUntil: 'networkidle' });
    await expect(page.locator('#root')).toBeVisible();
    await expect(page.getByRole('heading', { name: 'Sign in' })).toBeVisible();
    expect(pageErrors).toEqual([]);
    expect(httpFailures).toEqual([]);
    expect(consoleErrors).toEqual([]);
  });

  test('Authenticated Web Portal (Remote VMs, Machines, Credentials UI) in headless Chromium', async ({ browser }) => {
    expect(SESSION_COOKIE, 'BP_SESSION_COOKIE must be set').toBeTruthy();

    const vmName = `ui-vm-${Date.now()}`;
    // Use a unique provider-recognized secret name only if none collides; anthropic_api_key -> ANTHROPIC_API_KEY
    const secName = 'anthropic_api_key';
    const secVal = `sk-ant-ui-never-leak-${Date.now()}`;

    const createVm = await apiFetch('/v1/vms', {
      token: ADMIN_TOKEN,
      method: 'POST',
      body: { name: vmName, region: 'local', kicadVersion: '10.99' },
    });
    expect(createVm.status).toBe(200);
    const vmId = createVm.json.id;

    const createSec = await apiFetch('/v1/vault/secrets', {
      token: ADMIN_TOKEN,
      method: 'POST',
      body: { scope: 'user', name: secName, value: secVal, description: 'Browser E2E provider key' },
    });
    expect(createSec.status).toBe(201);
    const secId = createSec.json.id;

    const ctx = await browser.newContext({ viewport: { width: 1280, height: 800 } });
    const tmpDir = fs.mkdtempSync(path.join(E2E_TMP, 'ui-e2e-'));
    try {
      const u = new URL(BASE_URL);
      await ctx.addCookies([
        {
          name: u.protocol === 'https:' ? '__Host-bpe_session' : 'bpe_session',
          value: SESSION_COOKIE,
          url: BASE_URL,
          httpOnly: true,
          sameSite: 'Lax',
        },
      ]);

      const page = await ctx.newPage();
      const pageErrors = [];
      const consoleErrors = [];
      const httpFailures = [];
      page.on('pageerror', (err) => pageErrors.push(String(err)));
      page.on('console', (msg) => {
        if (msg.type() === 'error') consoleErrors.push(msg.text());
      });
      page.on('response', (res) => {
        if (res.status() >= 400) {
          httpFailures.push(`${res.status()} ${res.request().method()} ${res.url()}`);
        }
      });

      // 1. Admin -> Remote VMs tab (zero "Boat" copy, zero overflow, live Wake VM button)
      await page.goto(`${BASE_URL}/#/admin`, { waitUntil: 'networkidle' });
      await expect(page.getByRole('heading', { name: 'Admin' })).toBeVisible();
      await page.getByRole('tab', { name: 'Remote VMs', exact: true }).click();
      await expect(page.getByRole('heading', { name: 'Managed VM fleet' })).toBeVisible();
      const adminVmRow = page.locator('tr', { hasText: vmName }).first();
      await expect(adminVmRow).toBeVisible();
      await adminVmRow.getByRole('button', { name: 'Wake VM' }).click();
      await expect(page.getByText(`Wake requested for ${vmName}.`)).toBeVisible();
      const adminText = await page.locator('body').innerText();
      expect(adminText).not.toMatch(/\bBoats?\b/i);
      const adminScroll = await page.evaluate(() => ({
        sw: document.documentElement.scrollWidth,
        iw: window.innerWidth,
      }));
      expect(adminScroll.sw).toBeLessThanOrEqual(adminScroll.iw + 2);

      // 2. Workspace -> Machines (Connect instructions + Credentials UI + real vm-secrets-sync CLI)
      await page.goto(`${BASE_URL}/#/workspace/machines`, { waitUntil: 'networkidle' });
      const wsVmRow = page.locator('tr', { hasText: vmName }).first();
      await expect(wsVmRow).toBeVisible();
      const wsText = await page.locator('body').innerText();
      expect(wsText).not.toMatch(/\bBoats?\b/i);
      const wsScroll = await page.evaluate(() => ({
        sw: document.documentElement.scrollWidth,
        iw: window.innerWidth,
      }));
      expect(wsScroll.sw).toBeLessThanOrEqual(wsScroll.iw + 2);

      // Verify Connect instructions use login + connect --pair (never legacy token-file bridge flags).
      await wsVmRow.getByRole('button', { name: 'Connect' }).click();
      const connectCode = await page.locator('pre.code').first().innerText();
      expect(connectCode).toContain('bp-ent-relay login --url ');
      expect(connectCode).toContain('bp-ent-relay connect --home <your Backplane home> --pair');
      expect(connectCode).not.toMatch(/--token-file|desktop-bridge|\bBoats?\b/i);

      // Open Credentials panel and give anthropic_api_key from Vault.
      const credBtn = wsVmRow.getByRole('button', { name: 'Credentials' });
      await expect(credBtn).toBeVisible();
      await credBtn.click();
      const selectEl = page.getByLabel(`Secret to give ${vmName}`);
      await expect(selectEl).toBeVisible();
      await selectEl.selectOption(secId);
      await page.getByRole('button', { name: 'Give', exact: true }).click();

      const credList = page.getByRole('list', { name: `Credentials on ${vmName}` });
      await expect(credList.getByText('pending')).toBeVisible();

      // Check detail-row layout fits inside 1280px viewport (never off-screen!).
      const takeBackBtn = credList.getByRole('button', { name: `Take back ${secName}` });
      await expect(takeBackBtn).toBeVisible();
      const box = await takeBackBtn.boundingBox();
      expect(box).toBeTruthy();
      expect(box.x + box.width).toBeLessThanOrEqual(1280);

      // Plaintext secret MUST NEVER appear anywhere in the DOM!
      expect(await page.content()).not.toContain(secVal);

      // Enroll VM and run REAL `bp-ent-relay vm-secrets-sync` CLI (strict childEnv, zero server env).
      const enr = await apiFetch(`/v1/vms/${vmId}/enroll`, { token: ADMIN_TOKEN, method: 'POST' });
      expect(enr.status).toBe(200);
      const certDir = path.join(tmpDir, 'certs');
      const vmHome = path.join(tmpDir, 'vm-home');
      const agentHome = path.join(tmpDir, 'agent-home');
      fs.mkdirSync(vmHome, { recursive: true, mode: 0o700 });
      fs.mkdirSync(agentHome, { recursive: true, mode: 0o700 });
      const providerEnv = path.join(vmHome, 'secrets', 'provider.env');
      const appliedStamp = path.join(vmHome, 'secrets', 'provider.applied');

      execFileSync('bash', [AGENT_SCRIPT, 'enroll'], {
        env: childEnv(agentHome, {
          CERT_DIR: certDir,
          VM_ID: vmId,
          ENROLLMENT_TOKEN: enr.json.enrollmentToken,
          RELAY_API_URL: BASE_URL,
          RELAY_MTLS_URL: MTLS_URL,
        }),
        stdio: 'pipe',
      });

      const syncArgs = [
        'vm-secrets-sync',
        '--api-url', MTLS_API_URL,
        '--ca-cert', path.join(certDir, 'ca.pem'),
        '--client-cert', path.join(certDir, 'device.crt'),
        '--client-key', path.join(certDir, 'device.key'),
        '--home', vmHome,
        '--provider-env', providerEnv,
        '--applied-stamp', appliedStamp,
        '--exit-on-provider-change',
      ];
      const sync1 = spawnSync(RELAY_BIN, syncArgs, {
        env: childEnv(vmHome),
        encoding: 'utf8',
      });
      expect(sync1.status, `vm-secrets-sync stderr: ${sync1.stderr}`).toBe(10);
      expect(`${sync1.stdout}\n${sync1.stderr}`).not.toContain(secVal);

      const apiEnvPath = path.join(vmHome, 'secrets', 'api.env');
      expect(fs.statSync(apiEnvPath).mode & 0o777).toBe(0o600);
      expect(fs.statSync(providerEnv).mode & 0o777).toBe(0o600);
      expect(fs.readFileSync(apiEnvPath, 'utf8')).toContain(`ANTHROPIC_API_KEY='${secVal}'`);
      expect(fs.readFileSync(providerEnv, 'utf8')).toContain(`ANTHROPIC_API_KEY='${secVal}'`);

      // Acknowledge applied digest; subsequent sync should exit 0 (no restart needed).
      const ack1 = spawnSync(
        RELAY_BIN,
        ['vm-secrets-applied', '--provider-env', providerEnv, '--applied-stamp', appliedStamp],
        { env: childEnv(vmHome), encoding: 'utf8' },
      );
      expect(ack1.status).toBe(0);
      const sync2 = spawnSync(RELAY_BIN, syncArgs, { env: childEnv(vmHome), encoding: 'utf8' });
      expect(sync2.status).toBe(0);

      // Reload UI: status must transition to "delivered", then take back via browser and verify disk removal.
      await page.reload({ waitUntil: 'networkidle' });
      await page.locator('tr', { hasText: vmName }).first().getByRole('button', { name: 'Credentials' }).click();
      const credList2 = page.getByRole('list', { name: `Credentials on ${vmName}` });
      await expect(credList2.getByText('delivered')).toBeVisible();
      await credList2.getByRole('button', { name: `Take back ${secName}` }).click();
      await expect(credList2.getByRole('button', { name: `Take back ${secName}` })).toHaveCount(0);

      const syncRevoke = spawnSync(RELAY_BIN, syncArgs, { env: childEnv(vmHome), encoding: 'utf8' });
      expect(syncRevoke.status).toBe(10);
      expect(!fs.existsSync(apiEnvPath) || !fs.readFileSync(apiEnvPath, 'utf8').includes('ANTHROPIC_API_KEY')).toBe(true);
      expect(!fs.existsSync(providerEnv) || !fs.readFileSync(providerEnv, 'utf8').includes('ANTHROPIC_API_KEY')).toBe(true);
      const ack2 = spawnSync(
        RELAY_BIN,
        ['vm-secrets-applied', '--provider-env', providerEnv, '--applied-stamp', appliedStamp],
        { env: childEnv(vmHome), encoding: 'utf8' },
      );
      expect(ack2.status).toBe(0);

      // 3. Admin -> KMS & Audit Log: verify chain & confirm plaintext secret never leaked into Audit Log UI.
      await page.goto(`${BASE_URL}/#/admin`, { waitUntil: 'networkidle' });
      await page.getByRole('tab', { name: 'KMS & Audit Log', exact: true }).click();
      await page.getByRole('button', { name: 'Verify Chain' }).click();
      await expect(page.getByText(/chain verified · \d+ entries/i)).toBeVisible();
      expect(await page.content()).not.toContain(secVal);

      expect(pageErrors).toEqual([]);
      expect(httpFailures).toEqual([]);
      expect(consoleErrors).toEqual([]);
    } finally {
      await ctx.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
      await apiFetch(`/v1/vms/${vmId}`, { token: ADMIN_TOKEN, method: 'DELETE' });
      await apiFetch(`/v1/vault/secrets/${secId}`, { token: ADMIN_TOKEN, method: 'DELETE' });
    }
  });

  test('Cross-repo Backplane Hub enterprise.json settings backup/restore and zero-flag bp-ent-relay connect', async () => {
    test.setTimeout(90_000);
    const runDir = fs.mkdtempSync(path.join(E2E_TMP, 'hub-ent-'));
    const procs = [];
    let vmId = '';

    const writeEnterpriseJson = (homeDir, url, token) => {
      const secDir = path.join(homeDir, 'secrets');
      fs.mkdirSync(secDir, { recursive: true, mode: 0o700 });
      fs.chmodSync(secDir, 0o700);
      const entPath = path.join(secDir, 'enterprise.json');
      fs.writeFileSync(entPath, JSON.stringify({ url, token }), { mode: 0o600 });
      fs.chmodSync(entPath, 0o600);
      return entPath;
    };

    try {
      expect((await apiFetch('/v1/me/settings-backup', { token: ADMIN_TOKEN, method: 'DELETE' })).status).toBe(204);

      // 1. Hub #1 writes ui.theme="dark" and backs up via <home>/secrets/enterprise.json
      const hubHome1 = path.join(runDir, 'hub-1');
      fs.mkdirSync(hubHome1, { recursive: true, mode: 0o700 });
      writeEnterpriseJson(hubHome1, BASE_URL, ADMIN_TOKEN);
      const hubPort1 = await getFreePort();
      const hubProc1 = spawnProc(
        HUB_BIN,
        ['--home', hubHome1, '--port', String(hubPort1), '--host', '127.0.0.1', '--no-tailscale', '--foreground'],
        { homeDir: hubHome1, logPath: path.join(runDir, 'hub-1.log') },
      );
      procs.push(hubProc1);
      await waitForHttp(`http://127.0.0.1:${hubPort1}/healthz`);

      const setRep = await hubRpc(hubPort1, hubHome1, 'setting.set', { key: 'ui.theme', value: 'dark' });
      expect(setRep.ok, `setting.set failed: ${JSON.stringify(setRep)}`).toBe(true);

      const backupNow1 = await hubRpc(hubPort1, hubHome1, 'settings.backup', { op: 'now' });
      expect(backupNow1.ok, `settings.backup now failed: ${JSON.stringify(backupNow1)}`).toBe(true);
      expect(backupNow1.result.sent).toBeGreaterThanOrEqual(1);

      const serverBackup = await apiFetch('/v1/me/settings-backup', { token: ADMIN_TOKEN });
      expect(serverBackup.status).toBe(200);
      expect(serverBackup.json.entries['ui.theme']?.value).toBe('dark');

      // 2. Fresh Hub #2 with same enterprise.json restores ui.theme="dark" from Enterprise
      const hubHome2 = path.join(runDir, 'hub-2');
      fs.mkdirSync(hubHome2, { recursive: true, mode: 0o700 });
      writeEnterpriseJson(hubHome2, BASE_URL, ADMIN_TOKEN);
      const hubPort2 = await getFreePort();
      const hubProc2 = spawnProc(
        HUB_BIN,
        ['--home', hubHome2, '--port', String(hubPort2), '--host', '127.0.0.1', '--no-tailscale', '--foreground'],
        { homeDir: hubHome2, logPath: path.join(runDir, 'hub-2.log') },
      );
      procs.push(hubProc2);
      await waitForHttp(`http://127.0.0.1:${hubPort2}/healthz`);

      const backupNow2 = await hubRpc(hubPort2, hubHome2, 'settings.backup', { op: 'now' });
      expect(backupNow2.ok, `hub2 restore sync failed: ${JSON.stringify(backupNow2)}`).toBe(true);
      const exported2 = await hubRpc(hubPort2, hubHome2, 'settings.backup', { op: 'export' });
      expect(exported2.ok).toBe(true);
      expect(exported2.result.entries['ui.theme']?.value).toBe('dark');

      // 3. Invalid token in enterprise.json fails cleanly without ever leaking the token
      const badTok = 'bpe_u_00000000000000000000000000000000_invalidtokeninvalidtokeninvalidtoken';
      writeEnterpriseJson(hubHome2, BASE_URL, badTok);
      const badBackup = await hubRpc(hubPort2, hubHome2, 'settings.backup', { op: 'now' });
      expect(badBackup.ok).toBe(false);
      expect(badBackup.error).toMatch(/expired|revoked/i);
      expect(JSON.stringify(badBackup)).not.toContain(badTok);

      // 4. Zero-flag `bp-ent-relay status` and `bp-ent-relay connect` driven solely by enterprise.json
      const me = await apiFetch('/v1/me', { token: ADMIN_TOKEN });
      expect(me.status).toBe(200);
      const vmName = `vm-zeroflag-${Date.now()}`;
      const createVm = await apiFetch('/v1/vms', {
        token: ADMIN_TOKEN,
        method: 'POST',
        body: { name: vmName, assignedUserId: me.json.userId, region: 'local' },
      });
      expect(createVm.status).toBe(200);
      vmId = createVm.json.id;
      expect((await apiFetch(`/v1/vms/${vmId}/wake`, { token: ADMIN_TOKEN, method: 'POST' })).status).toBe(200);
      const enr = await apiFetch(`/v1/vms/${vmId}/enroll`, { token: ADMIN_TOKEN, method: 'POST' });
      expect(enr.status).toBe(200);

      const certDir = path.join(runDir, 'vm-certs');
      const vmHome = path.join(runDir, 'vm-hub');
      const agentHome = path.join(runDir, 'vm-agent');
      fs.mkdirSync(vmHome, { recursive: true, mode: 0o700 });
      fs.mkdirSync(agentHome, { recursive: true, mode: 0o700 });
      execFileSync('bash', [AGENT_SCRIPT, 'enroll'], {
        env: childEnv(agentHome, {
          CERT_DIR: certDir,
          VM_ID: vmId,
          ENROLLMENT_TOKEN: enr.json.enrollmentToken,
          RELAY_API_URL: BASE_URL,
          RELAY_MTLS_URL: MTLS_URL,
        }),
        stdio: 'pipe',
      });

      const vmHubPort = await getFreePort();
      const vmHubProc = spawnProc(
        HUB_BIN,
        ['--home', vmHome, '--port', String(vmHubPort), '--host', '127.0.0.1', '--no-tailscale', '--foreground'],
        { homeDir: vmHome, logPath: path.join(runDir, 'vm-hub.log') },
      );
      procs.push(vmHubProc);
      await waitForHttp(`http://127.0.0.1:${vmHubPort}/healthz`);

      const agentPeerPort = await getFreePort();
      const agentProc = spawnProc(
        RELAY_BIN,
        [
          'boat-agent',
          '--relay-url', MTLS_URL,
          '--ca-cert', path.join(certDir, 'ca.pem'),
          '--client-cert', path.join(certDir, 'device.crt'),
          '--client-key', path.join(certDir, 'device.key'),
          '--local-hub', `http://127.0.0.1:${vmHubPort}`,
          '--peer-listen', `127.0.0.1:${agentPeerPort}`,
        ],
        { homeDir: agentHome, logPath: path.join(runDir, 'vm-agent.log') },
      );
      procs.push(agentProc);
      await waitForVmTunnel(vmId, ADMIN_TOKEN, 'connected_mtls');

      const statusRes = spawnSync(RELAY_BIN, ['status', '--home', hubHome1], {
        env: childEnv(hubHome1),
        encoding: 'utf8',
      });
      expect(statusRes.status, `status stderr: ${statusRes.stderr}`).toBe(0);
      expect(statusRes.stdout).toContain('admin@acme.test');
      expect(statusRes.stdout).toContain(vmName);
      expect(`${statusRes.stdout}\n${statusRes.stderr}`).not.toContain(ADMIN_TOKEN);

      const connectPeerPort = 41000 + Number(BigInt('0x' + vmId.replace(/-/g, '')) % 9000n);
      const connectLogPath = path.join(runDir, 'connect.log');
      const connectProc = spawnProc(
        RELAY_BIN,
        [
          'connect',
          '--home', hubHome1,
          '--local-hub', `http://127.0.0.1:${hubPort1}`,
        ],
        { homeDir: hubHome1, logPath: connectLogPath },
      );
      procs.push(connectProc);

      const hello = await waitForHttp(`http://127.0.0.1:${connectPeerPort}/hello`, {
        timeoutMs: 15_000,
        expectStatus: 200,
      });
      expect((await hello.text()).length).toBeGreaterThan(0);
      expect(fs.readFileSync(connectLogPath, 'utf8')).toContain(`http://127.0.0.1:${connectPeerPort}`);

      // 5. VM mTLS sync mints a narrow `bpe_v_...` push-only credential into
      //    <vmHome>/secrets/enterprise.json; verify it can send push alerts
      //    without exposing /v1/me, vault secrets, or settings backups.
      const vmSyncRes = spawnSync(
        RELAY_BIN,
        [
          'vm-secrets-sync',
          '--api-url', MTLS_API_URL,
          '--ca-cert', path.join(certDir, 'ca.pem'),
          '--client-cert', path.join(certDir, 'device.crt'),
          '--client-key', path.join(certDir, 'device.key'),
          '--home', vmHome,
        ],
        { env: childEnv(vmHome), encoding: 'utf8' },
      );
      expect(vmSyncRes.status, `vm-secrets-sync stderr: ${vmSyncRes.stderr}`).toBe(0);
      expect(`${vmSyncRes.stdout}\n${vmSyncRes.stderr}`).not.toContain('bpe_v_');

      const vmEntPath = path.join(vmHome, 'secrets', 'enterprise.json');
      expect(fs.existsSync(vmEntPath)).toBe(true);
      expect(fs.statSync(vmEntPath).mode & 0o777).toBe(0o600);
      const vmEntJson = JSON.parse(fs.readFileSync(vmEntPath, 'utf8'));
      expect(vmEntJson.url).toBe(BASE_URL);
      const vmPushTok = vmEntJson.token;
      expect(typeof vmPushTok).toBe('string');
      expect(vmPushTok.startsWith('bpe_v_')).toBe(true);

      for (const p of ['/v1/me', '/v1/vault/secrets', '/v1/me/settings-backup']) {
        const denied = await apiFetch(p, { token: vmPushTok });
        expect(denied.status, `push token must not access ${p}`).toBe(401);
      }

      const pushSend = await apiFetch('/v1/push/send', {
        token: vmPushTok,
        method: 'POST',
        body: {
          pushType: 'alert',
          priority: 10,
          collapseId: 'e2e',
          payload: { aps: { alert: { title: 'E2E', body: 'Remote hub alert' } } },
          through: false,
        },
      });
      expect(pushSend.status, `push/send failed: ${pushSend.text}`).toBe(200);
      expect(pushSend.json.sent).toBe(0);

      // The remote hub reads `<vmHome>/secrets/enterprise.json` and must be
      // refused (401/403 -> "expired or revoked") if it attempts settings backup.
      const vmBackupAttempt = await hubRpc(vmHubPort, vmHome, 'settings.backup', { op: 'now' });
      expect(vmBackupAttempt.ok).toBe(false);
      expect(vmBackupAttempt.error).toMatch(/expired|revoked/i);
      expect(JSON.stringify(vmBackupAttempt)).not.toContain(vmPushTok);
    } finally {
      for (const p of procs.reverse()) {
        await p.stop();
      }
      if (vmId) {
        await apiFetch(`/v1/vms/${vmId}`, { token: ADMIN_TOKEN, method: 'DELETE' });
      }
      await apiFetch('/v1/me/settings-backup', { token: ADMIN_TOKEN, method: 'DELETE' });
      fs.rmSync(runDir, { recursive: true, force: true });
    }
  });
});
