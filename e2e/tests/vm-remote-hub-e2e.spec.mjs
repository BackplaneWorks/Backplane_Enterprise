import { expect, test } from '@playwright/test';
import { execFileSync, spawn } from 'node:child_process';
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import http from 'node:http';
import https from 'node:https';
import { apiFetch, BASE_URL } from '../lib/api-client.mjs';

const ADMIN_TOKEN = process.env.BP_ADMIN_TOKEN;
const ENG_TOKEN = process.env.BP_ENGINEER_TOKEN;
const BETA_TOKEN = process.env.BP_TENANT_B_TOKEN;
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

      // Feature-detect per-VM secret grant routes (/v1/vms/{id}/secrets).
      const vmSecretsProbe = await apiFetch(`/v1/vms/${vmAId}/secrets`, { token: ADMIN_TOKEN });
      if (vmSecretsProbe.status !== 404) {
        // Per-VM vault grant API is present: test full grant -> mTLS pull -> revoke!
        expect(vmSecretsProbe.status).toBe(200);
        const putGrant = await apiFetch(`/v1/vms/${vmAId}/secrets`, {
          token: ADMIN_TOKEN,
          method: 'PUT',
          body: { names: [secName] },
        });
        expect([200, 204]).toContain(putGrant.status);

        const caPem = fs.readFileSync(path.join(certDirA, 'ca.pem'));
        const certPem = fs.readFileSync(path.join(certDirA, 'device.crt'));
        const keyPem = fs.readFileSync(path.join(certDirA, 'device.key'));
        const pullRes = await mtlsJsonPost(`${MTLS_API_URL}/v1/relay/vm/secrets`, {
          caPem,
          certPem,
          keyPem,
          body: { names: [secName] },
        });
        expect(pullRes.status).toBe(200);
        expect(JSON.stringify(pullRes.json)).toContain(secVal);

        const delGrant = await apiFetch(`/v1/vms/${vmAId}/secrets`, {
          token: ADMIN_TOKEN,
          method: 'DELETE',
          body: { names: [secName] },
        });
        expect([200, 204]).toContain(delGrant.status);
      }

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
});
