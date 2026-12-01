#!/usr/bin/env node
/**
 * Zero-Docker cross-repo E2E suite for native Backplane Desktop + Enterprise + 2 Remote VMs.
 *
 * Exercises the landed Backplane Desktop `backplane-hub` over `/ws?data=1&enc=json`
 * (`machines.page` and `machines.page.act`) against real Enterprise (`bp-ent-api`,
 * `bp-ent-relay`, Postgres with unprivileged `IN ROLE bp_app`), real HTTPS OIDC
 * (`local_oidc.py`), real CSR-enrolled mTLS VM tunnels (`boat-relay-agent.sh`),
 * real `vm-secrets-sync`, and real `vm-pairing` + `backplane` CLI (`--over-link`):
 *   1-4. Boot local_oidc.py, bp-ent-api (serve + mTLS), VM 1 hub/agent/pairing, Desktop hub
 *   5.   Desktop OIDC+PKCE login -> 0600 enterprise.json (`bpe_u_`) + sanitized machines.page
 *   6.   Desktop vault grant -> real mTLS vm-secrets-sync -> 0600 api.env/provider.env/bpe_v_
 *   7.   Desktop `enterprise-vm-connect` (VM 1) -> deterministic per-VM port + `--token-file`
 *   8.   1-click automatic reverse-link pairing for VM 1 (nobody at VM, zero desktop address)
 *   9.   Live Desktop `bots.list` discovery + `message.send` + streamed reply chunks + mirrored
 *        `thread.entries` to VM 1's persistent uberbot over the 1-click auto-paired reverse link
 *   10.  Second VM (`vmhub2`) enrolled + online -> disconnect VM 1 -> connect VM 2 -> distinct
 *        deterministic port -> 1-click auto reverse-link pairing (both peers recorded on Desktop)
 *   11.  Live Desktop `bots.list` discovery + `message.send` round-trip to VM 2's persistent bot
 *   12.  Already-paired fast-path reconnect to VM 1 rebinds persisted port without a new exchange
 *   13.  Fast-path reconnect resumes live persistent-bot messaging on VM 1 without re-pairing
 *   14.  Desktop secret revoke + vm-secrets-sync removes value from VM disk
 *   15.  Desktop disconnect kills supervised `desktop-bridge` & logout revokes bearer (401)
 *   16.  Zero secrets/tokens leaked across all child logs (including stand-in logs), argv, or `machines.page`
 */
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { execFileSync, spawn, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const SCRIPT_DIR = path.dirname(fileURLToPath(import.meta.url));
const ENTERPRISE_REPO = path.resolve(SCRIPT_DIR, '../..');
const BACKPLANE_REPO = (process.env.BP_BACKPLANE_REPO || '').trim() || path.resolve(ENTERPRISE_REPO, '../Backplane');
const STANDIN_SCRIPT = path.join(BACKPLANE_REPO, 'test/tools/claude_standin.ts');
const API_BIN = process.env.BP_API_BIN || path.join(ENTERPRISE_REPO, 'target/debug/bp-ent-api');
const RELAY_BIN = process.env.BP_RELAY_BIN || path.join(ENTERPRISE_REPO, 'target/debug/bp-ent-relay');
const OIDC_SCRIPT = path.join(ENTERPRISE_REPO, 'infra/docker/local/local_oidc.py');
const AGENT_SCRIPT = path.join(ENTERPRISE_REPO, 'infra/boat/agent/boat-relay-agent.sh');
const WEB_DIST_DIR = process.env.BP_WEB_DIR || path.join(ENTERPRISE_REPO, 'web/dist');
const ADMIN_URL = process.env.BP_TEST_ADMIN_DATABASE_URL || '';

function resolveExecutable(envName, fallbackName) {
  const fromEnv = (process.env[envName] || '').trim();
  if (fromEnv) return fromEnv;
  const r = spawnSync('which', [fallbackName], { encoding: 'utf8' });
  if (r.status === 0) {
    const found = r.stdout.trim().split('\n')[0];
    if (found) return found;
  }
  return fallbackName;
}

const HUB_BIN = resolveExecutable('BP_HUB_BIN', 'backplane-hub');
const BACKPLANE_CLI = resolveExecutable('BP_CLI_BIN', 'backplane');
const PSQL_CANDIDATE = '/tmp/bpe-pg/venv/lib/python3.12/site-packages/pgserver/pginstall/bin/psql';
const PSQL_BIN =
  (process.env.PSQL_BIN || '').trim() ||
  (fs.existsSync(PSQL_CANDIDATE) ? PSQL_CANDIDATE : resolveExecutable('PSQL_BIN', 'psql'));
const TMP_BASE = (process.env.BP_TMP_ROOT || '').trim() || os.tmpdir();
let activeSecrets = [];

assert(ADMIN_URL, 'BP_TEST_ADMIN_DATABASE_URL must be set to a disposable Postgres superuser URL');
for (const p of [API_BIN, RELAY_BIN, OIDC_SCRIPT, AGENT_SCRIPT]) {
  assert(fs.existsSync(p), `missing required binary/script: ${p}`);
}
assert(
  fs.existsSync(STANDIN_SCRIPT),
  `missing Backplane stand-in script: ${STANDIN_SCRIPT} (set BP_BACKPLANE_REPO to the Backplane repo checkout)`
);
for (const [label, bin] of [
  ['BP_HUB_BIN / backplane-hub', HUB_BIN],
  ['BP_CLI_BIN / backplane', BACKPLANE_CLI],
]) {
  assert(fs.existsSync(bin), `missing required ${label}: ${bin}`);
}

function doorOfVm(vmId) {
  const hex = vmId.replace(/-/g, '');
  return 41000 + Number(BigInt(`0x${hex}`) % 9000n);
}

const allocatedPorts = new Set();

function probeEphemeralPort() {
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

async function getFreePort() {
  for (let i = 0; i < 64; i++) {
    const port = await probeEphemeralPort();
    if (!allocatedPorts.has(port) && (port < 41000 || port >= 50000)) {
      allocatedPorts.add(port);
      return port;
    }
  }
  throw new Error('failed to allocate a non-colliding free loopback port outside 41000..49999');
}

function isPortFree(port) {
  return new Promise((resolve) => {
    const srv = net.createServer();
    srv.unref();
    srv.on('error', () => resolve(false));
    srv.listen(port, '127.0.0.1', () => {
      srv.close(() => resolve(true));
    });
  });
}

function scrub(text, secrets) {
  let out = String(text);
  for (const s of secrets) {
    if (s && s.length >= 6) out = out.split(s).join('[REDACTED]');
  }
  return out.replace(/bpe_[A-Za-z0-9_-]{6,}/g, 'bpe_[REDACTED]');
}

function parseEvents(homeDir) {
  return fs
    .readFileSync(path.join(homeDir, 'events.jsonl'), 'utf8')
    .split('\n')
    .filter(Boolean)
    .map((line) => {
      try {
        const j = JSON.parse(line);
        return j.e || j;
      } catch {
        return null;
      }
    })
    .filter(Boolean);
}

function rawRequest(method, urlStr, { headers = {}, body = null, caPem = null } = {}) {
  return new Promise((resolve, reject) => {
    const u = new URL(urlStr);
    const mod = u.protocol === 'https:' ? https : http;
    const opts = {
      method,
      hostname: u.hostname,
      port: u.port || (u.protocol === 'https:' ? 443 : 80),
      path: `${u.pathname}${u.search}`,
      headers: { ...headers },
    };
    if (u.protocol === 'https:' && caPem) opts.ca = caPem;
    const req = mod.request(opts, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => {
        resolve({
          status: res.statusCode || 0,
          headers: res.headers,
          body: Buffer.concat(chunks).toString('utf8'),
        });
      });
    });
    req.on('error', reject);
    if (body != null) req.write(body);
    req.end();
  });
}

async function waitForHttp(url, { timeoutMs = 20_000, expectStatus = 200, caPem = null } = {}) {
  const deadline = Date.now() + timeoutMs;
  let lastErr = '';
  while (Date.now() < deadline) {
    try {
      const res = await rawRequest('GET', url, { caPem });
      if (res.status === expectStatus) return res;
      lastErr = `HTTP ${res.status}`;
    } catch (e) {
      lastErr = String(e);
    }
    await new Promise((r) => setTimeout(r, 150));
  }
  throw new Error(`Timed out waiting for ${url} (${lastErr})`);
}

async function walkOidcRedirects(startUrl, caPem, persona) {
  const cookies = new Map();
  let current = startUrl;
  for (let hop = 0; hop < 12; hop++) {
    const u = new URL(current);
    if (u.pathname === '/authorize' && !u.searchParams.has('persona')) {
      u.searchParams.set('persona', persona);
      current = u.toString();
    }
    const hdrs = {};
    const jar = cookies.get(u.origin);
    if (jar && jar.size > 0) {
      hdrs['Cookie'] = [...jar.entries()].map(([k, v]) => `${k}=${v}`).join('; ');
    }
    const res = await rawRequest('GET', current, { headers: hdrs, caPem });
    const setCookies = res.headers['set-cookie'];
    if (setCookies) {
      const arr = Array.isArray(setCookies) ? setCookies : [setCookies];
      const map = cookies.get(u.origin) || new Map();
      for (const line of arr) {
        const kv = line.split(';', 1)[0];
        const eq = kv.indexOf('=');
        if (eq > 0) map.set(kv.slice(0, eq).trim(), kv.slice(eq + 1).trim());
      }
      cookies.set(u.origin, map);
    }
    if ([301, 302, 303, 307, 308].includes(res.status) && res.headers.location) {
      current = new URL(res.headers.location, current).toString();
      continue;
    }
    return { finalUrl: current, status: res.status, body: res.body };
  }
  throw new Error('too many OIDC redirects');
}

function connectHubWs(port, token) {
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(`ws://127.0.0.1:${port}/ws?data=1&enc=json&token=${token}`);
    const waiters = new Map();
    const pushes = [];
    let nextId = 1;
    ws.addEventListener('message', (ev) => {
      const data =
        typeof ev.data === 'string'
          ? JSON.parse(ev.data)
          : JSON.parse(Buffer.from(ev.data).toString('utf8'));
      if (data.t === 'd') {
        pushes.push({ at: Date.now(), frame: data });
      } else if (data.t === 'reply' && data.id != null && waiters.has(data.id)) {
        const w = waiters.get(data.id);
        waiters.delete(data.id);
        w.resolve(data);
      }
    });
    ws.addEventListener('open', () => {
      resolve({
        pushes,
        call(m, p) {
          const id = nextId++;
          return new Promise((res, rej) => {
            const timer = setTimeout(() => {
              waiters.delete(id);
              rej(new Error(`RPC ${m} timed out`));
            }, 15_000);
            waiters.set(id, {
              resolve(val) {
                clearTimeout(timer);
                res(val);
              },
            });
            ws.send(JSON.stringify({ id, m, p }));
          });
        },
        close() {
          ws.close();
        },
      });
    });
    ws.addEventListener('error', (err) =>
      reject(err instanceof Error ? err : new Error(err?.message || `WebSocket error on 127.0.0.1:${port}`))
    );
  });
}

async function createRemoteUberbot(vmHubPort, vmHubTok, botName) {
  await new Promise((resolve, reject) => {
    const ws = new WebSocket(`ws://127.0.0.1:${vmHubPort}/ws?token=${vmHubTok}`);
    let settled = false;
    const finish = (err) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      try {
        ws.close();
      } catch {}
      if (err) reject(err);
      else resolve();
    };
    const timer = setTimeout(() => finish(new Error(`bots.create(${botName}) WS timed out`)), 15_000);
    ws.addEventListener('open', () => {
      ws.send(JSON.stringify({ id: 1, m: 'bots.create', p: { name: botName, uber: true } }));
      setTimeout(() => finish(null), 200);
    });
    ws.addEventListener('error', (err) => finish(err instanceof Error ? err : new Error(String(err))));
  });

  const vmWs = await connectHubWs(vmHubPort, vmHubTok);
  try {
    const deadline = Date.now() + 30_000;
    while (Date.now() < deadline) {
      const r = await vmWs.call('bots.list', {});
      if (r.ok && Array.isArray(r.result?.bots)) {
        const bot = r.result.bots.find((b) => b.name === botName && b.uber === true && b.thread);
        if (bot) {
          return { botId: bot.id, threadId: bot.thread, name: botName };
        }
      }
      await new Promise((r2) => setTimeout(r2, 200));
    }
    throw new Error(`remote uberbot ${botName} did not appear in bots.list within 30s`);
  } finally {
    vmWs.close();
  }
}

function signalGroup(proc, sig) {
  const pid = proc.child?.pid;
  if (!pid) return;
  try {
    process.kill(-pid, sig);
    return;
  } catch {}
  try {
    proc.child.kill(sig);
  } catch {}
}

function groupAlive(pid) {
  if (!pid) return false;
  try {
    process.kill(-pid, 0);
    return true;
  } catch {
    return false;
  }
}

function findOwnedRunPids(runId) {
  const hits = [];
  const marker = `BP_E2E_RUN_ID=${runId}`;
  let entries = [];
  try {
    entries = fs.readdirSync('/proc');
  } catch {
    return hits;
  }
  for (const name of entries) {
    if (!/^\d+$/.test(name)) continue;
    const pid = Number(name);
    if (!Number.isInteger(pid) || pid <= 1 || pid === process.pid) continue;
    try {
      const vars = fs.readFileSync(`/proc/${pid}/environ`, 'utf8').split('\0');
      if (vars.includes(marker)) hits.push(pid);
    } catch {}
  }
  return hits;
}

async function terminateProcs(procs, runId) {
  for (const p of [...procs].reverse()) {
    signalGroup(p, 'SIGTERM');
  }
  const deadline = Date.now() + 3000;
  while (Date.now() < deadline && procs.some((p) => !p.exited || groupAlive(p.child?.pid))) {
    await new Promise((r) => setTimeout(r, 50));
  }
  for (const p of [...procs].reverse()) {
    if (!p.exited || groupAlive(p.child?.pid)) {
      signalGroup(p, 'SIGKILL');
    }
  }
  await new Promise((r) => setTimeout(r, 100));
  for (const pid of findOwnedRunPids(runId)) {
    try {
      process.kill(pid, 'SIGKILL');
    } catch {}
  }
  await new Promise((r) => setTimeout(r, 150));
  const aliveGroups = procs.filter((p) => groupAlive(p.child?.pid)).map((p) => `${p.name}(-${p.child?.pid})`);
  const leftovers = findOwnedRunPids(runId);
  if (aliveGroups.length > 0 || leftovers.length > 0) {
    throw new Error(
      `lingering owned processes (groups=[${aliveGroups.join(', ')}], tagged=[${leftovers.join(', ')}])`
    );
  }
}

async function run() {
  const rand = crypto.randomBytes(6).toString('hex');
  fs.mkdirSync(TMP_BASE, { recursive: true });
  const tmpDir = fs.mkdtempSync(path.join(TMP_BASE, `dhub-e2e-${rand}-`));
  fs.chmodSync(tmpDir, 0o700);
  const dbName = `bp_e2e_dhub_${rand}`;
  const roleName = `bp_e2e_dhub_role_${rand}`;
  const appPw = crypto.randomBytes(18).toString('hex');
  const kek = 'v1:' + crypto.randomBytes(32).toString('base64');
  const oidcSecret = crypto.randomBytes(24).toString('hex');
  const secretsToScrub = [appPw, kek, oidcSecret];
  activeSecrets = secretsToScrub;

  const adminUrlObj = new URL(ADMIN_URL);
  const psqlEnv = {
    PATH: process.env.PATH,
    HOME: tmpDir,
    PGHOST: adminUrlObj.hostname || '127.0.0.1',
    PGPORT: String(adminUrlObj.port || 5432),
    PGUSER: decodeURIComponent(adminUrlObj.username || 'postgres'),
    PGPASSWORD: decodeURIComponent(adminUrlObj.password || ''),
    PGDATABASE: (adminUrlObj.pathname || '/postgres').replace(/^\//, '') || 'postgres',
  };
  const psql = (sql, db = psqlEnv.PGDATABASE) =>
    execFileSync(PSQL_BIN, ['-v', 'ON_ERROR_STOP=1', '-At', '-q'], {
      env: { ...psqlEnv, PGDATABASE: db },
      input: sql,
      encoding: 'utf8',
    });

  const adminDbUrl = new URL(ADMIN_URL);
  adminDbUrl.pathname = `/${dbName}`;
  const appDbUrl = new URL(ADMIN_URL);
  appDbUrl.username = roleName;
  appDbUrl.password = appPw;
  appDbUrl.pathname = `/${dbName}`;

  const procs = [];
  const capturedOutputs = [];
  const spawnLogged = (name, cmd, args, env) => {
    const logPath = path.join(tmpDir, `${name}.log`);
    const outFd = fs.openSync(logPath, 'w', 0o600);
    const child = spawn(cmd, args, {
      env: { ...env, BP_E2E_RUN_ID: rand },
      detached: true,
      stdio: ['ignore', outFd, outFd],
    });
    fs.closeSync(outFd);
    const rec = { name, child, logPath, exited: false };
    child.once('exit', () => {
      rec.exited = true;
    });
    procs.push(rec);
    return child;
  };

  let passed = 0;
  const ok = (msg) => {
    passed += 1;
    console.log(`PASS [${passed}]: ${msg}`);
  };

  let hubWs = null;
  let cleanupPromise = null;
  const cleanup = () =>
    (cleanupPromise ??= (async () => {
      let procErr = null;
      let dbErr = null;
      if (hubWs) {
        try {
          hubWs.close();
        } catch {}
      }
      try {
        await terminateProcs(procs, rand);
      } catch (e) {
        procErr = e;
      }
      try {
        psql(`
          SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = '${dbName}' AND pid <> pg_backend_pid();
          DROP DATABASE IF EXISTS "${dbName}";
          DROP ROLE IF EXISTS "${roleName}";
        `);
      } catch (e) {
        dbErr = e;
        console.error('cleanup DB failed:', scrub(e?.stack || e, secretsToScrub));
      }
      fs.rmSync(tmpDir, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
      if (procErr) throw procErr;
      if (dbErr) throw dbErr;
    })());

  let signalCode = null;
  const handleSignal = (code) => {
    if (signalCode !== null) return;
    signalCode = code;
    cleanup()
      .catch((e) => console.error('signal cleanup error:', scrub(e?.stack || e, secretsToScrub)))
      .finally(() => process.exit(code));
  };
  const onSigInt = () => handleSignal(130);
  const onSigTerm = () => handleSignal(143);
  const onSigHup = () => handleSignal(129);
  process.on('SIGINT', onSigInt);
  process.on('SIGTERM', onSigTerm);
  process.on('SIGHUP', onSigHup);

  try {
    // 1. Throwaway Postgres DB + unprivileged role inheriting bp_app
    psql(`
      SELECT pg_advisory_lock(7262696573656374);
      DO $$ BEGIN IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'bp_app') THEN
        CREATE ROLE bp_app NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
      END IF; END $$;
      SELECT pg_advisory_unlock(7262696573656374);
      CREATE ROLE "${roleName}" LOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS PASSWORD '${appPw}';
      GRANT bp_app TO "${roleName}";
      CREATE DATABASE "${dbName}";
    `);

    const oidcPort = await getFreePort();
    const apiPort = await getFreePort();
    const mtlsPort = await getFreePort();
    const dhubPort = await getFreePort();

    const apiOrigin = `http://127.0.0.1:${apiPort}`;
    const oidcOrigin = `https://localhost:${oidcPort}`;
    const oidcCaDir = path.join(tmpDir, 'oidc-ca');
    fs.mkdirSync(oidcCaDir, { mode: 0o700 });

    // 2. Start local_oidc.py
    spawnLogged('local-oidc', 'python3', [OIDC_SCRIPT], {
      PATH: process.env.PATH,
      HOME: tmpDir,
      PYTHONDONTWRITEBYTECODE: '1',
      OIDC_CA_DIR: oidcCaDir,
      OIDC_PORT: String(oidcPort),
      OIDC_ISSUER: oidcOrigin,
      OIDC_BROWSER_ORIGIN: oidcOrigin,
      OIDC_CLIENT_ID: 'bp-local-client',
      OIDC_CLIENT_SECRET: oidcSecret,
    });
    for (let i = 0; i < 60 && !fs.existsSync(path.join(oidcCaDir, 'ca.crt')); i++) {
      await new Promise((r) => setTimeout(r, 150));
    }
    const oidcCaFile = path.join(oidcCaDir, 'ca.crt');
    const oidcCaPem = fs.readFileSync(oidcCaFile);
    await waitForHttp(`${oidcOrigin}/healthz`, { caPem: oidcCaPem, timeoutMs: 15_000 });
    ok(`local_oidc.py ready at ${oidcOrigin}`);

    // 3. Migrate, create tenant/IdP, issue admin bearer token
    const setupEnv = {
      PATH: process.env.PATH,
      HOME: tmpDir,
      DATABASE_ADMIN_URL: adminDbUrl.toString(),
      DATABASE_URL: appDbUrl.toString(),
      BP_KEK: kek,
      BP_PUBLIC_ORIGIN: apiOrigin,
      BP_API_BASE_URL: apiOrigin,
      BP_INSECURE_COOKIES: '1',
      BP_EXTRA_CA_CERT_FILE: oidcCaFile,
      BP_HTTP_ALLOW_PRIVATE: '1',
      LOCAL_OIDC_SECRET: oidcSecret,
    };
    execFileSync(API_BIN, ['migrate'], { env: setupEnv });
    execFileSync(
      API_BIN,
      ['tenant', 'create', '--name', 'Acme Hardware', '--slug', 'acme', '--admin-email', 'admin@acme.test'],
      { env: setupEnv }
    );
    execFileSync(
      API_BIN,
      [
        'idp',
        'add',
        '--slug',
        'acme',
        '--provider',
        'oidc',
        '--name',
        'Acme SSO',
        '--issuer',
        oidcOrigin,
        '--client-id',
        'bp-local-client',
        '--client-secret-env',
        'LOCAL_OIDC_SECRET',
        '--domain',
        'acme.test',
      ],
      { env: setupEnv }
    );

    const userId = psql("SELECT id FROM users WHERE email = 'admin@acme.test';", dbName).trim();
    const adminTok = execFileSync(
      API_BIN,
      ['token', 'issue', '--slug', 'acme', '--email', 'admin@acme.test', '--name', 'e2e', '--ttl-days', '1', '--activate'],
      { env: setupEnv, encoding: 'utf8' }
    ).trim();
    secretsToScrub.push(adminTok);

    // 4. Start bp-ent-api serve (unprivileged DB role only, never DATABASE_ADMIN_URL)
    spawnLogged('bp-ent-api', API_BIN, ['serve'], {
      PATH: process.env.PATH,
      HOME: tmpDir,
      DATABASE_URL: appDbUrl.toString(),
      BP_KEK: kek,
      BP_PUBLIC_ORIGIN: apiOrigin,
      BP_API_BASE_URL: apiOrigin,
      BP_INSECURE_COOKIES: '1',
      BP_BOAT_CA_EPHEMERAL: '1',
      BP_RELAY_MTLS_ADDR: `127.0.0.1:${mtlsPort}`,
      BP_RELAY_MTLS_HOST: 'localhost,127.0.0.1',
      BP_BIND: `127.0.0.1:${apiPort}`,
      BP_EXTRA_CA_CERT_FILE: oidcCaFile,
      BP_HTTP_ALLOW_PRIVATE: '1',
      BP_WEB_DIR: WEB_DIST_DIR,
      BP_LOG_FORMAT: 'text',
      RUST_LOG: 'info',
    });
    await waitForHttp(`${apiOrigin}/readyz`);
    await waitForHttp(`${apiOrigin}/v1/relay/health`);
    ok('bp-ent-api serve ready (mTLS + REST)');

    const apiSessionHeaders = {
      Authorization: `Bearer ${adminTok}`,
      'Content-Type': 'application/json',
    };
    const vaultVal = `sk-ant-desktop-e2e-${crypto.randomBytes(10).toString('hex')}`;
    secretsToScrub.push(vaultVal);
    const vsRes = await rawRequest('POST', `${apiOrigin}/v1/vault/secrets`, {
      headers: apiSessionHeaders,
      body: JSON.stringify({
        scope: 'user',
        name: 'anthropic-api-key',
        description: 'Desktop E2E key',
        value: vaultVal,
      }),
    });
    assert([200, 201].includes(vsRes.status), `vault create failed: ${vsRes.status} ${vsRes.body}`);
    const secretId = JSON.parse(vsRes.body).id;

    const vmAgentBinDir = path.join(tmpDir, 'agent-tools');
    fs.mkdirSync(vmAgentBinDir, { recursive: true, mode: 0o755 });
    fs.symlinkSync(RELAY_BIN, path.join(vmAgentBinDir, 'bp-ent-relay'));

    const standinBin = path.join(tmpDir, 'standin-bin');
    fs.mkdirSync(standinBin, { recursive: true, mode: 0o755 });
    fs.writeFileSync(
      path.join(standinBin, 'claude'),
      `#!/bin/sh\nexec "${process.execPath}" "${STANDIN_SCRIPT}" "$@"\n`,
      { mode: 0o755 }
    );
    for (const stub of ['codex', 'grok', 'muse', 'opencode']) {
      fs.writeFileSync(path.join(standinBin, stub), '#!/bin/sh\nexit 1\n', { mode: 0o755 });
    }

    async function provisionVm(slot, vmName, hubName, botName) {
      const vmRes = await rawRequest('POST', `${apiOrigin}/v1/vms`, {
        headers: apiSessionHeaders,
        body: JSON.stringify({ name: vmName, assignedUserId: userId }),
      });
      assert([200, 201].includes(vmRes.status), `vm create failed: ${vmRes.status} ${vmRes.body}`);
      const vmId = JSON.parse(vmRes.body).id;
      const wakeRes = await rawRequest('POST', `${apiOrigin}/v1/vms/${vmId}/wake`, { headers: apiSessionHeaders });
      assert.equal(wakeRes.status, 200);
      const enrollRes = await rawRequest('POST', `${apiOrigin}/v1/vms/${vmId}/enroll`, {
        headers: apiSessionHeaders,
        body: '{}',
      });
      assert.equal(enrollRes.status, 200);
      const enrollTok = JSON.parse(enrollRes.body).enrollmentToken;
      secretsToScrub.push(enrollTok);

      const vmHubPort = await getFreePort();
      const vmDoorPort = await getFreePort();
      const vmHome = path.join(tmpDir, `${slot}-hub-home`);
      const vmCertDir = path.join(tmpDir, `${slot}-certs`);
      const vmUserHome = path.join(tmpDir, `${slot}-user`);
      const vmProj = path.join(tmpDir, `${slot}-proj`);
      const standinLog = path.join(tmpDir, `${slot}-standin.log`);
      fs.mkdirSync(path.join(vmHome, 'secrets'), { recursive: true, mode: 0o700 });
      fs.mkdirSync(vmUserHome, { recursive: true, mode: 0o700 });
      fs.mkdirSync(vmProj, { recursive: true, mode: 0o755 });
      execFileSync('git', ['init', '-q'], { cwd: vmProj });
      const vmHubTok = crypto.randomBytes(20).toString('hex');
      fs.writeFileSync(path.join(vmHome, 'token'), vmHubTok, { mode: 0o600 });
      fs.writeFileSync(
        path.join(vmHome, 'events.jsonl'),
        [
          { $: 'ProjectCreated', id: 'p1', title: `e2e-${slot}`, root: vmProj, at: 1 },
          { $: 'SettingSet', key: 'onboard.done', value: '1', at: 1 },
          { $: 'SettingSet', key: 'onboard.uber', value: '1', at: 1 },
          { $: 'SettingSet', key: 'restart.continue', value: 'off', at: 1 },
        ]
          .map((e) => JSON.stringify(e))
          .join('\n') + '\n'
      );

      spawnLogged(
        `${slot}-hub`,
        HUB_BIN,
        ['--home', vmHome, '--port', String(vmHubPort), '--host', '127.0.0.1', '--no-tailscale', '--foreground'],
        {
          PATH: `${standinBin}:${process.env.PATH}`,
          HOME: vmUserHome,
          BACKPLANE_NO_UPDATE: '1',
          BACKPLANE_AGENTS: standinBin,
          BACKPLANE_ORDER_SERVER: 'http://127.0.0.1:9',
          BACKPLANE_KEYRING_LOCKED: '0',
          BACKPLANE_NAME: hubName,
          FAKE_LOG: standinLog,
          BP_STANDIN_MODE: 'stream',
          BP_STREAM_N: '5',
          BP_STREAM_MS: '200',
        }
      );
      await waitForHttp(`http://127.0.0.1:${vmHubPort}/healthz`);
      const bot = await createRemoteUberbot(vmHubPort, vmHubTok, botName);

      const enrollEnv = {
        PATH: `${vmAgentBinDir}:${process.env.PATH}`,
        HOME: vmUserHome,
        BOAT_CONFIG_FILE: '/nonexistent',
        RELAY_API_URL: apiOrigin,
        RELAY_MTLS_URL: `wss://localhost:${mtlsPort}/v1/relay/boat/connect`,
        RELAY_MTLS_API_URL: `https://localhost:${mtlsPort}`,
        CERT_DIR: vmCertDir,
        VM_ID: vmId,
        ENROLLMENT_TOKEN: enrollTok,
      };
      execFileSync('bash', [AGENT_SCRIPT, 'enroll'], { env: enrollEnv });

      spawnLogged(`${slot}-agent`, 'bash', [AGENT_SCRIPT, 'run'], {
        PATH: `${vmAgentBinDir}:${process.env.PATH}`,
        HOME: vmUserHome,
        BOAT_CONFIG_FILE: '/nonexistent',
        RELAY_API_URL: apiOrigin,
        RELAY_MTLS_URL: `wss://localhost:${mtlsPort}/v1/relay/boat/connect`,
        RELAY_MTLS_API_URL: `https://localhost:${mtlsPort}`,
        CERT_DIR: vmCertDir,
        VM_ID: vmId,
        LOCAL_HUB_URL: `http://127.0.0.1:${vmHubPort}`,
        PEER_LISTEN_ADDR: `127.0.0.1:${vmDoorPort}`,
      });

      for (let i = 0; i < 60; i++) {
        const r = await rawRequest('GET', `${apiOrigin}/v1/vms/${vmId}`, { headers: apiSessionHeaders });
        if (r.status === 200 && JSON.parse(r.body).tunnelState === 'connected_mtls') break;
        if (i === 59) throw new Error(`${slot} remote VM tunnel never came online`);
        await new Promise((r2) => setTimeout(r2, 200));
      }

      spawnLogged(
        `${slot}-pairing`,
        RELAY_BIN,
        [
          'vm-pairing',
          '--api-url',
          `https://localhost:${mtlsPort}`,
          '--ca-cert',
          path.join(vmCertDir, 'ca.pem'),
          '--client-cert',
          path.join(vmCertDir, 'device.crt'),
          '--client-key',
          path.join(vmCertDir, 'device.key'),
          '--home',
          vmHome,
          '--backplane-bin',
          BACKPLANE_CLI,
          '--watch',
          '1',
        ],
        { PATH: process.env.PATH, HOME: vmUserHome }
      );

      return { vmId, vmName, hubName, vmHome, vmCertDir, vmUserHome, vmHubPort, vmHubTok, bot, standinLog };
    }

    const vm1Name = `desktop-e2e-1-${rand}`;
    const vm1 = await provisionVm('vm1', vm1Name, 'vmhub1', 'bub1');
    ok(`Real remote VM 1 (vmhub1) + mTLS boat-relay-agent + vm-pairing online`);

    // 7. Start Desktop backplane-hub binary (landed PR #1880)
    const dHome = path.join(tmpDir, 'desktop-hub-home');
    fs.mkdirSync(dHome, { recursive: true, mode: 0o700 });
    const dHubTok = crypto.randomBytes(20).toString('hex');
    fs.writeFileSync(path.join(dHome, 'token'), dHubTok, { mode: 0o600 });
    fs.writeFileSync(
      path.join(dHome, 'events.jsonl'),
      JSON.stringify({ $: 'SettingSet', key: 'onboard.done', value: '1', at: 1 }) + '\n'
    );

    const dUserHome = path.join(tmpDir, 'desktop-user');
    fs.mkdirSync(dUserHome, { recursive: true, mode: 0o700 });
    spawnLogged(
      'desktop-hub',
      HUB_BIN,
      ['--home', dHome, '--port', String(dhubPort), '--host', '127.0.0.1', '--no-tailscale', '--foreground'],
      {
        PATH: process.env.PATH,
        HOME: dUserHome,
        BACKPLANE_NO_UPDATE: '1',
        BACKPLANE_ORDER_SERVER: 'http://127.0.0.1:9',
        BACKPLANE_KEYRING_LOCKED: '0',
        BACKPLANE_NAME: 'deskhub',
        BP_ENT_RELAY_BIN: RELAY_BIN,
        BP_EXTRA_CA_CERT_FILE: oidcCaFile,
      }
    );
    await waitForHttp(`http://127.0.0.1:${dhubPort}/healthz`);
    hubWs = await connectHubWs(dhubPort, dHubTok);
    const pageRows = async () => {
      const r = await hubWs.call('machines.page', {});
      assert.equal(r.ok, true, `machines.page failed: ${JSON.stringify(r)}`);
      return r.result.rows;
    };
    const pageAct = async (action, value, fields = {}) =>
      hubWs.call('machines.page.act', { action, value, fields });
    ok('Landed Desktop backplane-hub started & /ws?data=1&enc=json authenticated');

    // 8. Real Desktop enterprise-login via local_oidc.py PKCE flow
    const loginRes = await pageAct('enterprise-login', 'sso', { ent_url: apiOrigin, ent_org: 'acme' });
    assert.equal(loginRes.ok, true, `enterprise-login failed: ${JSON.stringify(loginRes)}`);
    assert(loginRes.result?.url?.includes('/v1/auth/oauth/start'), `unexpected login URL: ${JSON.stringify(loginRes)}`);

    const oidcWalk = await walkOidcRedirects(loginRes.result.url, oidcCaPem, 'admin@acme.test');
    assert.equal(oidcWalk.status, 200, `OIDC callback failed: ${oidcWalk.status} ${oidcWalk.body}`);

    const vm1RowLabel = `Remote VM: ${vm1Name}`;
    let rowsAfterLogin = null;
    for (let i = 0; i < 60; i++) {
      const r = await pageRows();
      const entRow = r.find((row) => row.label === 'Backplane Enterprise');
      const vmRow = r.find((row) => row.label === vm1RowLabel);
      if (entRow?.note?.includes('admin@acme.test') && vmRow) {
        rowsAfterLogin = r;
        break;
      }
      await new Promise((r2) => setTimeout(r2, 150));
    }
    assert(rowsAfterLogin, 'Desktop machines.page did not transition to signedIn + list VM 1');
    assert(!JSON.stringify(rowsAfterLogin).includes('bpe_'), 'machines.page leaked token!');

    const entCredPath = path.join(dHome, 'secrets/enterprise.json');
    assert.equal(fs.statSync(entCredPath).mode & 0o777, 0o600);
    const entCred = JSON.parse(fs.readFileSync(entCredPath, 'utf8'));
    assert(entCred.token.startsWith('bpe_u_'));
    secretsToScrub.push(entCred.token);
    ok('Desktop enterprise-login completed real OIDC+PKCE flow -> 0600 enterprise.json + sanitized machines.page');

    // 9. Grant vault secret via Desktop RPC -> real vm-secrets-sync -> verify delivered in machines.page
    const grantRes = await pageAct('enterprise-vm-secret-grant', `${vm1.vmId}:${secretId}`);
    assert.equal(grantRes.ok, true, `grant failed: ${JSON.stringify(grantRes)}`);

    const vmProviderEnv = path.join(vm1.vmHome, 'secrets/provider.env');
    const syncRes = spawnSync(
      RELAY_BIN,
      [
        'vm-secrets-sync',
        '--api-url',
        `https://localhost:${mtlsPort}`,
        '--ca-cert',
        path.join(vm1.vmCertDir, 'ca.pem'),
        '--client-cert',
        path.join(vm1.vmCertDir, 'device.crt'),
        '--client-key',
        path.join(vm1.vmCertDir, 'device.key'),
        '--home',
        vm1.vmHome,
        '--provider-env',
        vmProviderEnv,
      ],
      { encoding: 'utf8', env: { PATH: process.env.PATH, HOME: vm1.vmUserHome } }
    );
    capturedOutputs.push({ name: 'vm-secrets-sync-grant', text: `${syncRes.stdout || ''}\n${syncRes.stderr || ''}` });
    assert.equal(syncRes.status, 0, `vm-secrets-sync exited ${syncRes.status}: ${scrub(syncRes.stderr, secretsToScrub)}`);
    assert.equal(fs.statSync(path.join(vm1.vmHome, 'secrets/api.env')).mode & 0o777, 0o600);
    assert.equal(fs.statSync(vmProviderEnv).mode & 0o777, 0o600);
    assert(fs.readFileSync(path.join(vm1.vmHome, 'secrets/api.env'), 'utf8').includes(vaultVal));
    assert(fs.readFileSync(vmProviderEnv, 'utf8').includes(vaultVal));
    const vmPushCred = JSON.parse(fs.readFileSync(path.join(vm1.vmHome, 'secrets/enterprise.json'), 'utf8'));
    assert(typeof vmPushCred.token === 'string' && vmPushCred.token.startsWith('bpe_v_'), 'expected VM push token bpe_v_...');
    secretsToScrub.push(vmPushCred.token);

    const postSyncView = await pageAct('enterprise-vm-secrets', vm1.vmId);
    assert.equal(postSyncView.ok, true);
    const rowsAfterSync = await pageRows();
    const secretRow = rowsAfterSync.find((row) => row.label === 'VM secret: anthropic-api-key');
    assert(secretRow, `missing VM secret row: ${JSON.stringify(rowsAfterSync)}`);
    assert(
      secretRow.note.includes('delivered') && secretRow.note.includes('ANTHROPIC_API_KEY'),
      `unexpected secret row note: ${secretRow.note}`
    );
    assert(!JSON.stringify(rowsAfterSync).includes(vaultVal), 'secret value leaked into machines.page!');
    ok('Desktop vault grant -> real mTLS vm-secrets-sync -> machines.page reports delivered + ANTHROPIC_API_KEY');

    // Helper for checking supervised bridge argv/PID and waiting for disconnect
    const findBridgePid = (targetVmId) => {
      const pidLine = execFileSync('pgrep', ['-f', `desktop-bridge.*--vm-id.*${targetVmId}`], {
        encoding: 'utf8',
      }).trim();
      return pidLine.split('\n')[0];
    };
    const waitPidGone = async (pid) => {
      for (let i = 0; i < 40; i++) {
        let alive = false;
        try {
          process.kill(Number(pid), 0);
          alive = true;
        } catch {}
        if (!alive) return;
        await new Promise((r) => setTimeout(r, 100));
      }
      throw new Error(`process ${pid} did not exit after disconnect`);
    };

    // 10. Desktop enterprise-vm-connect (VM 1) -> deterministic port (verified strictly whenever free) + auto reverse-link pairing
    const vm1ExpectedDoor = doorOfVm(vm1.vmId);
    const vm1DoorFree = await isPortFree(vm1ExpectedDoor);
    const conn1 = await pageAct('enterprise-vm-connect', vm1.vmId);
    assert.equal(conn1.ok, true, `enterprise-vm-connect VM 1 failed: ${JSON.stringify(conn1)}`);
    const peerListen1 = conn1.result?.peerListen;
    assert(peerListen1?.startsWith('http://127.0.0.1:'), `unexpected VM 1 peerListen: ${peerListen1}`);
    if (vm1DoorFree) {
      assert.equal(
        peerListen1,
        `http://127.0.0.1:${vm1ExpectedDoor}`,
        `VM 1 should bind deterministic port ${vm1ExpectedDoor} when free, got ${peerListen1}`
      );
    }
    const vm1Port = new URL(peerListen1).port;
    assert(Number(vm1Port) >= 1024, `invalid VM 1 port: ${peerListen1}`);
    await waitForHttp(`${peerListen1}/hello`, { timeoutMs: 20_000 });

    const bridgePid1 = findBridgePid(vm1.vmId);
    const cmdline1 = fs.readFileSync(`/proc/${bridgePid1}/cmdline`).toString('utf8').replace(/\0/g, ' ');
    assert(cmdline1.includes('--token-file'), 'missing --token-file in desktop-bridge argv');
    assert(!cmdline1.includes(entCred.token), 'LEAK: Desktop token present in desktop-bridge argv!');
    const vm1PortMode = vm1Port === String(vm1ExpectedDoor) ? 'deterministic' : 'ephemeral fallback';
    ok(`Desktop enterprise-vm-connect (VM 1) bridged ${peerListen1}/hello -> 200 (${vm1PortMode} port, zero token in argv)`);

    let pairedRow1 = null;
    for (let i = 0; i < 90; i++) {
      const r = await pageRows();
      const row = r.find((x) => x.label === vm1RowLabel);
      if (row?.note?.includes('paired over reverse link')) {
        pairedRow1 = row;
        break;
      }
      await new Promise((r2) => setTimeout(r2, 500));
    }
    assert(pairedRow1, 'Desktop auto_pair_bridge did not pair VM 1 within 45s');

    const deskEvents1 = parseEvents(dHome);
    const vm1Events = parseEvents(vm1.vmHome);
    assert(deskEvents1.some((e) => e.$ === 'PeerSet' && e.name === 'vmhub1' && e.revoked === false));
    assert(
      deskEvents1.some(
        (e) =>
          e.$ === 'SettingSet' &&
          e.key === `enterprise.vm.port.${vm1.vmId}` &&
          e.value === vm1Port
      )
    );
    assert(
      deskEvents1.some(
        (e) => e.$ === 'SettingSet' && e.key === `enterprise.vm.peer.${vm1.vmId}` && e.value
      )
    );
    assert(
      vm1Events.some(
        (e) =>
          e.$ === 'PeerSet' &&
          e.name === 'deskhub' &&
          e.revoked === false &&
          e.url === 'https://over-its-reverse-link.invalid'
      )
    );
    ok('1-click enterprise-vm-connect auto-paired Desktop <-> VM 1 over reverse link (nobody at VM, zero desktop address)');

    async function verifyRemoteBotMessage(
      vm,
      label,
      text,
      clientId,
      { expectedTag, requireStream = false, expectUber = false } = {}
    ) {
      assert(expectedTag, `${label}: expectedTag is required`);
      const peerSet = parseEvents(dHome)
        .reverse()
        .find((e) => e.$ === 'PeerSet' && e.name === vm.hubName && e.revoked === false && e.id);
      assert(peerSet, `${label}: missing active PeerSet for ${vm.hubName}`);
      const peerId = peerSet.id;
      const expectedBotId = `${peerId}~${vm.bot.botId}`;

      let remoteBot = null;
      let lastBots = [];
      for (let i = 0; i < 90; i++) {
        const res = await hubWs.call('bots.list', {});
        assert.equal(res.ok, true, `${label}: bots.list failed: ${JSON.stringify(res)}`);
        lastBots = res.result?.bots || [];
        const found = lastBots.find(
          (b) => b.id === expectedBotId && b.name === vm.bot.name && (!expectUber || b.uber === true)
        );
        if (found) {
          remoteBot = found;
          break;
        }
        await new Promise((r2) => setTimeout(r2, 500));
      }
      assert(
        remoteBot,
        `${label}: Desktop bots.list did not discover ${expectedBotId} within 45s (saw ${JSON.stringify(
          lastBots.map((b) => ({ id: b.id, name: b.name, uber: b.uber }))
        )})`
      );

      const farThread = remoteBot.thread || `${peerId}~${vm.bot.threadId}`;
      if (requireStream) {
        const sub = await hubWs.call('subscribe', { topic: 'thread', thread: farThread });
        assert.equal(sub.ok, true, `${label}: subscribe failed: ${JSON.stringify(sub)}`);
      }
      const pushStart = hubWs.pushes.length;
      const sendRes = await hubWs.call('message.send', { thread: farThread, text, clientId });
      assert.equal(sendRes.ok, true, `${label}: message.send failed: ${JSON.stringify(sendRes)}`);

      let ansText = null;
      let ansDoneAt = null;
      let mirrored = false;
      for (let i = 0; i < 400; i++) {
        const evs = parseEvents(vm.vmHome).filter(
          (e) => e.$ === 'MessagePosted' && e.thread === vm.bot.threadId
        );
        const uIdx = evs.findIndex(
          (e) => (e.role === 'user' || !e.role) && e.text === text
        );
        if (uIdx >= 0) {
          const ansEv = evs
            .slice(uIdx + 1)
            .find(
              (e) =>
                e.role === 'assistant' &&
                typeof e.text === 'string' &&
                e.text.includes(expectedTag)
            );
          if (ansEv) {
            if (ansDoneAt === null) {
              ansDoneAt = Date.now();
            }
            ansText = ansEv.text;
            const thrRes = await hubWs.call('thread.entries', { thread: farThread });
            if (thrRes.ok && Array.isArray(thrRes.result?.entries)) {
              const entries = thrRes.result.entries;
              const uEntryIdx = entries.findIndex(
                (entry) => entry.kind === 'user' && entry.text === text
              );
              if (
                uEntryIdx >= 0 &&
                entries
                  .slice(uEntryIdx + 1)
                  .some(
                    (entry) =>
                      entry.kind === 'assistant' &&
                      entry.text === ansText &&
                      entry.text.includes(expectedTag)
                  )
              ) {
                mirrored = true;
                break;
              }
            }
          }
        }
        await new Promise((r2) => setTimeout(r2, 150));
      }
      assert(
        ansText,
        `${label}: remote uberbot ${vm.bot.botId} did not answer "${text}" with tag "${expectedTag}" within 60s`
      );
      assert(
        mirrored,
        `${label}: Desktop thread.entries did not mirror assistant reply after user message for "${expectedTag}"`
      );

      await new Promise((r2) => setTimeout(r2, 1500));
      const userCount = parseEvents(vm.vmHome).filter(
        (e) =>
          e.$ === 'MessagePosted' &&
          e.thread === vm.bot.threadId &&
          (e.role === 'user' || !e.role) &&
          e.text === text
      ).length;
      assert.equal(userCount, 1, `${label}: expected exact-once delivery of "${text}", got ${userCount}`);

      if (requireStream) {
        const chunks = hubWs.pushes
          .slice(pushStart)
          .filter(
            (q) =>
              q.frame.k === 'text' &&
              q.frame.thread === farThread &&
              typeof q.frame.append === 'string' &&
              q.frame.append.length > 0
          );
        assert(
          chunks.length >= 2,
          `${label}: expected >= 2 streamed text chunks, got ${chunks.length}`
        );
        assert(
          chunks[0].at < ansDoneAt,
          `${label}: expected first chunk (${chunks[0].at}) to arrive before whole answer (${ansDoneAt})`
        );
        const spreadMs = chunks[chunks.length - 1].at - chunks[0].at;
        assert(
          spreadMs >= 150,
          `${label}: expected streamed chunks spread >= 150ms, got ${spreadMs}ms`
        );
        assert(
          chunks.map((c) => c.frame.append).join('').includes(expectedTag),
          `${label}: streamed chunks did not contain tag "${expectedTag}"`
        );
      }
    }

    await verifyRemoteBotMessage(vm1, 'vm1-initial', 'hello vm1 bot from 1-click vm1tag1', 'dhub-vm1-1', {
      expectedTag: 'vm1tag1',
      requireStream: true,
      expectUber: true,
    });
    ok('1-click auto-paired Desktop discovered vmhub1 persistent bot, streamed live reply, and mirrored answer back');

    // 11. Second VM (vmhub2) for same user: disconnect VM 1, connect VM 2 -> distinct port + both paired
    const vm2Name = `desktop-e2e-2-${rand}`;
    const vm2 = await provisionVm('vm2', vm2Name, 'vmhub2', 'bub2');
    const disc1 = await pageAct('enterprise-vm-disconnect', '');
    assert.equal(disc1.ok, true);
    await waitPidGone(bridgePid1);

    const refRes = await pageAct('enterprise-refresh', '');
    assert.equal(refRes.ok, true);
    const vm2RowLabel = `Remote VM: ${vm2Name}`;

    const vm2ExpectedDoor = doorOfVm(vm2.vmId);
    const vm2DoorFree = vm2ExpectedDoor !== vm1ExpectedDoor ? await isPortFree(vm2ExpectedDoor) : false;
    const conn2 = await pageAct('enterprise-vm-connect', vm2.vmId);
    assert.equal(conn2.ok, true, `enterprise-vm-connect VM 2 failed: ${JSON.stringify(conn2)}`);
    const peerListen2 = conn2.result?.peerListen;
    assert(peerListen2?.startsWith('http://127.0.0.1:'), `unexpected VM 2 peerListen: ${peerListen2}`);
    if (vm2DoorFree) {
      assert.equal(
        peerListen2,
        `http://127.0.0.1:${vm2ExpectedDoor}`,
        `VM 2 should bind deterministic port ${vm2ExpectedDoor} when free, got ${peerListen2}`
      );
    }
    const vm2Port = new URL(peerListen2).port;
    assert(Number(vm2Port) >= 1024, `invalid VM 2 port: ${peerListen2}`);
    assert.notEqual(
      peerListen2,
      peerListen1,
      'VM 2 must NEVER reuse VM 1 loopback port (even on mod-9000 collision)'
    );
    await waitForHttp(`${peerListen2}/hello`, { timeoutMs: 20_000 });
    const bridgePid2 = findBridgePid(vm2.vmId);

    let pairedRow2 = null;
    for (let i = 0; i < 90; i++) {
      const r = await pageRows();
      const row = r.find((x) => x.label === vm2RowLabel);
      if (row?.note?.includes('paired over reverse link')) {
        pairedRow2 = row;
        break;
      }
      await new Promise((r2) => setTimeout(r2, 500));
    }
    assert(pairedRow2, 'Desktop auto_pair_bridge did not pair VM 2 within 45s');

    const deskEvents2 = parseEvents(dHome);
    const vm2Events = parseEvents(vm2.vmHome);
    assert(deskEvents2.some((e) => e.$ === 'PeerSet' && e.name === 'vmhub1' && e.revoked === false));
    assert(deskEvents2.some((e) => e.$ === 'PeerSet' && e.name === 'vmhub2' && e.revoked === false));
    assert(
      deskEvents2.some(
        (e) =>
          e.$ === 'SettingSet' &&
          e.key === `enterprise.vm.port.${vm2.vmId}` &&
          e.value === vm2Port
      )
    );
    assert(
      vm2Events.some(
        (e) =>
          e.$ === 'PeerSet' &&
          e.name === 'deskhub' &&
          e.revoked === false &&
          e.url === 'https://over-its-reverse-link.invalid'
      )
    );
    ok(`Second VM (vmhub2) auto-paired from same Desktop on ${peerListen2} (Desktop holds both vmhub1 & vmhub2)`);

    await verifyRemoteBotMessage(vm2, 'vm2-initial', 'hello vm2 bot from multi-vm vm2tag2', 'dhub-vm2-1', {
      expectedTag: 'vm2tag2',
    });
    ok('Desktop discovered vmhub2 persistent bot and completed live message round-trip on second VM');

    // 12. Already-paired fast-path reconnect to VM 1: rebinds VM 1 persisted port, NO new escrow row created
    const pairingIdBefore = psql(`SELECT id::text FROM vm_pairings WHERE vm_id = '${vm1.vmId}';`, dbName).trim();
    assert(pairingIdBefore, 'expected vm_pairings row from VM 1 initial pairing');

    const disc2 = await pageAct('enterprise-vm-disconnect', '');
    assert.equal(disc2.ok, true);
    await waitPidGone(bridgePid2);

    const reconn1 = await pageAct('enterprise-vm-connect', vm1.vmId);
    assert.equal(reconn1.ok, true);
    assert.equal(
      reconn1.result?.peerListen,
      peerListen1,
      'VM 1 reconnect must reuse its exact saved loopback port'
    );
    await waitForHttp(`${peerListen1}/hello`, { timeoutMs: 20_000 });
    const bridgePid1b = findBridgePid(vm1.vmId);

    let fastRow = null;
    for (let i = 0; i < 40; i++) {
      const r = await pageRows();
      const row = r.find((x) => x.label === vm1RowLabel);
      if (row?.note?.includes('paired over reverse link')) {
        fastRow = row;
        break;
      }
      await new Promise((r2) => setTimeout(r2, 250));
    }
    assert(fastRow, 'already-paired VM 1 reconnect did not fast-path to paired over reverse link');
    const pairingIdAfter = psql(`SELECT id::text FROM vm_pairings WHERE vm_id = '${vm1.vmId}';`, dbName).trim();
    assert.equal(
      pairingIdAfter,
      pairingIdBefore,
      'already-paired reconnect must NOT create a new vm_pairings escrow exchange'
    );
    ok('Already-paired VM 1 reconnect reused saved port & skipped escrow pairing exchange');

    await verifyRemoteBotMessage(vm1, 'vm1-reconnect', 'hello vm1 bot after fast-path vm1tag3', 'dhub-vm1-2', {
      expectedTag: 'vm1tag3',
    });
    ok('Fast-path reconnect to VM 1 resumed live persistent-bot messaging over persisted port without re-pairing');

    // 13. Revoke secret via Desktop RPC -> sync removes value from disk
    const revRes = await pageAct('enterprise-vm-secret-revoke', `${vm1.vmId}:${secretId}`);
    assert.equal(revRes.ok, true, `revoke failed: ${JSON.stringify(revRes)}`);
    const syncRev = spawnSync(
      RELAY_BIN,
      [
        'vm-secrets-sync',
        '--api-url',
        `https://localhost:${mtlsPort}`,
        '--ca-cert',
        path.join(vm1.vmCertDir, 'ca.pem'),
        '--client-cert',
        path.join(vm1.vmCertDir, 'device.crt'),
        '--client-key',
        path.join(vm1.vmCertDir, 'device.key'),
        '--home',
        vm1.vmHome,
        '--provider-env',
        vmProviderEnv,
      ],
      { encoding: 'utf8', env: { PATH: process.env.PATH, HOME: vm1.vmUserHome } }
    );
    capturedOutputs.push({ name: 'vm-secrets-sync-revoke', text: `${syncRev.stdout || ''}\n${syncRev.stderr || ''}` });
    assert.equal(syncRev.status, 0, `vm-secrets-sync revoke exited ${syncRev.status}: ${scrub(syncRev.stderr, secretsToScrub)}`);
    const apiEnvAfter = path.join(vm1.vmHome, 'secrets/api.env');
    assert(!fs.existsSync(apiEnvAfter) || !fs.readFileSync(apiEnvAfter, 'utf8').includes(vaultVal));
    assert(!fs.existsSync(vmProviderEnv) || !fs.readFileSync(vmProviderEnv, 'utf8').includes(vaultVal));
    ok('Desktop revoke + vm-secrets-sync removed secret from VM disk');

    // 14. Disconnect & Logout
    const discFinal = await pageAct('enterprise-vm-disconnect', '');
    assert.equal(discFinal.ok, true);
    await waitPidGone(bridgePid1b);

    const logoutRes = await pageAct('enterprise-logout', '');
    assert.equal(logoutRes.ok, true);
    assert(!fs.existsSync(entCredPath), 'enterprise.json still present after logout');
    const rowsAfterLogout = await pageRows();
    const loggedOutRow = rowsAfterLogout.find((row) => row.label === 'Backplane Enterprise');
    assert(
      loggedOutRow && !loggedOutRow.note.includes('admin@acme.test'),
      'machines.page still showed signed-in email after logout'
    );
    const staleMe = await rawRequest('GET', `${apiOrigin}/v1/me`, {
      headers: { Authorization: `Bearer ${entCred.token}` },
    });
    assert.equal(staleMe.status, 401, `revoked desktop token unexpectedly accepted: ${staleMe.status}`);
    ok('Desktop disconnect + logout terminated bridge, removed enterprise.json, updated machines.page, revoked bearer (401)');

    const leakSources = [
      ...procs.map((p) => ({ name: `${p.name}.log`, text: fs.readFileSync(p.logPath, 'utf8') })),
      ...[vm1.standinLog, vm2.standinLog]
        .filter((lp) => lp && fs.existsSync(lp))
        .map((lp) => ({ name: path.basename(lp), text: fs.readFileSync(lp, 'utf8') })),
      ...capturedOutputs,
    ];
    for (const src of leakSources) {
      for (const sec of secretsToScrub) {
        if (sec && sec.length >= 10) {
          assert(!src.text.includes(sec), `secret leaked in ${src.name}!`);
        }
      }
    }
    ok('All child logs and CLI outputs free of bearer tokens, KEK, passwords, and secret values');
  } catch (err) {
    for (const logName of ['desktop-hub', 'vm1-pairing', 'vm2-pairing', 'vm1-agent', 'vm2-agent', 'bp-ent-api']) {
      const lp = path.join(tmpDir, `${logName}.log`);
      if (fs.existsSync(lp)) {
        const tail = fs.readFileSync(lp, 'utf8').split('\n').slice(-25).join('\n');
        console.error(`--- tail ${logName}.log ---\n${scrub(tail, secretsToScrub)}`);
      }
    }
    throw err;
  } finally {
    try {
      await cleanup();
    } finally {
      process.off('SIGINT', onSigInt);
      process.off('SIGTERM', onSigTerm);
      process.off('SIGHUP', onSigHup);
    }
  }
  console.log(`\nALL ${passed} LIVE CROSS-REPO CHECKS PASSED`);
}

run().catch((e) => {
  console.error(scrub(e?.stack || e, activeSecrets));
  process.exit(1);
});
