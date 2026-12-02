#!/usr/bin/env node
/**
 * Zero-Docker cross-repo E2E + security suite for Desktop -> Enterprise auto-link (flag-gated).
 *
 * Real processes only: `backplane-hub` (Backplane repo), `bp-ent-api`, `bp-ent-relay`, Postgres (per-run database,
 * unprivileged role), HTTPS OIDC (`local_oidc.py`). The hub talks to Enterprise through a recording reverse proxy,
 * so "the hub made no auto-link request" is observed on the wire, not inferred.
 *
 * Phase OFF (what a release / nightly build does):
 *   - server without BP_ENT_DESKTOP_AUTOLINK: link/unlink are 404 and GET /v1/vms keeps its old shape
 *   - default hub build, even with BACKPLANE_ENTERPRISE_AUTOLINK=1 in its environment, signed in to Enterprise:
 *     zero auto-link requests, no machine row, no link process, no key material, no `autolink` state, actions refused
 *   - feature build without the run-time switch: the same nothing
 *   - feature build + switch against a server with the flag off: `disabled_on_server`, bounded requests, no row
 * Phase ON (feature build + BACKPLANE_ENTERPRISE_AUTOLINK=1 + BP_ENT_DESKTOP_AUTOLINK=1):
 *   - sign-in alone (least-privilege `engineer`) links, starts the tunnel and shows connected; no token handling
 *   - key material 0600 in a 0700 dir; nothing secret in argv, WS views or logs
 *   - hub restart and API restart reconnect onto the same machine row; a revoked cert is replaced without the person
 *   - other tenant members, org admins and other tenants cannot reach the machine or rebind its device id
 *   - sign-out revokes certs, ends the row, stops the link process and deletes the key; signing in again re-links
 *   - a bearer revoked on the server stops the link (`auth_expired`) without a retry storm
 */
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { execFileSync, spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import {
  getFreePort, scrub, rawRequest, waitForHttp, walkOidcRedirects, connectHubWs, signalGroup, groupAlive,
  terminateProcs, startRecordingProxy, watchHubInfo, walkFiles, ownedProcesses, sleep, waitFor,
} from './lib.mjs';

const SCRIPT_DIR = path.dirname(fileURLToPath(import.meta.url));
const ENTERPRISE_REPO = path.resolve(SCRIPT_DIR, '../..');
const env = (k) => (process.env[k] || '').trim();
const API_BIN = env('BP_API_BIN') || path.join(ENTERPRISE_REPO, 'target/debug/bp-ent-api');
const RELAY_BIN = env('BP_RELAY_BIN') || path.join(ENTERPRISE_REPO, 'target/debug/bp-ent-relay');
const OIDC_SCRIPT = path.join(ENTERPRISE_REPO, 'infra/docker/local/local_oidc.py');
const WEB_DIST_DIR = env('BP_WEB_DIR') || path.join(ENTERPRISE_REPO, 'web/dist');
const ADMIN_URL = env('BP_TEST_ADMIN_DATABASE_URL');
const HUB_BIN = env('BP_HUB_BIN'); // default build: what release.yml / nightly produce (no cargo features)
const HUB_BIN_AUTOLINK = env('BP_HUB_BIN_AUTOLINK'); // built with --features enterprise-autolink
const OFF_ONLY = process.argv.includes('--off-only');
const PSQL_CANDIDATE = '/tmp/bpe-pg/venv/lib/python3.12/site-packages/pgserver/pginstall/bin/psql';
const PSQL_BIN = env('PSQL_BIN') || (fs.existsSync(PSQL_CANDIDATE) ? PSQL_CANDIDATE : 'psql');
const TMP_BASE = env('BP_TMP_ROOT') || os.tmpdir();

const MARK = 'backplane-enterprise-autolink-enabled';
const HUB_SWITCH = 'BACKPLANE_ENTERPRISE_AUTOLINK';
const SERVER_SWITCH = 'BP_ENT_DESKTOP_AUTOLINK';
const AUTOLINK_PATH = /^\/v1\/machines\/desktop(\/|$)/;
const SETTLE_MS = Number(env('BP_AUTOLINK_SETTLE_MS') || 8000);

assert(ADMIN_URL, 'BP_TEST_ADMIN_DATABASE_URL must be set to a disposable Postgres superuser URL');
assert(HUB_BIN && fs.existsSync(HUB_BIN), 'BP_HUB_BIN must name a default-feature backplane-hub build');
for (const p of [API_BIN, RELAY_BIN, OIDC_SCRIPT]) assert(fs.existsSync(p), `missing required binary/script: ${p}`);
if (!OFF_ONLY) {
  assert(
    HUB_BIN_AUTOLINK && fs.existsSync(HUB_BIN_AUTOLINK),
    'BP_HUB_BIN_AUTOLINK must name a backplane-hub built with --features enterprise-autolink (or pass --off-only)'
  );
}

const hasMark = (bin) => fs.readFileSync(bin).includes(Buffer.from(MARK));

let passed = 0;
const ok = (msg) => {
  passed += 1;
  console.log(`PASS [${passed}]: ${msg}`);
};

/** A real WebSocket upgrade request; resolves the HTTP status (101 when the server accepts it). */
function upgradeStatus(urlStr, bearer) {
  return new Promise((resolve, reject) => {
    const u = new URL(urlStr);
    const req = http.request({
      hostname: u.hostname,
      port: u.port,
      path: u.pathname,
      headers: {
        Authorization: `Bearer ${bearer}`,
        Connection: 'Upgrade',
        Upgrade: 'websocket',
        'Sec-WebSocket-Version': '13',
        'Sec-WebSocket-Key': crypto.randomBytes(16).toString('base64'),
      },
    });
    req.on('upgrade', (res, sock) => {
      sock.destroy();
      resolve(101);
    });
    req.on('response', (res) => {
      res.resume();
      resolve(res.statusCode || 0);
    });
    req.on('error', reject);
    req.end();
  });
}

/**
 * One isolated world: database, OIDC IdP, bp-ent-api (+mTLS relay), recording proxy. `serverFlag` sets BP_ENT_DESKTOP_AUTOLINK.
 */
async function withStack(label, serverFlag, body) {
  const rand = crypto.randomBytes(6).toString('hex');
  fs.mkdirSync(TMP_BASE, { recursive: true });
  const tmpDir = fs.mkdtempSync(path.join(TMP_BASE, `autolink-e2e-${rand}-`));
  fs.chmodSync(tmpDir, 0o700);
  const dbName = `bp_e2e_al_${rand}`;
  const roleName = `bp_e2e_al_role_${rand}`;
  const appPw = crypto.randomBytes(18).toString('hex');
  const kek = 'v1:' + crypto.randomBytes(32).toString('base64');
  const oidcSecret = crypto.randomBytes(24).toString('hex');
  const secrets = [appPw, kek, oidcSecret];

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
  const sql = (q) => psql(q, dbName).trim();
  const adminDbUrl = new URL(ADMIN_URL);
  adminDbUrl.pathname = `/${dbName}`;
  const appDbUrl = new URL(ADMIN_URL);
  appDbUrl.username = roleName;
  appDbUrl.password = appPw;
  appDbUrl.pathname = `/${dbName}`;

  const procs = [];
  const spawnLogged = (name, cmd, args, childEnv) => {
    const logPath = path.join(tmpDir, `${name}.log`);
    const outFd = fs.openSync(logPath, 'a', 0o600);
    const child = spawn(cmd, args, {
      env: { ...childEnv, BP_E2E_RUN_ID: rand },
      detached: true,
      stdio: ['ignore', outFd, outFd],
    });
    fs.closeSync(outFd);
    const rec = { name, child, logPath, exited: false };
    child.once('exit', () => {
      rec.exited = true;
    });
    procs.push(rec);
    return rec;
  };
  const stopProc = async (rec) => {
    signalGroup(rec, 'SIGTERM');
    const deadline = Date.now() + 5000;
    while (Date.now() < deadline && (!rec.exited || groupAlive(rec.child.pid))) await sleep(50);
    if (!rec.exited || groupAlive(rec.child.pid)) signalGroup(rec, 'SIGKILL');
    await sleep(100);
    procs.splice(procs.indexOf(rec), 1);
  };

  let proxy = null;
  const openWs = [];
  let cleanupPromise = null;
  const cleanup = () =>
    (cleanupPromise ??= (async () => {
      let err = null;
      for (const w of openWs) {
        try {
          w.close();
        } catch {}
      }
      try {
        await terminateProcs(procs, rand);
      } catch (e) {
        err = e;
      }
      if (proxy) await proxy.close().catch(() => {});
      try {
        psql(`
          SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = '${dbName}' AND pid <> pg_backend_pid();
          DROP DATABASE IF EXISTS "${dbName}";
          DROP ROLE IF EXISTS "${roleName}";
        `);
      } catch (e) {
        err ??= e;
      }
      if (env('BP_KEEP_TMP') !== '1') fs.rmSync(tmpDir, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
      if (err) throw err;
    })());
  const onSignal = (code) => () => cleanup().finally(() => process.exit(code));
  const sigs = [['SIGINT', onSignal(130)], ['SIGTERM', onSignal(143)], ['SIGHUP', onSignal(129)]];
  for (const [s, h] of sigs) process.on(s, h);

  try {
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
    const proxyPort = await getFreePort();
    // The proxy is Enterprise's public origin: sign-in redirects and every hub call go through it.
    const origin = `http://127.0.0.1:${proxyPort}`;
    const direct = `http://127.0.0.1:${apiPort}`;
    const oidcOrigin = `https://localhost:${oidcPort}`;
    const oidcCaDir = path.join(tmpDir, 'oidc-ca');
    fs.mkdirSync(oidcCaDir, { mode: 0o700 });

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
    const oidcCaFile = path.join(oidcCaDir, 'ca.crt');
    await waitFor('OIDC CA', () => fs.existsSync(oidcCaFile), { timeoutMs: 15_000 });
    const oidcCaPem = fs.readFileSync(oidcCaFile);
    await waitForHttp(`${oidcOrigin}/healthz`, { caPem: oidcCaPem, timeoutMs: 15_000 });

    const setupEnv = {
      PATH: process.env.PATH,
      HOME: tmpDir,
      DATABASE_ADMIN_URL: adminDbUrl.toString(),
      DATABASE_URL: appDbUrl.toString(),
      BP_KEK: kek,
      BP_PUBLIC_ORIGIN: origin,
      BP_API_BASE_URL: origin,
      BP_INSECURE_COOKIES: '1',
      BP_EXTRA_CA_CERT_FILE: oidcCaFile,
      BP_HTTP_ALLOW_PRIVATE: '1',
      LOCAL_OIDC_SECRET: oidcSecret,
    };
    const api = (args) => execFileSync(API_BIN, args, { env: setupEnv, encoding: 'utf8' }).trim();
    api(['migrate']);
    for (const [slug, name, domain] of [['acme', 'Acme Hardware', 'acme.test'], ['globex', 'Globex', 'globex.test']]) {
      api(['tenant', 'create', '--name', name, '--slug', slug, '--admin-email', `admin@${domain}`]);
    }
    api([
      'idp', 'add', '--slug', 'acme', '--provider', 'oidc', '--name', 'Acme SSO', '--issuer', oidcOrigin,
      '--client-id', 'bp-local-client', '--client-secret-env', 'LOCAL_OIDC_SECRET', '--domain', 'acme.test',
    ]);
    sql(`
      INSERT INTO users (id, tenant_id, email, name, role, status)
      SELECT gen_random_uuid(), id, v.email, v.name, v.role, 'active'
      FROM tenants, (VALUES ('eng@acme.test', 'Acme Engineer', 'engineer'), ('lib@acme.test', 'Acme Librarian', 'librarian'))
        AS v(email, name, role) WHERE slug = 'acme';
    `);
    const issue = (slug, email) => {
      const t = api(['token', 'issue', '--slug', slug, '--email', email, '--name', 'e2e', '--ttl-days', '1', '--activate']);
      secrets.push(t);
      return t;
    };
    const tokens = {
      admin: issue('acme', 'admin@acme.test'),
      eng: issue('acme', 'eng@acme.test'),
      lib: issue('acme', 'lib@acme.test'),
      globex: issue('globex', 'admin@globex.test'),
    };
    const userId = (email) => sql(`SELECT id FROM users WHERE email = '${email}';`);

    const apiEnv = {
      PATH: process.env.PATH,
      HOME: tmpDir,
      DATABASE_URL: appDbUrl.toString(),
      BP_KEK: kek,
      BP_PUBLIC_ORIGIN: origin,
      BP_API_BASE_URL: origin,
      BP_INSECURE_COOKIES: '1',
      // a fresh CA per API start: every API restart below is also a CA rollover the link has to survive
      BP_BOAT_CA_EPHEMERAL: '1',
      BP_RELAY_MTLS_ADDR: `127.0.0.1:${mtlsPort}`,
      BP_RELAY_MTLS_HOST: 'localhost,127.0.0.1',
      BP_RELAY_MTLS_PUBLIC_URL: `wss://localhost:${mtlsPort}/v1/relay/boat/connect`,
      BP_BIND: `127.0.0.1:${apiPort}`,
      BP_EXTRA_CA_CERT_FILE: oidcCaFile,
      BP_HTTP_ALLOW_PRIVATE: '1',
      BP_WEB_DIR: WEB_DIST_DIR,
      BP_LOG_FORMAT: 'text',
      RUST_LOG: 'info',
      ...(serverFlag ? { [SERVER_SWITCH]: '1' } : {}),
    };
    let apiProc = null;
    const startApi = async () => {
      apiProc = spawnLogged('bp-ent-api', API_BIN, ['serve'], apiEnv);
      await waitForHttp(`${direct}/readyz`);
      await waitForHttp(`${direct}/v1/relay/health`);
    };
    await startApi();
    proxy = await startRecordingProxy(proxyPort, apiPort);

    const call = (method, p, token, json) =>
      rawRequest(method, `${direct}${p}`, {
        headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
        body: json === undefined ? null : JSON.stringify(json),
      });

    /** A desktop hub in its own home. `bin` picks the build, `flag` sets the run-time switch. */
    let hubSeq = 0;
    const newHub = (bin, flag, name) => {
      const tag = `${name}-${++hubSeq}`;
      const home = path.join(tmpDir, `${tag}-home`);
      const userHome = path.join(tmpDir, `${tag}-user`);
      fs.mkdirSync(home, { recursive: true, mode: 0o700 });
      fs.mkdirSync(userHome, { recursive: true, mode: 0o700 });
      const tok = crypto.randomBytes(20).toString('hex');
      fs.writeFileSync(path.join(home, 'token'), tok, { mode: 0o600 });
      fs.writeFileSync(path.join(home, 'events.jsonl'), JSON.stringify({ $: 'SettingSet', key: 'onboard.done', value: '1', at: 1 }) + '\n');
      const h = { tag, home, userHome, tok, port: 0, proc: null, ws: null, bearer: '' };
      h.start = async () => {
        h.port = h.port || (await getFreePort());
        h.proc = spawnLogged(
          tag,
          bin,
          ['--home', home, '--port', String(h.port), '--host', '127.0.0.1', '--no-tailscale', '--foreground'],
          {
            PATH: process.env.PATH,
            HOME: userHome,
            BACKPLANE_NO_UPDATE: '1',
            BACKPLANE_ORDER_SERVER: 'http://127.0.0.1:9',
            BACKPLANE_KEYRING_LOCKED: '0',
            BACKPLANE_NAME: name,
            BP_ENT_RELAY_BIN: RELAY_BIN,
            BP_EXTRA_CA_CERT_FILE: oidcCaFile,
            ...(flag ? { [HUB_SWITCH]: '1' } : {}),
          }
        );
        await waitForHttp(`http://127.0.0.1:${h.port}/healthz`);
        h.ws = await connectHubWs(h.port, tok); // data socket: machines.page, machines.page.act
        h.info = await watchHubInfo(h.port, tok); // hub.info, as every client receives it
        openWs.push(h.ws, h.info);
      };
      h.stop = async () => {
        try {
          h.ws?.close();
          h.info?.close();
        } catch {}
        await stopProc(h.proc);
      };
      h.view = async () => {
        // hub.info["enterprise"]: what the desktop app and web render from; `autolink` exists only with the flag on
        return await waitFor(`${tag} hub.info enterprise`, () => h.info.get('enterprise'), { timeoutMs: 10_000 });
      };
      h.rows = async () => {
        const r = await h.ws.call('machines.page', {});
        assert.equal(r.ok, true, `machines.page failed: ${JSON.stringify(r)}`);
        return r.result.rows;
      };
      h.act = (action, value = '', fields = {}) => h.ws.call('machines.page.act', { action, value, fields });
      /** The only thing a person does: sign in to Enterprise (OIDC + PKCE in "the browser"). */
      h.signIn = async (persona) => {
        const r = await h.act('enterprise-login', 'sso', { ent_url: origin, ent_org: 'acme' });
        assert.equal(r.ok, true, `enterprise-login failed: ${JSON.stringify(r)}`);
        const walk = await walkOidcRedirects(r.result.url, oidcCaPem, persona);
        assert.equal(walk.status, 200, `OIDC callback failed: ${walk.status} ${walk.body}`);
        await waitFor(`${tag} signed in as ${persona}`, async () => {
          const row = (await h.rows()).find((x) => x.label === 'Backplane Enterprise');
          return row?.note?.includes(persona);
        });
        const credPath = path.join(home, 'secrets/enterprise.json');
        assert.equal(fs.statSync(credPath).mode & 0o777, 0o600);
        h.bearer = JSON.parse(fs.readFileSync(credPath, 'utf8')).token;
        assert(h.bearer.startsWith('bpe_u_'), 'desktop bearer is a bpe_u_ token');
        secrets.push(h.bearer);
      };
      h.children = () => ownedProcesses(rand).filter((p) => p.argv.some((a) => a.includes(home)) && p.pid !== h.proc.child.pid);
      h.linkProcs = () => h.children().filter((p) => p.argv.includes('desktop-link'));
      h.keyFiles = () => walkFiles(home).filter((f) => /device\.key$|device\.crt$|device-id$|link\.json$/.test(f));
      return h;
    };

    const ctx = {
      label, rand, tmpDir, origin, direct, mtlsPort, sql, call, tokens, userId, proxy, newHub, secrets, procs, spawnLogged, stopProc,
      restartApi: async () => {
        await stopProc(apiProc);
        await startApi();
      },
      desktopRows: () =>
        Number(sql("SELECT count(*) FROM information_schema.columns WHERE table_name = 'boat_vms' AND column_name = 'kind';")) === 0
          ? 0
          : Number(sql("SELECT count(*) FROM boat_vms WHERE kind = 'desktop';")),
      /** No secret, bearer or private key in any child log, in the proxy's record, or in argv of anything still running. */
      leakScan: () => {
        const sources = procs.map((p) => ({ name: path.basename(p.logPath), text: fs.readFileSync(p.logPath, 'utf8') }));
        for (const f of fs.readdirSync(tmpDir).filter((n) => n.endsWith('.log'))) {
          if (!sources.some((s) => s.name === f)) sources.push({ name: f, text: fs.readFileSync(path.join(tmpDir, f), 'utf8') });
        }
        sources.push({ name: 'proxy-paths', text: JSON.stringify(proxy.seen) });
        sources.push({ name: 'live-argv', text: JSON.stringify(ownedProcesses(rand).map((p) => p.argv)) });
        for (const src of sources) {
          for (const s of secrets) assert(!src.text.includes(s), `a secret leaked into ${src.name}`);
          assert(!/bpe_(u|v|enroll)_[A-Za-z0-9_-]{16,}/.test(src.text), `a bearer-shaped token leaked into ${src.name}`);
          assert(!/-----BEGIN [A-Z ]*PRIVATE KEY-----/.test(src.text), `a private key leaked into ${src.name}`);
        }
        return sources.length;
      },
    };
    await body(ctx);
  } catch (e) {
    console.error(`FAIL in ${label}: ${scrub(e?.stack || e, secrets)}`);
    for (const p of procs) {
      try {
        const tail = fs.readFileSync(p.logPath, 'utf8').split('\n').slice(-25).join('\n');
        console.error(`--- ${p.name} (last lines) ---\n${scrub(tail, secrets)}`);
      } catch {}
    }
    throw e;
  } finally {
    for (const [s, h] of sigs) process.off(s, h);
    await cleanup();
  }
}

/** The hub does nothing about auto-link: asserted on the wire, in the process table, on disk, in its views and in the DB. */
async function assertInert(ctx, hub, since, what) {
  await sleep(SETTLE_MS);
  assert.equal(ctx.proxy.count(AUTOLINK_PATH, since), 0, `${what}: the hub called the auto-link API: ${JSON.stringify(ctx.proxy.seen.filter((s) => AUTOLINK_PATH.test(s.path)))}`);
  assert.equal(ctx.proxy.count(/^\/v1\/relay\/boat\//, since), 0, `${what}: the hub called the machine enroll/renew API`);
  assert.deepEqual(hub.linkProcs(), [], `${what}: a desktop-link process is running`);
  assert.deepEqual(hub.keyFiles(), [], `${what}: link key material exists on disk`);
  const view = await hub.view();
  assert(!('autolink' in view), `${what}: enterprise view carries autolink state: ${JSON.stringify(view.autolink)}`);
  const rows = JSON.stringify(await hub.rows());
  assert(!/auto-?link/i.test(rows), `${what}: machines.page shows auto-link UI`);
  for (const action of ['enterprise-autolink-reconnect', 'enterprise-autolink-unlink']) {
    const r = await hub.act(action);
    assert.notEqual(r.ok, true, `${what}: ${action} was accepted: ${JSON.stringify(r)}`);
  }
  assert.equal(ctx.proxy.count(AUTOLINK_PATH, since), 0, `${what}: a refused action still reached the auto-link API`);
  assert.equal(ctx.desktopRows(), 0, `${what}: a desktop machine row exists`);
  assert.equal(Number(ctx.sql('SELECT count(*) FROM boat_vms;')), 0, `${what}: a machine row exists`);
}

async function phaseOff() {
  assert(!hasMark(HUB_BIN), `BP_HUB_BIN (${HUB_BIN}) carries the auto-link mark: it is not a default build`);
  // the supervisor is the only hub code that names the relay's link subcommands
  for (const s of ['desktop-link', 'desktop-unlink']) {
    assert(!fs.readFileSync(HUB_BIN).includes(Buffer.from(s)), `the default hub build contains "${s}": auto-link code is compiled in`);
  }
  ok('default hub build does not contain the auto-link code (mark absent)');
  if (HUB_BIN_AUTOLINK) {
    assert(hasMark(HUB_BIN_AUTOLINK), 'BP_HUB_BIN_AUTOLINK lacks the mark: it was built without --features enterprise-autolink');
    ok('feature hub build carries the mark, so the release gate can tell the two apart');
  }

  await withStack('flag OFF', false, async (ctx) => {
    for (const [who, tok] of Object.entries(ctx.tokens)) {
      const link = await ctx.call('POST', '/v1/machines/desktop/link', tok, { deviceId: 'e2e-device-0123456789', name: 'x', csrPem: 'x' });
      assert.equal(link.status, 404, `link as ${who} with the server flag off: ${link.status} ${link.body}`);
      const unlink = await ctx.call('POST', `/v1/machines/desktop/${crypto.randomUUID()}/unlink`, tok, {});
      assert.equal(unlink.status, 404, `unlink as ${who} with the server flag off: ${unlink.status}`);
    }
    const vm = await ctx.call('POST', '/v1/vms', ctx.tokens.admin, { name: 'shape-probe' });
    assert([200, 201].includes(vm.status), `vm create failed: ${vm.status} ${vm.body}`);
    const list = JSON.parse((await ctx.call('GET', '/v1/vms', ctx.tokens.admin)).body);
    assert(list.length === 1 && !('kind' in list[0]) && !('deviceId' in list[0]), `GET /v1/vms changed shape with the flag off: ${JSON.stringify(list[0])}`);
    assert.equal((await ctx.call('DELETE', `/v1/vms/${JSON.parse(vm.body).id}`, ctx.tokens.admin)).status < 300, true);
    ctx.sql('DELETE FROM boat_vms;');
    ok('server flag off: link/unlink are 404 for every role and tenant, GET /v1/vms keeps its shape');

    const plain = ctx.newHub(HUB_BIN, true, 'deskhub-default');
    const t0 = Date.now();
    await plain.start();
    await plain.signIn('eng@acme.test');
    await assertInert(ctx, plain, t0, 'default build + run-time switch');
    await plain.stop();
    await plain.start(); // a restart while signed in is where an auto-start would fire
    await assertInert(ctx, plain, t0, 'default build + run-time switch, after restart');
    ok(`default hub build ignores ${HUB_SWITCH}=1: signed in and restarted, zero auto-link requests, rows, processes, keys or UI state`);
    await plain.stop();

    if (HUB_BIN_AUTOLINK) {
      const dormant = ctx.newHub(HUB_BIN_AUTOLINK, false, 'deskhub-dormant');
      const t1 = Date.now();
      await dormant.start();
      await dormant.signIn('eng@acme.test');
      await assertInert(ctx, dormant, t1, 'feature build without the run-time switch');
      ok('feature hub build without the run-time switch is just as inert');
      await dormant.stop();

      const eager = ctx.newHub(HUB_BIN_AUTOLINK, true, 'deskhub-eager');
      const t2 = Date.now();
      await eager.start();
      await eager.signIn('eng@acme.test');
      await waitFor('autolink state disabled_on_server', async () => (await eager.view()).autolink?.state === 'disabled_on_server');
      const n0 = ctx.proxy.count(AUTOLINK_PATH, t2);
      await sleep(15_000);
      const n1 = ctx.proxy.count(AUTOLINK_PATH, t2);
      assert(n0 >= 1 && n1 - n0 <= 1, `no retry storm against a server that says no: ${n0} then ${n1} requests`);
      assert.equal(ctx.desktopRows(), 0);
      assert.deepEqual(eager.linkProcs(), [], 'the link process exits when the server has the feature off');
      ok(`hub flag on against a server with it off: "disabled_on_server", ${n1} request(s) in total, no machine row`);
      await eager.stop();
    }
    ctx.leakScan();
    ok('flag OFF: no secret in any log, argv or recorded path');
  });
}

async function phaseOn() {
  await withStack('flag ON', true, async (ctx) => {
    const { call, tokens, sql } = ctx;
    const engId = ctx.userId('eng@acme.test');
    const hub = ctx.newHub(HUB_BIN_AUTOLINK, true, 'deskhub');
    const t0 = Date.now();
    await hub.start();
    assert.equal(ctx.proxy.count(AUTOLINK_PATH, t0), 0);
    await sleep(2000);
    assert.equal(ctx.proxy.count(AUTOLINK_PATH, t0), 0, 'signed out: nothing links');
    assert.equal(ctx.desktopRows(), 0);
    ok('flag on but signed out: no link attempt');

    const connected = (h = hub) =>
      waitFor(`${h.tag} autolink connected`, async () => {
        const a = (await h.view()).autolink;
        return a?.state === 'connected' && a.machineId ? a : null;
      }, { timeoutMs: 60_000 });
    const myMachines = async (tok) => JSON.parse((await call('GET', '/v1/vms', tok)).body).filter((m) => m.kind === 'desktop');
    const liveRows = () => sql("SELECT id FROM boat_vms WHERE kind = 'desktop' AND state <> 'terminated';").split('\n').filter(Boolean);
    const online = (id, tok = tokens.eng) =>
      waitFor(`machine ${id} tunnel connected`, async () => {
        const r = await call('GET', `/v1/vms/${id}`, tok);
        return r.status === 200 && JSON.parse(r.body).tunnelState === 'connected_mtls';
      }, { timeoutMs: 60_000 });

    // --- zero friction: the person only signs in (as an engineer: no VmManage, no admin) ---
    const actsBefore = ctx.proxy.seen.length;
    await hub.signIn('eng@acme.test');
    const a1 = await connected();
    await online(a1.machineId);
    const mine = await myMachines(tokens.eng);
    assert.equal(mine.length, 1, `exactly one desktop machine for the user: ${JSON.stringify(mine)}`);
    assert.equal(mine[0].id, a1.machineId);
    assert.equal(mine[0].assignedUserId, engId, 'the machine is assigned to the signed-in user');
    assert.equal(sql(`SELECT assigned_user_id FROM boat_vms WHERE id = '${a1.machineId}';`), engId);
    const hubCalls = ctx.proxy.seen.slice(actsBefore).map((s) => s.path);
    assert(!hubCalls.some((p) => /\/v1\/vms\/[^/]+\/(enroll|wake|start|cert)$/.test(p)), 'no manual enroll / wake / cert call was needed');
    assert.equal(Number(sql('SELECT count(*) FROM boat_enrollment_tokens;')), 0, 'no enrollment token was ever minted');
    assert(Number(sql("SELECT count(*) FROM audit_log WHERE action LIKE 'desktop_machine.%' OR (action LIKE '%link%' AND target LIKE '%" + a1.machineId + "%');")) >= 1, 'linking is audited');
    ok(`sign-in alone -> machine ${a1.machineId.slice(0, 8)} linked, tunnel connected_mtls, assigned to the engineer; no enrollment token, no admin call`);

    // --- secrets hygiene ---
    const keys = hub.keyFiles();
    assert(keys.some((f) => f.endsWith('device.key')), `device.key exists under the hub home: ${JSON.stringify(keys)}`);
    for (const f of keys) {
      assert.equal(fs.statSync(f).mode & 0o777, 0o600, `${f} must be 0600`);
      assert.equal(fs.statSync(path.dirname(f)).mode & 0o777, 0o700, `${path.dirname(f)} must be 0700`);
    }
    const stateDir = path.dirname(keys.find((f) => f.endsWith('device.key')));
    const deviceId = fs.readFileSync(path.join(stateDir, 'device-id'), 'utf8').trim();
    const keyPem = fs.readFileSync(path.join(stateDir, 'device.key'), 'utf8');
    ctx.secrets.push(keyPem.split('\n')[1]);
    const lp = hub.linkProcs();
    assert.equal(lp.length, 1, `one supervised desktop-link process: ${JSON.stringify(lp.map((p) => p.argv))}`);
    const argv = lp[0].argv.join(' ');
    assert(!argv.includes(hub.bearer) && !/bpe_[a-z]+_/.test(argv) && !argv.includes(deviceId), 'no token or device id on the link process argv');
    assert(argv.includes('--token-file'), 'the link process reads the bearer from a file');
    const surface = JSON.stringify([await hub.view(), await hub.rows(), hub.ws.pushes, hub.info.raw]);
    assert(!surface.includes('bpe_') && !surface.includes(deviceId) && !surface.includes('PRIVATE KEY'), 'hub views and pushes carry no token, device id or key');
    ok('key material 0600 in a 0700 dir; argv, enterprise view, machines.page and WS pushes are free of tokens, device id and keys');

    // --- isolation: the link exposes this person's computer, so nobody else may reach it ---
    const connectUrl = `${ctx.direct}/v1/relay/desktop/connect/${a1.machineId}`;
    for (const who of ['lib', 'admin', 'globex']) {
      const st = await upgradeStatus(connectUrl, tokens[who]);
      assert.equal(st, 404, `${who} opening the relay to the engineer's desktop: HTTP ${st}`);
      if (who === 'admin') continue; // an org admin may unlink (that is all they may do): exercised below on the second desktop
      const un = await call('POST', `/v1/machines/desktop/${a1.machineId}/unlink`, tokens[who], {});
      assert.equal(un.status, 404, `${who} unlinking the engineer's desktop: ${un.status}`);
    }
    assert.deepEqual(await myMachines(tokens.lib), [], 'another member does not see the machine');
    assert.deepEqual(await myMachines(tokens.globex), [], 'another tenant does not see the machine');
    for (const op of ['wake', 'stop', 'enroll', 'cert']) {
      const r = await call('POST', `/v1/vms/${a1.machineId}/${op}`, tokens.admin, {});
      assert(r.status >= 400 && r.status < 500, `cloud-VM operation ${op} on a desktop machine must be refused: ${r.status}`);
    }
    const csr = fs.existsSync(path.join(stateDir, 'device.csr')) ? fs.readFileSync(path.join(stateDir, 'device.csr'), 'utf8') : 'not-a-csr';
    for (const who of ['lib', 'globex']) {
      const r = await call('POST', '/v1/machines/desktop/link', tokens[who], { deviceId, name: 'hijack', csrPem: csr });
      const stolen = r.status < 300 && JSON.parse(r.body).machine?.id === a1.machineId;
      assert(!stolen, `${who} re-linked the engineer's device id onto the same machine`);
    }
    for (const bad of [{ deviceId, name: 'x', csrPem: csr, assignedUserId: ctx.userId('lib@acme.test') }, { deviceId: '../../etc', name: 'x', csrPem: csr }, { deviceId, name: 'x'.repeat(500), csrPem: csr }]) {
      const r = await call('POST', '/v1/machines/desktop/link', tokens.eng, bad);
      assert(r.status >= 400 && r.status < 500, `malformed link body must be a 4xx: ${r.status} for ${Object.keys(bad)}`);
    }
    assert.equal(sql(`SELECT assigned_user_id FROM boat_vms WHERE id = '${a1.machineId}';`), engId, 'still assigned to the engineer');
    assert.equal((await call('POST', '/v1/machines/desktop/link', '', { deviceId, name: 'x', csrPem: csr })).status, 401);
    await online(a1.machineId);
    ok('other member, org admin and other tenant get 404 on the relay; no rebind of the device id; cloud-VM operations and malformed bodies refused; unauthenticated 401');

    // --- the relay carries bytes only: reaching the desktop over the link earns no trust on the hub ---
    const ownerTokFile = path.join(ctx.tmpDir, 'owner-token');
    fs.writeFileSync(ownerTokFile, tokens.eng, { mode: 0o600 });
    const doorPort = await getFreePort();
    const bridge = ctx.spawnLogged('owner-bridge', RELAY_BIN, [
      'desktop-bridge', '--api-url', ctx.direct, '--vm-id', a1.machineId, '--token-file', ownerTokFile,
      '--local-hub', 'http://127.0.0.1:9', '--peer-listen', `127.0.0.1:${doorPort}`,
    ], { PATH: process.env.PATH, HOME: ctx.tmpDir });
    const door = `http://127.0.0.1:${doorPort}`;
    await waitForHttp(`${door}/hello`, { timeoutMs: 30_000 }); // the owner does reach their own desktop through Enterprise
    for (const [what, target, tok] of [
      ['the app socket without a token', `${door}/ws`, ''],
      ['the app socket with a wrong token', `${door}/ws?token=${crypto.randomBytes(20).toString('hex')}`, ''],
      ['the app socket with the Enterprise bearer as its token', `${door}/ws?token=${encodeURIComponent(tokens.eng)}`, tokens.eng],
      ['the data socket without a token', `${door}/ws?data=1&enc=json`, ''],
    ]) {
      const u = new URL(target);
      const st = await new Promise((resolve, reject) => {
        const req = http.request({
          hostname: u.hostname, port: u.port, path: u.pathname + u.search,
          headers: {
            Connection: 'Upgrade', Upgrade: 'websocket', 'Sec-WebSocket-Version': '13',
            'Sec-WebSocket-Key': crypto.randomBytes(16).toString('base64'),
            ...(tok ? { Authorization: `Bearer ${tok}` } : {}),
          },
        });
        req.on('upgrade', (res, sock) => { sock.destroy(); resolve(101); });
        req.on('response', (res) => { res.resume(); resolve(res.statusCode || 0); });
        req.on('error', reject);
        req.end();
      });
      assert.notEqual(st, 101, `over the link, ${what} was accepted by the desktop hub`);
    }
    for (const p of ['/api/threads', '/token', '/files', '/secrets/enterprise.json']) {
      const res = await rawRequest('GET', `${door}${p}`);
      assert(res.status >= 400, `over the link, GET ${p} answered ${res.status}`);
      assert(!res.body.includes(hub.tok) && !res.body.includes('bpe_'), `over the link, GET ${p} disclosed a token`);
    }
    await ctx.stopProc(bridge);
    await online(a1.machineId);
    ok('over the link the owner reaches /hello only: sockets without the hub\'s own pairing are refused, the Enterprise bearer opens nothing');

    // --- restart: same machine, no duplicates, no person ---
    await hub.stop();
    await waitFor('tunnel offline after the hub stops', async () => JSON.parse((await call('GET', `/v1/vms/${a1.machineId}`, tokens.eng)).body).tunnelState !== 'connected_mtls');
    assert.deepEqual(ownedProcesses(ctx.rand).filter((p) => p.argv.includes('desktop-link')), [], 'the link process dies with the hub');
    await hub.start();
    const a2 = await connected();
    assert.equal(a2.machineId, a1.machineId, 'restart reuses the machine row');
    await online(a1.machineId);
    assert.deepEqual(liveRows(), [a1.machineId], 'no duplicate rows after a hub restart');
    ok('hub restart -> reconnects by itself onto the same machine row');

    await ctx.restartApi();
    await online(a1.machineId);
    assert.equal((await connected()).machineId, a1.machineId);
    assert.deepEqual(liveRows(), [a1.machineId]);
    ok('Enterprise API restart (with a CA rollover) -> the link comes back by itself');

    // --- cert rotation: a revoked/expired cert is replaced transparently ---
    const serials = () => sql(`SELECT serial_hex FROM boat_device_certs WHERE vm_id = '${a1.machineId}' AND revoked_at IS NULL;`).split('\n').filter(Boolean);
    const before = serials();
    assert(before.length >= 1);
    sql(`UPDATE boat_device_certs SET revoked_at = now() WHERE vm_id = '${a1.machineId}';`);
    await ctx.restartApi(); // drops the tunnel; the old cert can no longer authenticate
    await online(a1.machineId);
    const after = serials();
    assert(after.length === 1 && !before.includes(after[0]), `a fresh cert replaced the revoked one: ${before} -> ${after}`);
    assert.deepEqual(liveRows(), [a1.machineId]);
    assert.equal((await connected()).machineId, a1.machineId);
    ok('revoked cert -> re-issued through the signed-in session, same machine, nobody asked');

    // --- sign-out: clean unlink ---
    const out = await hub.act('enterprise-logout');
    assert.equal(out.ok, true, `enterprise-logout failed: ${JSON.stringify(out)}`);
    await waitFor('link process gone', () => hub.linkProcs().length === 0);
    await waitFor('machine row terminated', () => liveRows().length === 0);
    assert.deepEqual(serials(), [], 'every cert of the machine is revoked');
    assert(!hub.keyFiles().some((f) => /device\.(key|crt)$/.test(f)), 'key and cert are deleted on sign-out');
    assert(!fs.existsSync(path.join(hub.home, 'secrets/enterprise.json')), 'credentials are deleted');
    assert.equal((await call('GET', '/v1/me', hub.bearer)).status, 401, 'the bearer is revoked');
    assert.equal(await upgradeStatus(connectUrl, tokens.eng), 404, 'the unlinked machine is unreachable');
    const vOut = await hub.view();
    assert(!vOut.signedIn && (!vOut.autolink || ['idle', 'unlinked'].includes(vOut.autolink.state)), `signed-out autolink state: ${JSON.stringify(vOut.autolink)}`);
    assert.deepEqual(await myMachines(tokens.eng), [], 'Workspace -> Machines no longer lists it');
    ok('sign-out -> certs revoked, row terminated, link process stopped, key + credentials deleted, bearer 401');

    // --- sign in again: links again, still one live row ---
    await hub.signIn('eng@acme.test');
    const a3 = await connected();
    await online(a3.machineId);
    assert.deepEqual(liveRows(), [a3.machineId]);
    assert.notEqual(a3.machineId, a1.machineId, 'an unlinked machine is never revived: signing in again makes a new one');
    assert.equal((await myMachines(tokens.eng)).length, 1);
    ok('signing in again re-links with no other step');

    // --- a second desktop of the same person, and another person's desktop, stay separate ---
    const hubB = ctx.newHub(HUB_BIN_AUTOLINK, true, 'deskhub-lib');
    await hubB.start();
    await hubB.signIn('lib@acme.test');
    const b1 = await connected(hubB);
    assert.notEqual(b1.machineId, a3.machineId);
    assert.equal(sql(`SELECT assigned_user_id FROM boat_vms WHERE id = '${b1.machineId}';`), ctx.userId('lib@acme.test'));
    assert.equal(await upgradeStatus(`${ctx.direct}/v1/relay/desktop/connect/${b1.machineId}`, tokens.eng), 404, "the engineer cannot reach the librarian's desktop");
    assert.equal((await myMachines(tokens.eng)).length, 1);
    ok('two people, two desktops: separate rows, each invisible and unreachable to the other');

    // --- Unlink sticks. Owner unlink (web): this device stays off until the owner asks to reconnect ---
    const autolinkState = async (h) => (await h.view()).autolink?.state;
    const liveOf = (email) => Number(sql(`SELECT count(*) FROM boat_vms WHERE kind = 'desktop' AND state <> 'terminated' AND assigned_user_id = '${ctx.userId(email)}';`));
    const freshCsr = () => {
      const d = fs.mkdtempSync(path.join(ctx.tmpDir, 'csr-'));
      execFileSync('openssl', ['req', '-new', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-subj', '/CN=e2e', '-keyout', path.join(d, 'k'), '-out', path.join(d, 'csr')], { stdio: 'ignore' });
      return fs.readFileSync(path.join(d, 'csr'), 'utf8');
    };
    const a4 = await connected();
    await online(a4.machineId);
    const tOwner = Date.now();
    const ownerUnlink = await call('POST', `/v1/machines/desktop/${a4.machineId}/unlink`, tokens.eng, {});
    assert(ownerUnlink.status < 300, `owner unlink from the web: ${ownerUnlink.status} ${ownerUnlink.body}`);
    await waitFor('hub shows unlinked', async () => (await autolinkState(hub)) === 'unlinked', { timeoutMs: 45_000 });
    await waitFor('link process gone', () => hub.linkProcs().length === 0);
    await sleep(15_000);
    assert.equal(liveOf('eng@acme.test'), 0, 'an owner unlink does not link itself back');
    assert(ctx.proxy.count(AUTOLINK_PATH, tOwner) <= 2, `no retry storm after an owner unlink: ${ctx.proxy.count(AUTOLINK_PATH, tOwner)} calls`);
    await hub.stop();
    const tRestart = Date.now();
    await hub.start();
    await sleep(SETTLE_MS);
    assert.equal(await autolinkState(hub), 'unlinked', 'a restart keeps the desktop unlinked');
    assert.equal(liveOf('eng@acme.test'), 0);
    assert.equal(ctx.proxy.count(AUTOLINK_PATH, tRestart), 0, 'an unlinked desktop makes no link call at start');
    const again = await hub.act('enterprise-autolink-reconnect');
    assert.equal(again.ok, true, `enterprise-autolink-reconnect failed: ${JSON.stringify(again)}`);
    const a5 = await connected();
    await online(a5.machineId);
    assert.equal(liveOf('eng@acme.test'), 1);
    ok('owner Unlink from the web sticks (15s, hub restart, zero link calls) until the owner presses Reconnect');

    // --- Admin unlink of a member's desktop: the member cannot link any desktop until an admin allows it again ---
    const libId = ctx.userId('lib@acme.test');
    assert.equal((await call('POST', '/v1/machines/desktop/allow', tokens.eng, { userId: libId })).status, 403, 'only VmManage may lift a block');
    const adminUnlink = await call('POST', `/v1/machines/desktop/${b1.machineId}/unlink`, tokens.admin, {});
    assert(adminUnlink.status < 300, `org admin unlink: ${adminUnlink.status} ${adminUnlink.body}`);
    await waitFor('hub B shows unlinked_by_admin', async () => (await autolinkState(hubB)) === 'unlinked_by_admin', { timeoutMs: 45_000 });
    await sleep(15_000);
    assert.equal(liveOf('lib@acme.test'), 0, 'an admin unlink does not link itself back');
    const blockedReason = async (body) => {
      const res = await call('POST', '/v1/machines/desktop/link', tokens.lib, body);
      assert.equal(res.status, 409, `blocked member linking: ${res.status} ${res.body}`);
      return JSON.parse(res.body).error?.reason;
    };
    assert.equal(await blockedReason({ deviceId: 'e2e-other-device-0123456789', name: 'other', csrPem: freshCsr() }), 'unlinked_by_admin', 'the block covers any device of the member');
    assert.equal(await blockedReason({ deviceId: 'e2e-other-device-0123456789', name: 'other', csrPem: freshCsr(), relink: true }), 'unlinked_by_admin', 'relink does not clear an admin block');
    await hubB.act('enterprise-autolink-reconnect');
    await sleep(5000);
    assert.equal(await autolinkState(hubB), 'unlinked_by_admin', 'Reconnect cannot get past an admin block');
    const outB = await hubB.act('enterprise-logout');
    assert.equal(outB.ok, true);
    await hubB.signIn('lib@acme.test'); // a fresh device id
    await waitFor('hub B blocked after signing in again', async () => (await autolinkState(hubB)) === 'unlinked_by_admin', { timeoutMs: 45_000 });
    assert.equal(liveOf('lib@acme.test'), 0, 'signing out and in does not get past an admin block');
    assert.equal(liveOf('eng@acme.test'), 1, "another member's link is untouched");
    const allow = await call('POST', '/v1/machines/desktop/allow', tokens.admin, { userId: libId });
    assert(allow.status < 300, `admin allow: ${allow.status} ${allow.body}`);
    await hubB.act('enterprise-autolink-reconnect');
    const b2 = await connected(hubB);
    await online(b2.machineId, tokens.lib);
    assert(Number(sql("SELECT count(*) FROM audit_log WHERE action IN ('desktop_machine.blocked', 'desktop_machine.allowed');")) >= 2, 'block and allow are audited');
    await hubB.stop();
    ok('org admin Unlink blocks the member (any device, relink, Reconnect, sign-out + sign-in) until an admin allows it; both audited');

    // --- the server takes the session away: clean stop, no storm ---
    sql(`UPDATE auth_tokens SET revoked_at = now() WHERE user_id = '${engId}' AND revoked_at IS NULL;`);
    await ctx.restartApi(); // ends the tunnel, so the hub must use the (now dead) bearer
    await waitFor('autolink auth_expired', async () => (await hub.view()).autolink?.state === 'auth_expired', { timeoutMs: 60_000 });
    await waitFor('link process gone', () => hub.linkProcs().length === 0);
    const quietFrom = Date.now();
    await sleep(15_000);
    const s1 = ctx.proxy.count(AUTOLINK_PATH, quietFrom);
    assert(s1 <= 1, `after auth_expired the hub keeps calling link: ${s1} requests in 15s`);
    const r = await call('GET', `/v1/vms/${a5.machineId}`, tokens.admin);
    assert(r.status === 404 || JSON.parse(r.body).tunnelState !== 'connected_mtls', 'a machine whose owner lost the session is not online');
    ok('bearer revoked on the server -> "auth_expired", link stopped, no retry storm');
    await hub.stop();

    const n = ctx.leakScan();
    ok(`flag ON: no bearer, private key or secret in ${n} logs, argv or recorded paths`);
  });
}

await phaseOff();
if (OFF_ONLY) {
  console.log(`desktop-autolink: flag-OFF phase passed (${passed} checks); flag-ON phase not run (--off-only)`);
} else {
  await phaseOn();
  console.log(`desktop-autolink: all ${passed} checks passed`);
}
