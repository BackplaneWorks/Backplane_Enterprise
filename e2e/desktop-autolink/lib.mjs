// Shared process/HTTP/WS helpers for the desktop auto-link suite (same proven code as e2e/desktop-remote-hub/run.mjs).
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import path from 'node:path';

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

/** Minimal CBOR reader (the hub's app socket speaks CBOR with plain string keys); tags are unwrapped. */
function cborDecode(buf) {
  let i = 0;
  const arg = (info) => {
    if (info < 24) return info;
    if (info === 24) return buf[i++];
    if (info === 25) { const v = buf.readUInt16BE(i); i += 2; return v; }
    if (info === 26) { const v = buf.readUInt32BE(i); i += 4; return v; }
    if (info === 27) { const v = Number(buf.readBigUInt64BE(i)); i += 8; return v; }
    if (info === 31) return -1;
    throw new Error('cbor: bad length');
  };
  const item = () => {
    const b = buf[i++];
    const major = b >> 5;
    const info = b & 31;
    if (major === 7) {
      if (info === 20) return false;
      if (info === 21) return true;
      if (info === 22 || info === 23) return null;
      if (info === 25) { i += 2; return 0; }
      if (info === 26) { const v = buf.readFloatBE(i); i += 4; return v; }
      if (info === 27) { const v = buf.readDoubleBE(i); i += 8; return v; }
      if (info === 31) return cborDecode.BREAK;
      return arg(info);
    }
    const n = arg(info);
    if (major === 0) return n;
    if (major === 1) return -1 - n;
    if (major === 2 || major === 3) {
      let out;
      if (n < 0) {
        const parts = [];
        for (let x = item(); x !== cborDecode.BREAK; x = item()) parts.push(Buffer.isBuffer(x) ? x : Buffer.from(x));
        out = Buffer.concat(parts);
      } else {
        out = buf.subarray(i, i + n);
        i += n;
      }
      return major === 3 ? out.toString('utf8') : out;
    }
    if (major === 4) {
      const arr = [];
      if (n < 0) for (let x = item(); x !== cborDecode.BREAK; x = item()) arr.push(x);
      else for (let k = 0; k < n; k++) arr.push(item());
      return arr;
    }
    if (major === 5) {
      const obj = {};
      if (n < 0) for (let k = item(); k !== cborDecode.BREAK; k = item()) obj[String(k)] = item();
      else for (let k = 0; k < n; k++) { const key = item(); obj[String(key)] = item(); }
      return obj;
    }
    return item(); // major 6: a tag, keep its content
  };
  return item();
}
cborDecode.BREAK = Symbol('break');

function connectHubWs(port, token, query = 'data=1&enc=json&') {
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(`ws://127.0.0.1:${port}/ws?${query}token=${token}`);
    ws.binaryType = 'arraybuffer';
    const waiters = new Map();
    const pushes = [];
    let nextId = 1;
    ws.addEventListener('message', (ev) => {
      let data;
      try {
        if (typeof ev.data === 'string') data = JSON.parse(ev.data);
        else {
          const buf = Buffer.from(ev.data);
          data = buf[0] === 0x7b ? JSON.parse(buf.toString('utf8')) : cborDecode(buf);
        }
      } catch {
        return;
      }
      if (!data || typeof data !== 'object') return;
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

/**
 * Follows `hub.info` on the hub's own socket (what every client renders from): the snapshot sent on connect, then each
 * change. `get(key)` is the latest value, parsed when it is JSON.
 */
function watchHubInfo(port, token) {
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(`ws://127.0.0.1:${port}/ws?token=${token}`);
    ws.binaryType = 'arraybuffer';
    const info = new Map();
    const raw = [];
    const take = (v) => {
      if (Array.isArray(v)) return v.forEach(take);
      if (!v || typeof v !== 'object') return;
      // info travels as a map of name -> text (names are words; the frame's own fields are numbers)
      for (const [k, x] of Object.entries(v)) {
        if (typeof x === 'string' && /^[a-z][a-z0-9_.-]*$/i.test(k)) {
          info.set(k, x);
          raw.push(x);
        }
      }
      for (const x of Object.values(v)) if (x && typeof x === 'object') take(x);
    };
    ws.addEventListener('message', (ev) => {
      if (typeof ev.data === 'string') return;
      try {
        take(cborDecode(Buffer.from(ev.data)));
      } catch {}
    });
    ws.addEventListener('open', () =>
      resolve({
        raw,
        get(key) {
          const v = info.get(key);
          if (v === undefined) return undefined;
          try {
            return JSON.parse(v);
          } catch {
            return v;
          }
        },
        close: () => ws.close(),
      })
    );
    ws.addEventListener('error', (e) => reject(e instanceof Error ? e : new Error('hub info socket failed')));
  });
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


/**
 * A recording HTTP reverse proxy in front of bp-ent-api: the desktop hub is pointed at it, so every request the hub
 * (or a child it starts) makes to Enterprise is observed here, method and path only. WebSocket upgrades pass through.
 */
function startRecordingProxy(listenPort, targetPort) {
  const seen = [];
  const server = http.createServer((req, res) => {
    seen.push({ at: Date.now(), method: req.method, path: (req.url || '').split('?')[0] });
    const up = http.request(
      { hostname: '127.0.0.1', port: targetPort, method: req.method, path: req.url, headers: req.headers },
      (ur) => {
        res.writeHead(ur.statusCode || 502, ur.headers);
        ur.pipe(res);
      }
    );
    up.on('error', () => {
      if (!res.headersSent) res.writeHead(502);
      res.end();
    });
    req.pipe(up);
  });
  server.on('upgrade', (req, sock, head) => {
    seen.push({ at: Date.now(), method: 'UPGRADE', path: (req.url || '').split('?')[0] });
    const up = net.connect(targetPort, '127.0.0.1', () => {
      const lines = [`${req.method} ${req.url} HTTP/1.1`];
      for (let i = 0; i < req.rawHeaders.length; i += 2) lines.push(`${req.rawHeaders[i]}: ${req.rawHeaders[i + 1]}`);
      up.write(lines.join('\r\n') + '\r\n\r\n');
      if (head?.length) up.write(head);
      sock.pipe(up);
      up.pipe(sock);
    });
    const drop = () => {
      sock.destroy();
      up.destroy();
    };
    up.on('error', drop);
    sock.on('error', drop);
  });
  return new Promise((resolve, reject) => {
    server.on('error', reject);
    server.listen(listenPort, '127.0.0.1', () =>
      resolve({
        seen,
        count: (re, since = 0) => seen.filter((s) => s.at >= since && re.test(s.path)).length,
        close: () => new Promise((r) => { server.closeAllConnections?.(); server.close(() => r()); }),
      })
    );
  });
}

/** Every regular file under dir (recursive), as absolute paths. */
function walkFiles(dir) {
  const out = [];
  let ents = [];
  try {
    ents = fs.readdirSync(dir, { withFileTypes: true });
  } catch {
    return out;
  }
  for (const e of ents) {
    const p = path.join(dir, e.name);
    if (e.isDirectory()) out.push(...walkFiles(p));
    else if (e.isFile()) out.push(p);
  }
  return out;
}

/** argv + pid of every live process carrying this run's BP_E2E_RUN_ID (children inherit it from the hub). */
function ownedProcesses(runId) {
  return findOwnedRunPids(runId).map((pid) => {
    let argv = [];
    try {
      argv = fs.readFileSync(`/proc/${pid}/cmdline`, 'utf8').split('\0').filter(Boolean);
    } catch {}
    return { pid, argv };
  });
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function waitFor(what, fn, { timeoutMs = 30_000, everyMs = 200 } = {}) {
  const deadline = Date.now() + timeoutMs;
  let last;
  while (Date.now() < deadline) {
    try {
      last = await fn();
      if (last) return last;
    } catch (e) {
      last = `threw: ${e?.message || e}`;
    }
    await sleep(everyMs);
  }
  throw new Error(`timed out waiting for ${what} (last: ${typeof last === 'string' ? last : JSON.stringify(last)})`);
}

export {
  getFreePort, isPortFree, scrub, parseEvents, rawRequest, waitForHttp, walkOidcRedirects, connectHubWs,
  signalGroup, groupAlive, findOwnedRunPids, cborDecode, watchHubInfo, terminateProcs, startRecordingProxy, walkFiles, ownedProcesses, sleep, waitFor,
};
