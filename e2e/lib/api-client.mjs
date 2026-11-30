import fs from 'node:fs';
import path from 'node:path';

export const BASE_URL = (process.env.BP_BASE_URL || 'http://127.0.0.1:8080').replace(/\/+$/, '');

export function isSandboxMode() {
  return process.env.BP_SANDBOX_MODE === '1' || process.env.BP_SANDBOX_MODE === 'true';
}

export function cookieNameForBaseUrl(baseUrl = BASE_URL) {
  return baseUrl.startsWith('https://') ? '__Host-bpe_session' : 'bpe_session';
}

/**
 * Perform an HTTP request against the local Backplane Enterprise control plane.
 * Never logs tokens or cookies.
 */
export async function apiFetch(
  path,
  {
    method = 'GET',
    token = undefined,
    sessionCookie = undefined,
    csrf = true,
    origin = undefined,
    headers = {},
    body = undefined,
    baseUrl = BASE_URL,
  } = {},
) {
  const reqHeaders = {
    Accept: 'application/json',
    ...headers,
  };

  if (token) {
    reqHeaders.Authorization = `Bearer ${token}`;
  }
  if (sessionCookie) {
    const cname = cookieNameForBaseUrl(baseUrl);
    const cookieHeader = sessionCookie.includes('=')
      ? sessionCookie
      : `${cname}=${sessionCookie}`;
    reqHeaders.Cookie = cookieHeader;
  }

  const isMutating = ['POST', 'PUT', 'PATCH', 'DELETE'].includes(method.toUpperCase());
  if (isMutating && sessionCookie && csrf) {
    reqHeaders['X-BP-CSRF'] = '1';
  }
  if (origin !== undefined) {
    if (origin !== null) {
      reqHeaders.Origin = origin;
    }
  } else if (isMutating && sessionCookie) {
    reqHeaders.Origin = new URL(baseUrl).origin;
  }

  let encodedBody;
  if (body !== undefined) {
    if (typeof body === 'string' || body instanceof Uint8Array) {
      encodedBody = body;
    } else {
      reqHeaders['Content-Type'] = 'application/json';
      encodedBody = JSON.stringify(body);
    }
  }

  const url = path.startsWith('http://') || path.startsWith('https://') ? path : `${baseUrl}${path}`;
  const res = await fetch(url, {
    method,
    headers: reqHeaders,
    body: encodedBody,
    redirect: 'manual',
  });

  const text = await res.text();
  let json = null;
  try {
    json = text ? JSON.parse(text) : null;
  } catch {
    json = null;
  }

  return {
    status: res.status,
    ok: res.ok,
    headers: res.headers,
    text,
    json,
  };
}

export function liveAuthOpts() {
  if (process.env.BP_SESSION_COOKIE) {
    return { sessionCookie: process.env.BP_SESSION_COOKIE };
  }
  if (process.env.BP_ADMIN_TOKEN) {
    return { token: process.env.BP_ADMIN_TOKEN };
  }
  return null;
}

const DEFAULT_SESSION_CACHE_FILE = '/tmp/bp-ent-local/session-cache.json';

function readSessionCache(cacheFile) {
  try {
    if (!fs.existsSync(cacheFile)) return {};
    const parsed = JSON.parse(fs.readFileSync(cacheFile, 'utf8'));
    return parsed && typeof parsed === 'object' ? parsed : {};
  } catch {
    return {};
  }
}

function writeSessionCache(cacheFile, nextEntries) {
  try {
    fs.mkdirSync(path.dirname(cacheFile), { recursive: true, mode: 0o700 });
    fs.writeFileSync(cacheFile, JSON.stringify(nextEntries, null, 2), { mode: 0o600 });
    fs.chmodSync(cacheFile, 0o600);
  } catch {
    // Best-effort cache; tests still work without disk persistence.
  }
}

export function cacheSessionCookie(persona, sessionVal, { orgSlug = 'acme', baseUrl = BASE_URL } = {}) {
  if (!sessionVal) return;
  const cacheFile = process.env.BP_SESSION_CACHE_FILE || DEFAULT_SESSION_CACHE_FILE;
  const cacheKey = `${baseUrl}|${orgSlug}|${persona}`;
  const existing = readSessionCache(cacheFile);
  existing[cacheKey] = sessionVal;
  writeSessionCache(cacheFile, existing);
}

/**
 * Reuse a cached live browser session cookie when /v1/me confirms it is still valid
 * (0 auth rate-limiter hits), otherwise mint a fresh one via the local OIDC IdP.
 * Never logs session cookie values.
 */
export async function getOrMintSessionCookie(
  persona,
  { cache = true, orgSlug = 'acme', baseUrl = BASE_URL } = {},
) {
  const cacheFile = process.env.BP_SESSION_CACHE_FILE || DEFAULT_SESSION_CACHE_FILE;
  const cacheKey = `${baseUrl}|${orgSlug}|${persona}`;

  if (cache) {
    const cached = readSessionCache(cacheFile)[cacheKey];
    if (typeof cached === 'string' && cached.length > 0) {
      try {
        const probe = await apiFetch('/v1/me', { sessionCookie: cached, baseUrl });
        if (probe.status === 200 && probe.json?.email === persona) {
          return cached;
        }
      } catch {
        // Fall through to mint fresh session cookie.
      }
    }
  }

  const startRes = await fetch(`${baseUrl}/v1/auth/oauth/start`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
    body: JSON.stringify({ orgSlug, provider: 'oidc' }),
    redirect: 'manual',
  });
  if (startRes.status !== 200) {
    throw new Error(`oauth/start failed for ${persona}: HTTP ${startRes.status}`);
  }
  const startJson = await startRes.json();

  const rawSet =
    typeof startRes.headers.getSetCookie === 'function'
      ? startRes.headers.getSetCookie()
      : [startRes.headers.get('set-cookie')].filter(Boolean);
  const loginPair = rawSet
    .map((s) => s.split(';')[0].trim())
    .find((p) => p.includes('bpe_login='));
  if (!loginPair) {
    throw new Error(`missing login cookie for ${persona}`);
  }

  const idpRes = await fetch(`${startJson.authorizeUrl}&persona=${encodeURIComponent(persona)}`, {
    redirect: 'manual',
  });
  if (![302, 303, 307].includes(idpRes.status)) {
    throw new Error(`local OIDC authorize failed for ${persona}: HTTP ${idpRes.status}`);
  }
  const cbUrl = idpRes.headers.get('location');
  if (!cbUrl) {
    throw new Error(`missing callback location for ${persona}`);
  }

  const cbRes = await fetch(cbUrl, {
    headers: { Cookie: loginPair },
    redirect: 'manual',
  });
  if (![302, 303].includes(cbRes.status)) {
    throw new Error(`oauth callback failed for ${persona}: HTTP ${cbRes.status}`);
  }

  const cbCookies =
    typeof cbRes.headers.getSetCookie === 'function'
      ? cbRes.headers.getSetCookie()
      : [cbRes.headers.get('set-cookie')].filter(Boolean);
  const sessPair = cbCookies
    .map((s) => s.split(';')[0].trim())
    .find((p) => p.includes('bpe_session='));
  if (!sessPair) {
    throw new Error(`missing session cookie for ${persona}`);
  }

  const sessionVal = sessPair.split('=').slice(1).join('=');
  if (cache) {
    const existing = readSessionCache(cacheFile);
    existing[cacheKey] = sessionVal;
    writeSessionCache(cacheFile, existing);
  }
  return sessionVal;
}
