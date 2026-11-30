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
