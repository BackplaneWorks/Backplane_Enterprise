import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { App } from '../App';

const me = {
  tenantId: '8a4e9b20-0000-4000-8000-000000000001', tenantSlug: 'acme', tenantName: 'Acme Hardware',
  userId: '11111111-0000-4000-8000-000000000001', email: 'eng@acme.test', displayName: 'Eng',
  authKind: 'session', role: 'engineer', canViewApprovals: false,
  permissions: ['boards:read', 'boards:comment', 'boards:write'],
};

type Reply = { status: number; body: unknown };

function serve(reply: (path: string, method: string) => Reply) {
  const calls: string[] = [];
  vi.stubGlobal(
    'fetch',
    vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const path = String(input);
      calls.push(`${init?.method ?? 'GET'} ${path}`);
      const r = reply(path, init?.method ?? 'GET');
      return { ok: r.status < 400, status: r.status, statusText: 'x', json: async () => r.body };
    }),
  );
  return calls;
}

describe('session reliability', () => {
  afterEach(() => {
    vi.unstubAllGlobals();
    window.history.replaceState(null, '', '/');
  });

  it('says what failed to load and retries, instead of showing an empty organization', async () => {
    let boardsUp = false;
    const calls = serve((path) => {
      if (path === '/v1/me') return { status: 200, body: me };
      if (path === '/v1/boards') return boardsUp ? { status: 200, body: [] } : { status: 500, body: { error: { code: 'internal', message: 'boom' } } };
      return { status: 200, body: [] };
    });
    render(<App />);
    const banner = await screen.findByText(/Could not load boards/);
    expect(banner).toBeInTheDocument();

    boardsUp = true;
    fireEvent.click(screen.getByText('Retry'));
    await waitFor(() => expect(screen.queryByText(/Could not load boards/)).toBeNull());
    expect(calls.filter((c) => c === 'GET /v1/boards').length).toBe(2);
  });

  it('does not call a 403 a failure: the server may know better than the permission list', async () => {
    serve((path) => {
      if (path === '/v1/me') return { status: 200, body: me };
      return { status: 403, body: { error: { code: 'forbidden', message: 'Forbidden' } } };
    });
    render(<App />);
    await waitFor(() => expect(screen.getByText('live session')).toBeInTheDocument());
    expect(screen.queryByText(/Could not load/)).toBeNull();
  });

  it('returns to sign-in when the session ends under the page', async () => {
    let live = true;
    serve((path, method) => {
      if (!live) return { status: 401, body: { error: { code: 'unauthenticated', message: 'Sign in required' } } };
      if (path === '/v1/me') return { status: 200, body: me };
      if (path === '/v1/boards' && method === 'GET') {
        return { status: 200, body: [{ id: 'b-1', name: 'Aether', slug: 'aether', widthMm: 10, heightMm: 10, layerCount: 2, revisions: [], components: [], comments: [], diffs: [], ecos: [] }] };
      }
      return { status: 200, body: [] };
    });
    window.history.replaceState(null, '', '/#/codev');
    render(<App />);
    await screen.findByPlaceholderText('New ECO title...');

    live = false; // the cookie expired, or an admin suspended the account
    fireEvent.change(screen.getByPlaceholderText('New ECO title...'), { target: { value: 'x' } });
    fireEvent.change(screen.getByPlaceholderText('Engineering rationale...'), { target: { value: 'y' } });
    fireEvent.click(screen.getByText('Open ECO'));
    expect(await screen.findByText(/Your session ended/)).toBeInTheDocument();
    expect(screen.getByText('Sign in')).toBeInTheDocument();
  });

  it('says the server is down instead of offering a sign-in that cannot work, and recovers', async () => {
    let up = false;
    serve((path) => {
      if (!up) return { status: 503, body: { error: { code: 'unavailable', message: 'database unavailable' } } };
      if (path === '/v1/me') return { status: 200, body: me };
      return { status: 200, body: [] };
    });
    render(<App />);
    expect(await screen.findByText('The server is not answering')).toBeInTheDocument();
    expect(screen.queryByText('Sign in')).toBeNull();

    up = true;
    fireEvent.click(screen.getByText('Try again'));
    await waitFor(() => expect(screen.getByText('live session')).toBeInTheDocument());
  });
});
