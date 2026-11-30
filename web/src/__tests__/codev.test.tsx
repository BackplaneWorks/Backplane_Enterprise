import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { App } from '../App';
import { boardExtent } from '../components/BoardViewport';
import { artifactNameFor, artifactUrl, formatBytes } from '../views/codev/artifacts';

const me = {
  tenantId: '8a4e9b20-0000-4000-8000-000000000001',
  tenantSlug: 'acme',
  tenantName: 'Acme Hardware',
  userId: '11111111-0000-4000-8000-000000000001',
  email: 'eng@acme.test',
  displayName: 'Eng',
  authKind: 'session',
  role: 'engineer',
  permissions: ['boards:read', 'boards:comment', 'boards:write', 'parts:read'],
};

const rev = { id: 'r-2', tag: 'v0.2', commitSha: 'e5f6a7b8', author: 'eng@acme.test', createdAt: '2026-11-30T06:00:00Z', summary: 'Routed', status: 'draft', seq: 2 };
const board = {
  id: 'b-1',
  name: 'StickHub',
  slug: 'stickhub',
  widthMm: 19,
  heightMm: 52,
  layerCount: 2,
  revisions: [rev, { ...rev, id: 'r-1', tag: 'v0.1', seq: 1 }, { ...rev, id: 'r-0', tag: 'v0.0', seq: 0 }],
  diffs: [{ kind: 'changed', scope: 'PCB', target: 'U1', detail: 'moved 2 mm' }],
  components: [{ refdes: 'U1', mpn: 'USB2514', xMm: 9, yMm: 20, widthMm: 5, heightMm: 5, layer: 'F.Cu', packageName: 'QFN-36' }],
  comments: [],
  ecos: [],
};

const FILES = '/v1/boards/b-1/revisions/r-2/artifacts';

function serve(artifacts: unknown[], writes: Array<{ method: string; url: string; body: unknown }> = []) {
  vi.stubGlobal(
    'fetch',
    vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      const ok = (body: unknown, status = 200) => ({ ok: true, status, statusText: 'OK', json: async () => body });
      if (method !== 'GET') {
        writes.push({ method, url, body: init?.body });
        return ok({ id: 'a-9' });
      }
      if (url === '/v1/me') return ok(me);
      if (url === '/v1/boards') return ok([board]);
      if (url === '/v1/librarian/parts') return ok([]);
      if (url === FILES) return ok(artifacts);
      if (url === '/v1/boards/b-1/diff?from=r-0&to=r-1') return ok([{ kind: 'added', scope: 'PCB', target: 'C7', detail: 'bulk capacitor' }]);
      if (url.endsWith('/artifacts')) return ok([]);
      return { ok: false, status: 403, statusText: 'Forbidden', json: async () => ({ error: { code: 'forbidden', message: 'Forbidden' } }) };
    }),
  );
}

const artifact = (kind: string, name: string, sizeBytes = 2048) => ({
  id: `${kind}-${name}`,
  kind,
  name,
  sizeBytes,
  sha256: 'ab'.repeat(32),
  createdAt: '2026-11-30T06:10:00Z',
});

describe('board viewer', () => {
  afterEach(() => {
    vi.unstubAllGlobals();
    window.history.replaceState(null, '', '/');
  });

  it('sizes the canvas from the parts when a board has no dimensions', () => {
    expect(boardExtent({ widthMm: 80, heightMm: 60, components: [] })).toEqual({ w: 80, h: 60 });
    expect(boardExtent({ widthMm: 0, heightMm: 0, components: [] })).toEqual({ w: 100, h: 80 });
    const c = { refdes: 'U1', mpn: '', xMm: 40, yMm: 30, widthMm: 10, heightMm: 10, layer: 'F.Cu' as const, packageName: '' };
    expect(boardExtent({ widthMm: 0, heightMm: 0, components: [c] })).toEqual({ w: 50, h: 40 });
  });

  it('builds artifact URLs and names the server accepts', () => {
    expect(artifactUrl('b 1', 'r/2', 'pcb_svg', 'F.Cu')).toBe('/v1/boards/b%201/revisions/r%2F2/artifacts/pcb_svg?name=F.Cu');
    expect(artifactNameFor('Motor board (rev C).step')).toBe('Motor-board-rev-C');
    expect(artifactNameFor('../../etc/passwd')).toMatch(/^[A-Za-z0-9._-]+$/);
    expect(formatBytes(512)).toBe('512 B');
    expect(formatBytes(1536)).toBe('1.5 kB');
    expect(formatBytes(3 * 1024 * 1024)).toBe('3.0 MB');
  });

  it('draws real placement and nothing invented when a revision has no render', async () => {
    serve([]);
    window.history.replaceState(null, '', '/#/codev');
    render(<App />);
    const svg = await screen.findByRole('img', { name: /StickHub pcb viewport/i });
    expect(svg.getAttribute('viewBox')).toBe('0 0 19 52');
    // No decorative traces: the only shapes are the outline and the placed parts.
    expect(svg.querySelectorAll('path').length).toBe(0);
    expect(svg.querySelector('image')).toBeNull();
    expect(svg.textContent).toContain('U1');
    expect(screen.getByText(/components · placement view/)).toBeInTheDocument();

    fireEvent.click(screen.getByText('Schematic'));
    expect(screen.getByText('No schematic render for this revision')).toBeInTheDocument();
  });

  it('shows the KiCad renders pushed with the revision', async () => {
    serve([artifact('pcb_svg', ''), artifact('pcb_svg', 'B.Cu'), artifact('schematic_svg', 'root')]);
    window.history.replaceState(null, '', '/#/codev');
    render(<App />);
    const svg = await screen.findByRole('img', { name: /StickHub pcb viewport/i });
    await waitFor(() => expect(svg.querySelector('image')?.getAttribute('href')).toBe(`${FILES}/pcb_svg?name=`));
    expect(screen.getByText(/components · KiCad render/)).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText('PCB Layer'), { target: { value: 'B.Cu' } });
    expect(svg.querySelector('image')?.getAttribute('href')).toBe(`${FILES}/pcb_svg?name=B.Cu`);

    fireEvent.click(screen.getByText('Schematic'));
    const sch = screen.getByRole('img', { name: /StickHub schematic viewport/i });
    expect(sch.querySelector('image')?.getAttribute('href')).toBe(`${FILES}/schematic_svg?name=root`);
  });

  it('lists, downloads and attaches CAD files, and releases a revision', async () => {
    const writes: Array<{ method: string; url: string; body: unknown }> = [];
    serve([artifact('model_step', 'enclosure', 1536), artifact('solidcraft', 'enclosure'), artifact('gerbers_zip', 'fab')], writes);
    window.history.replaceState(null, '', '/#/codev');
    render(<App />);
    await screen.findByRole('img', { name: /StickHub pcb viewport/i });
    fireEvent.click(screen.getByText('CAD & files'));

    await screen.findByText('1.5 kB');
    const table = screen.getAllByRole('table')[0];
    expect(within(table).getByText('STEP model')).toBeInTheDocument();
    expect(within(table).getByText('SolidCraft design (.sc)')).toBeInTheDocument();
    expect(screen.getByText('1.5 kB')).toBeInTheDocument();
    const links = screen.getAllByText('Download') as HTMLAnchorElement[];
    expect(links.map((a) => a.getAttribute('href'))).toContain(`${FILES}/model_step?name=enclosure`);

    const file = new File(['solid'], 'Bracket v2.step', { type: 'application/step' });
    fireEvent.change(screen.getByLabelText('File to attach'), { target: { files: [file] } });
    fireEvent.click(screen.getByText('Attach file'));
    await waitFor(() => expect(writes.length).toBe(1));
    expect(writes[0].method).toBe('PUT');
    expect(writes[0].url).toBe(`${FILES}/model_step?name=Bracket-v2`);
    expect(writes[0].body).toBe(file);

    fireEvent.click(screen.getByText('Release revision'));
    await waitFor(() => expect(screen.getByText('released')).toBeInTheDocument());
    expect(writes[1]).toMatchObject({ method: 'POST', url: '/v1/boards/b-1/revisions/r-2/release' });
  });

  it('compares the selected revision with the one before it, and shares a board with reviewers', async () => {
    const writes: Array<{ method: string; url: string; body: unknown }> = [];
    serve([], writes);
    window.history.replaceState(null, '', '/#/codev');
    render(<App />);
    await screen.findByRole('img', { name: /StickHub pcb viewport/i });
    // Newest revision: the diff the board came with.
    expect(screen.getByText('moved 2 mm')).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText('Git Revision'), { target: { value: 'r-1' } });
    expect(await screen.findByText('bulk capacitor')).toBeInTheDocument();
    expect(screen.queryByText('moved 2 mm')).toBeNull();

    // The oldest revision has nothing before it.
    fireEvent.change(screen.getByLabelText('Git Revision'), { target: { value: 'r-0' } });
    expect(await screen.findByText('First revision: nothing to compare yet')).toBeInTheDocument();

    const share = screen.getByRole('switch', { name: 'Internal only' });
    fireEvent.click(share);
    await waitFor(() => expect(writes.length).toBe(1));
    expect(writes[0]).toMatchObject({ method: 'PATCH', url: '/v1/boards/b-1', body: JSON.stringify({ externalAccess: true }) });
    expect(await screen.findByRole('switch', { name: 'Shared with reviewers' })).toHaveAttribute('aria-checked', 'true');
  });
});
