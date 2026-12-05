import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { App } from '../App';
import { activityLabel } from '../lib/format';

interface Write {
  method: string;
  path: string;
  body: unknown;
}

function serve(
  me: Record<string, unknown>,
  routes: Record<string, unknown>,
  answer: (w: Write) => unknown = () => ({}),
) {
  const writes: Write[] = [];
  vi.stubGlobal(
    'fetch',
    vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const path = url.split('?')[0];
      const method = init?.method ?? 'GET';
      if (method !== 'GET') {
        const write = { method, path, body: init?.body ? JSON.parse(String(init.body)) : undefined };
        writes.push(write);
        expect((init?.headers as Record<string, string>)['X-BP-CSRF']).toBe('1');
        return { ok: true, status: 200, statusText: 'OK', json: async () => answer(write) };
      }
      const body = path === '/v1/me' ? me : (routes[url] ?? routes[path]);
      if (body === undefined) {
        return {
          ok: false,
          status: 404,
          statusText: 'Not Found',
          json: async () => ({ error: { code: 'not_found', message: 'not found' } }),
        };
      }
      return { ok: true, status: 200, statusText: 'OK', json: async () => body };
    }),
  );
  return { writes };
}

const BASE_ME = {
  tenantId: '8a4e9b20-0000-4000-8000-000000000001',
  tenantSlug: 'aeroworks',
  tenantName: 'AeroWorks Avionics',
  userId: '11111111-0000-4000-8000-000000000001',
  email: 'pat@aeroworks.example',
  displayName: 'Pat Doe',
  authKind: 'session',
};

const ENGINEER = [
  'parts_read', 'parts_write', 'boards_read', 'boards_comment', 'boards_write',
  'orders_read', 'orders_write', 'vm_use', 'llm_use', 'secrets_read',
];
const ADMIN = [
  ...ENGINEER, 'parts_release', 'orders_approve', 'mail_manage', 'billing_manage',
  'vm_manage', 'admin_manage', 'audit_read', 'secrets_manage', 'bots_manage',
];

const DEFAULT_POLICY = {
  allowUserMcpServers: true,
  requireApprovalForUserMcp: true,
  allowedTransports: ['stdio', 'http', 'sse'],
  allowedRemoteHosts: [],
  allowUserSkills: true,
  allowGitSkills: true,
  requireApprovalForScriptSkills: true,
  disabledBundledSkills: [],
};

const ORG_MCP = {
  id: 'mcp-1',
  scope: 'org',
  slug: 'dist-mcp',
  name: 'Distributor MCP',
  description: 'Live parts lookup',
  transport: 'http',
  command: '',
  args: [],
  cwd: '',
  url: 'https://mcp.corp.example/v1',
  env: [],
  headers: [{ k: 'Authorization', v: 'dist-api-key', secret: true, pre: 'Bearer ' }],
  secretNames: ['dist-api-key'],
  providers: [],
  projects: [],
  bots: null,
  disabledTools: [],
  allowedTools: [],
  allowedRoles: ['engineer'],
  enabled: true,
  status: 'active',
  source: 'manual',
  revision: 1,
  createdAt: '2026-11-01T10:00:00Z',
  updatedAt: '2026-11-02T10:00:00Z',
  canManage: false,
};

const ORG_SKILL = {
  id: 'skl-1',
  scope: 'org',
  slug: 'dfm-checklist',
  name: 'DFM Checklist',
  description: 'Run before fab release',
  sourceKind: 'inline',
  gitUrl: '',
  gitRef: '',
  subpath: '',
  scripts: [],
  providers: [],
  projects: [],
  bots: null,
  modelPattern: '',
  allowedRoles: [],
  userInvocable: true,
  disableModelInvocation: false,
  enabled: true,
  status: 'active',
  revision: 1,
  createdAt: '2026-11-01T10:00:00Z',
  updatedAt: '2026-11-02T10:00:00Z',
  canManage: false,
  content: '---\nname: dfm-checklist\ndescription: "Run before fab release"\n---\n\nCheck clearances.\n',
  files: {},
};

describe('MCP & Skills management', () => {
  afterEach(() => {
    vi.unstubAllGlobals();
    vi.unstubAllEnvs();
    window.history.replaceState(null, '', '/');
  });

  it('formats MCP and skill audit actions cleanly without banned terms', () => {
    expect(activityLabel('mcp_server.created')).toBe('MCP server created');
    expect(activityLabel('skill.updated')).toBe('Skill updated');
    expect(activityLabel('mcp_skill_policy.updated')).toBe('MCP & skill policy updated');
  });

  it('lets an org admin configure MCP/skill governance and publish an org MCP server', async () => {
    const { writes } = serve(
      { ...BASE_ME, role: 'org_admin', permissions: ADMIN },
      {
        '/v1/admin/mcp-skill-policy': DEFAULT_POLICY,
        '/v1/admin/llm-policy': { providers: [], zdrRequired: false, allowExternalMcp: false, monthlyBudgetCents: null },
        '/v1/admin/approval-gates': { gates: [], allowSelfApproval: false, ttlHours: 72 },
        '/v1/mcp/servers?scope=org': [{ ...ORG_MCP, canManage: true }],
        '/v1/skills?scope=org': [{ ...ORG_SKILL, canManage: true }],
      },
      (w) => {
        if (w.path === '/v1/admin/mcp-skill-policy' && w.method === 'PUT') return w.body;
        if (w.path === '/v1/mcp/servers' && w.method === 'POST') {
          return { ...ORG_MCP, ...(w.body as object), id: 'mcp-new', canManage: true, status: 'active' };
        }
        return {};
      },
    );

    window.history.replaceState(null, '', '/#/admin/mcp');
    const { container } = render(<App />);
    await waitFor(() => expect(screen.getByText('Distributor MCP')).toBeInTheDocument());
    expect(screen.getByText('MCP & skill governance')).toBeInTheDocument();
    expect(screen.getByText('DFM Checklist')).toBeInTheDocument();
    expect(container.textContent).not.toMatch(/\bboat\b/i);

    // Toggle "Personal MCP servers" switch
    const switches = screen.getAllByRole('switch');
    fireEvent.click(switches[0]);
    await waitFor(() =>
      expect(writes.some((w) => w.method === 'PUT' && w.path === '/v1/admin/mcp-skill-policy')).toBe(true),
    );
    const putWrite = writes.find((w) => w.path === '/v1/admin/mcp-skill-policy')!;
    expect((putWrite.body as Record<string, unknown>).allowUserMcpServers).toBe(false);

    // Register a new org MCP server
    fireEvent.click(screen.getByRole('button', { name: 'Add org MCP server' }));
    fireEvent.change(screen.getByPlaceholderText('Distributor Stock MCP'), { target: { value: 'KiCad Docs' } });
    fireEvent.change(screen.getByPlaceholderText('distributor-catalog'), { target: { value: 'kicad-docs' } });
    fireEvent.change(screen.getByPlaceholderText('https://mcp.corp.example/v1'), {
      target: { value: 'https://docs.corp.example/mcp' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Register MCP server' }));

    await waitFor(() =>
      expect(writes.some((w) => w.method === 'POST' && w.path === '/v1/mcp/servers')).toBe(true),
    );
    const postWrite = writes.find((w) => w.path === '/v1/mcp/servers')!;
    expect(postWrite.body).toMatchObject({
      scope: 'org',
      slug: 'kicad-docs',
      name: 'KiCad Docs',
      url: 'https://docs.corp.example/mcp',
    });
  });

  it('shows workspace MCP servers, custom skills, and hub sync config to an engineer', async () => {
    const { writes } = serve(
      { ...BASE_ME, role: 'engineer', permissions: ENGINEER },
      {
        '/v1/policy': { llmPolicy: { providers: [], zdrRequired: false, allowExternalMcp: false, monthlyBudgetCents: null }, approvalGates: {}, mcpSkillPolicy: DEFAULT_POLICY },
        '/v1/mcp/servers': [ORG_MCP],
        '/v1/skills': [ORG_SKILL],
        '/v1/skills/skl-1': ORG_SKILL,
        '/v1/hub/config': {
          version: 1,
          unchanged: false,
          fingerprint: 'abcdef0123456789abcdef0123456789',
          mcpServers: [{ id: 'dist-mcp' }],
          skills: [{ id: 'dfm-checklist' }],
          disabledBundledSkills: [],
        },
      },
      (w) => {
        if (w.path === '/v1/skills' && w.method === 'POST') {
          return {
            ...ORG_SKILL,
            ...(w.body as object),
            id: 'skl-user-1',
            scope: 'user',
            canManage: true,
            status: 'active',
          };
        }
        return {};
      },
    );

    window.history.replaceState(null, '', '/#/workspace/mcp');
    const { container } = render(<App />);
    await waitFor(() => expect(screen.getByText('1 active MCP server · 1 active skill')).toBeInTheDocument());
    await waitFor(() => expect(screen.getByText('Distributor MCP')).toBeInTheDocument());
    expect(screen.getByText('Hub sync & org policy')).toBeInTheDocument();
    expect(screen.getByText('DFM Checklist')).toBeInTheDocument();
    expect(container.textContent).not.toMatch(/\bboat\b/i);

    // Inspect inline skill markdown
    fireEvent.click(screen.getByRole('button', { name: 'Inspect' }));
    await waitFor(() => expect(screen.getByText(/Check clearances\./)).toBeInTheDocument());

    // Add a personal skill
    fireEvent.click(screen.getByRole('button', { name: 'Add personal skill' }));
    fireEvent.change(screen.getByPlaceholderText('DFM Sign-off Checklist'), { target: { value: 'Power Rail Notes' } });
    fireEvent.change(screen.getByPlaceholderText('dfm-signoff-checklist'), { target: { value: 'power-rail-notes' } });
    fireEvent.click(screen.getByRole('button', { name: 'Publish skill' }));

    await waitFor(() =>
      expect(writes.some((w) => w.method === 'POST' && w.path === '/v1/skills')).toBe(true),
    );
    const postWrite = writes.find((w) => w.path === '/v1/skills')!;
    expect(postWrite.body).toMatchObject({
      scope: 'user',
      slug: 'power-rail-notes',
      name: 'Power Rail Notes',
    });
  });

  it('hides personal MCP server creation when org policy restricts to org catalog only', async () => {
    serve(
      { ...BASE_ME, role: 'engineer', permissions: ENGINEER },
      {
        '/v1/policy': {
          llmPolicy: { providers: [], zdrRequired: false, allowExternalMcp: false, monthlyBudgetCents: null },
          approvalGates: {},
          mcpSkillPolicy: { ...DEFAULT_POLICY, allowUserMcpServers: false },
        },
        '/v1/mcp/servers': [ORG_MCP],
        '/v1/skills': [],
        '/v1/hub/config': {
          version: 1,
          unchanged: false,
          fingerprint: '11223344',
          mcpServers: [{ id: 'dist-mcp' }],
          skills: [],
          disabledBundledSkills: [],
        },
      },
    );

    window.history.replaceState(null, '', '/#/workspace/mcp');
    render(<App />);
    await waitFor(() => expect(screen.getByText('Personal MCPs: disabled')).toBeInTheDocument());
    expect(screen.queryByRole('button', { name: 'Add personal MCP server' })).not.toBeInTheDocument();
  });
});
