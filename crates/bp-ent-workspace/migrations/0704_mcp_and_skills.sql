-- Backplane Enterprise MCP server registry and custom skill registry (0704).
-- Both tables support org-level catalog entries (`scope = 'org'`) and private
-- personal entries (`scope = 'user'`, `owner_user_id` set). Sensitive payloads
-- (MCP env/header bindings, skill markdown and extra files) are envelope-
-- encrypted with the tenant DEK and bound by AAD to their row.
-- Every table carries `tenant_id uuid NOT NULL`, ENABLE+FORCE ROW LEVEL SECURITY,
-- policies bound to `bp_tenant()`, and composite tenant-to-tenant FKs.

CREATE TABLE mcp_servers (
  id             uuid PRIMARY KEY,
  tenant_id      uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  scope          text NOT NULL CHECK (scope IN ('org', 'user')),
  owner_user_id  uuid,
  slug           text NOT NULL CHECK (slug ~ '^[a-z0-9][a-z0-9_-]{0,39}$' AND slug NOT IN ('backplane', 'pcbparts')),
  name           text NOT NULL CHECK (length(name) BETWEEN 1 AND 80),
  description    text NOT NULL DEFAULT '' CHECK (length(description) <= 280),
  transport      text NOT NULL CHECK (transport IN ('stdio', 'http', 'sse')),
  command        text NOT NULL DEFAULT '' CHECK (length(command) <= 500),
  args           text[] NOT NULL DEFAULT '{}',
  cwd            text NOT NULL DEFAULT '' CHECK (length(cwd) <= 500),
  url            text NOT NULL DEFAULT '' CHECK (length(url) <= 500),
  config_enc     bytea NOT NULL,
  providers      text[] NOT NULL DEFAULT '{}',
  projects       text[] NOT NULL DEFAULT '{}',
  bots           text[],
  disabled_tools text[] NOT NULL DEFAULT '{}',
  allowed_tools  text[] NOT NULL DEFAULT '{}',
  allowed_roles  text[] NOT NULL DEFAULT '{}',
  enabled        boolean NOT NULL DEFAULT true,
  status         text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled', 'pending_approval')),
  approval_id    uuid,
  source         text NOT NULL DEFAULT 'manual' CHECK (length(source) <= 120),
  revision       integer NOT NULL DEFAULT 1 CHECK (revision >= 1),
  created_by     uuid NOT NULL,
  updated_by     uuid NOT NULL,
  created_at     timestamptz NOT NULL DEFAULT now(),
  updated_at     timestamptz NOT NULL DEFAULT now(),
  CHECK ((scope = 'user') = (owner_user_id IS NOT NULL)),
  FOREIGN KEY (tenant_id, owner_user_id)
    REFERENCES users (tenant_id, id) ON DELETE CASCADE
);
CREATE UNIQUE INDEX mcp_servers_org_slug ON mcp_servers (tenant_id, slug) WHERE scope = 'org';
CREATE UNIQUE INDEX mcp_servers_user_slug ON mcp_servers (tenant_id, owner_user_id, slug) WHERE scope = 'user';
CREATE INDEX mcp_servers_tenant_scope ON mcp_servers (tenant_id, scope, owner_user_id);
ALTER TABLE mcp_servers ENABLE ROW LEVEL SECURITY;
ALTER TABLE mcp_servers FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON mcp_servers
  USING (tenant_id = bp_tenant()) WITH CHECK (tenant_id = bp_tenant());
GRANT SELECT, INSERT, UPDATE, DELETE ON mcp_servers TO bp_app;

CREATE TABLE skills (
  id                       uuid PRIMARY KEY,
  tenant_id                uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  scope                    text NOT NULL CHECK (scope IN ('org', 'user')),
  owner_user_id            uuid,
  slug                     text NOT NULL CHECK (slug ~ '^[a-z0-9][a-z0-9_-]{0,63}$'),
  name                     text NOT NULL CHECK (length(name) BETWEEN 1 AND 80),
  description              text NOT NULL DEFAULT '' CHECK (length(description) <= 300),
  source_kind              text NOT NULL DEFAULT 'inline' CHECK (source_kind IN ('inline', 'git')),
  content_enc              bytea NOT NULL,
  files_enc                bytea NOT NULL,
  git_url                  text NOT NULL DEFAULT '' CHECK (length(git_url) <= 500),
  git_ref                  text NOT NULL DEFAULT '' CHECK (length(git_ref) <= 120),
  subpath                  text NOT NULL DEFAULT '' CHECK (length(subpath) <= 240),
  scripts                  text[] NOT NULL DEFAULT '{}',
  providers                text[] NOT NULL DEFAULT '{}',
  projects                 text[] NOT NULL DEFAULT '{}',
  bots                     text[],
  model_pattern            text NOT NULL DEFAULT '' CHECK (length(model_pattern) <= 120),
  allowed_roles            text[] NOT NULL DEFAULT '{}',
  user_invocable           boolean NOT NULL DEFAULT true,
  disable_model_invocation boolean NOT NULL DEFAULT false,
  enabled                  boolean NOT NULL DEFAULT true,
  status                   text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled', 'pending_approval')),
  approval_id              uuid,
  revision                 integer NOT NULL DEFAULT 1 CHECK (revision >= 1),
  created_by               uuid NOT NULL,
  updated_by               uuid NOT NULL,
  created_at               timestamptz NOT NULL DEFAULT now(),
  updated_at               timestamptz NOT NULL DEFAULT now(),
  CHECK ((scope = 'user') = (owner_user_id IS NOT NULL)),
  FOREIGN KEY (tenant_id, owner_user_id)
    REFERENCES users (tenant_id, id) ON DELETE CASCADE
);
CREATE UNIQUE INDEX skills_org_slug ON skills (tenant_id, slug) WHERE scope = 'org';
CREATE UNIQUE INDEX skills_user_slug ON skills (tenant_id, owner_user_id, slug) WHERE scope = 'user';
CREATE INDEX skills_tenant_scope ON skills (tenant_id, scope, owner_user_id);
ALTER TABLE skills ENABLE ROW LEVEL SECURITY;
ALTER TABLE skills FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON skills
  USING (tenant_id = bp_tenant()) WITH CHECK (tenant_id = bp_tenant());
GRANT SELECT, INSERT, UPDATE, DELETE ON skills TO bp_app;
