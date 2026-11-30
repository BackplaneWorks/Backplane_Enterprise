-- Backplane Enterprise team workspace (0700-0799): settings backup/restore
-- sync, the secrets vault, and shared org bots.
-- Every table carries `tenant_id uuid NOT NULL`, ENABLE+FORCE ROW LEVEL SECURITY,
-- and policies bound to `bp_tenant()`. All tenant-to-tenant FKs are composite.

-- ------------------------------------------------------ settings snapshots
-- One row per backup of a person's Backplane settings (`scope = 'user'`), or
-- per published org baseline (`scope = 'org'`, `user_id` = the publisher).
-- The settings document is stored only envelope-encrypted (`payload_enc`);
-- `content_sha256` is the digest of its canonical JSON, used as the ETag and
-- to skip identical uploads.
CREATE TABLE settings_snapshots (
  id              uuid PRIMARY KEY,
  tenant_id       uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  user_id         uuid NOT NULL,
  scope           text NOT NULL DEFAULT 'user' CHECK (scope IN ('user', 'org')),
  seq             bigint GENERATED ALWAYS AS IDENTITY,
  device_label    text NOT NULL DEFAULT '' CHECK (length(device_label) <= 120),
  client_version  text NOT NULL DEFAULT '' CHECK (length(client_version) <= 64),
  note            text NOT NULL DEFAULT '' CHECK (length(note) <= 280),
  origin          text NOT NULL DEFAULT 'backup' CHECK (origin IN ('backup', 'restore', 'baseline')),
  restored_from   uuid,
  pinned          boolean NOT NULL DEFAULT false,
  key_count       integer NOT NULL DEFAULT 0 CHECK (key_count >= 0),
  size_bytes      integer NOT NULL CHECK (size_bytes BETWEEN 2 AND 1048576),
  content_sha256  bytea NOT NULL CHECK (octet_length(content_sha256) = 32),
  locked_keys     text[] NOT NULL DEFAULT '{}',
  payload_enc     bytea NOT NULL,
  created_at      timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY (tenant_id, user_id)
    REFERENCES users (tenant_id, id) ON DELETE CASCADE
);
CREATE INDEX settings_snapshots_user ON settings_snapshots (tenant_id, scope, user_id, seq DESC);
ALTER TABLE settings_snapshots ENABLE ROW LEVEL SECURITY;
ALTER TABLE settings_snapshots FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON settings_snapshots
  USING (tenant_id = bp_tenant()) WITH CHECK (tenant_id = bp_tenant());
GRANT SELECT, INSERT, UPDATE, DELETE ON settings_snapshots TO bp_app;

-- ------------------------------------------------------------ vault secrets
-- `scope = 'org'`: shared with the roles in `allowed_roles` (org admins
-- always). `scope = 'user'`: private to `owner_user_id`; not even an org
-- admin can read it. Values are stored only envelope-encrypted.
CREATE TABLE vault_secrets (
  id               uuid PRIMARY KEY,
  tenant_id        uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  scope            text NOT NULL CHECK (scope IN ('org', 'user')),
  owner_user_id    uuid,
  name             text NOT NULL CHECK (name ~ '^[a-z0-9][a-z0-9._-]{0,63}$'),
  description      text NOT NULL DEFAULT '' CHECK (length(description) <= 280),
  allowed_roles    text[] NOT NULL DEFAULT '{}',
  value_enc        bytea NOT NULL,
  value_len        integer NOT NULL CHECK (value_len BETWEEN 1 AND 16384),
  version          integer NOT NULL DEFAULT 1 CHECK (version >= 1),
  created_by       uuid NOT NULL,
  updated_by       uuid NOT NULL,
  created_at       timestamptz NOT NULL DEFAULT now(),
  updated_at       timestamptz NOT NULL DEFAULT now(),
  last_revealed_at timestamptz,
  reveal_count     bigint NOT NULL DEFAULT 0,
  CHECK ((scope = 'user') = (owner_user_id IS NOT NULL)),
  FOREIGN KEY (tenant_id, owner_user_id)
    REFERENCES users (tenant_id, id) ON DELETE CASCADE
);
CREATE UNIQUE INDEX vault_secrets_org_name ON vault_secrets (tenant_id, name) WHERE scope = 'org';
CREATE UNIQUE INDEX vault_secrets_user_name ON vault_secrets (tenant_id, owner_user_id, name) WHERE scope = 'user';
ALTER TABLE vault_secrets ENABLE ROW LEVEL SECURITY;
ALTER TABLE vault_secrets FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON vault_secrets
  USING (tenant_id = bp_tenant()) WITH CHECK (tenant_id = bp_tenant());
GRANT SELECT, INSERT, UPDATE, DELETE ON vault_secrets TO bp_app;

-- ---------------------------------------------------------------- org bots
-- Shared agents an org publishes to its members. The instructions (system
-- prompt) are stored envelope-encrypted; the model is checked against the
-- org LLM policy on every write, and external MCP servers go through the
-- `enable_external_mcp` approval gate before the bot can be active.
CREATE TABLE org_bots (
  id               uuid PRIMARY KEY,
  tenant_id        uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  handle           text NOT NULL CHECK (handle ~ '^[a-z0-9][a-z0-9-]{1,31}$'),
  name             text NOT NULL CHECK (length(name) BETWEEN 1 AND 80),
  description      text NOT NULL DEFAULT '' CHECK (length(description) <= 280),
  provider         text NOT NULL,
  model            text NOT NULL CHECK (length(model) BETWEEN 1 AND 200),
  instructions_enc bytea NOT NULL,
  tools            text[] NOT NULL DEFAULT '{}',
  mcp_servers      text[] NOT NULL DEFAULT '{}',
  secret_names     text[] NOT NULL DEFAULT '{}',
  allowed_roles    text[] NOT NULL DEFAULT '{}',
  status           text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled', 'pending_approval')),
  approval_id      uuid,
  revision         integer NOT NULL DEFAULT 1 CHECK (revision >= 1),
  created_by       uuid NOT NULL,
  updated_by       uuid NOT NULL,
  created_at       timestamptz NOT NULL DEFAULT now(),
  updated_at       timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, handle)
);
ALTER TABLE org_bots ENABLE ROW LEVEL SECURITY;
ALTER TABLE org_bots FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON org_bots
  USING (tenant_id = bp_tenant()) WITH CHECK (tenant_id = bp_tenant());
GRANT SELECT, INSERT, UPDATE, DELETE ON org_bots TO bp_app;
