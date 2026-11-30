-- Self-serve signup (Google / GitHub) and team e-mail invitations.

-- What a workspace was created as. Pre-existing tenants are enterprise orgs.
ALTER TABLE tenants ADD COLUMN edition text NOT NULL DEFAULT 'enterprise'
  CHECK (edition IN ('cloud_home', 'enterprise'));

-- ------------------------------------------------------- signup_states
-- In-flight social sign-ups / sign-ins (<= 15 minutes, single use). There is
-- no tenant yet, so each flow gets a fresh random `tenant_id` that is part of
-- its state value (`<tenant_id>.<secret>`): the row is only reachable inside
-- a transaction for that id, like every other tenant table, and a sign-up
-- that creates a workspace uses that id for it. No foreign key to tenants:
-- the workspace does not exist yet (and for a sign-in never will).
CREATE TABLE signup_states (
  tenant_id          uuid NOT NULL,
  state_hash         bytea PRIMARY KEY CHECK (octet_length(state_hash) = 32),
  provider           text NOT NULL CHECK (provider IN ('google', 'github')),
  pkce_verifier      text NOT NULL CHECK (length(pkce_verifier) BETWEEN 43 AND 128),
  nonce              text NOT NULL CHECK (length(nonce) BETWEEN 16 AND 128),
  intent             jsonb NOT NULL,
  expires_at         timestamptz NOT NULL,
  created_at         timestamptz NOT NULL DEFAULT now(),
  CHECK (expires_at <= created_at + interval '15 minutes')
);
ALTER TABLE signup_states ENABLE ROW LEVEL SECURITY;
ALTER TABLE signup_states FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON signup_states
  USING (tenant_id = bp_tenant()) WITH CHECK (tenant_id = bp_tenant());
GRANT SELECT, INSERT, DELETE ON signup_states TO bp_app;
CREATE INDEX signup_states_expiry ON signup_states (expires_at);

-- Abandoned flows belong to no tenant the purge job visits; an expired row
-- is worthless (its verifier and nonce are dead and intent holds no secret),
-- so any session may see and delete it (policies are OR-ed; a DELETE needs
-- the row visible to SELECT too).
CREATE POLICY signup_states_expired_read ON signup_states FOR SELECT USING (expires_at < now());
CREATE POLICY signup_states_purge_expired ON signup_states FOR DELETE USING (expires_at < now());

-- --------------------------------------------------- social_identities
-- Which workspaces a Google / GitHub account belongs to, so a returning
-- person can sign in without knowing their org slug. Like tenant_directory:
-- lookups by (provider, subject) are global, writes only for the current
-- tenant. Removing the user removes the link.
CREATE TABLE social_identities (
  provider    text NOT NULL CHECK (provider IN ('google', 'github')),
  subject     text NOT NULL CHECK (length(subject) BETWEEN 1 AND 255),
  tenant_id   uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  user_id     uuid NOT NULL,
  created_at  timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (provider, subject, tenant_id),
  UNIQUE (tenant_id, user_id, provider),
  FOREIGN KEY (tenant_id, user_id) REFERENCES users (tenant_id, id) ON DELETE CASCADE
);
ALTER TABLE social_identities ENABLE ROW LEVEL SECURITY;
ALTER TABLE social_identities FORCE ROW LEVEL SECURITY;
CREATE POLICY social_read ON social_identities FOR SELECT USING (true);
CREATE POLICY social_insert ON social_identities FOR INSERT WITH CHECK (tenant_id = bp_tenant());
CREATE POLICY social_delete ON social_identities FOR DELETE USING (tenant_id = bp_tenant());
GRANT SELECT, INSERT, DELETE ON social_identities TO bp_app;

-- --------------------------------------------------------- invitations
-- A single-use, expiring e-mail invitation to join a workspace. Only a
-- SHA-256 of the token is stored; the token itself lives only in the e-mail.
CREATE TABLE invitations (
  id           uuid PRIMARY KEY,
  tenant_id    uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  email        text NOT NULL CHECK (email = lower(email) AND length(email) <= 320),
  role         text NOT NULL CHECK (role IN ('org_admin', 'engineer', 'librarian', 'purchasing', 'external_reviewer')),
  token_hash   bytea NOT NULL UNIQUE CHECK (octet_length(token_hash) = 32),
  invited_by   uuid,
  expires_at   timestamptz NOT NULL,
  accepted_at  timestamptz,
  accepted_by  uuid,
  revoked_at   timestamptz,
  created_at   timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  CHECK (expires_at <= created_at + interval '30 days'),
  CHECK (accepted_at IS NULL OR revoked_at IS NULL),
  FOREIGN KEY (tenant_id, invited_by) REFERENCES users (tenant_id, id) ON DELETE SET NULL (invited_by),
  FOREIGN KEY (tenant_id, accepted_by) REFERENCES users (tenant_id, id) ON DELETE SET NULL (accepted_by)
);
-- At most one open invitation per address and workspace.
CREATE UNIQUE INDEX invitations_open ON invitations (tenant_id, email) WHERE accepted_at IS NULL AND revoked_at IS NULL;
ALTER TABLE invitations ENABLE ROW LEVEL SECURITY;
ALTER TABLE invitations FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON invitations
  USING (tenant_id = bp_tenant()) WITH CHECK (tenant_id = bp_tenant());
GRANT SELECT, INSERT, UPDATE ON invitations TO bp_app;
