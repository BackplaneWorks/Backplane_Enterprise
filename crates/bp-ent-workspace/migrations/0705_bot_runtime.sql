-- Backplane Enterprise bot runtime (0705): leases, warm/cold replicas,
-- scoped capability grants, policy revision tracking, narrow `bpe_b_...`
-- lease-bound bot credentials, and transactional online action admissions.
--
-- Every table carries `tenant_id uuid NOT NULL`, composite tenant FKs,
-- ENABLE + FORCE ROW LEVEL SECURITY, USING + WITH CHECK (tenant_id = bp_tenant()),
-- and GRANT SELECT, INSERT, UPDATE, DELETE ... TO bp_app.

-- Composite unique key on org_bots so child tables can reference (tenant_id, bot_id).
ALTER TABLE org_bots ADD CONSTRAINT org_bots_tenant_id_id UNIQUE (tenant_id, id);

ALTER TABLE org_bots
  ADD COLUMN bid text,
  ADD COLUMN owner_kind text NOT NULL DEFAULT 'org' CHECK (owner_kind IN ('org', 'user')),
  ADD COLUMN owner_user_id uuid,
  ADD COLUMN failover text NOT NULL DEFAULT 'manual' CHECK (failover IN ('manual', 'auto')),
  ADD CONSTRAINT org_bots_owner_user_fk
    FOREIGN KEY (tenant_id, owner_user_id) REFERENCES users (tenant_id, id) ON DELETE CASCADE;

CREATE UNIQUE INDEX org_bots_tenant_bid ON org_bots (tenant_id, bid) WHERE bid IS NOT NULL;

-- ---------------------------------------------------------------- bot leases
-- Linearizable arbiter: one row per bot, updated only by compare-and-swap.
CREATE TABLE bot_leases (
  tenant_id      uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  bot_id         uuid NOT NULL,
  term           bigint NOT NULL DEFAULT 0 CHECK (term >= 0),
  holder_machine uuid,
  offered_to     uuid,
  state          text NOT NULL DEFAULT 'vacant'
                 CHECK (state IN ('held', 'offered', 'vacant', 'revoked')),
  granted_at     timestamptz NOT NULL DEFAULT now(),
  expires_at     timestamptz NOT NULL DEFAULT now(),
  hold_until     timestamptz,
  cert_serial    text NOT NULL DEFAULT '',
  PRIMARY KEY (tenant_id, bot_id),
  FOREIGN KEY (tenant_id, bot_id) REFERENCES org_bots (tenant_id, id) ON DELETE CASCADE
);
ALTER TABLE bot_leases ENABLE ROW LEVEL SECURITY;
ALTER TABLE bot_leases FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON bot_leases
  USING (tenant_id = bp_tenant()) WITH CHECK (tenant_id = bp_tenant());
GRANT SELECT, INSERT, UPDATE, DELETE ON bot_leases TO bp_app;

-- -------------------------------------------------------------- bot replicas
CREATE TABLE bot_replicas (
  tenant_id  uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  bot_id     uuid NOT NULL,
  machine_id uuid NOT NULL,
  level      text NOT NULL DEFAULT 'cold' CHECK (level IN ('cold', 'warm')),
  PRIMARY KEY (tenant_id, bot_id, machine_id),
  FOREIGN KEY (tenant_id, bot_id) REFERENCES org_bots (tenant_id, id) ON DELETE CASCADE
);
ALTER TABLE bot_replicas ENABLE ROW LEVEL SECURITY;
ALTER TABLE bot_replicas FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON bot_replicas
  USING (tenant_id = bp_tenant()) WITH CHECK (tenant_id = bp_tenant());
GRANT SELECT, INSERT, UPDATE, DELETE ON bot_replicas TO bp_app;

-- ---------------------------------------------------------------- bot grants
-- Scoped, time-boxed, revocable capability grants evaluated deny-by-default.
CREATE TABLE bot_grants (
  id            uuid PRIMARY KEY,
  tenant_id     uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  bot_id        uuid NOT NULL,
  capability    text NOT NULL CHECK (length(capability) BETWEEN 1 AND 80),
  resource_kind text NOT NULL CHECK (length(resource_kind) BETWEEN 1 AND 40),
  resource      text NOT NULL CHECK (length(resource) BETWEEN 1 AND 240),
  effect        text NOT NULL CHECK (effect IN ('allow', 'deny', 'approve')),
  constraints   jsonb NOT NULL DEFAULT '{}',
  granted_by    uuid NOT NULL,
  created_at    timestamptz NOT NULL DEFAULT now(),
  expires_at    timestamptz,
  revoked_at    timestamptz,
  FOREIGN KEY (tenant_id, bot_id) REFERENCES org_bots (tenant_id, id) ON DELETE CASCADE,
  FOREIGN KEY (tenant_id, granted_by) REFERENCES users (tenant_id, id) ON DELETE CASCADE
);
CREATE INDEX bot_grants_lookup ON bot_grants (tenant_id, bot_id) WHERE revoked_at IS NULL;
ALTER TABLE bot_grants ENABLE ROW LEVEL SECURITY;
ALTER TABLE bot_grants FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON bot_grants
  USING (tenant_id = bp_tenant()) WITH CHECK (tenant_id = bp_tenant());
GRANT SELECT, INSERT, UPDATE, DELETE ON bot_grants TO bp_app;

-- ------------------------------------------------------------ bot policy rev
CREATE TABLE bot_policy_rev (
  tenant_id  uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  bot_id     uuid NOT NULL,
  rev        bigint NOT NULL DEFAULT 1 CHECK (rev >= 1),
  digest     bytea NOT NULL CHECK (octet_length(digest) = 32),
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, bot_id),
  FOREIGN KEY (tenant_id, bot_id) REFERENCES org_bots (tenant_id, id) ON DELETE CASCADE
);
ALTER TABLE bot_policy_rev ENABLE ROW LEVEL SECURITY;
ALTER TABLE bot_policy_rev FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON bot_policy_rev
  USING (tenant_id = bp_tenant()) WITH CHECK (tenant_id = bp_tenant());
GRANT SELECT, INSERT, UPDATE, DELETE ON bot_policy_rev TO bp_app;

-- ---------------------------------------------------------- bot lease tokens
-- Narrow `bpe_b_...` credentials modeled on `vm_push_tokens`: bound to
-- (tenant_id, bot_id, machine_id, term, cert_serial); never yields a Principal.
CREATE TABLE bot_lease_tokens (
  token_hash   bytea PRIMARY KEY CHECK (octet_length(token_hash) = 32),
  tenant_id    uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  bot_id       uuid NOT NULL,
  machine_id   uuid NOT NULL,
  term         bigint NOT NULL CHECK (term >= 1),
  cert_serial  text NOT NULL,
  issued_at    timestamptz NOT NULL DEFAULT now(),
  expires_at   timestamptz NOT NULL,
  last_used_at timestamptz,
  revoked_at   timestamptz,
  FOREIGN KEY (tenant_id, bot_id) REFERENCES org_bots (tenant_id, id) ON DELETE CASCADE
);
CREATE INDEX bot_lease_tokens_active ON bot_lease_tokens (tenant_id, bot_id, machine_id) WHERE revoked_at IS NULL;
ALTER TABLE bot_lease_tokens ENABLE ROW LEVEL SECURITY;
ALTER TABLE bot_lease_tokens FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON bot_lease_tokens
  USING (tenant_id = bp_tenant()) WITH CHECK (tenant_id = bp_tenant());
GRANT SELECT, INSERT, UPDATE, DELETE ON bot_lease_tokens TO bp_app;

-- ----------------------------------------------------- bot action admissions
-- Transactional online admission claims executed in the same serial tx as
-- `SELECT ... FROM bot_leases ... FOR UPDATE` checking `(holder, term, expiry)`.
CREATE TABLE bot_action_admissions (
  tenant_id     uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  bot_id        uuid NOT NULL,
  action_id     text NOT NULL CHECK (length(action_id) BETWEEN 1 AND 128),
  admission_id  uuid NOT NULL,
  machine_id    uuid NOT NULL,
  term          bigint NOT NULL CHECK (term >= 1),
  input_digest  bytea NOT NULL CHECK (octet_length(input_digest) = 32),
  capability    text NOT NULL,
  resource_kind text NOT NULL,
  resource      text NOT NULL,
  on_behalf_of  uuid,
  status        text NOT NULL DEFAULT 'reserved'
                CHECK (status IN ('reserved', 'running', 'succeeded', 'failed', 'cancelled', 'outcome_unknown')),
  created_at    timestamptz NOT NULL DEFAULT now(),
  expires_at    timestamptz NOT NULL,
  PRIMARY KEY (tenant_id, bot_id, action_id),
  FOREIGN KEY (tenant_id, bot_id) REFERENCES org_bots (tenant_id, id) ON DELETE CASCADE,
  FOREIGN KEY (tenant_id, on_behalf_of) REFERENCES users (tenant_id, id) ON DELETE SET NULL (on_behalf_of)
);
ALTER TABLE bot_action_admissions ENABLE ROW LEVEL SECURITY;
ALTER TABLE bot_action_admissions FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON bot_action_admissions
  USING (tenant_id = bp_tenant()) WITH CHECK (tenant_id = bp_tenant());
GRANT SELECT, INSERT, UPDATE, DELETE ON bot_action_admissions TO bp_app;
