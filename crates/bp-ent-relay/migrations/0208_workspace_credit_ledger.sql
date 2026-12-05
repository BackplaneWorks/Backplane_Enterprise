-- Credit-metered Cloud Workspace ledger, generation-scoped readiness receipts
-- (bound to server-issued attempt_nonce), and idempotent Stripe settlement outbox.
--
-- Every table carries `tenant_id uuid NOT NULL`, composite tenant FKs,
-- ENABLE+FORCE ROW LEVEL SECURITY, `bp_tenant()` isolation, and `bp_app` grants.

CREATE EXTENSION IF NOT EXISTS btree_gist;

-- ------------------------------------------------ workspace_meter_intervals
-- One paid ready-second meter per (tenant_id, vm_id, generation).
-- Paid intervals are strictly non-overlapping on [cursor_start_sec, cursor_end_sec)
-- via a GiST exclusion constraint. Free windows (`idle_grace`, `outage`,
-- `save_drain`) record wall-clock bounds with NULL cursors and zero rate so
-- they never advance or overlap the paid ready-second cursor.
CREATE TABLE workspace_meter_intervals (
  tenant_id                 uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  vm_id                     uuid NOT NULL,
  generation                bigint NOT NULL CHECK (generation >= 1),
  transition_id             uuid NOT NULL,
  sponsor_tenant_id         uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  sponsor_user_id           uuid,
  kind                      text NOT NULL CHECK (kind IN ('paid', 'idle_grace', 'outage', 'save_drain')),
  rate_microcredits_per_sec bigint NOT NULL CHECK (rate_microcredits_per_sec >= 0),
  -- Ready-second cursor: populated ONLY for `kind = 'paid'`
  cursor_start_sec          bigint CHECK (cursor_start_sec IS NULL OR cursor_start_sec >= 0),
  cursor_end_sec            bigint CHECK (cursor_end_sec IS NULL OR cursor_end_sec > cursor_start_sec),
  -- Wall-clock bounds: recorded for ALL intervals (incl. outage/save_drain/idle_grace)
  wall_started_at           timestamptz NOT NULL DEFAULT now(),
  wall_ended_at             timestamptz CHECK (wall_ended_at IS NULL OR wall_ended_at >= wall_started_at),
  wall_duration_sec         bigint CHECK (wall_duration_sec IS NULL OR wall_duration_sec >= 0),
  PRIMARY KEY (tenant_id, vm_id, generation, transition_id),
  FOREIGN KEY (tenant_id, vm_id)
    REFERENCES boat_vms (tenant_id, id) ON DELETE CASCADE,
  CHECK (sponsor_tenant_id = tenant_id),
  CHECK (
    (kind = 'paid' AND cursor_start_sec IS NOT NULL AND rate_microcredits_per_sec > 0)
    OR (kind <> 'paid' AND cursor_start_sec IS NULL AND cursor_end_sec IS NULL AND rate_microcredits_per_sec = 0)
  ),
  EXCLUDE USING gist (
    tenant_id WITH =,
    vm_id WITH =,
    generation WITH =,
    int8range(cursor_start_sec, cursor_end_sec, '[)') WITH &&
  ) WHERE (kind = 'paid')
);

CREATE INDEX workspace_meter_intervals_gen
  ON workspace_meter_intervals (tenant_id, vm_id, generation, wall_started_at);
CREATE INDEX workspace_meter_intervals_open_paid
  ON workspace_meter_intervals (tenant_id, vm_id, generation)
  WHERE kind = 'paid' AND cursor_end_sec IS NULL;

ALTER TABLE workspace_meter_intervals ENABLE ROW LEVEL SECURITY;
ALTER TABLE workspace_meter_intervals FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON workspace_meter_intervals
  USING (tenant_id = bp_tenant()) WITH CHECK (tenant_id = bp_tenant());
GRANT SELECT, INSERT, UPDATE, DELETE ON workspace_meter_intervals TO bp_app;

-- ---------------------------------------------- workspace_readiness_attempts
-- Server-issued attempt nonces minted on workspace launch or relay reconnect
-- and invalidated immediately on disconnect. A readiness receipt is only valid
-- while its attempt_nonce is unconsumed and not invalidated.
CREATE TABLE workspace_readiness_attempts (
  tenant_id             uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  vm_id                 uuid NOT NULL,
  generation            bigint NOT NULL CHECK (generation >= 1),
  attempt_nonce         uuid NOT NULL,
  expected_manifest_rev bigint NOT NULL CHECK (expected_manifest_rev >= 0),
  minted_at             timestamptz NOT NULL DEFAULT now(),
  invalidated_at        timestamptz,
  consumed_at           timestamptz,
  PRIMARY KEY (tenant_id, vm_id, generation, attempt_nonce),
  UNIQUE (tenant_id, attempt_nonce),
  FOREIGN KEY (tenant_id, vm_id)
    REFERENCES boat_vms (tenant_id, id) ON DELETE CASCADE
);

CREATE INDEX workspace_readiness_attempts_active
  ON workspace_readiness_attempts (tenant_id, vm_id, generation)
  WHERE invalidated_at IS NULL AND consumed_at IS NULL;

ALTER TABLE workspace_readiness_attempts ENABLE ROW LEVEL SECURITY;
ALTER TABLE workspace_readiness_attempts FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON workspace_readiness_attempts
  USING (tenant_id = bp_tenant()) WITH CHECK (tenant_id = bp_tenant());
GRANT SELECT, INSERT, UPDATE, DELETE ON workspace_readiness_attempts TO bp_app;

-- ---------------------------------------------- workspace_readiness_receipts
-- Generation-scoped readiness receipts accepted over authenticated mTLS.
-- Bound to a server-issued `attempt_nonce` and `tool_ready_ok = true`.
-- The UNIQUE constraint on (tenant_id, vm_id, generation, attempt_nonce)
-- guarantees a nonce can never be replayed.
CREATE TABLE workspace_readiness_receipts (
  tenant_id             uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  vm_id                 uuid NOT NULL,
  generation            bigint NOT NULL CHECK (generation >= 1),
  receipt_id            uuid NOT NULL,
  attempt_nonce         uuid NOT NULL,
  expected_manifest_rev bigint NOT NULL CHECK (expected_manifest_rev >= 0),
  tool_name             text NOT NULL CHECK (length(tool_name) BETWEEN 1 AND 64),
  tool_ready_ok         boolean NOT NULL CHECK (tool_ready_ok = true),
  cert_serial           text NOT NULL CHECK (length(cert_serial) BETWEEN 8 AND 64),
  accepted_at           timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, vm_id, generation, receipt_id),
  UNIQUE (tenant_id, vm_id, generation, attempt_nonce),
  FOREIGN KEY (tenant_id, vm_id, generation, attempt_nonce)
    REFERENCES workspace_readiness_attempts (tenant_id, vm_id, generation, attempt_nonce) ON DELETE CASCADE,
  FOREIGN KEY (tenant_id, vm_id)
    REFERENCES boat_vms (tenant_id, id) ON DELETE CASCADE
);

CREATE INDEX workspace_readiness_receipts_gen
  ON workspace_readiness_receipts (tenant_id, vm_id, generation, accepted_at DESC);

ALTER TABLE workspace_readiness_receipts ENABLE ROW LEVEL SECURITY;
ALTER TABLE workspace_readiness_receipts FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON workspace_readiness_receipts
  USING (tenant_id = bp_tenant()) WITH CHECK (tenant_id = bp_tenant());
GRANT SELECT, INSERT, UPDATE, DELETE ON workspace_readiness_receipts TO bp_app;

-- ---------------------------------------------- workspace_settlement_outbox
-- Transactional outbox for idempotent Stripe credit settlement flush.
-- Each closed paid interval enqueues at most one row keyed by deterministic
-- `(tenant_id, idempotency_key)` so retries never double-bill.
CREATE TABLE workspace_settlement_outbox (
  id                   uuid PRIMARY KEY,
  tenant_id            uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  vm_id                uuid NOT NULL,
  generation           bigint NOT NULL CHECK (generation >= 1),
  transition_id        uuid NOT NULL,
  sponsor_tenant_id    uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  sponsor_user_id      uuid,
  idempotency_key      text NOT NULL CHECK (length(idempotency_key) BETWEEN 8 AND 128),
  ready_seconds        bigint NOT NULL CHECK (ready_seconds >= 0),
  microcredits_charged bigint NOT NULL CHECK (microcredits_charged >= 0),
  status               text NOT NULL DEFAULT 'pending'
                         CHECK (status IN ('pending', 'flushing', 'flushed', 'failed')),
  stripe_usage_record_id text,
  attempt_count        integer NOT NULL DEFAULT 0 CHECK (attempt_count >= 0),
  last_error           text,
  created_at           timestamptz NOT NULL DEFAULT now(),
  flushed_at           timestamptz,
  UNIQUE (tenant_id, idempotency_key),
  CHECK (sponsor_tenant_id = tenant_id),
  FOREIGN KEY (tenant_id, vm_id, generation, transition_id)
    REFERENCES workspace_meter_intervals (tenant_id, vm_id, generation, transition_id) ON DELETE CASCADE,
  FOREIGN KEY (tenant_id, vm_id)
    REFERENCES boat_vms (tenant_id, id) ON DELETE CASCADE
);

CREATE INDEX workspace_settlement_outbox_pending
  ON workspace_settlement_outbox (tenant_id, status, created_at)
  WHERE status IN ('pending', 'failed');

ALTER TABLE workspace_settlement_outbox ENABLE ROW LEVEL SECURITY;
ALTER TABLE workspace_settlement_outbox FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON workspace_settlement_outbox
  USING (tenant_id = bp_tenant()) WITH CHECK (tenant_id = bp_tenant());
GRANT SELECT, INSERT, UPDATE, DELETE ON workspace_settlement_outbox TO bp_app;

-- ------------------------------------------------ workspace_credit_accounts
-- Authoritative per-user credit balance, monthly spend cap, period spend, and
-- active wake reservations for Cloud Workspaces.
CREATE TABLE workspace_credit_accounts (
  tenant_id                      uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  user_id                        uuid NOT NULL,
  balance_microcredits           bigint NOT NULL DEFAULT 0 CHECK (balance_microcredits >= 0),
  monthly_cap_microcredits       bigint CHECK (monthly_cap_microcredits IS NULL OR monthly_cap_microcredits >= 0),
  spent_this_period_microcredits bigint NOT NULL DEFAULT 0 CHECK (spent_this_period_microcredits >= 0),
  reserved_microcredits          bigint NOT NULL DEFAULT 0 CHECK (reserved_microcredits >= 0),
  updated_at                     timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, user_id),
  FOREIGN KEY (tenant_id, user_id)
    REFERENCES users (tenant_id, id) ON DELETE CASCADE,
  CHECK (reserved_microcredits <= balance_microcredits)
);

ALTER TABLE workspace_credit_accounts ENABLE ROW LEVEL SECURITY;
ALTER TABLE workspace_credit_accounts FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON workspace_credit_accounts
  USING (tenant_id = bp_tenant()) WITH CHECK (tenant_id = bp_tenant());
GRANT SELECT, INSERT, UPDATE, DELETE ON workspace_credit_accounts TO bp_app;
