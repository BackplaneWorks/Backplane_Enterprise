-- Closes the Cloud Workspace credit loop.
--
-- Before this migration nothing funded `workspace_credit_accounts` and nothing
-- debited it: closed paid intervals only enqueued `workspace_settlement_outbox`
-- and a sleeping workspace returned its whole reservation. This adds
--   * `workspace_credit_grants`: the audited, idempotent, additive record of
--     every credit that enters (or is clawed back from) an account,
--   * `settled_microcredits` on a generation reservation: the part of the
--     reservation already converted into spend, so a release returns only the
--     unsettled remainder,
--   * `microcredits_debited` on the outbox: what the enqueueing transaction
--     actually took from the sponsor's balance (exactly once per interval),
--   * `period_started_at` on an account so `spent_this_period_microcredits`
--     rolls over each calendar month (UTC).

ALTER TABLE workspace_generation_reservations
  ADD COLUMN settled_microcredits bigint NOT NULL DEFAULT 0
    CHECK (settled_microcredits >= 0 AND settled_microcredits <= reserved_microcredits);

ALTER TABLE workspace_settlement_outbox
  ADD COLUMN microcredits_debited bigint NOT NULL DEFAULT 0
    CHECK (microcredits_debited >= 0 AND microcredits_debited <= microcredits_charged);

ALTER TABLE workspace_credit_accounts
  ADD COLUMN period_started_at timestamptz NOT NULL
    DEFAULT (date_trunc('month', now() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC');

-- -------------------------------------------------- workspace_credit_grants
CREATE TABLE workspace_credit_grants (
  id              uuid PRIMARY KEY,
  tenant_id       uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  user_id         uuid NOT NULL,
  -- Positive adds credits; negative is an administrative clawback.
  microcredits    bigint NOT NULL CHECK (microcredits <> 0),
  kind            text NOT NULL CHECK (kind IN ('admin_grant', 'plan_included', 'purchase')),
  reason          text CHECK (reason IS NULL OR length(reason) <= 500),
  granted_by      uuid,
  idempotency_key text NOT NULL CHECK (length(idempotency_key) BETWEEN 8 AND 128),
  created_at      timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, idempotency_key),
  FOREIGN KEY (tenant_id, user_id)
    REFERENCES users (tenant_id, id) ON DELETE CASCADE
);

CREATE INDEX workspace_credit_grants_user
  ON workspace_credit_grants (tenant_id, user_id, created_at DESC);

ALTER TABLE workspace_credit_grants ENABLE ROW LEVEL SECURITY;
ALTER TABLE workspace_credit_grants FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON workspace_credit_grants
  USING (tenant_id = bp_tenant()) WITH CHECK (tenant_id = bp_tenant());
-- Append-only for the application role: a grant is never edited or removed.
GRANT SELECT, INSERT ON workspace_credit_grants TO bp_app;
