-- Per-user seat tiers, org-wide governance hard-denies/caps, and per-user
-- permission overrides. Every table enforces tenant_id RLS for bp_app.

ALTER TABLE users
  ADD COLUMN seat_tier text NOT NULL DEFAULT 'enterprise_full'
  CHECK (seat_tier IN ('enterprise_full', 'bot_only'));

ALTER TABLE tenant_settings
  ADD COLUMN governance_policy jsonb NOT NULL DEFAULT '{}'::jsonb;

CREATE TABLE user_permission_overrides (
  tenant_id   uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  user_id     uuid NOT NULL,
  overrides   jsonb NOT NULL DEFAULT '{}'::jsonb,
  updated_by  uuid,
  updated_at  timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, user_id),
  FOREIGN KEY (tenant_id, user_id) REFERENCES users (tenant_id, id) ON DELETE CASCADE
);

CREATE INDEX user_permission_overrides_tenant ON user_permission_overrides (tenant_id);

ALTER TABLE user_permission_overrides ENABLE ROW LEVEL SECURITY;
ALTER TABLE user_permission_overrides FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON user_permission_overrides
  USING (tenant_id = bp_tenant()) WITH CHECK (tenant_id = bp_tenant());
GRANT SELECT, INSERT, UPDATE, DELETE ON user_permission_overrides TO bp_app;
