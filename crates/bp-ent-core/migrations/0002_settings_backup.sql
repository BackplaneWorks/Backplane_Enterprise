-- Backplane desktop shared-settings backup (one row per user).
-- Holds only the hub's approved shared-settings allowlist (theme, language,
-- quiet hours, notifications, default models, project pins/icons/groups) as
-- `{key: {value, at}}`; the API rejects any other key. Never secrets, paths,
-- ports or machine state. Merged per key, last write wins by `at`.
CREATE TABLE settings_backups (
  tenant_id   uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  user_id     uuid NOT NULL,
  entries     jsonb NOT NULL DEFAULT '{}'::jsonb,
  updated_at  timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, user_id),
  FOREIGN KEY (tenant_id, user_id) REFERENCES users (tenant_id, id) ON DELETE CASCADE
);
ALTER TABLE settings_backups ENABLE ROW LEVEL SECURITY;
ALTER TABLE settings_backups FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON settings_backups
  USING (tenant_id = bp_tenant()) WITH CHECK (tenant_id = bp_tenant());
GRANT SELECT, INSERT, UPDATE, DELETE ON settings_backups TO bp_app;
