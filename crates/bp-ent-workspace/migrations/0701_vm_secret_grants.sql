-- Credential handoff to a remote hub (a VM).
--
-- A grant says: "this remote hub may fetch this vault secret". It is made by a
-- person who can use the remote hub AND can reveal the secret, and it only keeps
-- working while both stay true (checked again at every sync). The value
-- itself stays in `vault_secrets`, envelope-encrypted; nothing secret is
-- stored here. Deleting the secret or the person removes the grant. `vm_id`
-- names a row of `boat_vms` (bp-ent-relay's table, so no foreign key here:
-- the two crates migrate independently); every read joins it, so a grant
-- for a remote hub that is gone or terminated delivers nothing.
ALTER TABLE vault_secrets ADD CONSTRAINT vault_secrets_tenant_id_id UNIQUE (tenant_id, id);

CREATE TABLE vm_secret_grants (
  tenant_id       uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  vm_id           uuid NOT NULL,
  secret_id       uuid NOT NULL,
  granted_by      uuid NOT NULL,
  created_at      timestamptz NOT NULL DEFAULT now(),
  -- What the remote hub last fetched (for "delivered" in the UI). Not a secret.
  synced_version  integer,
  synced_at       timestamptz,
  PRIMARY KEY (tenant_id, vm_id, secret_id),
  -- Composite, so a grant can never point at another tenant's secret.
  FOREIGN KEY (tenant_id, secret_id) REFERENCES vault_secrets (tenant_id, id) ON DELETE CASCADE,
  FOREIGN KEY (tenant_id, granted_by) REFERENCES users (tenant_id, id) ON DELETE CASCADE
);
CREATE INDEX vm_secret_grants_secret ON vm_secret_grants (tenant_id, secret_id);
ALTER TABLE vm_secret_grants ENABLE ROW LEVEL SECURITY;
ALTER TABLE vm_secret_grants FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON vm_secret_grants
  USING (tenant_id = bp_tenant()) WITH CHECK (tenant_id = bp_tenant());
GRANT SELECT, INSERT, UPDATE, DELETE ON vm_secret_grants TO bp_app;
