-- Persistent pending EC2 launch attempts (bp-ent-relay).
-- Survives process restart/failover after an ambiguous EC2 RunInstances
-- response so retries reuse the exact ClientToken and enrollment payload
-- until reconciled. Enrollment token is sealed with the tenant's EnvelopeCipher.
CREATE TABLE boat_vm_launch_attempts (
  tenant_id            uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  vm_id                uuid NOT NULL,
  client_token         uuid NOT NULL,
  enrollment_token_enc bytea NOT NULL,
  token_hash           bytea NOT NULL CHECK (octet_length(token_hash) = 32),
  expires_at           timestamptz NOT NULL,
  created_at           timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, vm_id),
  FOREIGN KEY (tenant_id, vm_id)
    REFERENCES boat_vms (tenant_id, id) ON DELETE CASCADE
);
ALTER TABLE boat_vm_launch_attempts ENABLE ROW LEVEL SECURITY;
ALTER TABLE boat_vm_launch_attempts FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON boat_vm_launch_attempts
  USING (tenant_id = bp_tenant()) WITH CHECK (tenant_id = bp_tenant());
GRANT SELECT, INSERT, UPDATE, DELETE ON boat_vm_launch_attempts TO bp_app;
