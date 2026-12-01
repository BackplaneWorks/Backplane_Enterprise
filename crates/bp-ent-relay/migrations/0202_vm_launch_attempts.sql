-- Persistent pending EC2 launch attempts (bp-ent-relay).
-- Survives process restart/failover after either an ambiguous EC2 RunInstances
-- response OR a RunInstances success before durable state convergence/commit.
-- Enrollment token is sealed with the tenant's EnvelopeCipher; token_expires_at
-- tracks only enrollment token validity while the launch attempt row itself
-- remains until EC2 outcome is reconciled (running/stopped/terminated).
CREATE TABLE boat_vm_launch_attempts (
  tenant_id            uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  vm_id                uuid NOT NULL,
  client_token         uuid NOT NULL,
  enrollment_token_enc bytea NOT NULL,
  token_hash           bytea NOT NULL CHECK (octet_length(token_hash) = 32),
  token_expires_at     timestamptz NOT NULL,
  instance_id          text CHECK (
                         instance_id IS NULL
                         OR (length(instance_id) BETWEEN 3 AND 64 AND instance_id LIKE 'i-%')
                       ),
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
