-- Persisted per-workspace, per-generation credit reservations so wake and
-- sponsor handoff bind generation advancement, reservation consumption, and
-- metering interval transitions in a single atomic transaction.
--
-- Carries `tenant_id uuid NOT NULL`, composite tenant FKs,
-- `CHECK (sponsor_tenant_id = tenant_id)`, ENABLE+FORCE ROW LEVEL SECURITY,
-- `bp_tenant()` policy, and `bp_app` grants.

CREATE TABLE workspace_generation_reservations (
  id                    uuid PRIMARY KEY,
  tenant_id             uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  vm_id                 uuid NOT NULL,
  generation            bigint NOT NULL CHECK (generation >= 1),
  sponsor_tenant_id     uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  sponsor_user_id       uuid NOT NULL,
  reserved_microcredits bigint NOT NULL CHECK (reserved_microcredits > 0),
  status                text NOT NULL DEFAULT 'active'
                          CHECK (status IN ('active', 'released', 'settled')),
  created_at            timestamptz NOT NULL DEFAULT now(),
  released_at           timestamptz,
  CHECK (sponsor_tenant_id = tenant_id),
  FOREIGN KEY (tenant_id, vm_id)
    REFERENCES boat_vms (tenant_id, id) ON DELETE CASCADE,
  FOREIGN KEY (tenant_id, sponsor_user_id)
    REFERENCES users (tenant_id, id) ON DELETE CASCADE
);

-- At most one active reservation per workspace generation.
CREATE UNIQUE INDEX workspace_gen_res_one_active
  ON workspace_generation_reservations (tenant_id, vm_id, generation)
  WHERE status = 'active';

CREATE INDEX workspace_gen_res_sponsor
  ON workspace_generation_reservations (tenant_id, sponsor_user_id, status);

ALTER TABLE workspace_generation_reservations ENABLE ROW LEVEL SECURITY;
ALTER TABLE workspace_generation_reservations FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON workspace_generation_reservations
  USING (tenant_id = bp_tenant()) WITH CHECK (tenant_id = bp_tenant());
GRANT SELECT, INSERT, UPDATE, DELETE ON workspace_generation_reservations TO bp_app;
