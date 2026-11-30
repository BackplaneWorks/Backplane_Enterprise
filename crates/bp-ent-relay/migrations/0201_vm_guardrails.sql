-- Boat VM cost guardrails (bp-ent-relay).
--
-- Per-tenant override of the hard monthly VM-minute cap. Without a row the
-- server default (BP_VM_MONTHLY_MINUTE_CAP) applies. Operators set it (as the
-- schema owner); the app role may only read it, so a tenant admin can never
-- lift their own cap through the API.
CREATE TABLE boat_vm_quotas (
  tenant_id           uuid PRIMARY KEY REFERENCES tenants(id) ON DELETE CASCADE,
  monthly_minute_cap  bigint CHECK (monthly_minute_cap IS NULL OR monthly_minute_cap BETWEEN 0 AND 10000000),
  updated_at          timestamptz NOT NULL DEFAULT now()
);
ALTER TABLE boat_vm_quotas ENABLE ROW LEVEL SECURITY;
ALTER TABLE boat_vm_quotas FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON boat_vm_quotas
  USING (tenant_id = bp_tenant()) WITH CHECK (tenant_id = bp_tenant());
GRANT SELECT ON boat_vm_quotas TO bp_app;

-- The cap and the reconciler both scan the month's finished runs by stop time.
CREATE INDEX boat_vm_usage_tenant_stopped ON boat_vm_usage_records (tenant_id, stopped_at);
