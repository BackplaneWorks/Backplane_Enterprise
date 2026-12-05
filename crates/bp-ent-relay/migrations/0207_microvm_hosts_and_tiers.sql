-- MicroVM Bot Home host inventory and Cloud Workspace tier/generation metadata.
--
-- `boat_vms` gains tier, architecture, host placement, S3 manifest revision,
-- and workspace generation columns.
-- `microvm_hosts` is strictly operator/scheduler-only: `bp_app` has zero
-- privileges on it and its forced RLS policies explicitly exclude `bp_app`.

DO $$
BEGIN
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'bp_scheduler') THEN
    CREATE ROLE bp_scheduler NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
  END IF;
EXCEPTION
  WHEN duplicate_object OR unique_violation THEN
    NULL;
END $$;

REVOKE CREATE ON SCHEMA public FROM bp_scheduler;
GRANT USAGE ON SCHEMA public TO bp_scheduler;

ALTER TABLE boat_vms
  ADD COLUMN vm_tier text NOT NULL DEFAULT 'cloud_workspace'
    CHECK (vm_tier IN ('bot_home', 'cloud_workspace', 'desktop')),
  ADD COLUMN arch text NOT NULL DEFAULT 'x86_64'
    CHECK (arch IN ('x86_64', 'arm64')),
  ADD COLUMN host_id uuid,
  ADD COLUMN s3_manifest_rev bigint NOT NULL DEFAULT 0 CHECK (s3_manifest_rev >= 0),
  ADD COLUMN workspace_generation bigint NOT NULL DEFAULT 1 CHECK (workspace_generation >= 1);

CREATE INDEX boat_vms_tier_arch ON boat_vms (tenant_id, vm_tier, arch);

-- Operator/scheduler-only Firecracker host inventory: ZERO grants to `bp_app`!
CREATE TABLE microvm_hosts (
  id                  uuid PRIMARY KEY,
  aws_instance_id     text NOT NULL UNIQUE,
  az                  text NOT NULL,
  instance_type       text NOT NULL,
  arch                text NOT NULL CHECK (arch IN ('x86_64', 'arm64')),
  nested_virt         boolean NOT NULL DEFAULT true,
  total_ram_mib       integer NOT NULL CHECK (total_ram_mib > 0),
  allocated_ram_mib   integer NOT NULL DEFAULT 0 CHECK (allocated_ram_mib >= 0),
  max_vms             integer NOT NULL CHECK (max_vms > 0),
  active_vms          integer NOT NULL DEFAULT 0 CHECK (active_vms >= 0),
  state               text NOT NULL DEFAULT 'active'
                        CHECK (state IN ('provisioning', 'active', 'draining', 'terminated')),
  created_at          timestamptz NOT NULL DEFAULT now(),
  CHECK (allocated_ram_mib <= total_ram_mib),
  CHECK (active_vms <= max_vms)
);

CREATE INDEX microvm_hosts_sched ON microvm_hosts (state, arch, az);

ALTER TABLE microvm_hosts ENABLE ROW LEVEL SECURITY;
ALTER TABLE microvm_hosts FORCE ROW LEVEL SECURITY;

CREATE POLICY scheduler_select ON microvm_hosts FOR SELECT
  USING (current_user <> 'bp_app');
CREATE POLICY scheduler_insert ON microvm_hosts FOR INSERT
  WITH CHECK (current_user <> 'bp_app');
CREATE POLICY scheduler_update ON microvm_hosts FOR UPDATE
  USING (current_user <> 'bp_app')
  WITH CHECK (current_user <> 'bp_app');
CREATE POLICY scheduler_delete ON microvm_hosts FOR DELETE
  USING (current_user <> 'bp_app');

REVOKE ALL ON microvm_hosts FROM PUBLIC;
REVOKE ALL ON microvm_hosts FROM bp_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON microvm_hosts TO bp_scheduler;
