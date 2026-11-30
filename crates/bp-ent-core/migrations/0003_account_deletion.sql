-- Account and workspace deletion (GDPR Art. 17, CCPA, App Store 5.1.1(v)).
--
-- `DELETE /v1/me` removes a person's own data. Where the org still needs a
-- record the person authored (an order, a released part, a review comment:
-- FKs without ON DELETE CASCADE), the user row stays as a tombstone with no
-- personal data: status 'deleted', a synthetic address, no name, no IdP link.
-- A tombstone is final: it can never become active again.
--
-- When the person was the only member, their workspace (tenant) is closed:
-- status 'deleted', slug released, no sign-in. The operator purge
-- `bp_purge_deleted_tenants(days)` (schema owner only, run from
-- infra/ops) then removes the tenant and everything under it, its audit
-- chain included, once the retention window has passed.

ALTER TABLE users DROP CONSTRAINT users_status_check;
ALTER TABLE users ADD CONSTRAINT users_status_check
  CHECK (status IN ('active', 'suspended', 'invited', 'deleted'));
ALTER TABLE users ADD COLUMN deleted_at timestamptz;

ALTER TABLE tenants DROP CONSTRAINT tenants_status_check;
ALTER TABLE tenants ADD CONSTRAINT tenants_status_check
  CHECK (status IN ('active', 'suspended', 'deleted'));
ALTER TABLE tenants ADD COLUMN deleted_at timestamptz;
ALTER TABLE tenants ADD CONSTRAINT tenants_deleted_at
  CHECK ((status = 'deleted') = (deleted_at IS NOT NULL));

-- A deleted user or tenant never comes back (an admin re-activating a
-- tombstone, an SSO login matching it).
CREATE FUNCTION bp_deleted_is_final() RETURNS trigger
  LANGUAGE plpgsql SET search_path = pg_catalog
  AS $$
BEGIN
  IF OLD.status = 'deleted' AND NEW.status IS DISTINCT FROM 'deleted' THEN
    RAISE EXCEPTION 'a deleted account cannot be restored' USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER users_deleted_is_final BEFORE UPDATE OF status ON users
  FOR EACH ROW EXECUTE FUNCTION bp_deleted_is_final();
CREATE TRIGGER tenants_deleted_is_final BEFORE UPDATE OF status ON tenants
  FOR EACH ROW EXECUTE FUNCTION bp_deleted_is_final();

-- The audit chain stays append-only for the application. Only the purge
-- below (schema owner, transaction-local flag) may remove the chain of a
-- tenant that was deleted, and only that tenant's.
CREATE OR REPLACE FUNCTION audit_log_immutable() RETURNS trigger
  LANGUAGE plpgsql SET search_path = pg_catalog
  AS $$
BEGIN
  IF TG_OP = 'DELETE'
     AND current_setting('bp.purge_tenant', true) = OLD.tenant_id::text
     AND current_user <> 'bp_app' THEN
    RETURN OLD;
  END IF;
  RAISE EXCEPTION 'audit_log is append-only';
END $$;

-- Closed workspaces waiting for the purge. Tenant rows are under FORCE RLS
-- (even for their owner), so the purge needs its own list. bp_app may only
-- add to it; the purge re-checks the tenant itself before removing anything.
CREATE TABLE deleted_tenants (
  tenant_id   uuid NOT NULL PRIMARY KEY,
  deleted_at  timestamptz NOT NULL DEFAULT now()
);
ALTER TABLE deleted_tenants ENABLE ROW LEVEL SECURITY;
ALTER TABLE deleted_tenants FORCE ROW LEVEL SECURITY;
-- The app files only its own tenant; the purge (never bp_app) reads them all.
CREATE POLICY tenant_isolation ON deleted_tenants FOR INSERT
  WITH CHECK (tenant_id = bp_tenant());
CREATE POLICY purge_read ON deleted_tenants FOR SELECT
  USING (current_user <> 'bp_app');
CREATE POLICY purge_delete ON deleted_tenants FOR DELETE
  USING (current_user <> 'bp_app');
REVOKE ALL ON deleted_tenants FROM PUBLIC;
GRANT INSERT ON deleted_tenants TO bp_app;

-- Remove tenants deleted more than `days` ago, with all their data. Runs as
-- the schema owner (DATABASE_ADMIN_URL); bp_app cannot execute it.
CREATE FUNCTION bp_purge_deleted_tenants(days integer) RETURNS integer
  LANGUAGE plpgsql SET search_path = public, pg_catalog
  AS $$
DECLARE
  t uuid;
  n integer := 0;
BEGIN
  IF days < 0 THEN
    RAISE EXCEPTION 'days must be >= 0';
  END IF;
  FOR t IN SELECT tenant_id FROM deleted_tenants WHERE deleted_at < now() - make_interval(days => days) ORDER BY tenant_id LOOP
    PERFORM set_config('app.tenant_id', t::text, true);
    IF EXISTS (SELECT 1 FROM tenants WHERE id = t AND status = 'deleted' AND deleted_at < now() - make_interval(days => days)) THEN
      PERFORM set_config('bp.purge_tenant', t::text, true);
      DELETE FROM audit_log WHERE tenant_id = t;
      DELETE FROM tenants WHERE id = t;
      n := n + 1;
      DELETE FROM deleted_tenants WHERE tenant_id = t;
    ELSIF NOT EXISTS (SELECT 1 FROM tenants WHERE id = t) THEN
      DELETE FROM deleted_tenants WHERE tenant_id = t;
    END IF;
  END LOOP;
  PERFORM set_config('bp.purge_tenant', '', true);
  PERFORM set_config('app.tenant_id', '', true);
  RETURN n;
END $$;
REVOKE ALL ON FUNCTION bp_purge_deleted_tenants(integer) FROM PUBLIC;
