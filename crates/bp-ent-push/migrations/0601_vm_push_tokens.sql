-- Push credential for a remote hub (VM).
--
-- A remote hub alerts its person's phones through `POST /v1/push/send`. It
-- must not hold the person's API token to do so (that token can read their
-- vault), so the control plane gives it a credential that can do exactly one
-- thing: send a push to the devices of the person the VM is assigned to.
--
-- A row is valid only while ALL of this still holds (checked at every use,
-- in `bp_ent_push::vm_token`): not revoked, not expired, the VM is running,
-- it was not stopped and started again since (`vm_started_at`), it is still
-- assigned to `user_id` in the same tenure (`assignment_gen`), that person and the workspace are active, and the
-- device certificate it was issued to (`cert_serial`) is unrevoked and
-- unexpired. Only a SHA-256 of the token is stored.
--
-- `vm_id` and `cert_serial` name rows of bp-ent-relay's tables (no foreign
-- key: the crates migrate independently); every use joins them.
CREATE TABLE vm_push_tokens (
  id             uuid PRIMARY KEY,
  tenant_id      uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  vm_id          uuid NOT NULL,
  user_id        uuid NOT NULL,
  cert_serial    text NOT NULL CHECK (length(cert_serial) BETWEEN 8 AND 64),
  vm_started_at  timestamptz NOT NULL,
  -- boat_vms.assignment_gen when issued: A -> B -> A does not bring it back.
  assignment_gen bigint NOT NULL,
  token_hash     bytea NOT NULL UNIQUE CHECK (octet_length(token_hash) = 32),
  created_at     timestamptz NOT NULL DEFAULT now(),
  expires_at     timestamptz NOT NULL,
  last_used_at   timestamptz,
  revoked_at     timestamptz,
  FOREIGN KEY (tenant_id, user_id) REFERENCES users (tenant_id, id) ON DELETE CASCADE
);
CREATE INDEX vm_push_tokens_vm ON vm_push_tokens (tenant_id, vm_id);
ALTER TABLE vm_push_tokens ENABLE ROW LEVEL SECURITY;
ALTER TABLE vm_push_tokens FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON vm_push_tokens
  USING (tenant_id = bp_tenant()) WITH CHECK (tenant_id = bp_tenant());
GRANT SELECT, INSERT, UPDATE, DELETE ON vm_push_tokens TO bp_app;
