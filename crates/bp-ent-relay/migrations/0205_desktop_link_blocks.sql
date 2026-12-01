-- An Unlink pressed in the portal has to stick: without a record of it the
-- desktop hub, still signed in, would link itself straight back.
--
-- `device_id <> ''`: the owner unlinked that one desktop hub; it stays
--   unlinked until the owner asks for it again on that desktop.
-- `device_id = ''`:  an admin unlinked the person's desktop hub; that person
--   links no desktop hub in this workspace until an admin allows it again.

CREATE TABLE desktop_link_blocks (
  tenant_id   uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  user_id     uuid NOT NULL,
  device_id   text NOT NULL DEFAULT ''
                CHECK (device_id = '' OR device_id ~ '^[A-Za-z0-9_-]{16,64}$'),
  blocked_by  text NOT NULL CHECK (blocked_by IN ('owner', 'admin')),
  created_by  uuid NOT NULL,
  created_at  timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, user_id, device_id),
  CHECK ((blocked_by = 'admin') = (device_id = '')),
  FOREIGN KEY (tenant_id, user_id) REFERENCES users (tenant_id, id) ON DELETE CASCADE
);
ALTER TABLE desktop_link_blocks ENABLE ROW LEVEL SECURITY;
ALTER TABLE desktop_link_blocks FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON desktop_link_blocks
  USING (tenant_id = bp_tenant()) WITH CHECK (tenant_id = bp_tenant());
GRANT SELECT, INSERT, UPDATE, DELETE ON desktop_link_blocks TO bp_app;
