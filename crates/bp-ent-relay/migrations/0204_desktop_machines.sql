-- Desktop hubs as machines (auto-link, behind BP_ENT_DESKTOP_AUTOLINK).
--
-- A signed-in person's own desktop hub can register itself as a machine
-- assigned to that person. It shares the device-cert and tunnel tables with
-- cloud VMs, but is never provisioned, never metered and never idle-stopped:
-- `kind = 'desktop'` rows keep `started_at` NULL for their whole life.

ALTER TABLE boat_vms ADD COLUMN kind text NOT NULL DEFAULT 'cloud'
  CHECK (kind IN ('cloud', 'desktop'));

-- Random id the desktop hub generates once and keeps; the same hub linking
-- again lands on the same row.
ALTER TABLE boat_vms ADD COLUMN device_id text
  CHECK (device_id IS NULL OR device_id ~ '^[A-Za-z0-9_-]{16,64}$');

-- The `auth_tokens.id` of the sign-in that linked the machine last. The
-- tunnel lives only while that sign-in does.
ALTER TABLE boat_vms ADD COLUMN link_token_id uuid;

ALTER TABLE boat_vms ADD CONSTRAINT boat_vms_desktop_shape CHECK (
  (kind = 'cloud' AND device_id IS NULL AND link_token_id IS NULL)
  OR (kind = 'desktop' AND device_id IS NOT NULL AND started_at IS NULL)
);

-- One live row per device in a tenant: a device id that belongs to one
-- person can never be bound to another.
CREATE UNIQUE INDEX boat_vms_desktop_device ON boat_vms (tenant_id, device_id)
  WHERE kind = 'desktop' AND state <> 'terminated';
