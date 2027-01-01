-- The disk of a Cloud Hub, as far as the server knows it (docs/HUB_DISK_BACKUP.md).
--
-- launched_at: when a machine, and so a disk, was last made for the hub. A hub
-- that had one is not launched again with an empty disk while backups are on.
--
-- restore_image_id: an operator registers a snapshot of the hub's disk as a
-- machine image and names it here; the next start launches from it, and it is
-- cleared once the machine exists. The server refuses an image that is not
-- tagged with this tenant, this hub and its present assignment_gen.
--
-- A table of its own: a start holds the boat_vms row locked while the
-- provisioner writes this in a transaction of its own.
CREATE TABLE boat_vm_disks (
  tenant_id         uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  vm_id             uuid NOT NULL,
  launched_at       timestamptz,
  restore_image_id  text CHECK (restore_image_id IS NULL OR restore_image_id ~ '^ami-[0-9a-f]{8,32}$'),
  PRIMARY KEY (tenant_id, vm_id),
  FOREIGN KEY (tenant_id, vm_id) REFERENCES boat_vms (tenant_id, id) ON DELETE CASCADE
);
ALTER TABLE boat_vm_disks ENABLE ROW LEVEL SECURITY;
ALTER TABLE boat_vm_disks FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON boat_vm_disks
  USING (tenant_id = bp_tenant()) WITH CHECK (tenant_id = bp_tenant());
GRANT SELECT, INSERT, UPDATE ON boat_vm_disks TO bp_app;
