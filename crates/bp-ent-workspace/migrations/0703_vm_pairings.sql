-- Pairing a desktop hub with a headless remote hub (VM).
--
-- Two Backplane hubs pair by a code made on one and a check code a person
-- compares on both. A VM has no screen and no shell, so the control plane
-- carries those two short values between the VM and its person's desktop:
--
--   wanted   the VM's person asked to pair (from their desktop)
--   code     the VM deposited a fresh pairing code (sealed)
--   taken    the desktop read the code (it is erased here)
--   check    the desktop deposited the check code its hub showed
--   done     the VM approved the one waiting request with that check code
--
-- One row per VM, minutes-lived. It is bound to the VM's assignment
-- generation and start time: a reassignment or a stop and wake ends it.
-- `vm_id` names a row of bp-ent-relay's `boat_vms` (no foreign key: the
-- crates migrate independently); every use joins it.
CREATE TABLE vm_pairings (
  tenant_id       uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  vm_id           uuid NOT NULL,
  -- A fresh id per ask: every later step names it, so a late answer to an
  -- earlier ask can never advance the one that replaced it.
  id              uuid NOT NULL,
  requested_by    uuid NOT NULL,
  assignment_gen  bigint NOT NULL,
  vm_started_at   timestamptz NOT NULL,
  state           text NOT NULL CHECK (state IN ('wanted', 'code', 'taken', 'check', 'done')),
  code_enc        bytea,
  check_code      text CHECK (check_code IS NULL OR check_code ~ '^[0-9]{4,10}$'),
  created_at      timestamptz NOT NULL DEFAULT now(),
  expires_at      timestamptz NOT NULL,
  PRIMARY KEY (tenant_id, vm_id),
  CHECK ((state = 'code') = (code_enc IS NOT NULL)),
  FOREIGN KEY (tenant_id, requested_by) REFERENCES users (tenant_id, id) ON DELETE CASCADE
);
ALTER TABLE vm_pairings ENABLE ROW LEVEL SECURITY;
ALTER TABLE vm_pairings FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON vm_pairings
  USING (tenant_id = bp_tenant()) WITH CHECK (tenant_id = bp_tenant());
GRANT SELECT, INSERT, UPDATE, DELETE ON vm_pairings TO bp_app;
