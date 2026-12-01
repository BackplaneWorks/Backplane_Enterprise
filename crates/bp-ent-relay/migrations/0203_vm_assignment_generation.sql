-- Every change of who a remote hub (VM) is assigned to gets a number that
-- only goes up. Anything granted to the VM on behalf of its person (vault
-- secret grants, its push credential) records the number it was granted
-- under and is valid only while it is still the current one. Giving the VM
-- to someone else and back therefore never brings an earlier tenure's
-- credentials back: A -> B -> A is a new tenure for A.
--
-- The trigger owns the column: it cannot be set or rewound by an UPDATE
-- (also not by the foreign key's ON DELETE SET NULL, which counts as a
-- change of assignment).
ALTER TABLE boat_vms ADD COLUMN assignment_gen bigint NOT NULL DEFAULT 0;

CREATE FUNCTION bp_vm_assignment_changed() RETURNS trigger
  LANGUAGE plpgsql AS $$
BEGIN
  IF NEW.assigned_user_id IS DISTINCT FROM OLD.assigned_user_id THEN
    NEW.assignment_gen := OLD.assignment_gen + 1;
  ELSE
    NEW.assignment_gen := OLD.assignment_gen;
  END IF;
  RETURN NEW;
END $$;

CREATE TRIGGER boat_vms_assignment_gen BEFORE UPDATE ON boat_vms
  FOR EACH ROW EXECUTE FUNCTION bp_vm_assignment_changed();
