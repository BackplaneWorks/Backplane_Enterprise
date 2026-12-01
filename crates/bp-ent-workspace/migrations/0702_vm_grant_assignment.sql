-- A grant belongs to one tenure of the remote hub's assignment
-- (`boat_vms.assignment_gen` at the time it was made) and delivers only
-- during that tenure. Grants made before this column existed were made
-- under generation 0.
ALTER TABLE vm_secret_grants ADD COLUMN assignment_gen bigint NOT NULL DEFAULT 0;
