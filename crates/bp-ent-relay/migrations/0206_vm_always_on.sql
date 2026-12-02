-- A Cloud Hub that hosts something which must answer with nobody connected
-- (a person's Uberbot, a schedule) is marked always-on: the idle sweep leaves
-- it running. The monthly minute cap and the compute gate still stop it.
-- Desktop machines never carry the flag.
ALTER TABLE boat_vms ADD COLUMN always_on boolean NOT NULL DEFAULT false;
ALTER TABLE boat_vms ADD CONSTRAINT boat_vms_always_on_cloud
  CHECK (NOT always_on OR kind = 'cloud');
