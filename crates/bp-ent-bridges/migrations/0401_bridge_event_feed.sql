-- Bridge event feed (bp-ent-bridges): the position of each tenant's outbound
-- feed in its audit log. The feed turns audited product events (a revision
-- released, an order's status changed) into outbound bridge deliveries, so
-- the audit log is the one transactional source and no producer has to know
-- that bridges exist.

CREATE TABLE bridge_event_cursors (
  tenant_id   uuid PRIMARY KEY REFERENCES tenants(id) ON DELETE CASCADE,
  -- Every audit_log row with seq <= last_seq has been considered.
  last_seq    bigint NOT NULL DEFAULT 0 CHECK (last_seq >= 0),
  updated_at  timestamptz NOT NULL DEFAULT now()
);
-- Begin at the committed audit head for each existing tenant. Fail the
-- migration if the migration role cannot read the complete audit history.
SET LOCAL row_security = off;
INSERT INTO bridge_event_cursors (tenant_id, last_seq)
SELECT t.id, COALESCE((SELECT max(a.seq) FROM audit_log a WHERE a.tenant_id = t.id), 0)
FROM tenants t;

ALTER TABLE bridge_event_cursors ENABLE ROW LEVEL SECURITY;
ALTER TABLE bridge_event_cursors FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON bridge_event_cursors
  USING (tenant_id = bp_tenant()) WITH CHECK (tenant_id = bp_tenant());
GRANT SELECT, INSERT, UPDATE ON bridge_event_cursors TO bp_app;
