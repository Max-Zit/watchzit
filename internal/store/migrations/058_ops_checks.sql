-- When each table of a device was really read: a table that could not be
-- read keeps its old rows, and "at" moves with any of them. Unknown until
-- the next read (every 15 minutes).
ALTER TABLE topo_read ADD COLUMN neighbours_at timestamptz;
ALTER TABLE topo_read ADD COLUMN fdb_at timestamptz;
ALTER TABLE topo_read ADD COLUMN arp_at timestamptz;

-- One action at a time per machine, also when it is there as two devices:
-- machine is a keyed hash of its SSH host key.
ALTER TABLE net_ops ADD COLUMN machine text NOT NULL DEFAULT '';
CREATE UNIQUE INDEX net_ops_machine ON net_ops (machine) WHERE status IN ('queued', 'running') AND machine <> '';
