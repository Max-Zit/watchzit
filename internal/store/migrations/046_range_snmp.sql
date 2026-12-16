-- A discovery scan tries the passwords of every SNMP profile on each
-- address of its range; only ranges an administrator added do that.
ALTER TABLE discovery_ranges ADD COLUMN snmp boolean NOT NULL DEFAULT true;
