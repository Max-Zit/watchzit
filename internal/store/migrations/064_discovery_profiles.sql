-- The SNMP profiles the scans of a discovery range try, chosen by an
-- administrator. NULL: the default (from the console all of them, from a
-- remote collector those of the devices it runs).
ALTER TABLE discovery_ranges ADD COLUMN snmp_profiles bigint[];
