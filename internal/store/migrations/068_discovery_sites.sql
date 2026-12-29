-- Two sites can use the same private network: a range and a found host are
-- one per site (the console's own network, or that of a remote collector).
-- With the collector's device its ranges and hosts go, too: nobody else can
-- reach that network under these addresses.
ALTER TABLE discovery_ranges DROP CONSTRAINT discovery_ranges_cidr_key;
CREATE UNIQUE INDEX discovery_ranges_site ON discovery_ranges (cidr, COALESCE(collector_id, 0));
ALTER TABLE discovery_ranges DROP CONSTRAINT discovery_ranges_collector_id_fkey;
ALTER TABLE discovery_ranges ADD CONSTRAINT discovery_ranges_collector_id_fkey FOREIGN KEY (collector_id) REFERENCES devices(id) ON DELETE CASCADE;

ALTER TABLE discovered_hosts DROP CONSTRAINT discovered_hosts_pkey;
CREATE UNIQUE INDEX discovered_hosts_site ON discovered_hosts (address, COALESCE(collector_id, 0));
ALTER TABLE discovered_hosts DROP CONSTRAINT discovered_hosts_collector_id_fkey;
ALTER TABLE discovered_hosts ADD CONSTRAINT discovered_hosts_collector_id_fkey FOREIGN KEY (collector_id) REFERENCES devices(id) ON DELETE CASCADE;
