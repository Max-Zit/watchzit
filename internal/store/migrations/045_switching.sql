-- Spanning tree, port security, access points of wireless controllers and
-- the clock of devices (1.6.0).

-- Spanning tree as a switch reports it: one row per tree (vlan_id 0 is the
-- single tree of STP / RSTP / MST instance 0, other numbers are the VLANs
-- of Cisco PVST+ / Rapid PVST+) …
CREATE TABLE device_stp (
    device_id   bigint NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    vlan_id     integer NOT NULL DEFAULT 0,
    protocol    text NOT NULL DEFAULT '',
    bridge_id   text NOT NULL DEFAULT '',
    root_id     text NOT NULL DEFAULT '',
    root_port   integer NOT NULL DEFAULT 0, -- ifIndex, 0 = this switch is the root
    root_cost   integer NOT NULL DEFAULT 0,
    top_changes bigint NOT NULL DEFAULT 0,
    last_change timestamptz,
    updated_at  timestamptz NOT NULL,
    PRIMARY KEY (device_id, vlan_id)
);

-- … and the role and state of each port in each tree.
CREATE TABLE device_stp_ports (
    device_id bigint NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    vlan_id   integer NOT NULL DEFAULT 0,
    if_index  integer NOT NULL,
    role      text NOT NULL DEFAULT '', -- root, designated, alternate, backup, disabled
    state     text NOT NULL DEFAULT '', -- forwarding, discarding, learning, listening, disabled, broken
    PRIMARY KEY (device_id, vlan_id, if_index)
);

-- Port security per port (Cisco, ArubaOS-Switch, Aruba CX, FortiSwitch,
-- MikroTik): the violation counter is kept to see how many are new.
CREATE TABLE port_security (
    device_id  bigint NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    port       text NOT NULL,
    if_index   integer NOT NULL DEFAULT 0,
    source     text NOT NULL DEFAULT '',
    status     text NOT NULL DEFAULT '', -- secure, down, shutdown, unauthorized
    max_macs   integer NOT NULL DEFAULT 0,
    cur_macs   integer NOT NULL DEFAULT 0,
    violations bigint NOT NULL DEFAULT 0,
    last_mac   text NOT NULL DEFAULT '',
    action     text NOT NULL DEFAULT '', -- shutdown, restrict, protect, …
    updated_at timestamptz NOT NULL,
    PRIMARY KEY (device_id, port)
);

-- Access points a wireless controller manages. An access point the
-- controller no longer lists stays as down until it is removed here.
CREATE TABLE wireless_aps (
    controller_id bigint NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    mac        text NOT NULL,
    name       text NOT NULL DEFAULT '',
    model      text NOT NULL DEFAULT '',
    address    text NOT NULL DEFAULT '',
    up         boolean NOT NULL DEFAULT true,
    clients    integer NOT NULL DEFAULT 0,
    channels   text NOT NULL DEFAULT '',
    device_id  bigint REFERENCES devices(id) ON DELETE SET NULL,
    first_seen timestamptz NOT NULL,
    last_seen  timestamptz NOT NULL,
    PRIMARY KEY (controller_id, mac)
);

-- agents report their clock offset from now on
INSERT INTO series (check_id, metric, unit)
    SELECT c.id, 'clock_offset_s', 's' FROM checks c
    WHERE c.type = 'agent' AND NOT EXISTS (SELECT 1 FROM series s WHERE s.check_id = c.id AND s.metric = 'clock_offset_s');

INSERT INTO triggers (name, kind, check_types, metric, op, threshold, for_s, severity) VALUES
    ('Clock off',                         'metric', '{snmp_clock,ntp,agent}', 'clock_offset_s', '>', 5,  300, 'warning'),
    ('Clock far off',                     'metric', '{snmp_clock,ntp,agent}', 'clock_offset_s', '>', 60, 300, 'critical'),
    ('Spanning tree root bridge changed', 'metric', '{snmp_stp}', 'root_changed', '>', 0, 0, 'warning'),
    ('Many spanning tree changes',        'metric', '{snmp_stp}', 'topology_changes', '>', 10, 0, 'warning'),
    ('Port security violation',           'metric', '{snmp_portsec,port_security}', 'new_violations', '>', 0, 0, 'warning'),
    ('Port shut down by port security',   'metric', '{snmp_portsec,port_security}', 'ports_shutdown', '>', 0, 0, 'critical'),
    ('Access point down',                 'metric', '{snmp_wlc,wireless}', 'aps_down', '>', 0, 120, 'warning');

-- What network captures showed (the files are not kept): hosts, LLDP / CDP
-- neighbours, spanning tree roots and the gateway; several captures add up
-- until an administrator clears the list.
CREATE TABLE capture_findings (
    kind       text NOT NULL, -- host, neighbour, root, gateway
    key        text NOT NULL,
    data       jsonb NOT NULL,
    first_seen timestamptz NOT NULL,
    last_seen  timestamptz NOT NULL,
    PRIMARY KEY (kind, key)
);
