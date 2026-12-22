-- How a configuration was read (mikrotik, cisco, fortigate, command): the
-- API hides the secrets of a configuration by the rules of its method, and
-- the method of a device can change later. '' = stored before this.
ALTER TABLE config_versions ADD COLUMN method text NOT NULL DEFAULT '';
