-- incomplete: the device did not send its configuration to the end; such a
-- version is kept for people, nothing else relies on it.
ALTER TABLE config_versions ADD COLUMN incomplete boolean NOT NULL DEFAULT false;

-- The day of the last nightly run of each device, so that a night cut by a
-- restart goes on with the devices that are left.
ALTER TABLE device_backup ADD COLUMN last_night text NOT NULL DEFAULT '';
