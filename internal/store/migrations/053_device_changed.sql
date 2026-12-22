-- When the description of a device last changed, for API clients that keep a
-- copy (GET /api/v1/devices?changed_since=). It counts what a person or an
-- inventory reading changes: name, address, kind, group (also its name),
-- parent, paused, maker, model, serial number and firmware. It does not
-- count the state of the device and its checks, which change all the time.
-- Triggers, so no way of changing a device can be forgotten.
ALTER TABLE devices ADD COLUMN changed_at timestamptz NOT NULL DEFAULT clock_timestamp();

CREATE OR REPLACE FUNCTION wz_device_changed() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF (NEW.name, NEW.address, NEW.kind, NEW.group_id, NEW.parent_id, NEW.paused,
        NEW.facts->'vendor', NEW.facts->'model', NEW.facts->'serial', NEW.facts->'firmware', NEW.facts->'units',
        NEW.agent_inventory->'vendor', NEW.agent_inventory->'model', NEW.agent_inventory->'serial')
       IS DISTINCT FROM
       (OLD.name, OLD.address, OLD.kind, OLD.group_id, OLD.parent_id, OLD.paused,
        OLD.facts->'vendor', OLD.facts->'model', OLD.facts->'serial', OLD.facts->'firmware', OLD.facts->'units',
        OLD.agent_inventory->'vendor', OLD.agent_inventory->'model', OLD.agent_inventory->'serial')
    THEN
        NEW.changed_at := clock_timestamp();
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER devices_changed BEFORE UPDATE OF name, address, kind, group_id, parent_id, paused, facts, agent_inventory ON devices FOR EACH ROW EXECUTE FUNCTION wz_device_changed();

CREATE OR REPLACE FUNCTION wz_group_renamed() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    UPDATE devices SET changed_at = clock_timestamp() WHERE group_id = NEW.id;
    RETURN NULL;
END $$;
CREATE TRIGGER device_groups_renamed AFTER UPDATE OF name ON device_groups FOR EACH ROW
    WHEN (OLD.name IS DISTINCT FROM NEW.name) EXECUTE FUNCTION wz_group_renamed();
