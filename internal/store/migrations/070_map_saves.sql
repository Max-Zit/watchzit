-- How often a person saved the map: an editor says which state it started
-- from, so two people do not overwrite each other's work without a word.
-- What the map adds by itself does not count.
ALTER TABLE maps ADD COLUMN saves bigint NOT NULL DEFAULT 0;
