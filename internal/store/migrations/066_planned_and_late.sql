-- When a problem was in maintenance, so that an outage that was only partly
-- in a window counts as planned for that part only (to_at empty: until the
-- problem ends). Problems from before keep counting as they did.
CREATE TABLE problem_planned (
    problem_id bigint NOT NULL REFERENCES problems(id) ON DELETE CASCADE,
    from_at    timestamptz NOT NULL,
    to_at      timestamptz,
    PRIMARY KEY (problem_id, from_at)
);
INSERT INTO problem_planned(problem_id, from_at) SELECT id, started_at FROM problems WHERE suppressed = 'maintenance';

-- Series with samples that came after the 5-minute summary of their day was
-- built: it is built again.
CREATE TABLE tsdb_late (
    day       timestamptz NOT NULL,
    series_id int NOT NULL,
    PRIMARY KEY (day, series_id)
);
