-- Messages for notification channels wait here, in order and per channel,
-- until they were sent or given up: a restart loses none. event is what the
-- message says; problem_id is empty for events about no stored problem.
CREATE TABLE notify_queue (
    id         bigserial PRIMARY KEY,
    channel_id bigint NOT NULL REFERENCES notify_channels(id) ON DELETE CASCADE,
    problem_id bigint,
    resolved   boolean NOT NULL,
    event      json NOT NULL,
    created_at timestamptz NOT NULL
);
CREATE INDEX notify_queue_channel ON notify_queue (channel_id, id);
CREATE UNIQUE INDEX notify_queue_once ON notify_queue (channel_id, problem_id, resolved);

-- A problem that was told and is resolved, while "resolved" is not queued
-- yet (written together with resolved_at).
ALTER TABLE problems ADD COLUMN resolve_untold boolean NOT NULL DEFAULT false;
CREATE INDEX problems_resolve_untold ON problems (resolved_at) WHERE resolve_untold;

-- Older errors may show the whole address of a channel, which holds its key.
UPDATE notify_channels SET last_error = '' WHERE last_error LIKE '%/%';
