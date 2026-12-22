-- Network actions from the API (switch a port off or on, restart, update
-- RouterOS): per device the switch that allows them and an optional login
-- that may write (secret sealed) …
CREATE TABLE device_ops_access (
    device_id bigint PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
    allowed   boolean NOT NULL DEFAULT false,
    username  text NOT NULL DEFAULT '',
    secret    text NOT NULL DEFAULT ''
);

-- … and every action. A login sent with a request is never stored, only
-- that there was one. safety is what may still be on the device (written
-- before it is put there). The rows outlive the device: they count for the
-- limit per hour.
CREATE TABLE net_ops (
    id          bigserial PRIMARY KEY,
    device_id   bigint REFERENCES devices(id) ON DELETE SET NULL,
    device      text NOT NULL,
    op          text NOT NULL,
    params      jsonb NOT NULL DEFAULT '{}',
    status      text NOT NULL DEFAULT 'queued' CHECK (status IN ('queued', 'running', 'done', 'failed', 'reverted', 'interrupted')),
    result      text NOT NULL DEFAULT '',
    log         jsonb NOT NULL DEFAULT '[]',
    safety      text NOT NULL DEFAULT '',
    own_login   boolean NOT NULL DEFAULT false,
    username    text NOT NULL DEFAULT '',
    token_id    bigint NOT NULL DEFAULT 0,
    token_name  text NOT NULL DEFAULT '',
    ip          text NOT NULL DEFAULT '',
    idem_key    text NOT NULL DEFAULT '',
    created_at  timestamptz NOT NULL,
    started_at  timestamptz,
    finished_at timestamptz
);
-- one action per device at a time
CREATE UNIQUE INDEX net_ops_active ON net_ops (device_id) WHERE status IN ('queued', 'running');
CREATE INDEX net_ops_device ON net_ops (device_id, id DESC);
CREATE INDEX net_ops_created ON net_ops (created_at);
