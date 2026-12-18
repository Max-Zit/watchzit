-- Answers of API requests sent with an Idempotency-Key, per token, kept for
-- 24 hours: a retry with the same key gets the same answer instead of doing
-- the change again. status 0 = the first request is still running.
CREATE TABLE api_idempotency (
    token_id     bigint NOT NULL REFERENCES api_tokens(id) ON DELETE CASCADE,
    key          text NOT NULL,
    request_hash text NOT NULL,
    status       integer NOT NULL DEFAULT 0,
    body         bytea NOT NULL DEFAULT '',
    created_at   timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (token_id, key)
);
CREATE INDEX api_idempotency_created ON api_idempotency (created_at);
