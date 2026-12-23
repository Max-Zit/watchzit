-- FullZit connections (CONNECT v1): an administrator allows a central
-- console once and the two servers exchange the tokens by themselves.
-- unseen_by: administrators who have not been told about it yet.
CREATE TABLE connections (
    id          bigserial PRIMARY KEY,
    origin      text NOT NULL UNIQUE,
    host        text NOT NULL,
    approved_by text NOT NULL,
    unseen_by   bigint[] NOT NULL DEFAULT '{}',
    created_at  timestamptz NOT NULL,
    updated_at  timestamptz NOT NULL
);

-- The tokens of a connection are ordinary API tokens of the administrator
-- who allowed it, one of each kind. A renewal keeps the record (and with it
-- idempotency keys, limits and queued actions) and changes the secret.
ALTER TABLE api_tokens
    ADD COLUMN connection_id bigint REFERENCES connections(id) ON DELETE CASCADE,
    ADD COLUMN kind text NOT NULL DEFAULT '',
    ADD CONSTRAINT api_tokens_kind CHECK (kind IN ('', 'read', 'action') AND (kind = '') = (connection_id IS NULL)),
    ADD CONSTRAINT api_tokens_connection UNIQUE (connection_id, kind);

-- One-time codes between "Allow" and the exchange; only the hash is stored.
CREATE TABLE connect_codes (
    code_hash     text PRIMARY KEY,
    approver      bigint NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    redirect_uri  text NOT NULL,
    origin        text NOT NULL,
    host          text NOT NULL,
    challenge     text NOT NULL,
    actions       boolean NOT NULL,
    ops           boolean NOT NULL,
    created_at    timestamptz NOT NULL,
    expires_at    timestamptz NOT NULL,
    used_at       timestamptz,
    connection_id bigint REFERENCES connections(id) ON DELETE CASCADE,
    CHECK (actions OR NOT ops)
);
