-- An API token may start network actions only when that was chosen at its
-- creation; existing tokens may not.
ALTER TABLE api_tokens ADD COLUMN ops boolean NOT NULL DEFAULT false;
ALTER TABLE api_tokens ADD CONSTRAINT api_tokens_ops CHECK (NOT ops OR role IN ('admin', 'operator'));
