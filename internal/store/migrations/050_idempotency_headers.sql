-- A replayed answer of a keyed API request also carries the Content-Type
-- and Location headers of the first answer.
ALTER TABLE api_idempotency ADD COLUMN content_type text NOT NULL DEFAULT '';
ALTER TABLE api_idempotency ADD COLUMN location text NOT NULL DEFAULT '';
