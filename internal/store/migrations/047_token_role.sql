-- An API token gets its own role, at most its user's. Existing tokens get
-- the role their user has now (never more); a token acts with the lower of
-- its role and its user's current role.
ALTER TABLE api_tokens ADD COLUMN role text NOT NULL DEFAULT 'viewer';
UPDATE api_tokens t SET role = u.role FROM users u WHERE u.id = t.user_id;
ALTER TABLE api_tokens ADD CONSTRAINT api_tokens_role CHECK (role IN ('admin', 'operator', 'viewer'));
