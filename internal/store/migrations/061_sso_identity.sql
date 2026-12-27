-- A single sign-on account belongs to the identity the provider names by a
-- value that never changes (OpenID Connect: issuer, client and sub; SAML:
-- a persistent NameID), not to its user name. Accounts from before are
-- linked at their next sign-in.
ALTER TABLE users ADD COLUMN sso_issuer  text NOT NULL DEFAULT '';
ALTER TABLE users ADD COLUMN sso_subject text NOT NULL DEFAULT '';
CREATE UNIQUE INDEX users_sso_identity ON users (sso_issuer, sso_subject) WHERE sso_subject <> '';
