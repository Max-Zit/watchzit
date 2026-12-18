-- Since 1.11 an API token of a directory (LDAP or SSO) user lasts at most 90
-- days, so a user removed from the directory cannot keep using one. Tokens
-- such users made before get the same limit, counted from now; an earlier
-- expiry stays.
UPDATE api_tokens t
   SET expires_at = LEAST(COALESCE(t.expires_at, 'infinity'), now() + interval '90 days')
  FROM users u
 WHERE u.id = t.user_id AND u.source <> 'local';
