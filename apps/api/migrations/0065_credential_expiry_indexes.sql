-- A login purges expired sessions and access codes; these let it read only the expired rows.
CREATE INDEX sessions_expiry ON sessions (expires_at);
CREATE INDEX access_codes_expiry ON access_codes (expires_at);
