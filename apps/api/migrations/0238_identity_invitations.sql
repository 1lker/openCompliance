-- An invitation for a member of a workspace that signs in through an identity provider. The
-- link the administrator sends carries the one-time code; only its digest is stored. The first
-- identity sign-in that presents it, or whose verified email matches the member's contact
-- email, links that identity to the member and ends the invitation.
CREATE TABLE identity_invitations (
    digest bytea PRIMARY KEY CHECK (octet_length(digest) = 32),
    workspace_id text NOT NULL,
    member_id text NOT NULL,
    expires_at timestamptz NOT NULL,
    UNIQUE (workspace_id, member_id),
    FOREIGN KEY (workspace_id, member_id) REFERENCES workspace_members (workspace_id, member_id) ON DELETE CASCADE
);
CREATE INDEX identity_invitations_expiry ON identity_invitations (expires_at);

-- A member's first sign-in. A new code for a member who never signed in is an invitation and
-- lasts longer; the access events that also record it can be removed by evidence retention.
ALTER TABLE workspace_members ADD COLUMN first_signed_in_at timestamptz;
UPDATE workspace_members m SET first_signed_in_at = first.occurred_at
  FROM (SELECT workspace_id, member_id, min(occurred_at) AS occurred_at FROM access_events
         WHERE kind = 'signed_in' GROUP BY workspace_id, member_id) first
 WHERE first.workspace_id = m.workspace_id AND first.member_id = m.member_id;

-- The invitation a sign-in started with, kept as its digest until the provider answers.
ALTER TABLE oidc_login_attempts
    ADD COLUMN invitation_digest bytea CHECK (octet_length(invitation_digest) = 32);
