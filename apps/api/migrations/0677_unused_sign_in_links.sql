-- An unused sign-in link of an internal member stays only when a holder of the Administrator role
-- or a command on the server made it, as `end_outgrown_links` keeps it from now on.
CREATE TEMP TABLE unused_links_to_end ON COMMIT DROP AS
SELECT m.workspace_id, m.member_id
  FROM workspace_members m
 WHERE m.role <> 'reviewer'
   AND NOT EXISTS (
        SELECT 1 FROM (
            SELECT e.actor_member_id FROM access_events e
             WHERE e.workspace_id = m.workspace_id AND e.member_id = m.member_id
               AND e.kind = 'access_issued'
             ORDER BY e.id DESC LIMIT 1) latest
         WHERE latest.actor_member_id IS NULL
            OR EXISTS (
                SELECT 1 FROM workspace_members i
                 WHERE i.workspace_id = m.workspace_id AND i.member_id = latest.actor_member_id
                   AND i.role = 'operator' AND 'administrator' = ANY (i.presets)));

DELETE FROM access_codes c USING unused_links_to_end u
 WHERE c.workspace_id = u.workspace_id AND c.member_id = u.member_id;
DELETE FROM identity_invitations i USING unused_links_to_end u
 WHERE i.workspace_id = u.workspace_id AND i.member_id = u.member_id;
DROP TABLE unused_links_to_end;
