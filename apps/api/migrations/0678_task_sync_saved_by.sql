-- Who saved a provider's task sync set-up and who entered the signing secret it keeps, and whether
-- they held the Administrator preset then. Only a holder may map any member. What anybody else set
-- up acts for a mapped member as long as they may manage that member themselves, compared again at
-- every delivery. A secret whose author is not known is entered again before it counts.
ALTER TABLE task_sync_settings
    ADD COLUMN saved_by_administrator boolean NOT NULL DEFAULT false,
    ADD COLUMN signing_set_by_member_id text,
    ADD COLUMN signing_set_by_administrator boolean NOT NULL DEFAULT false;

-- Everybody who saved a connection's settings in a workspace with task sync, and whether they are
-- an Administrator: one who holds the preset now, or who has left and held it last.
CREATE TEMP TABLE task_sync_savers ON COMMIT DROP AS
SELECT p.workspace_id, p.member_id,
       COALESCE(
           (SELECT m.role = 'operator' AND 'administrator' = ANY (m.presets)
              FROM effective_workspace_members m
             WHERE m.workspace_id = p.workspace_id AND m.member_id = p.member_id),
           (SELECT 'administrator' = ANY (e.presets) FROM access_events e
             WHERE e.workspace_id = p.workspace_id AND e.member_id = p.member_id
               AND e.presets IS NOT NULL
             ORDER BY e.id DESC LIMIT 1),
           false) AS administrator
  FROM (SELECT s.workspace_id, s.updated_by_member_id AS member_id FROM task_sync_settings s
        UNION
        SELECT e.workspace_id, e.member_id FROM access_events e
         WHERE e.kind = 'connector_settings_saved'
           AND e.workspace_id IN (SELECT workspace_id FROM task_sync_settings)) p;

UPDATE task_sync_settings s
   SET saved_by_administrator = p.administrator
  FROM task_sync_savers p
 WHERE p.workspace_id = s.workspace_id AND p.member_id = s.updated_by_member_id;

-- The records do not say who entered a secret, only who saved. It counts as the last save's when
-- all of them were Administrators, or when only one member ever saved.
UPDATE task_sync_settings s
   SET signing_set_by_member_id = s.updated_by_member_id,
       signing_set_by_administrator = s.saved_by_administrator
 WHERE (SELECT bool_and(p.administrator) OR count(*) = 1 FROM task_sync_savers p
         WHERE p.workspace_id = s.workspace_id);
DROP TABLE task_sync_savers;
