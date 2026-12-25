-- Whether a holder of the Administrator preset saved a provider's task sync set-up. Only they may
-- map any member. What anybody else saved acts for a mapped member as long as they may manage that
-- member themselves, compared again at every delivery.
ALTER TABLE task_sync_settings
    ADD COLUMN saved_by_administrator boolean NOT NULL DEFAULT false;

-- What is saved already keeps working when an administrator saved it: one who holds the preset
-- now, or who has left and held it last.
UPDATE task_sync_settings s
   SET saved_by_administrator = true
 WHERE EXISTS (
        SELECT 1 FROM effective_workspace_members m
         WHERE m.workspace_id = s.workspace_id AND m.member_id = s.updated_by_member_id
           AND m.role = 'operator' AND 'administrator' = ANY (m.presets))
    OR (NOT EXISTS (
            SELECT 1 FROM effective_workspace_members m
             WHERE m.workspace_id = s.workspace_id AND m.member_id = s.updated_by_member_id)
        AND 'administrator' = ANY (COALESCE((
            SELECT e.presets FROM access_events e
             WHERE e.workspace_id = s.workspace_id AND e.member_id = s.updated_by_member_id
               AND e.presets IS NOT NULL
             ORDER BY e.id DESC LIMIT 1), '{}')));
