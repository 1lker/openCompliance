-- Activity said that the optional areas changed, not which ones.
-- workspace_areas_change is {"hidden": [area, ...], "shown": [area, ...]}: the areas the change switched off and on.
-- It is NULL in every row already stored, so none is read again (NOT VALID).
ALTER TABLE access_events
    ADD COLUMN workspace_areas_change jsonb,
    ADD CONSTRAINT access_events_workspace_areas_change_check CHECK (
        workspace_areas_change IS NULL
        OR (kind = 'workspace_areas_changed' AND jsonb_typeof(workspace_areas_change) = 'object')
    ) NOT VALID;
