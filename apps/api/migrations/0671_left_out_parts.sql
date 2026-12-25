-- What a run left out of the test along with a resource and would otherwise fail on, such as an
-- unencrypted volume of a server left out. The volume may have been attached to another server, and
-- failed there, before.
ALTER TABLE connector_check_left_out ADD COLUMN parts jsonb NOT NULL DEFAULT '[]'
    CHECK (jsonb_typeof(parts) = 'array');

-- As in 0669, and a run that left out a part which the run `earlier` did not leave out left out more.
CREATE OR REPLACE FUNCTION connector_check_leaves_out_more(p_workspace text, p_later text, p_earlier text)
RETURNS boolean LANGUAGE sql STABLE AS $$
    SELECT EXISTS (
        SELECT 1 FROM connector_check_left_out later
        WHERE (later.workspace_id, later.check_id) = (p_workspace, p_later)
          AND NOT later.gone
          AND NOT EXISTS (
              SELECT 1 FROM connector_check_left_out earlier
              WHERE (earlier.workspace_id, earlier.check_id, earlier.asset_id)
                  = (p_workspace, p_earlier, later.asset_id)
                AND earlier.parts @> later.parts))
$$;
