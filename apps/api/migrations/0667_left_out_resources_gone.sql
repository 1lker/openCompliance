-- A resource left out of an earlier run of the test that this run did not list, such as a deleted
-- trial database or one in a Region no longer read. The run did not test it either, but it left
-- nothing out.
ALTER TABLE connector_check_left_out ADD COLUMN gone boolean NOT NULL DEFAULT false;

-- As in 0666. A resource that is gone was not left out of the run `later`, so a pass without it
-- still proves a fix, and the run `earlier` did not test it.
CREATE OR REPLACE FUNCTION connector_check_leaves_out_more(p_workspace text, p_later text, p_earlier text)
RETURNS boolean LANGUAGE sql STABLE AS $$
    SELECT EXISTS (
        SELECT 1 FROM connector_check_left_out later
        WHERE (later.workspace_id, later.check_id) = (p_workspace, p_later)
          AND NOT later.gone
          AND NOT EXISTS (
              SELECT 1 FROM connector_check_left_out earlier
              WHERE (earlier.workspace_id, earlier.check_id, earlier.asset_id)
                  = (p_workspace, p_earlier, later.asset_id)))
$$;
