-- A period holds the days from `in_scope_from` up to, but not including, `retired_on`, the first day
-- out of scope. A period retired on the day it began holds no day, so it is in scope for no window.
-- Migration 0056 compared the retirement day with the window's start only, and counted such a period
-- in scope for any window that encloses its day. The function keeps its name and its inclusive bounds;
-- every reader of scope asks it.
CREATE OR REPLACE FUNCTION program_scope_entry_in_scope(
    target_workspace_id text, target_entry_id bigint, period_start date, period_end date
) RETURNS boolean
LANGUAGE sql STABLE AS $$
    SELECT EXISTS (
        SELECT 1 FROM program_scope_periods period
        WHERE period.workspace_id = target_workspace_id
          AND period.scope_entry_id = target_entry_id
          AND period.in_scope_from <= period_end
          AND (period.retired_on IS NULL
               OR (period.retired_on > period_start AND period.retired_on > period.in_scope_from))
    )
$$;
