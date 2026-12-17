-- A member's change of their own display name keeps the name before and after with its
-- activity event, so a change can be traced later: {"previous": text or null, "new": text}.
ALTER TABLE access_events ADD COLUMN member_name_change jsonb;
