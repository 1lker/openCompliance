-- The periods a company chooses for itself on Settings > Workspace. No row means the defaults of
-- workspace_periods.rs. NULL in the last two means the workspace sets no limit of its own.
CREATE TABLE workspace_periods (
    workspace_id text PRIMARY KEY REFERENCES workspaces (id) ON DELETE CASCADE,
    critical_days integer NOT NULL CHECK (critical_days BETWEEN 1 AND 3650),
    high_days integer NOT NULL CHECK (high_days BETWEEN 1 AND 3650),
    medium_days integer NOT NULL CHECK (medium_days BETWEEN 1 AND 3650),
    low_days integer NOT NULL CHECK (low_days BETWEEN 1 AND 3650),
    proof_notice_days integer NOT NULL CHECK (proof_notice_days BETWEEN 1 AND 365),
    auditor_access_max_days integer CHECK (auditor_access_max_days BETWEEN 1 AND 3650),
    api_access_max_days integer CHECK (api_access_max_days BETWEEN 1 AND 3650),
    changed_by_member_id text NOT NULL,
    changed_at timestamptz NOT NULL DEFAULT statement_timestamp()
);

-- How long a workspace keeps the notices of its members (Settings > Evidence retention). No row and
-- NULL both keep them: nothing is deleted until the workspace chooses a period.
CREATE TABLE workspace_notice_retention (
    workspace_id text PRIMARY KEY REFERENCES workspaces (id) ON DELETE CASCADE,
    retention_days integer CHECK (retention_days BETWEEN 1 AND 36500),
    updated_by_member_id text NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT statement_timestamp()
);

DO $$
DECLARE
    installed text;
BEGIN
    SELECT pg_get_expr(conbin, conrelid) INTO STRICT installed FROM pg_constraint
      WHERE conrelid='access_events'::regclass AND conname='access_events_kind_check';
    ALTER TABLE access_events DROP CONSTRAINT access_events_kind_check;
    EXECUTE format('ALTER TABLE access_events ADD CONSTRAINT access_events_kind_check
        CHECK ((%s) OR kind = %L)', installed, 'workspace_periods_changed');
END $$;

-- Puts `name`, what an erased person's entry in People says now, in place of their details in the notices about
-- their departures and first weeks. The person is found by ID, never by name: two people can share one. The notices
-- stay, because they show that a reminder was raised and keep it from being raised again.
CREATE FUNCTION erase_person_in_notices(workspace text, person bigint, name text) RETURNS void
LANGUAGE plpgsql AS $$
DECLARE
    -- The person's records as a notice names them ("offboarding:12"), and the pages it leads to.
    records text[];
    links text[];
BEGIN
    SELECT array_agg(kind || ':' || id), array_agg('/people?tab=' || tab || '&peek=' || id) INTO records, links
    FROM (SELECT 'offboarding' AS kind, 'leavers' AS tab, departure.id FROM policy_directory_person_departures departure
          WHERE departure.workspace_id = workspace AND departure.person_id = person
          UNION ALL
          SELECT 'new_hire', 'new-hires', hire.id FROM new_hires hire
          WHERE hire.workspace_id = workspace AND hire.person_id = person) about;
    IF records IS NULL THEN
        RETURN;
    END IF;
    -- Events first: a send holds its event, so what it wrote is there for the statements below.
    UPDATE notification_events event SET target_title = name
    WHERE event.workspace_id = workspace AND event.target_kind || ':' || event.target_id = ANY (records);
    UPDATE in_app_notifications item
    SET title = split_part(item.title, ' for ', 1) || ' for ' || name,
        target_title = split_part(item.title, ' for ', 1) || ' for ' || name
    WHERE item.workspace_id = workspace AND item.target_kind || ':' || item.target_id = ANY (records);
    UPDATE notification_digest_items item
    SET title = split_part(item.title, ' for ', 1) || ' for ' || name,
        said = jsonb_set(item.said, '{title}', to_jsonb(name), false)
    WHERE item.workspace_id = workspace AND item.link_path = ANY (links);
    -- The copy of an email about one of them. A chat or webhook copy never had the name.
    UPDATE notification_deliveries delivery
    SET message = jsonb_set(jsonb_set(delivery.message, '{headline}',
            to_jsonb(split_part(delivery.message->>'headline', ' for ', 1) || ' for ' || name), false),
            '{said,title}', to_jsonb(name), false)
    WHERE delivery.workspace_id = workspace AND delivery.channel = 'email'
      AND (delivery.message->>'targetKind') || ':' || (delivery.message->>'targetId') = ANY (records);
    -- The updates a summary listed.
    UPDATE notification_deliveries delivery
    SET message = jsonb_set(delivery.message, '{updates}', (
        SELECT jsonb_agg(CASE WHEN line->>'linkPath' = ANY (links)
            THEN jsonb_set(jsonb_set(line, '{text}',
                to_jsonb(split_part(line->>'text', ' for ', 1) || ' for ' || name)), '{said,title}', to_jsonb(name), false)
            ELSE line END ORDER BY place)
        FROM jsonb_array_elements(delivery.message->'updates') WITH ORDINALITY AS listed(line, place)))
    WHERE delivery.workspace_id = workspace AND delivery.channel = 'email' AND delivery.event = 'work_digest'
      AND EXISTS (SELECT 1 FROM jsonb_array_elements(delivery.message->'updates') line
                  WHERE line->>'linkPath' = ANY (links));
END $$;

-- An erasure before this update left the name in those notices. As in migration 0642 nothing is cleared here: a
-- manager finishes the erasure from a privacy request, which an open legal hold refuses as any other.
-- The pages of all erased people are collected first, with an index, so each notice is read once whatever the
-- planner knows about the tables.
CREATE TEMPORARY TABLE erased_person_pages ON COMMIT DROP AS
SELECT person.workspace_id, person.id AS person_id, person.display_name, page.link
FROM policy_directory_people person
JOIN (SELECT workspace_id, person_id, '/people?tab=leavers&peek=' || id AS link FROM policy_directory_person_departures
      UNION ALL SELECT workspace_id, person_id, '/people?tab=new-hires&peek=' || id FROM new_hires) page
  ON (page.workspace_id, page.person_id) = (person.workspace_id, person.id)
WHERE person.details_erased_at IS NOT NULL AND NOT person.active;
CREATE UNIQUE INDEX ON erased_person_pages (workspace_id, link);
ANALYZE erased_person_pages;

UPDATE policy_directory_people person SET erasure_unfinished = true
WHERE (person.workspace_id, person.id) IN (
    SELECT about.workspace_id, about.person_id
    FROM erased_person_pages about
    JOIN (SELECT workspace_id, link_path, ' for ' || target_title AS title FROM notification_events
          UNION ALL SELECT workspace_id, link_path, title FROM in_app_notifications
          UNION ALL SELECT workspace_id, link_path, title FROM notification_digest_items) notice
      ON (notice.workspace_id, notice.link_path) = (about.workspace_id, about.link)
    WHERE strpos(notice.title, ' for ' || about.display_name) = 0);
