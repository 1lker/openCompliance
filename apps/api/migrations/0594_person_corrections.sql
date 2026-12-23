-- Correcting a person who was added by hand keeps the details before and after with its activity
-- event: {"personId": text, "changedFields": [text], "previous": {displayName, email, department},
-- "new": {the same}}. Erasing the member they belong to removes both sets of details.
ALTER TABLE access_events ADD COLUMN person_change jsonb,
    ADD CONSTRAINT access_events_person_change_check CHECK (
        CASE WHEN kind = 'people_person_corrected'
            THEN person_change IS NOT NULL AND jsonb_typeof(person_change) = 'object'
            ELSE person_change IS NULL
        END
    );

DO $$
DECLARE
    installed text;
BEGIN
    SELECT pg_get_expr(conbin, conrelid) INTO STRICT installed FROM pg_constraint
    WHERE conrelid = 'access_events'::regclass AND conname = 'access_events_kind_check';
    ALTER TABLE access_events DROP CONSTRAINT access_events_kind_check;
    EXECUTE format(
        'ALTER TABLE access_events ADD CONSTRAINT access_events_kind_check CHECK ((%s) OR kind = %L)',
        installed, 'people_person_corrected'
    );
END $$;

-- A policy link proves only that somebody reads the mailbox it was sent to. When a person's email
-- changes, by hand or from a directory, their open links end and the mail goes to the new address.
CREATE FUNCTION policy_links_follow_email() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    DELETE FROM policy_acknowledgement_links link
    USING policy_distribution_recipients recipient
    WHERE recipient.workspace_id = NEW.workspace_id AND recipient.person_id = NEW.id
      AND (link.workspace_id, link.recipient_id) = (recipient.workspace_id, recipient.id);
    UPDATE policy_distribution_recipients
    SET link_emailed_at = NULL, link_mail_attempts = 0,
        link_mail_due = CASE WHEN NEW.email IS NOT NULL THEN statement_timestamp() END
    WHERE workspace_id = NEW.workspace_id AND person_id = NEW.id
      AND closed_state IS NULL AND acknowledged_at IS NULL AND member_id IS NULL;
    RETURN NULL;
END
$$;
CREATE TRIGGER policy_links_follow_email AFTER UPDATE OF email ON policy_directory_people
    FOR EACH ROW WHEN (lower(OLD.email) IS DISTINCT FROM lower(NEW.email))
    EXECUTE FUNCTION policy_links_follow_email();
