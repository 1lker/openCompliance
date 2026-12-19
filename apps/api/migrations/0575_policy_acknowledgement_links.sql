-- A directory-only assignment is the round recipient itself. It has no member grant.
CREATE TABLE policy_acknowledgement_links (
    workspace_id text NOT NULL,
    recipient_id bigint NOT NULL,
    revision integer NOT NULL,
    revision_digest text NOT NULL,
    token_hash bytea PRIMARY KEY,
    expires_at timestamptz NOT NULL,
    FOREIGN KEY (workspace_id, recipient_id)
        REFERENCES policy_distribution_recipients (workspace_id, id) ON DELETE CASCADE
);
CREATE INDEX policy_acknowledgement_links_expiry ON policy_acknowledgement_links (expires_at);
CREATE INDEX policy_acknowledgement_links_recipient
    ON policy_acknowledgement_links (workspace_id, recipient_id);

ALTER TABLE policy_distribution_recipients
    ADD COLUMN acknowledgement_method text,
    ADD COLUMN typed_name text,
    ADD COLUMN link_emailed_at timestamptz,
    ADD COLUMN link_mail_due timestamptz,
    ADD COLUMN link_mail_attempts integer NOT NULL DEFAULT 0,
    ADD CONSTRAINT policy_link_receipt CHECK (
        (acknowledgement_method IS NULL AND typed_name IS NULL)
        OR (acknowledgement_method IS NOT NULL AND acknowledgement_method = 'by_link'
            AND typed_name IS NOT NULL AND length(typed_name) BETWEEN 1 AND 160
            AND acknowledged_at IS NOT NULL)
    );

ALTER TABLE access_events ADD COLUMN policy_recipient_id bigint,
    ADD FOREIGN KEY (workspace_id, policy_recipient_id)
        REFERENCES policy_distribution_recipients (workspace_id, id);

-- Reopening a recipient must never revive a previously issued link. Queue only new
-- assignments, never a backlog of pre-migration rounds. No mail body is persisted.
CREATE FUNCTION policy_recipient_link_state() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'UPDATE' THEN
        DELETE FROM policy_acknowledgement_links
        WHERE workspace_id = OLD.workspace_id AND recipient_id = OLD.id;
    END IF;
    NEW.link_emailed_at := NULL;
    NEW.link_mail_due := NULL;
    NEW.link_mail_attempts := 0;
    IF NEW.closed_state IS NULL AND NEW.acknowledged_at IS NULL AND NEW.member_id IS NULL THEN
        NEW.link_mail_due := statement_timestamp();
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER policy_recipient_link_state
    BEFORE INSERT OR UPDATE OF closed_state, acknowledged_at, member_id, person_id
    ON policy_distribution_recipients FOR EACH ROW EXECUTE FUNCTION policy_recipient_link_state();
CREATE INDEX policy_link_mail_pending ON policy_distribution_recipients (link_mail_due)
    WHERE link_mail_due IS NOT NULL;
