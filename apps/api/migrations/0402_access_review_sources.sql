-- Keep existing sources and decisions valid. A login can occur once per system.
ALTER TABLE access_reviews
    DROP CONSTRAINT access_reviews_source_check,
    DROP CONSTRAINT access_reviews_check,
    ADD CONSTRAINT access_reviews_source_check CHECK (source IN ('workspace_members','pasted_list','connected','csv')),
    ADD CONSTRAINT access_reviews_check CHECK ((source <> 'workspace_members') = (source_note IS NOT NULL));

ALTER TABLE access_review_accounts
    ADD COLUMN linked_members text[] NOT NULL DEFAULT '{}',
    ADD COLUMN changed_on date,
    ADD COLUMN change_reference text CHECK (btrim(change_reference) <> '' AND length(change_reference) <= 160),
    ADD COLUMN change_recorded_by_member_id text,
    ADD COLUMN change_recorded_at timestamptz,
    ADD CHECK ((changed_on IS NULL) = (change_reference IS NULL)),
    ADD CHECK ((changed_on IS NULL) = (change_recorded_by_member_id IS NULL)),
    ADD CHECK ((changed_on IS NULL) = (change_recorded_at IS NULL)),
    ADD CHECK (changed_on IS NULL OR decision IS NOT DISTINCT FROM 'change'),
    ADD CHECK (change_recorded_by_member_id IS NULL OR member_id IS DISTINCT FROM change_recorded_by_member_id),
    ADD CHECK (NOT (decided_by_member_id = ANY(linked_members))),
    ADD CHECK (NOT (removal_recorded_by_member_id = ANY(linked_members))),
    ADD CHECK (NOT (change_recorded_by_member_id = ANY(linked_members))),
    ADD COLUMN provider text,
    ADD COLUMN fetched_at timestamptz,
    ADD COLUMN email text,
    ADD COLUMN groups text[],
    ADD COLUMN mfa boolean,
    ADD COLUMN last_activity timestamptz,
    ADD CHECK ((provider IS NULL) = (fetched_at IS NULL)),
    DROP CONSTRAINT access_review_accounts_workspace_id_review_id_account_key,
    ADD UNIQUE NULLS NOT DISTINCT (workspace_id, review_id, provider, account),
    DROP CONSTRAINT access_review_accounts_decision_check,
    ADD CONSTRAINT access_review_accounts_decision_check CHECK (decision IN ('keep','change','revoke')),
    ADD CHECK (decision IS DISTINCT FROM 'change' OR reason IS NOT NULL);

CREATE FUNCTION access_review_guard_snapshot() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF (OLD.linked_members, OLD.provider, OLD.fetched_at, OLD.email, OLD.groups, OLD.mfa, OLD.last_activity)
       IS DISTINCT FROM (NEW.linked_members, NEW.provider, NEW.fetched_at, NEW.email, NEW.groups, NEW.mfa, NEW.last_activity)
    THEN
        RAISE EXCEPTION 'access review snapshot is frozen' USING ERRCODE = '55000';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER access_review_snapshot_guarded
    BEFORE UPDATE ON access_review_accounts
    FOR EACH ROW EXECUTE FUNCTION access_review_guard_snapshot();

-- The original sign-off guard still enforces removals, independent review and immutability.
CREATE FUNCTION access_review_guard_changes() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.signed_off_at IS NOT NULL AND EXISTS (
        SELECT 1 FROM access_review_accounts
         WHERE workspace_id = OLD.workspace_id AND review_id = OLD.id
           AND decision = 'change' AND changed_on IS NULL
    ) THEN
        RAISE EXCEPTION 'access review % has outstanding changes', OLD.id USING ERRCODE = '55000';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER access_review_changes_guarded
    BEFORE UPDATE OF signed_off_at ON access_reviews
    FOR EACH ROW EXECUTE FUNCTION access_review_guard_changes();

ALTER TABLE access_events ADD COLUMN access_review_id bigint,
    ADD FOREIGN KEY (workspace_id, access_review_id) REFERENCES access_reviews (workspace_id, id);
