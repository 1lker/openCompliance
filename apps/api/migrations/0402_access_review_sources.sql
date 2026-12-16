-- Keep existing sources and decisions valid. A login can occur once per system.
ALTER TABLE access_reviews
    DROP CONSTRAINT access_reviews_source_check,
    DROP CONSTRAINT access_reviews_check,
    ADD CONSTRAINT access_reviews_source_check CHECK (source IN ('workspace_members','pasted_list','connected','csv')),
    ADD CONSTRAINT access_reviews_check CHECK ((source <> 'workspace_members') = (source_note IS NOT NULL));

ALTER TABLE access_review_accounts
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
    IF (OLD.provider, OLD.fetched_at, OLD.email, OLD.groups, OLD.mfa, OLD.last_activity)
       IS DISTINCT FROM (NEW.provider, NEW.fetched_at, NEW.email, NEW.groups, NEW.mfa, NEW.last_activity)
    THEN
        RAISE EXCEPTION 'access review snapshot is frozen' USING ERRCODE = '55000';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER access_review_snapshot_guarded
    BEFORE UPDATE ON access_review_accounts
    FOR EACH ROW EXECUTE FUNCTION access_review_guard_snapshot();
