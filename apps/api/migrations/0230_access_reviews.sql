-- Dated user access reviews (IAN-72): a frozen list of a system's accounts, a keep or revoke
-- decision on each, the removal of each revoked account, and a sign-off by someone other than the
-- reviewer, after which nothing in the review changes.

CREATE TABLE access_reviews (
    workspace_id text NOT NULL REFERENCES workspaces (id) CHECK (workspace_id <> 'demo'),
    id bigint GENERATED ALWAYS AS IDENTITY,
    request_id text NOT NULL,
    system_name text NOT NULL CHECK (btrim(system_name) <> '' AND length(system_name) <= 160),
    -- Where the frozen list came from: this workspace's own members, or a list pasted from the
    -- system's export, with a note saying which export.
    source text NOT NULL CHECK (source IN ('workspace_members', 'pasted_list')),
    source_note text CHECK (source_note IS NULL OR (btrim(source_note) <> '' AND length(source_note) <= 2000)),
    -- When the list was frozen.
    as_of timestamptz NOT NULL DEFAULT statement_timestamp(),
    due_on date NOT NULL,
    reviewer_member_id text NOT NULL CHECK (btrim(reviewer_member_id) <> ''),
    started_by_member_id text NOT NULL CHECK (btrim(started_by_member_id) <> ''),
    signed_off_by_member_id text,
    signed_off_at timestamptz,
    PRIMARY KEY (workspace_id, id),
    UNIQUE (workspace_id, started_by_member_id, request_id),
    CHECK ((source = 'pasted_list') = (source_note IS NOT NULL)),
    CHECK ((signed_off_by_member_id IS NULL) = (signed_off_at IS NULL)),
    -- The second sign-off is independent of the reviewer.
    CHECK (signed_off_by_member_id IS NULL OR signed_off_by_member_id <> reviewer_member_id)
);

CREATE INDEX access_reviews_by_reviewer ON access_reviews (workspace_id, reviewer_member_id, id);

CREATE TABLE access_review_accounts (
    workspace_id text NOT NULL,
    review_id bigint NOT NULL,
    id bigint GENERATED ALWAYS AS IDENTITY,
    -- The account's identifier in the system: a member ID, a login or an email.
    account text NOT NULL CHECK (btrim(account) <> '' AND length(account) <= 2000),
    display_name text CHECK (display_name IS NULL OR (btrim(display_name) <> '' AND length(display_name) <= 160)),
    role text CHECK (role IS NULL OR (btrim(role) <> '' AND length(role) <= 160)),
    -- The workspace member this account belongs to, when known: nobody decides on their own account.
    member_id text,
    decision text CHECK (decision IN ('keep', 'revoke')),
    reason text CHECK (reason IS NULL OR (btrim(reason) <> '' AND length(reason) <= 2000)),
    decided_by_member_id text,
    decided_at timestamptz,
    removed_on date,
    removal_reference text CHECK (removal_reference IS NULL OR (btrim(removal_reference) <> '' AND length(removal_reference) <= 160)),
    removal_recorded_by_member_id text,
    removal_recorded_at timestamptz,
    PRIMARY KEY (workspace_id, review_id, id),
    UNIQUE (workspace_id, review_id, account),
    FOREIGN KEY (workspace_id, review_id) REFERENCES access_reviews (workspace_id, id),
    CHECK ((decision IS NULL) = (decided_by_member_id IS NULL)),
    CHECK ((decision IS NULL) = (decided_at IS NULL)),
    CHECK (decision IS DISTINCT FROM 'revoke' OR reason IS NOT NULL),
    CHECK (decided_by_member_id IS NULL OR member_id IS NULL OR decided_by_member_id <> member_id),
    CHECK ((removed_on IS NULL) = (removal_reference IS NULL)),
    CHECK ((removed_on IS NULL) = (removal_recorded_by_member_id IS NULL)),
    CHECK ((removed_on IS NULL) = (removal_recorded_at IS NULL)),
    CHECK (removed_on IS NULL OR decision = 'revoke')
);

-- A signed-off review is evidence: neither it nor any of its accounts changes again, whoever writes.
CREATE FUNCTION access_review_refuse_signed_off() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
    review_workspace text;
    review bigint;
BEGIN
    IF TG_TABLE_NAME = 'access_reviews' THEN
        IF OLD.signed_off_at IS NOT NULL THEN
            RAISE EXCEPTION 'access review % is signed off', OLD.id USING ERRCODE = '55000';
        END IF;
    ELSE
        IF TG_OP = 'INSERT' THEN
            review_workspace := NEW.workspace_id;
            review := NEW.review_id;
        ELSE
            review_workspace := OLD.workspace_id;
            review := OLD.review_id;
        END IF;
        IF EXISTS (
            SELECT 1 FROM access_reviews signed
            WHERE (signed.workspace_id, signed.id) = (review_workspace, review)
              AND signed.signed_off_at IS NOT NULL
        ) THEN
            RAISE EXCEPTION 'access review % is signed off', review USING ERRCODE = '55000';
        END IF;
    END IF;
    IF TG_OP = 'DELETE' THEN
        RETURN OLD;
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER access_reviews_signed_off_locked
    BEFORE UPDATE OR DELETE ON access_reviews
    FOR EACH ROW EXECUTE FUNCTION access_review_refuse_signed_off();

CREATE TRIGGER access_review_accounts_signed_off_locked
    BEFORE INSERT OR UPDATE OR DELETE ON access_review_accounts
    FOR EACH ROW EXECUTE FUNCTION access_review_refuse_signed_off();
