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
    -- A member with no display name is frozen under their contact email, so a name fits an email
    -- (254 characters, as in 0052).
    display_name text CHECK (display_name IS NULL OR (btrim(display_name) <> '' AND length(display_name) <= 254)),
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
    -- Nor records the removal of their own account.
    CHECK (removal_recorded_by_member_id IS NULL OR member_id IS NULL
           OR removal_recorded_by_member_id <> member_id),
    CHECK ((removed_on IS NULL) = (removal_reference IS NULL)),
    CHECK ((removed_on IS NULL) = (removal_recorded_by_member_id IS NULL)),
    CHECK ((removed_on IS NULL) = (removal_recorded_at IS NULL)),
    CHECK (removed_on IS NULL OR decision = 'revoke')
);

-- A review is signed off only when every account is decided and every revoked account's removal
-- is recorded, and only by a member who decided none of its accounts. A signed-off review is
-- evidence: neither it nor any of its accounts changes again, whoever writes.
CREATE FUNCTION access_review_guard_review() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF OLD.signed_off_at IS NOT NULL THEN
        RAISE EXCEPTION 'access review % is signed off', OLD.id USING ERRCODE = '55000';
    END IF;
    IF TG_OP = 'UPDATE' AND NEW.signed_off_at IS NOT NULL THEN
        IF EXISTS (
            SELECT 1 FROM access_review_accounts account
            WHERE (account.workspace_id, account.review_id) = (OLD.workspace_id, OLD.id)
              AND (account.decision IS NULL
                   OR (account.decision = 'revoke' AND account.removed_on IS NULL))
        ) THEN
            RAISE EXCEPTION 'access review % is not complete', OLD.id USING ERRCODE = '55000';
        END IF;
        IF EXISTS (
            SELECT 1 FROM access_review_accounts account
            WHERE (account.workspace_id, account.review_id) = (OLD.workspace_id, OLD.id)
              AND account.decided_by_member_id = NEW.signed_off_by_member_id
        ) THEN
            RAISE EXCEPTION 'access review % is signed off by a member who decided one of its accounts',
                OLD.id USING ERRCODE = '23514';
        END IF;
    END IF;
    IF TG_OP = 'DELETE' THEN
        RETURN OLD;
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER access_reviews_guarded
    BEFORE UPDATE OR DELETE ON access_reviews
    FOR EACH ROW EXECUTE FUNCTION access_review_guard_review();

-- The accounts are frozen when the review starts: they are inserted only by the transaction that
-- started the review, never deleted, and afterwards only their decision and removal change, and
-- only until the review is signed off. The review row is locked first, so no write to an account
-- races the sign-off.
CREATE FUNCTION access_review_guard_account() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
    review_workspace text;
    review bigint;
    signed_off boolean;
    started_here boolean;
BEGIN
    IF TG_OP = 'INSERT' THEN
        review_workspace := NEW.workspace_id;
        review := NEW.review_id;
    ELSE
        review_workspace := OLD.workspace_id;
        review := OLD.review_id;
    END IF;
    SELECT locked.signed_off_at IS NOT NULL, locked.xmin = pg_current_xact_id()::xid
    INTO signed_off, started_here
    FROM access_reviews locked
    WHERE (locked.workspace_id, locked.id) = (review_workspace, review)
    FOR SHARE;
    IF signed_off THEN
        RAISE EXCEPTION 'access review % is signed off', review USING ERRCODE = '55000';
    END IF;
    IF TG_OP = 'INSERT' THEN
        IF NOT started_here THEN
            RAISE EXCEPTION 'access review % froze its accounts when it started', review
                USING ERRCODE = '55000';
        END IF;
        RETURN NEW;
    END IF;
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'access review % froze its accounts when it started', review
            USING ERRCODE = '55000';
    END IF;
    IF (NEW.workspace_id, NEW.review_id, NEW.id, NEW.account, NEW.display_name, NEW.role, NEW.member_id)
       IS DISTINCT FROM
       (OLD.workspace_id, OLD.review_id, OLD.id, OLD.account, OLD.display_name, OLD.role, OLD.member_id)
    THEN
        RAISE EXCEPTION 'access review % froze its accounts when it started', review
            USING ERRCODE = '55000';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER access_review_accounts_guarded
    BEFORE INSERT OR UPDATE OR DELETE ON access_review_accounts
    FOR EACH ROW EXECUTE FUNCTION access_review_guard_account();
