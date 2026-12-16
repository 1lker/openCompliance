-- A comment's author can edit and delete it, and the members list shows whether each member's
-- latest identity sign-in used a second factor.
--
-- An edited comment records when it was last edited. A deleted comment keeps its place in its
-- thread, so the replies under it stay readable, but its text is removed and no mention in it asks
-- anyone any more.
ALTER TABLE record_comments
    ADD COLUMN edited_at timestamptz CHECK (isfinite(edited_at)),
    ADD COLUMN deleted_at timestamptz CHECK (isfinite(deleted_at));
ALTER TABLE record_comments DROP CONSTRAINT record_comments_body_check;
ALTER TABLE record_comments ADD CONSTRAINT record_comments_body_check CHECK (
    CASE WHEN deleted_at IS NULL THEN btrim(body) <> '' AND char_length(body) <= 4000
         ELSE body = '' END
);

-- Editing and deleting a comment are workspace activity, recorded without the comment's text.
ALTER TABLE access_events DROP CONSTRAINT access_events_record_comment_kind;
ALTER TABLE access_events ADD CONSTRAINT access_events_record_comment_kind CHECK (
    (kind IN ('record_comment_added', 'record_comment_thread_resolved',
              'record_comment_thread_reopened', 'record_comment_edited',
              'record_comment_deleted')) = (record_comment_id IS NOT NULL)
);

-- The latest identity sign-in of each member: whether the identity provider reported a second
-- factor. NULL when the provider did not say.
CREATE TABLE member_sign_in_factors (
    workspace_id text NOT NULL,
    member_id text NOT NULL,
    second_factor boolean,
    signed_in_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (workspace_id, member_id),
    FOREIGN KEY (workspace_id, member_id)
        REFERENCES workspace_members (workspace_id, member_id) ON DELETE CASCADE
);

-- Admit editing and deleting a comment, keeping every event kind admitted so far, including those
-- of migrations that land alongside this one.
DO $$
DECLARE
    previous_check text;
BEGIN
    SELECT pg_get_expr(conbin, conrelid) INTO STRICT previous_check
    FROM pg_constraint
    WHERE conrelid = 'access_events'::regclass AND conname = 'access_events_kind_check';
    ALTER TABLE access_events DROP CONSTRAINT access_events_kind_check;
    EXECUTE format(
        'ALTER TABLE access_events ADD CONSTRAINT access_events_kind_check CHECK ((%s) OR kind IN (%L, %L))',
        previous_check, 'record_comment_edited', 'record_comment_deleted'
    );
END;
$$;
