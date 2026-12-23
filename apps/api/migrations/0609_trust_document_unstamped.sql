-- An encrypted PDF cannot carry the line that names its requester (#1962). It is shared on request
-- only when an operator accepted that it is downloaded as stored, and this is who did. That holds
-- for the published file: an approved request keeps it for the version it pinned.
ALTER TABLE trust_center_documents
    ADD COLUMN unstamped_confirmed_by_member_id text,
    ADD CONSTRAINT trust_center_documents_unstamped_check
        CHECK (unstamped_confirmed_by_member_id IS NULL OR access = 'on_request');

ALTER TABLE trust_center_access_request_documents
    ADD COLUMN unstamped boolean NOT NULL DEFAULT false;
