-- Record explicit non-public disclosure acknowledgements on Trust Center document publications
-- and their publish Activity events (IAN-672 / PR #459).

ALTER TABLE trust_center_documents
    ADD COLUMN published_document_classification text
        CHECK (published_document_classification IN ('public', 'internal', 'confidential', 'restricted')),
    ADD COLUMN disclosure_confirmed_by_member_id text,
    ADD CONSTRAINT trust_center_documents_disclosure_confirm_check CHECK (
        disclosure_confirmed_by_member_id IS NULL
        OR published_document_classification IN ('internal', 'confidential', 'restricted')
    );

ALTER TABLE access_events
    ADD COLUMN disclosure_confirmed_by_member_id text,
    ADD COLUMN disclosure_document_classification text
        CHECK (disclosure_document_classification IN ('internal', 'confidential', 'restricted')),
    ADD CONSTRAINT access_events_trust_center_disclosure_check CHECK (
        num_nonnulls(disclosure_confirmed_by_member_id, disclosure_document_classification) = 0
        OR (
            kind = 'trust_center_document_published'
            AND disclosure_confirmed_by_member_id IS NOT NULL
            AND disclosure_document_classification IS NOT NULL
        )
    );
