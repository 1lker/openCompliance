-- Opening a Trust Center document that was shared on request to everyone is a disclosure of its
-- own, so its Activity event may record who confirmed it. Restates
-- access_events_trust_center_disclosure_check (from 0209), which allowed that only on the first
-- publication and on an update that switches the file version.
ALTER TABLE access_events DROP CONSTRAINT access_events_trust_center_disclosure_check;
ALTER TABLE access_events ADD CONSTRAINT access_events_trust_center_disclosure_check CHECK (
    num_nonnulls(disclosure_confirmed_by_member_id, disclosure_document_classification) = 0
    OR (
        (
            kind = 'trust_center_document_published'
            OR (
                kind = 'trust_center_document_updated'
                AND trust_center_changed_fields && ARRAY['version', 'access']
            )
        )
        AND disclosure_confirmed_by_member_id IS NOT NULL
        AND disclosure_document_classification IS NOT NULL
    )
);
