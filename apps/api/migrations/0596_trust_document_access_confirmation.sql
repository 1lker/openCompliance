-- Opening a Trust Center document that was shared on request to everyone is a disclosure of its
-- own, so its Activity event may record who confirmed it. The installed check allowed that only on
-- the first publication and on an update that switches the file version.
DO $$
DECLARE
    previous_check text;
BEGIN
    SELECT pg_get_expr(conbin, conrelid) INTO STRICT previous_check
    FROM pg_constraint
    WHERE conrelid = 'access_events'::regclass
      AND conname = 'access_events_trust_center_disclosure_check';
    ALTER TABLE access_events DROP CONSTRAINT access_events_trust_center_disclosure_check;
    EXECUTE format(
        'ALTER TABLE access_events ADD CONSTRAINT access_events_trust_center_disclosure_check CHECK (
             (%s) OR (
                 kind = %L
                 AND %L = ANY(trust_center_changed_fields)
                 AND disclosure_confirmed_by_member_id IS NOT NULL
                 AND disclosure_document_classification IS NOT NULL
             )
         )',
        previous_check, 'trust_center_document_updated', 'access'
    );
END;
$$;
