ALTER TABLE access_events
    DROP CONSTRAINT access_events_kind_check,
    ADD CONSTRAINT access_events_kind_check CHECK (
        kind IN ('access_issued', 'access_revoked', 'signed_in', 'signed_out', 'evidence_read', 'evidence_exported')
    );
