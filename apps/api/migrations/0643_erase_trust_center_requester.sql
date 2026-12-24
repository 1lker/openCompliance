-- A manager can erase who asked for access to Trust Center documents. The request keeps its decision, its documents,
-- its downloads, and which version of the confidentiality terms was accepted and when.
-- This migration erases nothing.
ALTER TABLE trust_center_access_requests
    ALTER COLUMN requester_name DROP NOT NULL,
    ALTER COLUMN requester_email DROP NOT NULL,
    ADD COLUMN requester_erased_at timestamptz,
    -- Was: an acceptance has a time and a typed name. An erased one keeps its time alone.
    DROP CONSTRAINT trust_center_access_requests_check3,
    ADD CONSTRAINT trust_center_access_requests_accepted_name_check CHECK (
        CASE WHEN requester_erased_at IS NULL
            THEN num_nonnulls(nda_accepted_at, nda_accepted_name) IN (0, 2)
            ELSE nda_accepted_name IS NULL
        END
    ),
    -- An erased request opens nothing and waits for nobody.
    ADD CONSTRAINT trust_center_access_requests_requester_check CHECK (
        CASE WHEN requester_erased_at IS NULL
            THEN num_nonnulls(requester_name, requester_email) = 2
            ELSE num_nonnulls(requester_name, requester_email, purpose, decline_reason, nda_pdf) = 0
                AND status <> 'pending'
        END
    );

DO $$
DECLARE
    installed text;
BEGIN
    SELECT pg_get_expr(conbin, conrelid) INTO STRICT installed FROM pg_constraint
    WHERE conrelid = 'access_events'::regclass AND conname = 'access_events_kind_check';
    ALTER TABLE access_events DROP CONSTRAINT access_events_kind_check;
    EXECUTE format(
        'ALTER TABLE access_events ADD CONSTRAINT access_events_kind_check CHECK ((%s) OR kind = %L)',
        installed, 'trust_center_requester_erased'
    );
END $$;

ALTER TABLE access_events
    DROP CONSTRAINT access_events_trust_center_access_request_check,
    ADD CONSTRAINT access_events_trust_center_access_request_check CHECK (
        (trust_center_access_request_id IS NOT NULL) = (kind IN (
            'trust_center_access_approved', 'trust_center_access_declined',
            'trust_center_access_revoked', 'trust_center_access_link_reissued',
            'trust_center_requester_erased'))
    );
