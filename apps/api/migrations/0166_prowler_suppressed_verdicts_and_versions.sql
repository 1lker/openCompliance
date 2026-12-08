-- Allow scanner-suppressed Prowler findings to persist their underlying verdict
-- (muted PASS -> pass, muted MANUAL -> insufficient_evidence, muted FAIL/MUTED -> fail),
-- and align single-check control_prowler_evidence scanner_version with prowler_imports
-- (5.51.0..=5.54.0).

DO $$
DECLARE
    constraint_name text;
BEGIN
    SELECT c.conname
    INTO STRICT constraint_name
    FROM pg_constraint c
    WHERE c.conrelid = 'prowler_scan_findings'::regclass
      AND c.contype = 'c'
      AND pg_get_constraintdef(c.oid) LIKE '%scanner_suppressed%'
      AND pg_get_constraintdef(c.oid) LIKE '%reported_verdict%';

    EXECUTE format(
        'ALTER TABLE prowler_scan_findings DROP CONSTRAINT %I',
        constraint_name
    );
END
$$;

ALTER TABLE control_prowler_evidence
    DROP CONSTRAINT control_prowler_evidence_scanner_version_check;
ALTER TABLE control_prowler_evidence
    ADD CONSTRAINT control_prowler_evidence_scanner_version_check
    CHECK (scanner_version IN ('5.51.0', '5.52.0', '5.53.0', '5.54.0'));
