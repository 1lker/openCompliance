-- An approved or in-use vendor that shares personal data needs a data processing agreement reference,
-- a link to the agreement, or a recorded reason there is none. The register only knew the reference and
-- the reason; a linked agreement now counts as well.
DO $$
DECLARE
    constraint_name text;
BEGIN
    FOR constraint_name IN
        SELECT conname FROM pg_constraint
        WHERE conrelid = 'vendor_revisions'::regclass
          AND contype = 'c'
          AND pg_get_constraintdef(oid) LIKE '%dpa_reference IS NOT NULL%'
          AND pg_get_constraintdef(oid) LIKE '%dpa_exemption_reason IS NOT NULL%'
    LOOP
        EXECUTE format('ALTER TABLE vendor_revisions DROP CONSTRAINT %I', constraint_name);
    END LOOP;
END $$;

ALTER TABLE vendor_revisions
    ADD CONSTRAINT vendor_revisions_personal_data_dpa_check
    CHECK (
        status NOT IN ('approved', 'in_use') OR data_shared NOT IN ('personal', 'special_category')
        OR dpa_reference IS NOT NULL OR dpa_url IS NOT NULL OR dpa_exemption_reason IS NOT NULL
    );
