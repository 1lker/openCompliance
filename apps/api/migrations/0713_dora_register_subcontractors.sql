-- The subcontractors behind a vendor's ICT services (Implementing Regulation (EU) 2024/2956,
-- template B_05.02) are one more section of the vendor.
ALTER TABLE vendor_section_revisions
    DROP CONSTRAINT vendor_section_revisions_section_check,
    ADD CONSTRAINT vendor_section_revisions_section_check CHECK (section IN (
        'services','subprocessors','agreements','stakeholders','ict_contracts','ict_provider',
        'ict_subcontractors'));
