-- NULL preserves the distinction between an older, uncaptured entry and a captured empty set.
ALTER TABLE applicability_statement_entries
    ADD COLUMN framework_citations jsonb
    CHECK (framework_citations IS NULL OR (
        jsonb_typeof(framework_citations) = 'array' AND jsonb_array_length(framework_citations) <= 30
    ));
