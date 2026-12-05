-- The identifiers a reader may need to find an observation's record at its source, such as the
-- GitHub account and the review behind a review observation. They are shown in the check's Details
-- and never in a sentence. Observations recorded before this column existed keep it empty and are
-- served exactly as they were, so no stored evidence revision changes.
ALTER TABLE observations
    ADD COLUMN identifiers jsonb CHECK (identifiers IS NULL OR jsonb_typeof(identifiers) = 'array');
