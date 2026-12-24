-- A policy revision can carry its text in a second language. Both texts are approved together, one
-- of them prevails, and one can be marked as possibly outdated after the other was changed. A
-- revision with one text has none of these.
ALTER TABLE program_policy_revisions
    ADD COLUMN text_language text CHECK (length(text_language) BETWEEN 1 AND 16),
    ADD COLUMN second_language text CHECK (length(second_language) BETWEEN 1 AND 16),
    ADD COLUMN second_title text CHECK (length(second_title) BETWEEN 1 AND 160),
    ADD COLUMN second_content text CHECK (length(second_content) BETWEEN 1 AND 16000),
    ADD COLUMN prevailing_language text,
    ADD COLUMN outdated_language text,
    ADD CONSTRAINT program_policy_revisions_second_text_check CHECK (
        num_nonnulls(text_language, second_language, second_title, second_content, prevailing_language) IN (0, 5)
        AND (second_language IS NULL OR (
            text_language <> second_language
            AND prevailing_language IN (text_language, second_language)
        ))
        AND (outdated_language IS NULL
             OR (second_language IS NOT NULL AND outdated_language IN (text_language, second_language)))
    );

-- The language of the text a person had in front of them when they acknowledged a policy with two
-- texts. Earlier acknowledgements keep no language: none was recorded.
ALTER TABLE policy_acknowledgements
    ADD COLUMN acknowledged_language text CHECK (length(acknowledged_language) BETWEEN 1 AND 16);
ALTER TABLE policy_distribution_recipients
    ADD COLUMN acknowledged_language text CHECK (length(acknowledged_language) BETWEEN 1 AND 16),
    ADD CONSTRAINT policy_distribution_recipients_language_check
        CHECK (acknowledged_language IS NULL OR acknowledged_at IS NOT NULL);

-- A version selected for an audit keeps both texts as they were approved.
ALTER TABLE audit_engagement_policy_versions
    ADD COLUMN text_language text,
    ADD COLUMN second_language text,
    ADD COLUMN second_title text,
    ADD COLUMN second_content text,
    ADD COLUMN prevailing_language text,
    ADD CONSTRAINT audit_engagement_policy_versions_second_text_check CHECK (
        num_nonnulls(text_language, second_language, second_title, second_content, prevailing_language) IN (0, 5)
    );
