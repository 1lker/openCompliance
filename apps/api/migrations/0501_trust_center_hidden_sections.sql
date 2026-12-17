-- Sections of the public Trust Center an operator leaves out without deleting what they hold.
ALTER TABLE trust_center_settings
    ADD COLUMN hidden_sections text[] NOT NULL DEFAULT '{}'
        CHECK (hidden_sections <@ ARRAY['commitments', 'faqs', 'links']);
