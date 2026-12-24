-- A subscriber reads Trust Center emails in any language the interface ships in, not only English and Turkish.
ALTER TABLE trust_center_subscribers DROP CONSTRAINT trust_center_subscribers_language_check;
ALTER TABLE trust_center_subscribers ADD CONSTRAINT trust_center_subscribers_language_check
    CHECK (language IN ('en', 'tr', 'de', 'fr', 'es', 'it', 'pt-BR', 'nl', 'ja'));
