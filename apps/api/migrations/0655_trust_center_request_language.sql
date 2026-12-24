-- The language a visitor asked for documents in, so the email with their link is written in it. Null for requests
-- made before, and for a form that does not say; those emails are in English.
ALTER TABLE trust_center_access_requests ADD COLUMN language text
    CHECK (language IN ('en', 'tr', 'de', 'fr', 'es', 'it', 'pt-BR', 'nl', 'ja'));
