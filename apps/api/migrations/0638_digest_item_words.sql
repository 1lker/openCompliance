-- What a waiting digest update says, in parts, so the digest can be written in its reader's language. An update stored
-- before this has none and goes out as it was written.
ALTER TABLE notification_digest_items
    ADD COLUMN said jsonb CHECK (jsonb_typeof(said) = 'object');
