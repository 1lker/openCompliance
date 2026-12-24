-- A policy started from a starter template also records the language of the template text it came
-- from, so a newer version is compared in that language. Every earlier one was started in English.
ALTER TABLE program_policies ADD COLUMN template_language text CHECK (length(template_language) BETWEEN 1 AND 16);
UPDATE program_policies SET template_language = 'en' WHERE template_id IS NOT NULL;
ALTER TABLE program_policies ADD CHECK ((template_id IS NULL) = (template_language IS NULL));
