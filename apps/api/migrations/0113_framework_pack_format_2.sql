-- Format version 2 of a framework pack: the edition as the source names it, whether a parent item
-- is a section or a requirement controls map to, and what the source says about a requirement.
ALTER TABLE framework_packs
    ADD COLUMN source_edition text CHECK (length(source_edition) BETWEEN 1 AND 2000);

-- NULL in `section` means the pack did not say: an item is then a section exactly when it is the
-- parent of another. Packs recorded before this migration keep that rule.
ALTER TABLE framework_pack_requirements
    ADD COLUMN section boolean,
    ADD COLUMN details jsonb CHECK (jsonb_typeof(details) = 'object');
