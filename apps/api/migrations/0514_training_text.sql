-- Inline lessons use the training's existing multiline description as their material.
ALTER TABLE trainings
    DROP CONSTRAINT trainings_material_kind_check,
    DROP CONSTRAINT trainings_material_check,
    ADD CONSTRAINT trainings_material_kind_check
        CHECK (material_kind IN ('link', 'video', 'file', 'text')),
    ADD CONSTRAINT trainings_material_check CHECK (
        CASE material_kind
            WHEN 'text' THEN material_url IS NULL AND material_file_id IS NULL
                AND description IS NOT NULL AND description ~ '[^[:space:]]'
            WHEN 'file' THEN material_url IS NULL AND material_file_id IS NOT NULL
            ELSE material_url IS NOT NULL AND material_file_id IS NULL
        END
    );
