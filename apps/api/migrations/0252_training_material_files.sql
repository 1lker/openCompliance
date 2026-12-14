-- Training material a program manager uploads instead of linking to it: a PDF, slides, a document
-- or a short video. The bytes live in private document storage, like evidence files; the row keeps
-- the SHA-256 the server computed over them. A file is kept when its training moves to other
-- material, so what people were asked to take stays readable, and storage never drops a file a
-- row names.
CREATE TABLE training_material_files (
    workspace_id text NOT NULL REFERENCES workspaces (id),
    id bigint GENERATED ALWAYS AS IDENTITY,
    content_digest text NOT NULL CHECK (content_digest ~ '^[0-9a-f]{64}$'),
    size_bytes bigint NOT NULL CHECK (size_bytes > 0),
    content_type text NOT NULL CHECK (length(content_type) BETWEEN 1 AND 255),
    file_name text NOT NULL CHECK (length(file_name) BETWEEN 1 AND 255),
    uploaded_by_member_id text NOT NULL CHECK (btrim(uploaded_by_member_id) <> ''),
    uploaded_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    request_id text NOT NULL CHECK (length(request_id) BETWEEN 1 AND 128),
    PRIMARY KEY (workspace_id, id),
    UNIQUE (workspace_id, uploaded_by_member_id, request_id)
);

CREATE INDEX training_material_files_digest ON training_material_files (content_digest);

-- A training's material is a link, a video address, or one uploaded file.
ALTER TABLE trainings DROP CONSTRAINT trainings_material_kind_check;
ALTER TABLE trainings DROP CONSTRAINT trainings_material_url_check;
ALTER TABLE trainings
    ALTER COLUMN material_url DROP NOT NULL,
    ADD COLUMN material_file_id bigint,
    ADD CONSTRAINT trainings_material_file_fkey FOREIGN KEY (workspace_id, material_file_id)
        REFERENCES training_material_files (workspace_id, id),
    ADD CONSTRAINT trainings_material_kind_check
        CHECK (material_kind IN ('link', 'video', 'file')),
    ADD CONSTRAINT trainings_material_url_check CHECK (
        material_url IS NULL
        OR (material_url ~ '^https?://[^[:space:]]+$' AND length(material_url) <= 2048)
    ),
    ADD CONSTRAINT trainings_material_check CHECK (
        CASE WHEN material_kind = 'file'
        THEN material_url IS NULL AND material_file_id IS NOT NULL
        ELSE material_url IS NOT NULL AND material_file_id IS NULL
        END
    );
