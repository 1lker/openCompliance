-- Checklist definitions share the archive, name and departure rules of manual systems.
ALTER TABLE offboarding_systems
    DROP CONSTRAINT offboarding_systems_kind_check,
    ADD COLUMN owner_member_id text,
    ADD COLUMN due_offset_days integer,
    ADD COLUMN evidence_required boolean NOT NULL DEFAULT true,
    ADD CHECK (
        (kind IN ('system', 'shared_account') AND owner_member_id IS NULL
            AND due_offset_days IS NULL AND evidence_required)
        OR (kind = 'checklist' AND owner_member_id IS NOT NULL AND btrim(owner_member_id) <> ''
            AND due_offset_days IS NOT NULL AND due_offset_days BETWEEN 0 AND 365)
    ),
    ADD UNIQUE (workspace_id, id, evidence_required);

-- Only an explicitly optional checklist item can have an empty reference. Pin the
-- flag to its definition even for writes outside the API. Connectors have no system ID.
ALTER TABLE offboarding_confirmations
    DROP CONSTRAINT offboarding_confirmations_reference_check,
    ADD COLUMN evidence_required boolean NOT NULL DEFAULT true,
    ADD FOREIGN KEY (workspace_id, system_id, evidence_required)
        REFERENCES offboarding_systems (workspace_id, id, evidence_required),
    ADD CHECK (system_id IS NOT NULL OR evidence_required),
    ADD CHECK (length(reference) <= 300 AND
        (btrim(reference) <> '' OR (NOT evidence_required AND reference = '')));
