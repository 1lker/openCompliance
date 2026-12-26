-- Five more areas a workspace may switch off: changes, internal audits (with management reviews and
-- corrective actions), SOC 2 documents, security questionnaires and external findings. Every stored list
-- already keeps the narrower rule, so no row is read again (NOT VALID).
ALTER TABLE workspaces
    DROP CONSTRAINT workspaces_hidden_areas_check,
    ADD CONSTRAINT workspaces_hidden_areas_check CHECK (
        hidden_areas <@ ARRAY[
            'vulnerabilities', 'governance', 'changes', 'internal-audits', 'privacy',
            'soc2-documents', 'questionnaires', 'findings', 'trust-center'
        ]::text[]
    ) NOT VALID;
