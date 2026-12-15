-- A policy started from a shipped starter template records which template and which version of it.
-- Later releases may raise a template's version; the policy keeps the version it came from so the
-- app can offer the newer text as a comparison without changing the policy.
ALTER TABLE program_policies
    ADD COLUMN template_id text CHECK (length(template_id) BETWEEN 1 AND 128),
    ADD COLUMN template_version integer CHECK (template_version > 0),
    ADD CHECK ((template_id IS NULL) = (template_version IS NULL));
