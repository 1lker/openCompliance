-- A security commitment can sit under a group heading, carry a small label over its title and
-- pick the picture on its card. Existing commitments keep no group, no label and the shield.
ALTER TABLE trust_center_commitments
    ADD COLUMN group_title text CHECK (length(group_title) BETWEEN 1 AND 80),
    ADD COLUMN label text CHECK (length(label) BETWEEN 1 AND 40),
    ADD COLUMN icon text NOT NULL DEFAULT 'shield' CHECK (icon IN (
        'shield', 'lock', 'key', 'eye', 'server', 'database', 'cloud', 'code', 'bug', 'people',
        'document', 'monitoring'
    ));
