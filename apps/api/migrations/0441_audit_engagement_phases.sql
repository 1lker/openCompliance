-- The dated plan of an audit engagement: its phases in order, each with a first and a last day.
--
-- A new engagement gets its phases from the template of its assurance type (planning, the
-- observation period of a period type, evidence collection, fieldwork, follow-ups, report), laid
-- around its as-of date or period and its access window. An operator may move the dates while the
-- engagement is open. Whether a phase is done is never stored: it is read from the engagement's
-- own work (released, period ended, requests answered, items reviewed, follow-ups resolved,
-- closed). An engagement recorded before this table has no rows until its dates are first saved;
-- until then every read lays the same template over it.
CREATE TABLE audit_engagement_phases (
    workspace_id text NOT NULL,
    engagement_id text NOT NULL,
    kind text NOT NULL
        CHECK (kind IN ('planning', 'observation', 'evidence', 'fieldwork', 'follow_ups', 'report')),
    -- Order within the engagement, from 1.
    position smallint NOT NULL CHECK (position BETWEEN 1 AND 6),
    starts_on date NOT NULL,
    -- The last day of the phase, included.
    ends_on date NOT NULL,
    updated_by_member_id text CHECK (length(updated_by_member_id) > 0),
    updated_at timestamptz CHECK (isfinite(updated_at)),
    PRIMARY KEY (workspace_id, engagement_id, kind),
    UNIQUE (workspace_id, engagement_id, position),
    FOREIGN KEY (workspace_id, engagement_id) REFERENCES audit_engagements (workspace_id, id),
    CHECK (starts_on <= ends_on),
    CHECK (starts_on >= DATE '2000-01-01' AND ends_on <= DATE '2200-01-01'),
    CHECK ((updated_by_member_id IS NULL) = (updated_at IS NULL))
);
