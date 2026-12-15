CREATE SEQUENCE github_scope_observation_order AS bigint NO CYCLE;

-- Existing observations predate all reservations made by the new writer.
ALTER TABLE github_scope_observations
    ADD COLUMN observation_order bigint NOT NULL DEFAULT 0 CHECK (observation_order >= 0);
ALTER TABLE github_scope_observations ALTER COLUMN observation_order DROP DEFAULT;
ALTER SEQUENCE github_scope_observation_order OWNED BY github_scope_observations.observation_order;
