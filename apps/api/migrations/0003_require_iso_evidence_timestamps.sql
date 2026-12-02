ALTER TABLE checks
    DROP CONSTRAINT checks_finite_checked_at,
    ADD CONSTRAINT checks_iso_checked_at CHECK (
        checked_at >= TIMESTAMPTZ '0001-01-01 00:00:00+00'
        AND checked_at < TIMESTAMPTZ '10000-01-01 00:00:00+00'
    );

ALTER TABLE observations
    DROP CONSTRAINT observations_finite_recorded_at,
    ADD CONSTRAINT observations_iso_recorded_at CHECK (
        recorded_at >= TIMESTAMPTZ '0001-01-01 00:00:00+00'
        AND recorded_at < TIMESTAMPTZ '10000-01-01 00:00:00+00'
    );
