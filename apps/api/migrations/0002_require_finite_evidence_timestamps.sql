ALTER TABLE checks ADD CONSTRAINT checks_finite_checked_at CHECK (isfinite(checked_at));
ALTER TABLE observations ADD CONSTRAINT observations_finite_recorded_at CHECK (isfinite(recorded_at));
