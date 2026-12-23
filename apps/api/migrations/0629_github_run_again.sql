-- Run again collects pull requests also while the schedule is off, so a run may hold the lease then.
ALTER TABLE github_check_schedules DROP CONSTRAINT github_check_schedules_check1;
ALTER TABLE github_check_schedules ADD CONSTRAINT github_check_schedules_lease_check
    CHECK (lease_expires_at IS NULL OR (isfinite(lease_expires_at) AND lease_expires_at > next_due_at));
