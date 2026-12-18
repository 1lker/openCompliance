-- An operator's "Run again" on the Google Workspace page, under the stored grant: the scheduler
-- runs it on its next tick, whether or not the schedule is enabled, and records the operator as
-- the run's actor. Cleared when the run is recorded or the connector is disconnected.
ALTER TABLE google_workspace_schedules
    ADD COLUMN run_requested_at timestamptz,
    ADD COLUMN run_requested_by_member_id text,
    ADD CONSTRAINT google_workspace_schedules_run_request
        CHECK ((run_requested_at IS NULL) = (run_requested_by_member_id IS NULL));
