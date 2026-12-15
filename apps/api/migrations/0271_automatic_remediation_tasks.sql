-- A failing test's owner gets a remediation task without anyone opening it: the job that follows
-- failing tests opens it. The task says so, since no person opened it.
ALTER TABLE remediation_tasks
    ADD COLUMN opened_automatically boolean NOT NULL DEFAULT false;
