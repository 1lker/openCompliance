-- A changed email looks up every policy that still waits for the person (0598_person_corrections), and so does
-- the mail that lists them. Without this index each lookup reads the whole table.
CREATE INDEX policy_distribution_recipients_person
    ON policy_distribution_recipients (workspace_id, person_id);
