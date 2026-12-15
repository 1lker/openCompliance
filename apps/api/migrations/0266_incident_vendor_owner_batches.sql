-- A bulk owner change on the Incidents and Vendors registers is recorded in the batch log the
-- other registers use, so a retried batch replays its answer. Restates
-- program_owner_batches_register_check with the values of 0233_vulnerability_bulk_batches.sql
-- plus the two registers.
ALTER TABLE program_owner_batches DROP CONSTRAINT program_owner_batches_register_check;
ALTER TABLE program_owner_batches ADD CONSTRAINT program_owner_batches_register_check
    CHECK (register IN (
        'control', 'policy', 'risk', 'vulnerability', 'vulnerability_status', 'incident', 'vendor'
    ));
