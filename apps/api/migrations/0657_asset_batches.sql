-- A bulk owner or scope change on the asset list is recorded in the batch log the other registers
-- use, so a retried batch replays its answer. Restates program_owner_batches_register_check with
-- the values of 0266_incident_vendor_owner_batches.sql plus the two asset batches.
ALTER TABLE program_owner_batches DROP CONSTRAINT program_owner_batches_register_check;
ALTER TABLE program_owner_batches ADD CONSTRAINT program_owner_batches_register_check
    CHECK (register IN (
        'control', 'policy', 'risk', 'vulnerability', 'vulnerability_status', 'incident', 'vendor',
        'asset', 'asset_scope'
    ));
