-- Adds the Approver preset to the internal permission matrix, granting workspace-wide approval
-- with read-only access to the records an approver reviews and approves.
ALTER TYPE member_preset ADD VALUE IF NOT EXISTS 'approver';
