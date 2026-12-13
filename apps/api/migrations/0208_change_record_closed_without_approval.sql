-- Record sole-operator unapproved emergency closures distinctly in change_record_history
-- and allow the server-written waiver reason beside a full-length operator closure note.

-- Restate change_record_history_action_check from 0192_change_record_return_to_draft.sql
-- plus 'closed_without_approval'.
ALTER TABLE change_record_history DROP CONSTRAINT change_record_history_action_check;
ALTER TABLE change_record_history ADD CONSTRAINT change_record_history_action_check CHECK (action IN (
    'created',
    'edited',
    'submitted',
    'returned_to_draft',
    'approved',
    'rejected',
    'implemented',
    'implemented_without_approval',
    'closed',
    'closed_without_approval',
    'imported',
    'api_recorded'
));

ALTER TABLE change_record_history DROP CONSTRAINT change_record_history_note_check;
ALTER TABLE change_record_history ADD CONSTRAINT change_record_history_note_check
    CHECK (note IS NULL OR length(note) <= 2200);
