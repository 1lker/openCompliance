-- An exception proposal that reached its date with no decision is a state of its own: it was never
-- in force, so it no longer reads as the `expired` of an approved exception that ran out.
ALTER TYPE check_exception_state ADD VALUE IF NOT EXISTS 'lapsed';
