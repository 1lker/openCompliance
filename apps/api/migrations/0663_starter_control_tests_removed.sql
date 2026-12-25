-- A test the library no longer names for a starter control keeps its row, so that the days before it
-- was dropped are still judged with it.
ALTER TABLE shipped_starter_control_tests ADD COLUMN removed_at timestamptz;
