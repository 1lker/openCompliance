-- When the schedule next looks up the address of the vendor's website to list its domain, so one that
-- cannot be listed is not looked up at every tick. NULL is at once: until the first lookup, and after
-- the website changed.
ALTER TABLE vendors ADD COLUMN website_lookup_due_at timestamptz;

-- A breach notice nobody has seen stays open when the server takes its domain off the vendor because
-- the website was corrected.
ALTER TABLE vendor_signal_changes ADD COLUMN outlives_domain boolean NOT NULL DEFAULT false;
