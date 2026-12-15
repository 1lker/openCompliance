-- What the vendor's public signals showed when a review was recorded: how many held of how many,
-- and when the oldest listed domain was read. Recording a review reads the listed domains again
-- first. NULL when the vendor listed no domain then, and for reviews recorded before this column.
ALTER TABLE vendor_reviews
    ADD COLUMN public_signals jsonb
    CHECK (public_signals IS NULL OR jsonb_typeof(public_signals) = 'object');
