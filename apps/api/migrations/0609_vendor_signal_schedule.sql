-- A vendor's public signals are read on a schedule, and what changed since the read before is kept
-- until someone who manages vendors has seen it.
ALTER TABLE vendor_signal_domains
    -- When the schedule reads the domain next; NULL until the schedule has placed it.
    ADD COLUMN next_read_at timestamptz,
    -- What later reads are compared with, and since when. NULL until the first read after this
    -- migration, which only sets it: what already held before is never announced as a change.
    ADD COLUMN known_signals jsonb CHECK (jsonb_typeof(known_signals) = 'object'),
    ADD COLUMN compared_since timestamptz,
    ADD CHECK ((known_signals IS NULL) = (compared_since IS NULL));

CREATE INDEX vendor_signal_domains_next_read ON vendor_signal_domains (next_read_at);

-- Set once the schedule has listed the domain of the vendor's website, or a person removed a
-- domain: the schedule never lists one again after that.
ALTER TABLE vendors ADD COLUMN signal_domain_settled_at timestamptz;

-- Removals were not recorded until now. A review that kept signals shows that the vendor listed a
-- domain; when it lists none any more, a person removed it.
UPDATE vendors v SET signal_domain_settled_at = statement_timestamp()
WHERE EXISTS (SELECT 1 FROM vendor_reviews r
              WHERE (r.workspace_id, r.vendor_id) = (v.workspace_id, v.id) AND r.public_signals IS NOT NULL)
  AND NOT EXISTS (SELECT 1 FROM vendor_signal_domains d
                  WHERE (d.workspace_id, d.vendor_id) = (v.workspace_id, v.id));

CREATE TABLE vendor_signal_changes (
    workspace_id text NOT NULL,
    id bigint GENERATED ALWAYS AS IDENTITY,
    vendor_id bigint NOT NULL,
    domain text NOT NULL CHECK (domain = lower(domain) AND char_length(domain) BETWEEN 3 AND 253),
    kind text NOT NULL CHECK (kind IN ('breach_listed', 'certificate_expired', 'tls_lost', 'email_lost',
        'security_txt_lost', 'security_page_gone')),
    -- The public address the change was read from; NULL for public DNS.
    source_url text CHECK (length(source_url) BETWEEN 1 AND 2000),
    -- The breach as the catalogue names it, and when it listed it.
    title text CHECK (length(title) BETWEEN 1 AND 160),
    listed_at timestamptz,
    accounts bigint CHECK (accounts >= 0),
    -- The day of the breach, or the day the certificate or file expired.
    occurred_on date,
    found_at timestamptz NOT NULL,
    -- When a later read found the signal in place again.
    ended_at timestamptz,
    -- When the vendor's owner was told, or program management when announced_to is NULL.
    announced_at timestamptz,
    announced_to text,
    seen_at timestamptz,
    seen_by_member_id text,
    PRIMARY KEY (workspace_id, id),
    FOREIGN KEY (workspace_id, vendor_id) REFERENCES vendors (workspace_id, id),
    CHECK ((kind = 'breach_listed') = (title IS NOT NULL AND listed_at IS NOT NULL AND accounts IS NOT NULL)),
    CHECK (announced_to IS NULL OR announced_at IS NOT NULL),
    CHECK ((seen_at IS NULL) = (seen_by_member_id IS NULL))
);

CREATE INDEX vendor_signal_changes_by_vendor ON vendor_signal_changes (workspace_id, vendor_id, id DESC);
CREATE INDEX vendor_signal_changes_open ON vendor_signal_changes (workspace_id, vendor_id)
    WHERE seen_at IS NULL AND ended_at IS NULL;
CREATE INDEX vendor_signal_changes_announced ON vendor_signal_changes (workspace_id, announced_at)
    WHERE announced_at IS NOT NULL;

-- The owner hears of a change once. Restate each event list from the rule the database holds now,
-- so lists other migrations extended keep their entries.
DO $$
DECLARE
    c record;
BEGIN
    FOR c IN SELECT conrelid::regclass AS tbl, conname, pg_get_expr(conbin, conrelid) AS rule
        FROM pg_constraint
        WHERE (conrelid = 'notification_events'::regclass AND conname = 'notification_events_event_kind_check')
           OR (conrelid = 'in_app_notifications'::regclass AND conname = 'in_app_notifications_event_kind_check')
           OR (conrelid = 'notification_deliveries'::regclass AND conname = 'notification_deliveries_event_check')
    LOOP
        EXECUTE format('ALTER TABLE %s DROP CONSTRAINT %I, ADD CONSTRAINT %I CHECK ((%s) OR %s = ''vendor_signal_changed'')',
            c.tbl, c.conname, c.conname, c.rule,
            CASE WHEN c.tbl = 'notification_deliveries'::regclass THEN 'event' ELSE 'event_kind' END);
    END LOOP;
END $$;
