-- Evidence files to remove from the store. The transaction that ends the last use of a file lists it
-- here, and the row goes once the file is removed or found in use, so a stopped server or a disk that
-- refuses the removal leaves nothing behind. A digest may be listed more than once: with a unique
-- one, two transactions that delete the same file would wait for each other.
CREATE TABLE evidence_object_removals (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    digest text NOT NULL,
    queued_at timestamptz NOT NULL DEFAULT statement_timestamp()
);
CREATE INDEX evidence_object_removals_digest ON evidence_object_removals (digest);

-- Files of documents, scans and redacted copies deleted earlier, whose tombstones keep the digest. Most are gone already, and each is checked again before it is
-- removed, so a file another record still uses stays.
INSERT INTO evidence_object_removals (digest)
SELECT digest FROM evidence_object_references
WHERE digest ~ '^[0-9a-f]{64}$'
GROUP BY digest HAVING NOT bool_or(live);
