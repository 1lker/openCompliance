-- Existing active keys acquire their companion on the first export with the
-- encryption secret available. Retired Ed25519-only records stay unchanged.
ALTER TABLE handoff_signing_keys
    ADD COLUMN ml_dsa_public_key bytea,
    ADD COLUMN ml_dsa_fingerprint text,
    ADD COLUMN ml_dsa_sealed_private_key bytea,
    ADD CONSTRAINT handoff_ml_dsa_complete CHECK (
        num_nonnulls(ml_dsa_public_key, ml_dsa_fingerprint, ml_dsa_sealed_private_key) = 0
        OR (num_nonnulls(ml_dsa_public_key, ml_dsa_fingerprint, ml_dsa_sealed_private_key) = 3
            AND octet_length(ml_dsa_public_key) = 1952
            AND octet_length(ml_dsa_sealed_private_key) > 0)
    );

-- The same Ed25519 key may have signed both versions.
ALTER TABLE audit_handoff_exports ADD COLUMN ml_dsa_fingerprint text;
