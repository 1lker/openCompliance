-- AWS systems use the existing provider-backed asset lifecycle. Manual systems have no sync.
ALTER TABLE asset_syncs DROP CONSTRAINT asset_syncs_kind_check;
ALTER TABLE asset_syncs ADD CONSTRAINT asset_syncs_kind_check CHECK (
    kind IN ('repository', 'account', 'device') OR (kind = 'system' AND provider = 'aws')
);
