-- Every cloud connector lists its systems, not only AWS (0346). Systems recorded by hand still have no sync.
ALTER TABLE asset_syncs DROP CONSTRAINT asset_syncs_kind_check;
ALTER TABLE asset_syncs ADD CONSTRAINT asset_syncs_kind_check CHECK (
    kind IN ('repository', 'account', 'device', 'system')
);
