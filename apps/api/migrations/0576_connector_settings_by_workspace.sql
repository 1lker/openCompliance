-- Connector settings and switches by workspace. A row without a workspace belongs to the whole
-- installation: it is what `single` mode reads and writes, and every existing row stays one, with
-- its ciphertext as it was sealed. A row with a workspace belongs to that workspace alone and goes
-- with it. Neither kind ever stands in for the other: `multi` mode still refuses to start while
-- an installation-wide setting is saved, because nothing says which workspace it belongs to.
ALTER TABLE connector_settings
    ADD COLUMN workspace_id text REFERENCES workspaces (id) ON DELETE CASCADE,
    DROP CONSTRAINT connector_settings_pkey,
    ADD CONSTRAINT connector_settings_workspace_key UNIQUE (workspace_id, provider, setting);
-- A unique key holds two nulls apart, so the installation's own rows need an index of their own.
CREATE UNIQUE INDEX connector_settings_installation_key
    ON connector_settings (provider, setting) WHERE workspace_id IS NULL;

ALTER TABLE connector_switches
    ADD COLUMN workspace_id text REFERENCES workspaces (id) ON DELETE CASCADE,
    DROP CONSTRAINT connector_switches_pkey,
    ADD CONSTRAINT connector_switches_workspace_key UNIQUE (workspace_id, provider);
CREATE UNIQUE INDEX connector_switches_installation_key
    ON connector_switches (provider) WHERE workspace_id IS NULL;

-- Account identities follow the installation's settings, as before. Restated from
-- 0554_verified_connector_identities.sql; only the two reads of connector_settings change.
CREATE OR REPLACE FUNCTION request_connector_identity(ws text, kind text, setup boolean)
RETURNS void LANGUAGE plpgsql AS $$
DECLARE
    gen bigint;
    disconnected boolean;
    revision timestamptz;
BEGIN
    IF kind NOT IN ('datadog','tenable_vm','qualys_vmdr','rippling','deel','knowbe4','notion','pagerduty','snyk') THEN
        RETURN;
    END IF;
    SELECT connection_generation, disconnected_at IS NOT NULL INTO gen, disconnected
      FROM connector_inventory WHERE workspace_id=ws AND provider=kind;
    SELECT max(updated_at) INTO revision FROM connector_settings
      WHERE workspace_id IS NULL AND provider=kind;
    IF setup THEN
        DELETE FROM connector_account_identities WHERE workspace_id=ws AND provider=kind;
        IF NOT EXISTS (SELECT FROM connector_settings
                       WHERE workspace_id IS NULL AND provider=kind AND sealed_value IS NOT NULL) THEN
            RETURN;
        END IF;
    END IF;
    IF disconnected THEN RETURN; END IF;
    INSERT INTO connector_account_identities AS previous (workspace_id,provider,generation,settings_at)
    VALUES (ws,kind,coalesce(gen,0),revision)
    ON CONFLICT (workspace_id,provider) DO UPDATE SET
        request_id=EXCLUDED.request_id, pending=true, lease_until=NULL,
        generation=EXCLUDED.generation, settings_at=EXCLUDED.settings_at,
        conflicted=previous.conflicted AND previous.generation=EXCLUDED.generation AND previous.settings_at IS NOT DISTINCT FROM EXCLUDED.settings_at,
        account_id=CASE WHEN previous.generation=EXCLUDED.generation AND previous.settings_at IS NOT DISTINCT FROM EXCLUDED.settings_at THEN previous.account_id END,
        verified_at=CASE WHEN previous.generation=EXCLUDED.generation AND previous.settings_at IS NOT DISTINCT FROM EXCLUDED.settings_at THEN previous.verified_at END;
END;
$$;
