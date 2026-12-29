-- The verified account behind a saved credential, also for a workspace that connects with settings
-- of its own. Restated from 0576_connector_settings_by_workspace.sql; only the settings a
-- verification belongs to change.

-- When the settings that connect `kind` for workspace `ws` last changed. The installation's come
-- first: in `multi` mode, where a workspace saves its own, the server refuses to start while one of
-- the installation's is saved.
CREATE FUNCTION connector_identity_revision(ws text, kind text)
RETURNS timestamptz LANGUAGE sql STABLE AS $$
    SELECT coalesce(max(updated_at) FILTER (WHERE workspace_id IS NULL),
                    max(updated_at) FILTER (WHERE workspace_id = ws))
      FROM connector_settings
     WHERE provider = kind AND (workspace_id IS NULL OR workspace_id = ws)
$$;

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
    revision := connector_identity_revision(ws, kind);
    IF setup THEN
        DELETE FROM connector_account_identities WHERE workspace_id=ws AND provider=kind;
        IF NOT EXISTS (SELECT FROM connector_settings
                       WHERE (workspace_id IS NULL OR workspace_id=ws)
                         AND provider=kind AND sealed_value IS NOT NULL) THEN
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
