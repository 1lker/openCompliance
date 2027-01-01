-- The verified account behind a saved Sophos Central credential: the tenant its API names. Sophos
-- gives a new client ID with every new secret, so the settings alone do not say whether another
-- credential opens the same tenant. Restated from 0728_own_account_identities.sql with one more kind.
CREATE OR REPLACE FUNCTION request_connector_identity(ws text, kind text, setup boolean)
RETURNS void LANGUAGE plpgsql AS $$
DECLARE
    gen bigint;
    disconnected boolean;
    revision timestamptz;
BEGIN
    IF kind NOT IN ('datadog','tenable_vm','qualys_vmdr','rippling','deel','knowbe4','notion','pagerduty','snyk','sophos_central') THEN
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

CREATE TRIGGER request_account_identity AFTER INSERT ON sophos_central_runs
    FOR EACH ROW EXECUTE FUNCTION request_run_identity('sophos_central');
