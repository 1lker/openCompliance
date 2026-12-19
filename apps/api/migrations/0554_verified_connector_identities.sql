-- A verification belongs to one connection generation. A request carries no
-- credential or provider response. A later request supersedes a slow probe.
CREATE SEQUENCE connector_identity_request;
CREATE TABLE connector_account_identities (
    workspace_id text NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    provider text NOT NULL,
    generation bigint NOT NULL,
    request_id bigint NOT NULL DEFAULT nextval('connector_identity_request'),
    settings_at timestamptz,
    pending boolean NOT NULL DEFAULT true,
    conflicted boolean NOT NULL DEFAULT false,
    lease_until timestamptz,
    account_id text CHECK (length(account_id) BETWEEN 1 AND 4096),
    verified_at timestamptz,
    PRIMARY KEY (workspace_id, provider),
    CHECK ((account_id IS NULL) = (verified_at IS NULL)),
    CHECK (NOT conflicted OR account_id IS NULL)
);

CREATE FUNCTION request_connector_identity(ws text, kind text, setup boolean)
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
    SELECT max(updated_at) INTO revision FROM connector_settings WHERE provider=kind;
    IF setup THEN
        DELETE FROM connector_account_identities WHERE workspace_id=ws AND provider=kind;
        IF NOT EXISTS (SELECT FROM connector_settings WHERE provider=kind AND sealed_value IS NOT NULL) THEN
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

CREATE FUNCTION request_run_identity() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.complete AND NEW.failure IS NULL THEN
        PERFORM request_connector_identity(NEW.workspace_id, TG_ARGV[0], false);
    END IF;
    RETURN NEW;
END;
$$;

DO $$
DECLARE kind text;
BEGIN
    FOREACH kind IN ARRAY ARRAY['datadog','tenable_vm','qualys_vmdr','rippling','deel','knowbe4','notion','pagerduty','snyk'] LOOP
        EXECUTE format('CREATE TRIGGER request_account_identity AFTER INSERT ON %I
                        FOR EACH ROW EXECUTE FUNCTION request_run_identity(%L)', kind || '_runs', kind);
    END LOOP;
END;
$$;

CREATE FUNCTION forget_connector_identity() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    DELETE FROM connector_account_identities WHERE workspace_id=NEW.workspace_id AND provider=NEW.provider;
    RETURN NEW;
END;
$$;
CREATE TRIGGER forget_disconnected_identity AFTER UPDATE ON connector_inventory
    FOR EACH ROW WHEN (NEW.connection_generation <> OLD.connection_generation OR NEW.disconnected_at IS NOT NULL)
    EXECUTE FUNCTION forget_connector_identity();
