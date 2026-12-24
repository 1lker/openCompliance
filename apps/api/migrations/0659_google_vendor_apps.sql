-- Google Workspace can list apps for vendor suggestions too, once an administrator turns it on.
ALTER TABLE vendor_app_sources
    DROP CONSTRAINT vendor_app_sources_provider_check,
    ADD CONSTRAINT vendor_app_sources_provider_check
        CHECK (provider IN ('okta', 'entra', 'google_workspace'));
