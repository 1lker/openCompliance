# Bring your own connector credentials

An Open Compliance installation owns its provider registrations, credentials, and data scopes. Start with the connector's supported operations and request access to the fewest resources and read scopes needed by the selected checks.

## Google Workspace setup

The Google Workspace connector is planned. Its installation guide will identify the exact API, consent screen, scopes, and callback URL before it accepts a credential.

1. Create or select a Google Cloud project owned by your organization. Enable the APIs listed by the connector. Directory checks will use the Admin SDK Directory API.
2. For a web OAuth flow, configure the Google Auth Platform branding, audience, and data access. Add authorized test users when applicable. Have a Workspace administrator approve the required read-only access.
3. Create an OAuth client of type **Web application**. Copy the complete callback URL from your Open Compliance installation into **Authorized redirect URIs** in Google Cloud. Use your deployment's public HTTPS origin for shared use.
4. Enter the OAuth client ID in the connector configuration. Store the client secret in the server's secret source and select its reference in Open Compliance. The API and panel will show whether a credential is configured, the verified scope, connection health, and rotation status. Token exchanges and refresh will run on the server.

Google Cloud Console credentials and raw Google tokens are separate from Open Compliance's workspace sign-in. Select a supported OAuth or administrator-approved delegated flow for the connector being installed. The Google Workspace API, OAuth client, and any administrator approval belong to the self-hoster. [Create a Google Cloud project](https://developers.google.com/workspace/guides/create-project) · [Create access credentials](https://developers.google.com/workspace/guides/create-credentials) · [Directory API scopes](https://developers.google.com/workspace/admin/directory/v1/guides/authorizing)

## Credential management

The planned operator panel will guide setup and support connection tests, rotation, disconnection, and audit events. It will expose nonsecret settings such as OAuth client ID and selected resources. It will reference a server-managed secret by name, keep secret values out of evidence and browser responses, and verify access with the connector's first scoped read. Reviewer access will remain separate from connector administration.

Support local deployment with operator-managed secret files or service environment injection. Docker Compose deployments can use the same documented key names with their preferred secret manager. Credential rotation must revalidate the scope and preserve evidence from previous runs.

## Optional Doppler injection

Doppler can inject server environment variables for a deployment that already uses it. Use the dedicated Open Compliance workspace and its `open-compliance` project, with a config in the appropriate `dev`, `stg`, or `prd` environment. Authenticate the CLI to that workspace or use a service token scoped to one of its configs. Project names can repeat across workspaces, so verify the credential's workspace before selecting the project and config. Keep the credential on the host.

The current Compose stack accepts `OPEN_COMPLIANCE_DATABASE_URL` as an optional override for the application. The defaults keep the synthetic demo usable without a secret manager. Connector-specific keys will be documented when each connector ships. After setting the desired server environment in Doppler, an authorized operator can run:

```sh
doppler run --project open-compliance --config dev -- docker compose up -d
```

Use a config-scoped read-only service token for noninteractive deployments and keep it in the host or pipeline's secret store. Verify environment resolution without printing values, and recreate the app service after rotating a secret it reads at startup. [Doppler CLI](https://docs.doppler.com/docs/cli) · [Doppler service tokens](https://docs.doppler.com/docs/service-tokens)
