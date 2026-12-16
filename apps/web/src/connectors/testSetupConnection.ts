import { connectorText } from "./connectorText";
import { isConnectorHealth, type WorkspaceAccess } from "../api";
import { VERIFICATION_TIMEOUT_MS, withRequestTimeout } from "../shared/timeouts";
import { connectionState, type ConnectionState } from "./connectionState";
import { loadInventory, validateConnector, type ConnectorProvider } from "./transport";

type SetupResult = ConnectionState | { state: null; detail: string };

function probeResult({ health }: { health: unknown }): SetupResult {
  if (!isConnectorHealth(health)) throw new Error("Invalid verification health");
  if (health === "configured") return { state: null, detail: connectorText("connectors.settingsSavedAccessHasNotBeenTested") };
  return { state: health };
}

/** Some providers need a separate account selection after the server loads the credentials. */
async function verifyAccount(
  account: { configured: boolean; connection?: unknown; disconnected?: boolean },
  verify: () => Promise<{ health: ConnectionState["state"] }>,
): Promise<SetupResult> {
  if (!account.configured) return { state: "not_configured" };
  if (!account.connection || account.disconnected) {
    return { state: null, detail: connectorText("connectors.serverSettingsFoundOpenTheConnectionAnd") };
  }
  return probeResult(await verify());
}

/** Use the provider's read-only probe when it has one. Never start a collection to test access. */
export async function testSetupConnection(access: WorkspaceAccess, provider: ConnectorProvider): Promise<SetupResult> {
  switch (provider) {
    case "github": {
      const { verifyConnection } = await import("../github-connection/verification");
      await verifyConnection(access, withRequestTimeout(undefined, VERIFICATION_TIMEOUT_MS));
      return { state: "verified" };
    }
    case "aws": {
      const { verifyAwsConnection } = await import("../aws-connection/transport");
      return probeResult(await verifyAwsConnection(access));
    }
    case "azure": {
      const { verifyAzureConnection } = await import("../azure-connection/transport");
      return probeResult(await verifyAzureConnection(access));
    }
    case "google_cloud": {
      const { verifyConnection } = await import("../google-cloud/transport");
      return probeResult(await verifyConnection(access));
    }
    case "digitalocean": {
      const { loadDigitaloceanConnection, verifyDigitaloceanConnection } = await import("../digitalocean-connection/transport");
      return verifyAccount(await loadDigitaloceanConnection(access, withRequestTimeout()), () => verifyDigitaloceanConnection(access));
    }
    case "heroku": {
      const { loadHerokuConnection, verifyHerokuConnection } = await import("../heroku-connection/transport");
      return verifyAccount(await loadHerokuConnection(access, withRequestTimeout()), () => verifyHerokuConnection(access));
    }
    case "render": {
      const { loadRenderConnection, verifyRenderConnection } = await import("../render-connection/transport");
      return verifyAccount(await loadRenderConnection(access, withRequestTimeout()), () => verifyRenderConnection(access));
    }
    case "mongodb_atlas": {
      const { loadMongodbAtlasConnection, verifyMongodbAtlasConnection } = await import("../mongodb-atlas-connection/transport");
      return verifyAccount(await loadMongodbAtlasConnection(access, withRequestTimeout()), () => verifyMongodbAtlasConnection(access));
    }
    case "jumpcloud": {
      const { loadJumpcloudConnection, verifyJumpcloudConnection } = await import("../jumpcloud-connection/transport");
      return verifyAccount(await loadJumpcloudConnection(withRequestTimeout()), () => verifyJumpcloudConnection());
    }
    case "slack": {
      const { readSlackConnection, verifySlackConnection } = await import("../slack-connection/transport");
      return verifyAccount(await readSlackConnection(withRequestTimeout()), verifySlackConnection);
    }
    default: {
      const inventory = await loadInventory(access, withRequestTimeout());
      const connector = inventory.find((item) => item.provider === provider);
      if (!connector) return { state: "not_configured" };
      if (connector.actions.validate) {
        const result = await validateConnector(access, provider);
        if (result.connector.provider !== provider) throw new Error("Unexpected connector");
        const resultState = connectionState(result.connector);
        return resultState.state === "configured" ? probeResult({ health: "configured" }) : resultState;
      }
      // Inventory health can reflect a previous run. Only a new probe may confirm this setup.
      if (connector.collection !== "connected" || connector.secretProblem) return connectionState(connector);
      return { state: null, detail: connectorText("connectors.serverSettingsFoundOpenTheConnectionTo") };
    }
  }
}
