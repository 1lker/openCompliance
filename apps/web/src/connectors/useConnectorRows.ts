import { useQuery } from "@tanstack/react-query";
import type { WorkspaceAccess } from "../api";
import { emailDomainsQuery } from "../email-domains/queries";
import { emailDomainsHealth, emailDomainsSummary } from "../email-domains/text";
import { googleCloudConnectionQuery } from "../google-cloud/queries";
import { slackConnectionQuery } from "../slack-connection/queries";
import type { ConnectionHealthState } from "../ui/status/ConnectorHealthText";
import { providerDisplay } from "./providerDisplay";
import { isInventoryProvider, type Connector, type ConnectorProvider, type InventoryProvider } from "./transport";

/** A connector the inventory does not report on, as its own screen's data describes it. */
export type OwnConnection = {
  /** Whether the server sets the connector up for this workspace. */
  enabled: boolean;
  health: ConnectionHealthState;
  /** What it reads, where its screen data says so in a line. */
  summary?: string;
  lastRunAt: string | null;
};

/** A row of the Connectors page. Every connector the release ships has one, in the order of `providerDisplay`. */
export type ConnectorRow =
  | { provider: ConnectorProvider; kind: "inventory"; connector: Connector }
  /** Not reported by the inventory; `connection` is undefined until its own read answers. */
  | { provider: ConnectorProvider; kind: "own"; connection: OwnConnection | undefined }
  | { provider: ConnectorProvider; kind: "not_enabled" };

type OwnProvider = Exclude<ConnectorProvider, InventoryProvider>;

/**
 * The connectors the inventory does not report on, each read through the query its own screen uses, so
 * opening that screen from here shows what was already read. Typed over every such provider: a connector
 * added to the contract either joins the inventory or gets its read here.
 */
function useOwnConnections(access: WorkspaceAccess): Record<OwnProvider, OwnConnection | undefined> {
  const googleCloud = useQuery(googleCloudConnectionQuery(access)).data;
  const slack = useQuery(slackConnectionQuery(access)).data;
  const emailDomains = useQuery(emailDomainsQuery(access)).data;
  return {
    google_cloud: googleCloud && {
      enabled: googleCloud.configured, health: googleCloud.health, lastRunAt: googleCloud.lastRun?.finishedAt ?? null,
    },
    slack: slack && { enabled: slack.configured, health: slack.health, lastRunAt: slack.latestRun?.finishedAt ?? null },
    email_domain: emailDomains && {
      enabled: true,
      health: emailDomainsHealth(emailDomains),
      summary: emailDomainsSummary(emailDomains),
      lastRunAt: emailDomains.lastRun?.finishedAt ?? null,
    },
  };
}

/** Every connector the release ships, with what the inventory or its own screen's data says about it. */
export function useConnectorRows(access: WorkspaceAccess, inventory: Connector[] | undefined): ConnectorRow[] {
  const own = useOwnConnections(access);
  return (Object.keys(providerDisplay) as ConnectorProvider[]).map((provider): ConnectorRow => {
    if (isInventoryProvider(provider)) {
      const connector = inventory?.find((item) => item.provider === provider);
      return connector ? { provider, kind: "inventory", connector } : { provider, kind: "not_enabled" };
    }
    const connection = own[provider];
    return connection?.enabled === false ? { provider, kind: "not_enabled" } : { provider, kind: "own", connection };
  });
}
