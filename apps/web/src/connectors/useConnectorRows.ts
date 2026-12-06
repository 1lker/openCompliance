import { useQuery } from "@tanstack/react-query";
import { useEffect, useRef } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { shouldRetry } from "../data/queryClient";
import { emailDomainsQuery, isAccessFailure } from "../email-domains/queries";
import { emailDomainsHealth, emailDomainsSummary } from "../email-domains/text";
import { googleCloudConnectionQuery } from "../google-cloud/queries";
import type { GoogleCloudConnection } from "../google-cloud/transport";
import { ripplingConnectionQuery } from "../rippling-connection/queries";
import { slackConnectionQuery } from "../slack-connection/queries";
import type { ConnectionHealthState } from "../ui/status/ConnectorHealthText";
import { providerDisplay } from "./providerDisplay";
import { isInventoryProvider, type Connector, type ConnectorProvider, type InventoryProvider } from "./transport";

/** What a connector's own read says of its credential, for the Secret reference column. */
export type OwnCredential =
  /** The read says where the credential comes from. */
  | { kind: "named"; text: string }
  /** The connector has no credential, or none is stored yet. */
  | { kind: "none" }
  /** The connector has one, and only its own page shows it. */
  | { kind: "on_its_page" };

/** A connector the inventory does not report on, as its own screen's data describes it. */
export type OwnConnection = {
  /** Whether the server sets the connector up for this workspace. */
  enabled: boolean;
  health: ConnectionHealthState;
  /** What it reads, where its screen data says so in a line. */
  summary?: string;
  lastRunAt: string | null;
  credential: OwnCredential;
};

/** Where a connector's own read stands: still reading, not readable, or read. */
export type OwnRead =
  | { status: "loading" }
  | { status: "failed" }
  | { status: "ready"; connection: OwnConnection };

/** A row of the Connectors page. Every connector the release ships has one, in the order of `providerDisplay`. */
export type ConnectorRow =
  | { provider: InventoryProvider; kind: "inventory"; connector: Connector }
  /** Not reported by the inventory; `read` says whether its own read has answered. */
  | { provider: ConnectorProvider; kind: "own"; read: OwnRead }
  | { provider: ConnectorProvider; kind: "not_enabled" };

type OwnProvider = Exclude<ConnectorProvider, InventoryProvider>;

/** A refusal is never read again: asking again cannot change it. Any other failure is read again as the app's queries are. */
const retryUnlessRefused = (failureCount: number, failure: unknown) =>
  !isAccessFailure(failure) && shouldRetry(failureCount, failure);

/** The Google Cloud page says "Key file on the server" for a key file; the setup guide names the other source. */
const googleCloudCredentialText: Record<NonNullable<GoogleCloudConnection["credentialSource"]>, string> = {
  key_file: "Key file on the server",
  application_default: "Application default credentials",
};

function readOf<T>(query: { data: T | undefined; isError: boolean }, describe: (data: T) => OwnConnection): OwnRead {
  if (query.data) return { status: "ready", connection: describe(query.data) };
  return { status: query.isError ? "failed" : "loading" };
}

const notEnabledRead: OwnRead = {
  status: "ready",
  connection: { enabled: false, health: "not_configured", lastRunAt: null, credential: { kind: "none" } },
};

/**
 * The connectors the inventory does not report on, each read through the query its own screen uses, so
 * opening that screen from here shows what was already read. Typed over every such provider: a connector
 * added to the contract either joins the inventory or gets its read here. The public demo has no private
 * reads, so nothing is asked there and each of these connectors is not enabled.
 */
function useOwnConnections(access: WorkspaceAccess, onAccessChange: (error?: ApiError) => void) {
  const enabled = access.workspaceId !== "demo";
  const googleCloud = useQuery({ ...googleCloudConnectionQuery(access), enabled, retry: retryUnlessRefused });
  const slack = useQuery({ ...slackConnectionQuery(access), enabled, retry: retryUnlessRefused });
  const emailDomains = useQuery({ ...emailDomainsQuery(access), enabled });
  const rippling = useQuery({ ...ripplingConnectionQuery(access), enabled, retry: retryUnlessRefused });
  // A read the server refused (a 401 is already handled for every query) goes through the session's access path
  // once, as the inventory's own read does; one the scope check refused reads as not available, like the
  // inventory's, and neither is asked again unless the person presses Retry.
  const handled = useRef(new Set<unknown>());
  const onAccessChangeRef = useRef(onAccessChange);
  onAccessChangeRef.current = onAccessChange;
  useEffect(() => {
    for (const failure of [googleCloud.error, slack.error, emailDomains.error, rippling.error]) {
      if (!(failure instanceof ApiError) || failure.status !== 403 || handled.current.has(failure)) continue;
      handled.current.add(failure);
      onAccessChangeRef.current(failure);
    }
  }, [googleCloud.error, slack.error, emailDomains.error, rippling.error]);

  const reads: Record<OwnProvider, OwnRead> = enabled ? {
    google_cloud: readOf(googleCloud, (data) => ({
      enabled: data.configured,
      health: data.health,
      lastRunAt: data.lastRun?.finishedAt ?? null,
      credential: data.credentialSource
        ? { kind: "named", text: googleCloudCredentialText[data.credentialSource] }
        : { kind: "on_its_page" },
    })),
    slack: readOf(slack, (data) => ({
      enabled: data.configured,
      health: data.health,
      lastRunAt: data.latestRun?.finishedAt ?? null,
      // The token is stored once someone connects Slack; this read does not say where it comes from.
      credential: data.connection ? { kind: "on_its_page" } : { kind: "none" },
    })),
    email_domain: readOf(emailDomains, (data) => ({
      enabled: true,
      health: emailDomainsHealth(data),
      summary: emailDomainsSummary(data),
      lastRunAt: data.lastRun?.finishedAt ?? null,
      // Public DNS records need no credential.
      credential: { kind: "none" },
    })),
    rippling: readOf(rippling, (data) => ({
      enabled: data.configured,
      health: data.health,
      lastRunAt: data.latestRun?.finishedAt ?? null,
      // A connected company always reads its API token from a file the deployment settings name.
      credential: { kind: "named", text: "Token file on the server" },
    })),
  } : {
    google_cloud: notEnabledRead,
    slack: notEnabledRead,
    email_domain: notEnabledRead,
    rippling: notEnabledRead,
  };
  const names: [OwnProvider, { isError: boolean; refetch: () => Promise<unknown> }][] = [
    ["google_cloud", googleCloud], ["slack", slack], ["email_domain", emailDomains], ["rippling", rippling],
  ];
  return {
    reads,
    /** The connectors whose own read failed, so a page-level notice can name them. */
    failed: names.filter(([, query]) => query.isError).map(([provider]) => provider),
    /** Reads the failed ones again. */
    retry: () => { for (const [, query] of names) if (query.isError) void query.refetch(); },
  };
}

/** Every connector the release ships, with what the inventory or its own screen's data says about it. */
export function useConnectorRows(
  access: WorkspaceAccess,
  inventory: Connector[] | undefined,
  onAccessChange: (error?: ApiError) => void,
) {
  const own = useOwnConnections(access, onAccessChange);
  const rows = (Object.keys(providerDisplay) as ConnectorProvider[]).map((provider): ConnectorRow => {
    if (isInventoryProvider(provider)) {
      const connector = inventory?.find((item) => item.provider === provider);
      return connector ? { provider, kind: "inventory", connector } : { provider, kind: "not_enabled" };
    }
    const read = own.reads[provider];
    return read.status === "ready" && !read.connection.enabled ? { provider, kind: "not_enabled" } : { provider, kind: "own", read };
  });
  return { rows, failed: own.failed, retry: own.retry };
}
