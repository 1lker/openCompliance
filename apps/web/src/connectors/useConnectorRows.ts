import { useQuery } from "@tanstack/react-query";
import type { WorkspaceAccess } from "../api";
import { emailDomainsQuery } from "../email-domains/queries";
import { emailDomainsHealth, emailDomainsSummary } from "../email-domains/text";
import { websitesQuery } from "../websites/queries";
import { websitesHealth, websitesSummary } from "../websites/text";
import { useExampleIdentity } from "../example-roles/useExampleRoster";
import { peopleJoinsQuery } from "../people-joins/queries";
import type { PeopleJoinsStatus } from "../people-joins/transport";
import { connectorText } from "./connectorText";
import { slackConnectionQuery } from "../slack-connection/queries";
import type { TestCatalogEntry } from "../test-catalog/transport";
import type { ConnectionHealthState } from "../ui/status/ConnectorHealthText";
import { listProwlerScans, prowlerRegisterKeys } from "../prowler-scans/prowlerRegisterTransport";
import { lacksViewCapability } from "../workspace-session/capabilities";
import { isRoleRestricted } from "../workspace-session/selectors";
import { exampleTestsQuery, latestCheckedAt, testsOf } from "./exampleConnector";
import { providerDisplay, type FileImportSource } from "./providerDisplay";
import {
  isConnectedProvider, isInventoryProvider, type ConnectedProvider, type Connector, type ConnectorProvider, type ConnectorRefusal,
  type InventoryProvider,
} from "./transport";
import { TASK_SYNC_PROVIDERS, taskSyncSettingsQuery, type TaskSyncProvider } from "../task-sync/transport";
import { ApiError } from "../shared/apiError";
import { TASK_SYNC_ROW } from "./providerDisplay";

/** What a connector's own read says of its credential, for the Secret reference column. */
export type OwnCredential =
  /** The connector has no credential, or none is stored yet. */
  | { kind: "none" }
  /** The connector has one, and only its own page shows it. */
  | { kind: "on_its_page" };

/** The form a row's summary takes when it states results that are not passes. */
export type SummaryTone = "failure" | "attention";

/** A connector the inventory does not report on, as its own screen's data describes it. */
export type OwnConnection = {
  /** Whether the server sets the connector up for this workspace. */
  enabled: boolean;
  health: ConnectionHealthState;
  /** What it reads, where its screen data says so in a line. */
  summary?: string;
  /** How the summary reads when it states results that are not passes: a failed result is a failure, the rest need attention. */
  summaryTone?: SummaryTone;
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
  /** Off; `refusal` says which saved setting the server refused, when that is why. */
  | { provider: ConnectorProvider; kind: "not_enabled"; refusal?: string };

/** Where the read of a file-import source's imports stands, and when the newest imported file was observed. */
export type FileImportRead =
  | { status: "loading" }
  | { status: "failed" }
  | { status: "ready"; lastImportAt: string | null };

/**
 * A source whose evidence a person imports as files (Prowler scan reports): listed with the connectors, with no account,
 * credential, run or tests of its own. Its page lists what was imported and holds the import action.
 */
export type FileImportRow = { provider: FileImportSource; kind: "file_import"; read: FileImportRead };

/**
 * Task sync's row, for a member who may open its page: which of Linear, Asana and Slack commands are connected. It
 * collects no evidence, so it has no run and no tests.
 */
export type TaskSyncRow = { provider: typeof TASK_SYNC_ROW; kind: "task_sync"; connected: readonly TaskSyncProvider[] };

/** Every row the Connectors list draws: the release's connectors, then the file-import sources and task sync where the member may open them. */
export type ConnectorListRow = ConnectorRow | FileImportRow | TaskSyncRow;

/** The first status by which a server says that it failed; one below it refuses the request. */
const SERVER_ERROR_STATUS = 500;
/** The server asks to wait: the read can work a moment later, so it is a failure and not a refusal. */
const RATE_LIMITED_STATUS = 429;

type OwnProvider = Exclude<ConnectedProvider, InventoryProvider>;

function readOf<T>(query: { data: T | undefined; isError: boolean }, describe: (data: T) => OwnConnection): OwnRead {
  if (query.data) return { status: "ready", connection: describe(query.data) };
  return { status: query.isError ? "failed" : "loading" };
}

/** A failed result is a failure, an insufficient-evidence result needs attention, and passes are quiet. */
function summaryToneOf(outcomes: readonly string[]): SummaryTone | undefined {
  if (outcomes.includes("failed")) return "failure";
  return outcomes.includes("insufficient_evidence") ? "attention" : undefined;
}

function peopleJoinsSummary(status: PeopleJoinsStatus): string | undefined {
  const parts: string[] = [];
  if (status.hrRosterSources) parts.push(connectorText("connectors.rosterSource", { source: status.hrRosterSources.sourceLabel }));
  if (status.latestScreeningImport) parts.push(connectorText("connectors.screeningImport"));
  if (status.latestTrainingImport || status.apiTrainingSnapshots.length > 0) parts.push(connectorText("connectors.trainingRecords"));
  return parts.length > 0 ? parts.join(" · ") : undefined;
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
function useOwnConnections(access: WorkspaceAccess) {
  const enabled = access.workspaceId !== "demo";
  const slack = useQuery({ ...slackConnectionQuery(access), enabled });
  const emailDomains = useQuery({ ...emailDomainsQuery(access), enabled });
  const websites = useQuery({ ...websitesQuery(access), enabled });
  const peopleJoins = useQuery({ ...peopleJoinsQuery(access), enabled });

  const reads: Record<OwnProvider, OwnRead> = enabled ? {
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
      summaryTone: summaryToneOf(data.domains.flatMap((domain) => domain.results.map((result) => result.outcome))),
      lastRunAt: data.lastRun?.finishedAt ?? null,
      // Public DNS records need no credential.
      credential: { kind: "none" },
    })),
    websites: readOf(websites, (data) => ({
      enabled: true,
      health: websitesHealth(data),
      summary: websitesSummary(data),
      summaryTone: summaryToneOf(data.websites.flatMap((website) => website.results.map((result) => result.outcome))),
      lastRunAt: data.lastRun?.finishedAt ?? null,
      // A website answers everyone, so there is no credential.
      credential: { kind: "none" },
    })),
    people_joins: readOf(peopleJoins, (data) => ({
      enabled: true,
      health: data.health,
      summary: peopleJoinsSummary(data),
      lastRunAt: data.latestRun?.finishedAt ?? null,
      // People joins reads local HR rosters and operator-uploaded screening and training imports.
      credential: { kind: "none" },
    })),
  } : {
    slack: notEnabledRead,
    email_domain: notEnabledRead,
    websites: notEnabledRead,
    people_joins: notEnabledRead,
  };
  const names: [OwnProvider, { isError: boolean; refetch: () => Promise<unknown> }][] = [
    ["slack", slack], ["email_domain", emailDomains], ["websites", websites], ["people_joins", peopleJoins],
  ];
  return {
    reads,
    /** The connectors whose own read failed, so a page-level notice can name them. */
    failed: names.filter(([, query]) => query.isError).map(([provider]) => provider),
    /** Reads the failed ones again. */
    retry: () => { for (const [, query] of names) if (query.isError) void query.refetch(); },
  };
}

/**
 * Prowler's row, for a member who may open its page: read through the query that page uses for its first page of
 * scans, so opening it from here shows what was already read. Nobody else is offered the row, and nothing is asked.
 */
function useFileImportRows(access: WorkspaceAccess) {
  const enabled = access.workspaceId !== "demo"
    && !isRoleRestricted(access, "prowler-scans") && !lacksViewCapability(access, "prowler-scans");
  const scans = useQuery({
    queryKey: prowlerRegisterKeys.listPage(access, null),
    queryFn: ({ signal }) => listProwlerScans(access, null, signal),
    enabled,
  });
  const read: FileImportRead = scans.data
    ? {
      status: "ready",
      // The list is newest first by import; the latest by observation time is marked, and may not be the first.
      lastImportAt: (scans.data.imports.find((scan) => scan.isLatestByObservationTime) ?? scans.data.imports[0])?.observedAt ?? null,
    }
    : { status: scans.isError ? "failed" : "loading" };
  const rows: FileImportRow[] = enabled ? [{ provider: "prowler", kind: "file_import", read }] : [];
  return {
    rows,
    failed: (enabled && scans.isError ? ["prowler"] : []) as FileImportSource[],
    retry: () => { if (enabled && scans.isError) void scans.refetch(); },
  };
}

/**
 * Task sync's row, read through the query its page uses. It is drawn once the read answers; a server that does not
 * offer task sync (one that hosts several workspaces) answers with a refusal, and the row is left out. Any other failure
 * is reported, so the row never goes missing without a word.
 */
function useTaskSyncRows(access: WorkspaceAccess) {
  const enabled = access.workspaceId !== "demo"
    && !isRoleRestricted(access, "task-sync") && !lacksViewCapability(access, "task-sync");
  const settings = useQuery({ ...taskSyncSettingsQuery(access), enabled, retry: false, meta: { shellBackground: true } });
  const data = enabled ? settings.data : undefined;
  const isRefused = settings.error instanceof ApiError
    && settings.error.status < SERVER_ERROR_STATUS && settings.error.status !== RATE_LIMITED_STATUS;
  const isFailed = enabled && !data && settings.isError && !isRefused;
  const rows: TaskSyncRow[] = data
    ? [{ provider: TASK_SYNC_ROW, kind: "task_sync", connected: TASK_SYNC_PROVIDERS.filter((provider) => data[provider] !== undefined) }]
    : [];
  return { rows, isFailed, retry: () => { if (isFailed) void settings.refetch(); } };
}

function exampleRead(entries: readonly TestCatalogEntry[] | undefined, provider: ConnectorProvider): OwnRead {
  if (!entries) return { status: "loading" };
  return {
    status: "ready",
    connection: {
      enabled: true,
      health: "verified",
      lastRunAt: latestCheckedAt(testsOf(entries, provider)),
      credential: { kind: "none" },
    },
  };
}

/** Every connector the release ships, with what the inventory or its own screen's data says about it. */
export function useConnectorRows(
  access: WorkspaceAccess,
  inventory: Connector[] | undefined,
  refused: readonly ConnectorRefusal[] = [],
) {
  const notEnabled = (provider: ConnectorProvider): ConnectorRow => {
    const refusal = refused.find((item) => item.provider === provider)?.reason;
    return refusal === undefined ? { provider, kind: "not_enabled" } : { provider, kind: "not_enabled", refusal };
  };
  const own = useOwnConnections(access);
  const fileImports = useFileImportRows(access);
  const taskSync = useTaskSyncRows(access);
  const { isExampleWorkspace } = useExampleIdentity(access);
  const exampleTests = useQuery(exampleTestsQuery(access, isExampleWorkspace));
  const rows = (Object.keys(providerDisplay) as ConnectorProvider[]).filter(isConnectedProvider).map((provider): ConnectorRow => {
    if (isInventoryProvider(provider)) {
      const connector = inventory?.find((item) => item.provider === provider);
      return connector ? { provider, kind: "inventory", connector } : notEnabled(provider);
    }
    const read = own.reads[provider];
    if (read.status === "ready" && !read.connection.enabled) {
      // The example workspace's server answers every connector as connected to a synthetic account; its results
      // are in the test catalog.
      return isExampleWorkspace ? { provider, kind: "own", read: exampleRead(exampleTests.data?.entries, provider) }
        : notEnabled(provider);
    }
    return { provider, kind: "own", read };
  });
  return {
    rows,
    /** The file-import sources this member may open, listed after the connectors. */
    fileImportRows: fileImports.rows,
    /** Task sync, listed with them for a member who may open its page. */
    taskSyncRows: taskSync.rows,
    isTaskSyncUnread: taskSync.isFailed,
    failed: own.failed,
    failedFileImports: fileImports.failed,
    retry: () => { own.retry(); fileImports.retry(); taskSync.retry(); },
  };
}
