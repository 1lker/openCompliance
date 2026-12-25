import { GroupMark, type GroupTone } from "../ui/layout/GroupMark";
import { useTranslation } from "react-i18next";
import { connectorCount, connectorText } from "./connectorText";
import { Link } from "@astryxdesign/core/Link";
import { MoreMenu, type MoreMenuProps } from "@astryxdesign/core/MoreMenu";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { Tooltip } from "@astryxdesign/core/Tooltip";
import { Fragment, type ReactNode } from "react";
import { connectorPeekHref } from "../connector-coverage/display";
import {
  coverageSummaryLabel,
  testCountLabel,
  type ConnectorCoverageSummary,
} from "../connector-coverage/summary";
import { DateText, RelativeTime } from "../ui/DateText";
import { formatDate, parseInstant } from "../ui/format";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { InlineFacts, InlineRow, RegisterTable, RowSection, RowSections, RowSummary, TightStack, type RowColumn } from "../ui/layout";
import { Mark } from "../ui/marks/Mark";
import { isPlainLinkClick } from "../ui/plainLinkClick";
import { CellPendingSkeleton } from "../ui/states/PageSkeleton";
import { ConnectorHealthText, MissingSettingsText, type ConnectionHealthState } from "../ui/status/ConnectorHealthText";
import { StatusMark } from "../ui/status/StatusMark";
import { DisconnectedBy } from "./CollectionNotice";
import { connectionEffort } from "./connectionEffort";
import { AWS_ACCOUNT_ID } from "./constants";
import { connectionState, connectorRowHealth, lastRunIncomplete } from "./connectionState";
import { fileImportDisplay, providerDisplay, taskSyncDisplay } from "./providerDisplay";
import { rowActionsLabel } from "./rowFocus";
import { refusalReasonText } from "./serverText";
import {
  reconnectsOnOwnScreen,
  type Connector, type ConnectorHealth, type ConnectorProvider, type InventoryProvider,
} from "./transport";
import type { ConnectorListRow, ConnectorRow, FileImportRow, OwnRead, SummaryTone } from "./useConnectorRows";

export type ConnectorAction = "scope" | "rotate" | "disconnect" | "reconnect";

/** One group of the list by connection state, drawn as a section that folds, its label and count as the trigger. */
/** The mark each group's heading carries. */
const SECTION_TONES: Record<string, GroupTone | undefined> = { attention: "attention", connected: "good", named: "idle", not_connected: "idle" };

export type ConnectorSection = {
  id: string;
  label: string;
  rows: ConnectorListRow[];
  isOpen: boolean;
  onOpenChange: (isOpen: boolean) => void;
};

/**
 * One repository's own health, drawn as connection health: the kit decides the form, and the
 * inventory keeps what it knows about the state as a supporting line.
 */
const repositoryHealth: Record<ConnectorHealth, { state: ConnectionHealthState; detail?: string }> = {
  unchecked: { state: "configured" },
  healthy: { state: "verified" },
  degraded: { state: "degraded", get detail() { return connectorText("connectors.degradedRateLimitedOrPartial"); } },
  failing: { state: "failing", get detail() { return connectorText("connectors.failingAccessRefusedOrUnreachable"); } },
  disconnected: { state: "not_configured", get detail() { return connectorText("connectors.disconnected"); } },
};

export function HealthText({ health }: { health: ConnectorHealth }) {
  const { state, detail } = repositoryHealth[health];
  return (
    <TightStack>
      <ConnectorHealthText state={state} />
      {detail && <Text type="supporting">{detail}</Text>}
    </TightStack>
  );
}

function resourceCount(key: string, count: number) {
  return connectorText(`connectors.${key}`, { count, number: connectorCount(count) });
}

/**
 * What an enabled connector reads, in one supporting line. Typed over every provider the inventory reports,
 * so one added to `INVENTORY_PROVIDERS` fails the type check until it says what it reads.
 */
const selectionText: Record<InventoryProvider, (connector: Connector) => string> = {
  github: ({ resources, collectedResource }) => {
    if (resources.length === 0) return connectorText("connectors.noRepositorySelected");
    if (!collectedResource) return resourceCount("countRepository", resources.length);
    if (!collectedResource.selected) return connectorText("connectors.validatedOnly", { repositories: resourceCount("countRepository", resources.length) });
    const collected = collectedResource.resource.toLowerCase();
    const others = resources.filter((resource) => resource.toLowerCase() !== collected).length;
    return others > 0 ? connectorText("connectors.collectedValidatedOnly", { repository: collectedResource.resource, others: connectorCount(others) }) : connectorText("connectors.collected", { repository: collectedResource.resource });
  },
  google_workspace: ({ resources }) => (resources.length > 0 ? connectorText("connectors.customerAccount") : providerDisplay.google_workspace.resources),
  azure: ({ resources }) => resourceCount("countSubscription", resources.length),
  entra: ({ resources }) => resourceCount("countTenant", resources.length),
  okta: ({ resources }) => resourceCount("countOrg", resources.length),
  // Rippling's settings name no company, so the inventory lists none for it.
  rippling: () => providerDisplay.rippling.resources,
  // JumpCloud's server settings name no organisation; the connected org lives on the JumpCloud screen.
  jumpcloud: () => providerDisplay.jumpcloud.resources,
  intune: ({ resources }) => resourceCount("countTenant", resources.length),
  jamf_pro: ({ resources }) => resourceCount("countServer", resources.length),
  kandji: ({ resources }) => resourceCount("countTenant", resources.length),
  crowdstrike_falcon: ({ resources }) => resourceCount("countTenant", resources.length),
  microsoft_defender_endpoint: ({ resources }) => resourceCount("countTenant", resources.length),
  datadog: ({ resources }) => (resources.length > 0 ? resourceCount("countSite", resources.length) : providerDisplay.datadog.resources),
  knowbe4: ({ resources }) => (resources.length > 0 ? resourceCount("countAccount", resources.length) : providerDisplay.knowbe4.resources),
  onepassword: ({ resources }) => resourceCount("countAccount", resources.length),
  pagerduty: ({ resources }) => resourceCount("countAccount", resources.length),
  jira: ({ resources }) => (resources.length > 0 ? resourceCount("countSite", resources.length) : providerDisplay.jira.resources),
  linear: ({ resources }) => (resources.length > 0 ? resourceCount("countWorkspace", resources.length) : providerDisplay.linear.resources),
  snyk: ({ resources }) => (
    resources.length === 0
      ? providerDisplay.snyk.resources
      : resources.length === 1 && !resources[0]!.includes(":")
        ? connectorText("connectors.allOrganizations", { account: resources[0] })
        : resourceCount("countOrganization", resources.length)
  ),
  // The accounts come first; the Regions chosen for the only one follow, and none means every enabled Region.
  aws: ({ resources }) => {
    const accounts = resources.filter((resource) => AWS_ACCOUNT_ID.test(resource)).length;
    if (accounts > 1) return resourceCount("countAccount", accounts);
    const regions = resources.length - accounts;
    return regions === 0 ? connectorText("connectors.everyEnabledRegion") : resourceCount("countRegion", regions);
  },
  // Project IDs start with a letter; an organization scope lists the numeric organization ID alone.
  google_cloud: ({ resources, partLeftOut }) => {
    if (partLeftOut) return connectorText("providers.googleCloud.leftOut.scopeRest");
    return resources.length === 1 && /^[0-9]+$/.test(resources[0]!) ? connectorText("connectors.everyProjectInTheOrganization") : resourceCount("countProject", resources.length);
  },
  supabase: ({ resources }) => resourceCount("countOrganization", resources.length),
  vercel: ({ resources }) => resourceCount("countTeam", resources.length),
  cloudflare: ({ resources }) => resourceCount("countAccount", resources.length),
  netlify: ({ resources }) => resourceCount("countTeam", resources.length),
  render: ({ resources }) => (resources.length > 0 ? resourceCount("countWorkspace", resources.length) : providerDisplay.render.resources),
  digitalocean: ({ resources }) => (resources.length > 0 ? resourceCount("countTeam", resources.length) : providerDisplay.digitalocean.resources),
  mongodb_atlas: ({ resources }) => (resources.length > 0 ? resourceCount("countOrganization", resources.length) : providerDisplay.mongodb_atlas.resources),
  // The organization, workspace or instance comes first; selected repositories or projects follow.
  azure_devops: ({ resources }) => (
    resources.length > 1 ? connectorText("connectors.resourceGroup", { resource: resources[0], items: resourceCount("countRepository", resources.length - 1) })
      : resources[0] ?? providerDisplay.azure_devops.resources
  ),
  bitbucket: ({ resources }) => (
    resources.length > 1 ? connectorText("connectors.resourceGroup", { resource: resources[0], items: resourceCount("countRepository", resources.length - 1) })
      : resources[0] ?? providerDisplay.bitbucket.resources
  ),
  gitlab: ({ resources }) => (
    resources.length > 1 ? connectorText("connectors.resourceGroup", { resource: resources[0], items: resourceCount("countProject", resources.length - 1) })
      : resources[0] ?? providerDisplay.gitlab.resources
  ),
  bamboohr: ({ resources }) => (resources.length > 0 ? resourceCount("countCompany", resources.length) : providerDisplay.bamboohr.resources),
  // Deel's settings name no organization, so the inventory lists its fixed target.
  deel: () => providerDisplay.deel.resources,
  sophos_central: () => providerDisplay.sophos_central.resources,
  fleet: ({ resources }) => resources[0] ?? providerDisplay.fleet.resources,
  personio: ({ resources }) => resources[0] ?? providerDisplay.personio.resources,
  hibob: ({ resources }) => resources[0] ?? providerDisplay.hibob.resources,
  auth0: ({ resources }) => resources[0] ?? providerDisplay.auth0.resources,
  tailscale: ({ resources }) => resources[0] ?? providerDisplay.tailscale.resources,
  sentinelone: ({ resources }) => resources[0] ?? providerDisplay.sentinelone.resources,
  oci: ({ resources }) => resources[0] ?? providerDisplay.oci.resources,
  // These read one account whose ID means nothing to a reader: the row names the account, or says what it reads.
  anthropic: ({ resourceName }) => resourceName ?? providerDisplay.anthropic.resources,
  openai: ({ resourceName }) => resourceName ?? providerDisplay.openai.resources,
  clerk: ({ resourceName }) => resourceName ?? providerDisplay.clerk.resources,
  doppler: ({ resources }) => resources[0] ?? providerDisplay.doppler.resources,
  hetzner: () => providerDisplay.hetzner.resources,
  terraform: ({ resources }) => resources[0] ?? providerDisplay.terraform.resources,
  kubernetes: ({ resources }) => resources[0] ?? providerDisplay.kubernetes.resources,
  sentry: ({ resources }) => resources[0] ?? providerDisplay.sentry.resources,
  posthog: ({ resources }) => resources[0] ?? providerDisplay.posthog.resources,
  notion: ({ resources }) => resources[0] ?? providerDisplay.notion.resources,
  confluence: ({ resources }) => resources[0] ?? providerDisplay.confluence.resources,
  zendesk: ({ resources }) => resources[0] ?? providerDisplay.zendesk.resources,
  snowflake: ({ resources }) => (resources.length > 0 ? resourceCount("countAccount", resources.length) : providerDisplay.snowflake.resources),
  tenable_vm: ({ resources }) => (resources.length > 0 ? resourceCount("countDeployment", resources.length) : providerDisplay.tenable_vm.resources),
  qualys_vmdr: ({ resources }) => (resources.length > 0 ? resourceCount("countPlatform", resources.length) : providerDisplay.qualys_vmdr.resources),
};

/** The first fact under a connector's name: what it reads. */
function supportingText(row: ConnectorListRow): string {
  if (row.kind === "file_import") return fileImportDisplay[row.provider].resources;
  if (row.kind === "task_sync") return taskSyncDisplay.resources;
  if (row.kind === "inventory") return selectionText[row.provider](row.connector);
  // A screen's own summary is a sentence; in the meta line it is one fact, without its full stop.
  if (row.kind === "own" && row.read.status === "ready" && row.read.connection.summary) {
    return row.read.connection.summary.replace(/\.$/, "");
  }
  return providerDisplay[row.provider].resources;
}

/** A status whose own read has not answered keeps its height, so the row does not move when it does. */
function Pending() {
  return <CellPendingSkeleton />;
}

/**
 * A fact of the meta line that asks someone to act (an incomplete run, results that are not passes): `attention` for
 * incomplete evidence and insufficient results, `failure` where a result failed. The row's badge is connection health
 * only, and these must not read as quiet facts beside it.
 */
function AttentionFact({ form, children }: { form: SummaryTone; children: string }) {
  return <StatusMark form={form} appearance="plain" size="supporting" label={<Text type="supporting" color="secondary">{children}</Text>} />;
}

/**
 * A file-import source has no connection whose health could be shown: its status says how its evidence arrives, quietly,
 * and only a read that failed says so instead.
 */
function FileImportStatus({ row }: { row: FileImportRow }) {
  if (row.read.status === "loading") return <Pending />;
  return (
    <Text type="supporting" color="secondary">
      {connectorText(row.read.status === "failed" ? "connectors.notAvailable" : "connectors.fileImport")}
    </Text>
  );
}

/**
 * The row's one status, at the end of its title line: connection health as a mark, or, for a connector this server has
 * not connected, a quiet "Not connected" (a badge only for a state that needs action).
 */
function RowStatus({ row }: { row: ConnectorListRow }) {
  const notConnected = <ConnectorHealthText state="not_configured" size="supporting" appearance="plain" />;
  if (row.kind === "file_import") return <FileImportStatus row={row} />;
  if (row.kind === "task_sync" && row.connected.length === 0) return notConnected;
  if (row.kind === "not_enabled" && row.refusal !== undefined) return <ConnectorHealthText state="failing" size="supporting" />;
  if (row.kind === "not_enabled") return notConnected;
  const health = connectorRowHealth(row);
  if (health === "loading") return <Pending />;
  if (health === "failed") return <Text type="supporting" color="secondary">{connectorText("connectors.notAvailable")}</Text>;
  // Health stays visible even when the group names it or the last run was incomplete.
  return <ConnectorHealthText state={health} size="supporting" />;
}

/**
 * The most pressing thing the inventory knows about a connector's state, or nothing when its last complete run says it
 * all. A verified connection with a complete run leaves the word out: the run's time says so. `attention` marks a
 * fact the badge does not carry: the connection is healthy and its last run still did not read everything. `note` is a
 * second fact the row keeps beside it.
 */
function statusDetail(row: ConnectorListRow): { fact: ReactNode; title: string; attention?: boolean; note?: string } | undefined {
  // The server refused the saved settings, so the connector is off: the row says so, and which setting is wrong.
  if (row.kind === "not_enabled" && row.refusal !== undefined) {
    const title = connectorText("connectors.settingsRefused");
    return { fact: title, title, attention: true, note: refusalReasonText(row.refusal) };
  }
  if (row.kind !== "inventory") return undefined;
  const { connector } = row;
  const plain = (title: string | undefined, attention = false) => (title ? { fact: title, title, attention } : undefined);
  if (connector.secretProblem) return plain(connectionState(connector).detail, true);
  if (connector.disconnected) return { fact: <DisconnectedBy connector={connector} />, title: connectorText("connectors.disconnected") };
  const notSelected = connector.collectedResource?.selected === false
    ? connectorText("connectors.isTheConfiguredRepositoryAndIsNot", { repository: connector.collectedResource.resource })
    : undefined;
  // The reason that lists a row under Needs attention comes first, whatever else the row says.
  if (lastRunIncomplete(connector)) {
    return { fact: connectorText("connectors.lastRunIncomplete"), title: connectorText("connectors.lastRunIncomplete"), attention: true, note: notSelected };
  }
  if (notSelected) return plain(notSelected);
  if (connector.health === "disconnected") return undefined;
  const { state, detail } = connectionState(connector);
  // A connection that reads too little or nothing carries the mark; one that only waits for setup does not.
  if (state !== "verified") return plain(detail, state === "degraded" || state === "failing");
  return connector.lastCompleteRunAt !== null ? undefined : plain(detail);
}

/** When the connector last ran completely, or last ran where its own screen does not say whether it was complete. */
function lastRunFact(row: ConnectorListRow): ReactNode {
  if (row.kind === "file_import") {
    if (row.read.status !== "ready") return undefined;
    // Before a first import the row says that nothing was imported yet.
    return row.read.lastImportAt !== null
      ? <>{connectorText("connectors.lastScanLabel")} <DateText value={row.read.lastImportAt} /></>
      : connectorText("connectors.noScansImported");
  }
  if (row.kind === "task_sync") {
    return row.connected.length > 0 ? row.connected.map((provider) => connectorText(`taskSync.tab.${provider}`)).join(", ") : undefined;
  }
  if (row.kind === "inventory") {
    return row.connector.lastCompleteRunAt
      ? <>{connectorText("connectors.lastCompleteRun")} <DateText value={row.connector.lastCompleteRunAt} /></>
      : <Text type="supporting" color="secondary">{connectorText("connectors.noCompleteRun")}</Text>;
  }
  if (row.kind !== "own") return undefined;
  if (row.read.status === "failed") return connectorText("connectors.lastRunStatus", { status: connectorText("connectors.notAvailable") });
  if (row.read.status !== "ready" || row.read.connection.lastRunAt === null) return undefined;
  return <>{connectorText("connectors.lastRunLabel")} <DateText value={row.read.connection.lastRunAt} /></>;
}

/** Whether a run is recent enough to read as a relative time (DESIGN.md, dates: the date from seven days on). */
function ranRecently(value: string): boolean {
  const at = parseInstant(value);
  return at !== null && Date.now() - at.getTime() < 7 * 86_400_000;
}

/** The test count, which opens the connector's tests peek. */
function TestsFact({
  provider,
  summary,
  hasFrameworks,
  selected,
  onInspect,
}: {
  provider: ConnectorProvider;
  summary: ConnectorCoverageSummary;
  hasFrameworks: boolean;
  selected: boolean;
  onInspect?: (provider: ConnectorProvider) => void;
}) {
  const { t } = useTranslation("evidence-connectors");
  const testsLabel = testCountLabel(summary.testCount);
  const count = <Text type="supporting" color="secondary">{testsLabel}</Text>;
  if (!onInspect) return count;
  return (
    <Link
      href={connectorPeekHref(provider)}
      type="inherit"
      color="inherit"
      label={t("connectors.viewTestsFor", { provider: providerDisplay[provider].label, summary: coverageSummaryLabel(summary, hasFrameworks) })}
      aria-current={selected ? "true" : undefined}
      onClick={(event) => {
        if (!isPlainLinkClick(event)) return;
        event.preventDefault();
        onInspect(provider);
      }}
    >
      {count}
    </Link>
  );
}

/** The connector's logo and name; the name opens its own page when it has one, where it is set up, scoped and run. */
function ConnectorTitle({ row }: { row: ConnectorListRow }) {
  if (row.kind === "file_import") {
    const source = fileImportDisplay[row.provider];
    return (
      <Mark kind="scanner" id={row.provider}>
        <Link href={source.href} color="inherit">{source.label}</Link>
      </Mark>
    );
  }
  if (row.kind === "task_sync") {
    return (
      <Mark kind="connector" id={row.provider}>
        <Link href={taskSyncDisplay.href} color="inherit">{taskSyncDisplay.label}</Link>
      </Mark>
    );
  }
  const display = providerDisplay[row.provider];
  return (
    <Mark kind="connector" id={row.provider}>
      {display.setup.href !== null
        ? <Link href={display.setup.href} color="inherit">{display.label}</Link>
        : <Text>{display.label}</Text>}
    </Mark>
  );
}

/** The file name stays whole, and wraps after its separators; only the directory in front of it is shortened. */
function shortenReference(reference: string) {
  const slash = reference.lastIndexOf("/");
  const parts = reference.slice(slash + 1).split(/(?<=[_.-])/);
  return (
    <>
      {slash === -1 ? null : "…/"}
      {parts.map((part, index) => <Fragment key={index}>{index > 0 && <wbr />}{part}</Fragment>)}
    </>
  );
}

/**
 * The secret reference of a connector read through its own page, from what that read says of its credential. DESIGN.md 2.4:
 * an unknown value reads `Not available`, so only a read that failed says it, and a missing one says so.
 */
function OwnSecretReference({ provider, read }: { provider: ConnectorProvider; read: OwnRead }) {
  const { t } = useTranslation("evidence-connectors");
  if (read.status === "loading") return <Pending />;
  if (read.status === "failed") return <Text color="secondary">{connectorText("connectors.notAvailable")}</Text>;
  const { credential } = read.connection;
  if (credential.kind === "none") return <Text color="secondary">{connectorText("connectors.noSecretReference")}</Text>;
  const { label, setup } = providerDisplay[provider];
  if (setup.href === null) return <Text color="secondary">{connectorText("connectors.noSecretReference")}</Text>;
  return <Link href={setup.href} color="secondary">{t("connectors.onThePage", { name: label })}</Link>;
}

/**
 * Whether a row has a secret reference to show besides the empty value: the inventory's reference, what an own read says
 * of its credential, or that it could not be read.
 */
export function hasSecretReference(row: ConnectorRow) {
  if (row.kind === "inventory") return true;
  if (row.kind === "not_enabled") return false;
  return row.read.status === "failed" || (row.read.status === "ready" && row.read.connection.credential.kind !== "none");
}

/** A connector's secret reference, as its peek shows it: the inventory reports it, and an own read says where it lives. */
export function SecretReference({ row }: { row: ConnectorRow }) {
  const { t } = useTranslation("evidence-connectors");
  if (row.kind === "not_enabled") return <Text color="secondary">{connectorText("connectors.noSecretReference")}</Text>;
  if (row.kind === "own") return <OwnSecretReference provider={row.provider} read={row.read} />;
  const { secretReference, previousSecretReference } = row.connector;
  return (
    <TightStack>
      {secretReference.source === "setting" ? (
        <Text>{t("connectors.setting")} <Text type="code">{secretReference.reference}</Text></Text>
      ) : (
        <Tooltip content={secretReference.reference}>
          <Text type="code">{shortenReference(secretReference.reference)}</Text>
        </Tooltip>
      )}
      {previousSecretReference && (
        <Text type="supporting">{t("connectors.previousReferenceKeptUntilTheNextComplete")}</Text>
      )}
    </TightStack>
  );
}

/** The next scheduled run of an inventory connector, as its peek shows it, with the last attempt when it came after the last complete run. */
export function NextRun({ connector }: { connector: Connector }) {
  const { t } = useTranslation("evidence-connectors");
  return (
    <TightStack>
      <Text>
        {connector.nextRunAt
          ? <DateText value={connector.nextRunAt} withTime />
          : connector.collection === "disconnected" ? t("connectors.stopped") : t("connectors.notScheduled")}
      </Text>
      {connector.lastAttemptAt && connector.lastAttemptAt !== connector.lastCompleteRunAt && (
        <Text type="supporting" color="secondary">{t("connectors.lastAttempt")} <DateText value={connector.lastAttemptAt} withTime /></Text>
      )}
    </TightStack>
  );
}

function collectionActions(
  connector: Connector,
  onAction: (action: ConnectorAction) => void,
  hasRuntimeActions: boolean,
): MoreMenuProps["items"] {
  switch (connector.collection) {
    case "not_configured":
      return [];
    case "disconnected": {
      const display = providerDisplay[connector.provider];
      return reconnectsOnOwnScreen(connector.provider) && display.setup.href !== null
        ? [{ label: display.setup.label, href: display.setup.href }]
        : [{ label: connectorText("connectors.reconnect"), onClick: () => onAction("reconnect") }];
    }
    case "connected":
      return [
        ...(hasRuntimeActions ? [{ type: "divider" as const }] : []),
        { label: connectorText("connectors.disconnectAction"), variant: "destructive" as const, onClick: () => onAction("disconnect") },
      ];
  }
}

function actionsFor(connector: Connector, onAction: (action: ConnectorAction) => void): MoreMenuProps["items"] {
  const hasRuntimeActions = connector.actions.changeScope || connector.actions.rotateSecret;
  return [
    ...(connector.actions.changeScope ? [{ label: connectorText("connectors.changeScope"), onClick: () => onAction("scope") }] : []),
    ...(connector.actions.rotateSecret ? [{ label: connectorText("connectors.rotateSecret"), onClick: () => onAction("rotate") }] : []),
    ...collectionActions(connector, onAction, hasRuntimeActions),
  ];
}

/** The connectors an administrator connects from the app, and so can turn off: every one with its own account. */
function canTurnOff(provider: ConnectorProvider): boolean {
  return provider !== "email_domain" && provider !== "people_joins";
}

/** Which columns a table of connectors keeps. */
type TableShape = {
  /** Some row is still to connect: the first place says what connecting it needs. */
  hasSetup: boolean;
  /** Some row says what needs a look, in the same first place. A table with neither keeps no place for it. */
  hasIssues: boolean;
  /** Some row is still to connect and none has run: the last place holds the requirements that connecting would support. */
  hasRequirements: boolean;
};

function hasIssue(row: ConnectorListRow): boolean {
  return statusDetail(row) !== undefined
    || (row.kind === "own" && row.read.status === "ready" && row.read.connection.summaryTone !== undefined);
}

/** Whether a row has the time of a run or an import to show. */
function hasRun(row: ConnectorListRow): boolean {
  if (row.kind === "inventory") return row.connector.lastCompleteRunAt !== null;
  if (row.kind === "own") return row.read.status === "ready" && row.read.connection.lastRunAt !== null;
  return row.kind === "file_import" && row.read.status === "ready" && row.read.lastImportAt !== null;
}

function tableShape(rows: readonly ConnectorListRow[]): TableShape {
  const hasSetup = rows.some((row) => row.kind === "not_enabled");
  return {
    hasSetup,
    hasIssues: rows.some(hasIssue),
    hasRequirements: hasSetup && !rows.some(hasRun),
  };
}

/**
 * Every connector the release ships, one row each at every width (list-row spec): the logo and name (its own page) with
 * one status at the end of the title line, over what it reads, its test count (its tests peek) and its last complete run
 * or the state that needs attention; enabled rows carry their actions in the row's "⋯". Given `sections`, the rows are
 * drawn in their groups, each a section that folds; a row reads the same in every group.
 */
export default function ConnectorTable({
  rows,
  sections,
  coverageByProvider,
  coveragePending,
  coverageFailed,
  hasFrameworks = false,
  inspectedProvider = null,
  onInspectCoverage,
  onAction,
  onTurnOff,
  offersConnect = false,
  canOpenPage,
  emptyState,
}: {
  /** Every row the list shows, in order. */
  rows: ConnectorListRow[];
  /** The same rows grouped by connection state; when given, each group is a section that folds, in place of one list. */
  sections?: readonly ConnectorSection[];
  coveragePending: boolean;
  coverageFailed: boolean;
  coverageByProvider?: ReadonlyMap<ConnectorProvider, ConnectorCoverageSummary>;
  hasFrameworks?: boolean;
  inspectedProvider?: ConnectorProvider | null;
  onInspectCoverage?: (provider: ConnectorProvider) => void;
  onAction: (connector: Connector, action: ConnectorAction) => void;
  /** Turns a connected connector off, from its row's "⋯"; absent where the viewer cannot. */
  onTurnOff?: (provider: ConnectorProvider) => void;
  /** A not-connected row's "⋯" offers Connect, a link to the connector's page; false where the viewer cannot connect. */
  offersConnect?: boolean;
  /** Whether the viewer may open a connector's own page, where it is connected or its connection finished. */
  canOpenPage?: (provider: ConnectorProvider) => boolean;
  emptyState?: ReactNode;
}) {
  const { t } = useTranslation("evidence-connectors");
  /** A link to the connector's own page, for a row whose next step is there; the menu's name says which connector. */
  const pageItem = (provider: ConnectorProvider, label: string) => {
    const { href } = providerDisplay[provider].setup;
    return href !== null && canOpenPage?.(provider) ? [{ label, href }] : [];
  };
  // Rows without actions keep the "⋯" width when other rows have one, so every status ends on one x.
  const rowItems = (row: ConnectorListRow): MoreMenuProps["items"] => {
    // A file-import source is neither connected nor turned off: its page holds its one action, the import.
    if (row.kind === "file_import" || row.kind === "task_sync") return [];
    const actions = row.kind === "inventory" ? actionsFor(row.connector, (action) => onAction(row.connector, action)) : [];
    // Settings are saved and the connection is not finished: its page holds the step that is left (a consent, the
    // account it reads, a first check), offered first, with the row's own actions after it.
    const finish = row.kind === "inventory" && connectorRowHealth(row) === "configured"
      ? pageItem(row.provider, t("connectors.openToFinish"))
      : [];
    const own = finish.length > 0 && actions.length > 0 ? [...finish, { type: "divider" as const }, ...actions] : [...finish, ...actions];
    // Every connector is connected on its own page, where its steps, tests and state are.
    if (offersConnect && row.kind === "not_enabled") {
      return pageItem(row.provider, t("connectors.connectDetail"));
    }
    // A row still reading its state offers nothing yet.
    if (!onTurnOff || row.kind === "not_enabled" || !canTurnOff(row.provider) || connectorRowHealth(row) === "loading") return own;
    return [
      ...own,
      ...(own.length > 0 ? [{ type: "divider" as const }] : []),
      { label: t("connectors.turnOff"), onClick: () => onTurnOff(row.provider) },
    ];
  };
  const anyMenu = rows.some((row) => rowItems(row).length > 0);
  // A missing setting adds a second chip, so the whole list keeps room for both.
  const statusSize = rows.some((row) => row.kind !== "file_import" && row.kind !== "task_sync" && coverageByProvider?.get(row.provider)?.settingsMissing)
    ? "long" as const
    : undefined;
  const columnFor = (shape: TableShape): TableColumn<ConnectorListRow> => ({
    key: "connector",
    header: t("connectors.connector"),
    width: proportional(1, { minWidth: 0 }),
    renderCell: (row) => {
      const fileImport = row.kind === "file_import";
      const coverage = row.kind === "file_import" || row.kind === "task_sync" ? undefined : coverageByProvider?.get(row.provider);
      const items = rowItems(row);
      const detail = statusDetail(row);
      const status = <RowStatus row={row} />;
      const lastRun = row.kind === "inventory" ? row.connector.lastCompleteRunAt
        : row.kind === "own" && row.read.status === "ready" ? row.read.connection.lastRunAt : null;
      const lastImport = fileImport && row.read.status === "ready" ? row.read.lastImportAt : null;
      const detailTitle = detail ? [detail.title, detail.note].filter(Boolean).join(" · ")
        : lastRun ? t("connectors.lastRunDate", { date: formatDate(lastRun) })
          : lastImport ? `${connectorText("connectors.lastScanLabel")} ${formatDate(lastImport)}`
            : fileImport && row.read.status === "ready" ? connectorText("connectors.noScansImported") : undefined;
      const effort = row.kind === "file_import" ? connectorText("connectors.noCredentialsRequired")
        : row.kind === "task_sync" ? connectorText("taskSync.rowWritesOnly") : connectionEffort[row.provider];
      const summary = supportingText(row);
      const summaryTone = row.kind === "own" && row.read.status === "ready" ? row.read.connection.summaryTone : undefined;
      const requirements = coverage && hasFrameworks
        ? resourceCount("countRequirement", coverage.frameworks.reduce((sum, pack) => sum + pack.count, 0))
        : undefined;
      // A file-import source has no tests in the catalogue, so it has no test count to wait for.
      const unavailable = row.kind !== "file_import" && row.kind !== "task_sync" && coverageFailed && !coverage ? t("connectors.tests", { status: connectorText("connectors.notAvailable") }) : undefined;
      const tests = row.kind === "file_import" || row.kind === "task_sync" ? undefined : coverage ? (
        <TestsFact
          provider={row.provider}
          summary={coverage}
          hasFrameworks={hasFrameworks}
          selected={inspectedProvider === row.provider}
          onInspect={onInspectCoverage}
        />
      ) : coveragePending ? <Pending /> : unavailable;
      // A connected row says what needs a look, its tests and what it reads; how it was connected and the requirements
      // its tests map to stay on its page and in its tests peek (and in the two-line row's tooltip).
      const connected = row.kind !== "not_enabled";
      const state = detail?.attention ? <AttentionFact form="attention">{detail.title}</AttentionFact> : detail?.fact;
      const ranAt = lastRun ?? lastImport;
      const ranLabel = connectorText(fileImport ? "connectors.lastScanLabel" : row.kind === "inventory" ? "connectors.lastCompleteRun" : "connectors.lastRunLabel");
      const ran = ranAt && ranRecently(ranAt)
        ? <><VisuallyHidden>{`${ranLabel} `}</VisuallyHidden><RelativeTime value={ranAt} isCompact /></>
        : lastRunFact(row);
      const attention = summary && summaryTone ? <AttentionFact form={summaryTone}>{summary}</AttentionFact> : undefined;
      // On a wide list the row is one line (DESIGN.md 4.3, "Columns on a wide register"): what needs a look, what it
      // reads, its tests and its last run, each under its own column name. Every fact of the meta line below is in one
      // of them. A connector still to connect says what connecting it needs in the first place. The requirements it
      // would support stand in the last place, or beside what it needs where another row of the table has run. Where none
      // has, a row that says so (no scans imported yet) says it in the first place.
      const columns: RowColumn[] = [
        ...(shape.hasSetup || shape.hasIssues ? [{
          key: "issue",
          size: "detail" as const,
          content: <InlineFacts items={[attention, state, detail?.note, ...(connected ? [shape.hasRequirements ? ran : undefined] : [effort, shape.hasRequirements ? undefined : requirements])]} />,
        }] : []),
        { key: "target", size: "detail", content: attention ? undefined : summary },
        { key: "tests", size: "short", content: tests },
        shape.hasRequirements ? { key: "requirements", size: "reference", content: requirements } : { key: "run", size: "reference", content: ran, namesItself: row.kind !== "task_sync" },
      ];
      return (
        <RowSummary
          columns={columns}
          statusSize={statusSize}
          statusOnTitleLine={!coverage?.settingsMissing}
          title={<ConnectorTitle row={row} />}
          status={coverage?.settingsMissing ? (
            <InlineRow as="span">{status}<MissingSettingsText size="supporting" /></InlineRow>
          ) : status}
          metaTitle={[
            summaryTone ? summary : undefined,
            detailTitle,
            coverage ? testCountLabel(coverage.testCount) : unavailable,
            requirements,
            summaryTone ? undefined : summary,
            effort,
          ].filter(Boolean).join(" · ")}
          meta={(
            <InlineFacts
              // Keep the cause and the last completed run together, including on phones.
              items={connected ? [
                summary && summaryTone ? <AttentionFact form={summaryTone}>{summary}</AttentionFact> : undefined,
                state,
                detail?.note,
                ran,
                tests,
                summaryTone ? undefined : summary,
              ] : [
                state,
                ran,
                detail?.note,
                tests,
                requirements,
                summary,
                effort,
              ]}
            />
          )}
          menu={items.length > 0 && row.kind !== "file_import" && row.kind !== "task_sync" ? (
            <MoreMenu label={rowActionsLabel(row.provider)} alignment="end" items={items} />
          ) : undefined}
          keepsMenuSlot={anyMenu}
        />
      );
    },
  });
  const headersFor = (shape: TableShape) => [
    ...(shape.hasSetup || shape.hasIssues ? [{
      key: "issue",
      label: t(shape.hasSetup && shape.hasIssues ? "connectors.issueOrSetup" : shape.hasSetup ? "connectors.neededToConnect" : "connectors.issue"),
    }] : []),
    { key: "target", label: t("connectors.reads") },
    { key: "tests", label: t("connectors.testsDetail") },
    ...(shape.hasRequirements
      ? hasFrameworks ? [{ key: "requirements", label: t("connectors.requirements") }] : []
      : [{ key: "run", label: t("connectors.lastCompleteRun") }]),
    { key: "status", label: t("connectors.connection") },
  ];
  if (sections && sections.length > 0) {
    // The column names stand once, over the first open group, and again over a group with a column not named yet.
    const seen = new Set<string>();
    const named = new Set<string>();
    for (const section of sections) {
      if (!section.isOpen || section.rows.length === 0) continue;
      const names = headersFor(tableShape(section.rows)).map(({ key, label }) => `${key}:${label}`);
      if (names.some((name) => !seen.has(name))) named.add(section.id);
      for (const name of names) seen.add(name);
    }
    return (
      <RowSections>
        {sections.map((section) => {
          const shape = tableShape(section.rows);
          return (
          <RowSection
            key={section.id}
            label={section.label}
            mark={<GroupMark tone={SECTION_TONES[section.id] ?? "neutral"} />}
            count={section.rows.length}
            isOpen={section.isOpen}
            onOpenChange={section.onOpenChange}
          >
            <RegisterTable
              kind="records"
              aria-label={section.label}
              data={section.rows}
              idKey="provider"
              verticalAlign="top"
              columns={[columnFor(shape)]}
              factHeaders={named.has(section.id) ? headersFor(shape) : undefined}
              factNames={headersFor(shape)}
              isOneColumnList
            />
          </RowSection>
          );
        })}
      </RowSections>
    );
  }
  return (
    <RegisterTable
      kind="records"
      aria-label={t("connectors.connectors")}
      data={rows}
      idKey="provider"
      verticalAlign="top"
      columns={[columnFor(tableShape(rows))]}
      factHeaders={headersFor(tableShape(rows))}
      isOneColumnList
      emptyState={emptyState}
    />
  );
}
