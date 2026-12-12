import { Link } from "@astryxdesign/core/Link";
import { MoreMenu, type MoreMenuProps } from "@astryxdesign/core/MoreMenu";
import { pixel, proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { Tooltip } from "@astryxdesign/core/Tooltip";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { Fragment, type ReactNode } from "react";
import { connectorPeekHref } from "../connector-coverage/display";
import {
  coverageSummaryLabel,
  formatFrameworkSummary,
  testCountLabel,
  type ConnectorCoverageSummary,
} from "../connector-coverage/summary";
import { DateText } from "../ui/DateText";
import { InlineRow, RegisterTable, RowHoverActions, TightStack } from "../ui/layout";
import { Mark } from "../ui/marks/Mark";
import { isPlainLinkClick } from "../ui/plainLinkClick";
import { CellPendingSkeleton } from "../ui/states/PageSkeleton";
import { ConnectorHealthText, type ConnectionHealthState } from "../ui/status/ConnectorHealthText";
import type { StatusTextSize } from "../ui/status/StatusMark";
import { DisconnectedBy } from "./CollectionNotice";
import { connectionState, connectorRowHealth } from "./connectionState";
import { providerDisplay } from "./providerDisplay";
import {
  reconnectsOnOwnScreen,
  type Connector, type ConnectorHealth, type ConnectorProvider, type InventoryProvider,
} from "./transport";
import type { ConnectorRow, OwnRead } from "./useConnectorRows";

export type ConnectorAction = "validate" | "scope" | "rotate" | "disconnect" | "reconnect";

/**
 * How the table is laid out, by the two breakpoints of DESIGN.md 4.8: below 640 px one stacked column
 * (name, status and what it reads, then the one line that matters); from 640 px columns for health,
 * test coverage and the secret reference, with the last run under the name; from 1024 px a column for
 * every run time too.
 */
export type ConnectorLayout = "wide" | "medium" | "narrow";

/**
 * One repository's own health, drawn as connection health: the kit decides the form, and the
 * inventory keeps what it knows about the state as a supporting line.
 */
const repositoryHealth: Record<ConnectorHealth, { state: ConnectionHealthState; detail?: string }> = {
  unchecked: { state: "configured", detail: "Not checked yet" },
  healthy: { state: "verified" },
  degraded: { state: "degraded", detail: "Degraded: rate limited or partial" },
  failing: { state: "failing", detail: "Failing: access refused or unreachable" },
  disconnected: { state: "not_configured", detail: "Disconnected" },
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

function RunTime({ label, value, empty }: { label: string; value: string | null; empty: string }) {
  return (
    <Text type="supporting">{label}: {value ? <DateText value={value} withTime /> : empty}</Text>
  );
}

function count(total: number, one: string, many: string) {
  return total === 1 ? `1 ${one}` : `${total} ${many}`;
}

/**
 * What an enabled connector reads, in one supporting line. Typed over every provider the inventory reports,
 * so one added to `INVENTORY_PROVIDERS` fails the type check until it says what it reads.
 */
const selectionText: Record<InventoryProvider, (connector: Connector) => string> = {
  github: ({ resources, collectedResource }) => {
    if (resources.length === 0) return "No repository selected";
    if (!collectedResource) return count(resources.length, "repository", "repositories");
    if (!collectedResource.selected) return `${count(resources.length, "repository", "repositories")}, validated only`;
    const collected = collectedResource.resource.toLowerCase();
    const others = resources.filter((resource) => resource.toLowerCase() !== collected).length;
    return others > 0 ? `${collectedResource.resource} collected, ${others} validated only` : `${collectedResource.resource} collected`;
  },
  google_workspace: ({ resources }) => (resources.length > 0 ? "Customer account" : providerDisplay.google_workspace.resources),
  azure: ({ resources }) => count(resources.length, "subscription", "subscriptions"),
  entra: ({ resources }) => count(resources.length, "tenant", "tenants"),
  okta: ({ resources }) => count(resources.length, "org", "orgs"),
  // Rippling's settings name no company, so the inventory lists none for it.
  rippling: () => providerDisplay.rippling.resources,
  // JumpCloud's server settings name no organisation; the connected org lives on the JumpCloud screen.
  jumpcloud: () => providerDisplay.jumpcloud.resources,
  intune: ({ resources }) => count(resources.length, "tenant", "tenants"),
  jamf_pro: ({ resources }) => count(resources.length, "server", "servers"),
  kandji: ({ resources }) => count(resources.length, "tenant", "tenants"),
  crowdstrike_falcon: ({ resources }) => count(resources.length, "tenant", "tenants"),
  microsoft_defender_endpoint: ({ resources }) => count(resources.length, "tenant", "tenants"),
  datadog: ({ resources }) => (resources.length > 0 ? count(resources.length, "site", "sites") : providerDisplay.datadog.resources),
  knowbe4: ({ resources }) => (resources.length > 0 ? count(resources.length, "account", "accounts") : providerDisplay.knowbe4.resources),
  onepassword: ({ resources }) => count(resources.length, "account", "accounts"),
  pagerduty: ({ resources }) => count(resources.length, "account", "accounts"),
  jira: ({ resources }) => (resources.length > 0 ? count(resources.length, "site", "sites") : providerDisplay.jira.resources),
  linear: ({ resources }) => (resources.length > 0 ? count(resources.length, "workspace", "workspaces") : providerDisplay.linear.resources),
  snyk: ({ resources }) => (
    resources.length === 0
      ? providerDisplay.snyk.resources
      : resources.length === 1 && !resources[0]!.includes(":")
        ? `${resources[0]} · all organizations`
        : count(resources.length, "organization", "organizations")
  ),
  tenable_vm: ({ resources }) => (resources.length > 0 ? count(resources.length, "deployment", "deployments") : providerDisplay.tenable_vm.resources),
  qualys_vmdr: ({ resources }) => (resources.length > 0 ? count(resources.length, "platform", "platforms") : providerDisplay.qualys_vmdr.resources),
  // The AWS account comes first; the Regions follow, and none configured means every enabled Region.
  aws: ({ resources }) => (resources.length <= 1 ? "Every enabled Region" : count(resources.length - 1, "Region", "Regions")),
  supabase: ({ resources }) => count(resources.length, "organization", "organizations"),
  vercel: ({ resources }) => count(resources.length, "team", "teams"),
  cloudflare: ({ resources }) => count(resources.length, "account", "accounts"),
  netlify: ({ resources }) => count(resources.length, "team", "teams"),
  heroku: ({ resources }) => (resources.length > 0 ? count(resources.length, "account", "accounts") : providerDisplay.heroku.resources),
  render: ({ resources }) => (resources.length > 0 ? count(resources.length, "workspace", "workspaces") : providerDisplay.render.resources),
  digitalocean: ({ resources }) => (resources.length > 0 ? count(resources.length, "team", "teams") : providerDisplay.digitalocean.resources),
  mongodb_atlas: ({ resources }) => (resources.length > 0 ? count(resources.length, "organization", "organizations") : providerDisplay.mongodb_atlas.resources),
  // The organization, workspace or instance comes first; selected repositories or projects follow.
  azure_devops: ({ resources }) => (
    resources.length > 1 ? `${resources[0]} · ${count(resources.length - 1, "repository", "repositories")}`
      : resources[0] ?? providerDisplay.azure_devops.resources
  ),
  bitbucket: ({ resources }) => (
    resources.length > 1 ? `${resources[0]} · ${count(resources.length - 1, "repository", "repositories")}`
      : resources[0] ?? providerDisplay.bitbucket.resources
  ),
  gitlab: ({ resources }) => (
    resources.length > 1 ? `${resources[0]} · ${count(resources.length - 1, "project", "projects")}`
      : resources[0] ?? providerDisplay.gitlab.resources
  ),
  bamboohr: ({ resources }) => (resources.length > 0 ? count(resources.length, "company", "companies") : providerDisplay.bamboohr.resources),
  // Deel's settings name no organization, so the inventory lists its fixed target.
  deel: () => providerDisplay.deel.resources,
};

/** The one line under a connector's name: what it reads. */
function supportingText(row: ConnectorRow): string {
  if (row.kind === "inventory") return selectionText[row.provider](row.connector);
  if (row.kind === "own" && row.read.status === "ready" && row.read.connection.summary) return row.read.connection.summary;
  return providerDisplay[row.provider].resources;
}

/** A cell whose own read has not answered keeps its height, so the row does not move when it does. */
function Pending() {
  return <CellPendingSkeleton />;
}

const NOT_AVAILABLE = "Not available";
const NO_SECRET_REFERENCE = "No secret reference";

/** Connected, needs attention or not connected, drawn as connection health, with `reason` after it where given. */
function StatusMark({ row, reason, size }: { row: ConnectorRow; reason?: string; size?: StatusTextSize }) {
  const health = connectorRowHealth(row);
  if (health === "loading") {
    return reason ? <InlineRow><Pending /><Text type="supporting">{reason}</Text></InlineRow> : <Pending />;
  }
  if (health === "failed") {
    return (
      <Text type={size === "supporting" ? "supporting" : undefined} color="secondary">
        {reason ? `${NOT_AVAILABLE} · ${reason}` : NOT_AVAILABLE}
      </Text>
    );
  }
  return <ConnectorHealthText state={health} reason={reason} size={size} />;
}

/**
 * The one supporting line under a status: the most pressing thing the inventory knows about it.
 * Unenabled connectors omit row-level boilerplate (the page shows one summary note instead).
 * A stacked row leaves out `Verified` once a run completed: its line under the status is then the
 * last complete run, which says so with its time. A connection verified before any run completed keeps the word.
 */
function statusDetail(row: ConnectorRow, stacked = false): ReactNode {
  if (row.kind !== "inventory") return undefined;
  const { connector } = row;
  if (connector.secretProblem) return connectionState(connector).detail;
  if (connector.disconnected) return <DisconnectedBy connector={connector} />;
  if (connector.collectedResource?.selected === false) {
    return `${connector.collectedResource.resource} is the configured repository and is not selected, so no run is scheduled.`;
  }
  if (connector.health === "disconnected") return undefined;
  const { state, detail } = connectionState(connector);
  const timed = state === "verified" && connector.lastRunCoverage !== "incomplete" && connector.lastCompleteRunAt !== null;
  return stacked && timed ? undefined : detail;
}

function StateCell({ row }: { row: ConnectorRow }) {
  const detail = statusDetail(row);
  return (
    <TightStack>
      <StatusMark row={row} />
      {detail && <Text type="supporting">{detail}</Text>}
    </TightStack>
  );
}

/** Whether a row has run information worth showing a Runs column for (rather than empty boilerplate). */
function hasRunColumnContent(row: ConnectorRow): boolean {
  if (row.kind === "inventory") return true;
  if (row.kind === "not_enabled") return false;
  if (row.read.status === "failed") return true;
  if (row.read.status === "loading") return false;
  return row.read.connection.lastRunAt !== null || row.read.connection.health !== "not_configured";
}

/** When the connector last ran completely, or last ran where its screen does not say whether it was complete. */
function LastRun({ row }: { row: ConnectorRow }) {
  if (row.kind === "inventory") return <RunTime label="Last complete run" value={row.connector.lastCompleteRunAt} empty="none yet" />;
  if (row.kind !== "own") return null;
  if (row.read.status === "loading") return <Pending />;
  if (row.read.status === "failed") return <Text type="supporting">Last run: {NOT_AVAILABLE}</Text>;
  if (row.read.connection.lastRunAt === null) return <Text type="supporting" color="secondary">No runs</Text>;
  return <RunTime label="Last run" value={row.read.connection.lastRunAt} empty="none yet" />;
}

/** The run times: the last complete run, the next one, and the last attempt only when it came after the last complete run. */
function RunsCell({ row }: { row: ConnectorRow }) {
  if (row.kind === "not_enabled") return <Text type="supporting" color="secondary">No runs</Text>;
  if (row.kind !== "inventory") return <LastRun row={row} />;
  const { connector } = row;
  return (
    <TightStack>
      <LastRun row={row} />
      <RunTime label="Next run" value={connector.nextRunAt}
        empty={connector.collection === "disconnected" ? "stopped" : "not scheduled"} />
      {connector.lastAttemptAt && connector.lastAttemptAt !== connector.lastCompleteRunAt && (
        <RunTime label="Last attempt" value={connector.lastAttemptAt} empty="none yet" />
      )}
    </TightStack>
  );
}

function CoversCell({
  provider,
  summary,
  hasFrameworks,
  selected,
  inline = false,
  onInspect,
}: {
  provider: ConnectorProvider;
  summary: ConnectorCoverageSummary | undefined;
  hasFrameworks: boolean;
  selected: boolean;
  inline?: boolean;
  onInspect?: (provider: ConnectorProvider) => void;
}) {
  if (!summary) return <Text type="supporting" color="secondary">No tests</Text>;
  const testsLabel = testCountLabel(summary.testCount);
  const frameworkSummary = formatFrameworkSummary(summary.frameworks);
  const supportingText = frameworkSummary || (hasFrameworks ? "No mapped requirements" : "");
  const accessibleLabel = `View tests for ${providerDisplay[provider].label}: ${coverageSummaryLabel(summary, hasFrameworks)}`;
  const trigger = onInspect ? (
    <Link
      href={connectorPeekHref(provider)}
      type="inherit"
      color="inherit"
      label={accessibleLabel}
      aria-current={selected ? "true" : undefined}
      onClick={(event) => {
        if (!isPlainLinkClick(event)) return;
        event.preventDefault();
        onInspect(provider);
      }}
    >
      {testsLabel}
    </Link>
  ) : testsLabel;

  if (inline) {
    return (
      <Text type="supporting" color="secondary" hasTabularNumbers>
        {trigger}
        {supportingText ? ` · ${supportingText}` : null}
      </Text>
    );
  }
  return (
    <TightStack>
      <Text hasTabularNumbers>{trigger}</Text>
      {supportingText ? (
        <Text type="supporting" color="secondary" hasTabularNumbers>{supportingText}</Text>
      ) : null}
    </TightStack>
  );
}

/** The connector's name opens its own page when it has one, where it is set up, scoped and run. */
function ConnectorIdentity({
  row,
  layout,
  ran,
  coverage,
  hasFrameworks,
  inspected,
  onInspectCoverage,
}: {
  row: ConnectorRow;
  layout: ConnectorLayout;
  ran: boolean;
  coverage?: ConnectorCoverageSummary;
  hasFrameworks: boolean;
  inspected: boolean;
  onInspectCoverage?: (provider: ConnectorProvider) => void;
}) {
  const display = providerDisplay[row.provider];
  const supporting = supportingText(row);
  const detail = statusDetail(row, layout === "narrow");
  // A stacked row whose own read failed says so once, in its status line, so it adds no last run line after it.
  const unread = row.kind === "own" && row.read.status === "failed";
  const lastRun = ran && (layout === "medium" || (layout === "narrow" && !detail && !unread));
  return (
    <TightStack>
      <Mark kind="connector" id={row.provider}>
        {display.setup.href !== null
          ? <Link href={display.setup.href} color="inherit">{display.label}</Link>
          : <Text>{display.label}</Text>}
      </Mark>
      {layout === "narrow" ? <StatusMark row={row} reason={supporting} size="supporting" /> : <Text type="supporting">{supporting}</Text>}
      {layout === "narrow" && detail && <Text type="supporting">{detail}</Text>}
      {lastRun && <LastRun row={row} />}
      {layout === "narrow" && coverage && (
        <CoversCell
          provider={row.provider}
          summary={coverage}
          hasFrameworks={hasFrameworks}
          selected={inspected}
          inline
          onInspect={onInspectCoverage}
        />
      )}
    </TightStack>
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
function OwnSecretCell({ provider, read }: { provider: ConnectorProvider; read: OwnRead }) {
  if (read.status === "loading") return <Pending />;
  if (read.status === "failed") return <Text color="secondary">{NOT_AVAILABLE}</Text>;
  const { credential } = read.connection;
  if (credential.kind === "named") return <Text>{credential.text}</Text>;
  if (credential.kind === "none") return <Text color="secondary">{NO_SECRET_REFERENCE}</Text>;
  const { label, setup } = providerDisplay[provider];
  if (setup.href === null) return <Text color="secondary">{NO_SECRET_REFERENCE}</Text>;
  return <Link href={setup.href} color="secondary">{`On the ${label} page`}</Link>;
}

/**
 * Whether the row's secret reference cell has something to say besides the empty value: the inventory's reference, what
 * an own read says of its credential, or that it could not be read. A read still answering does not, so a deployment with
 * nothing enabled does not show the column until a read answers with something to show.
 */
function hasSecretReference(row: ConnectorRow) {
  if (row.kind === "inventory") return true;
  if (row.kind === "not_enabled") return false;
  return row.read.status === "failed" || (row.read.status === "ready" && row.read.connection.credential.kind !== "none");
}

/** The secret reference: the inventory reports it, and a connector that is not enabled has none. */
function SecretCell({ row }: { row: ConnectorRow }) {
  if (row.kind === "not_enabled") return <Text color="secondary">{NO_SECRET_REFERENCE}</Text>;
  if (row.kind === "own") return <OwnSecretCell provider={row.provider} read={row.read} />;
  const { secretReference, previousSecretReference } = row.connector;
  return (
    <TightStack>
      {secretReference.source === "setting" ? (
        <Text>Setting <Text type="code">{secretReference.reference}</Text></Text>
      ) : (
        <Tooltip content={secretReference.reference}>
          <Text type="code">{shortenReference(secretReference.reference)}</Text>
        </Tooltip>
      )}
      {previousSecretReference && (
        <Text type="supporting">Previous reference kept until the next complete run</Text>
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
        : [{ label: "Reconnect", onClick: () => onAction("reconnect") }];
    }
    case "connected":
      return [
        ...(hasRuntimeActions ? [{ type: "divider" as const }] : []),
        { label: "Disconnect", variant: "destructive" as const, onClick: () => onAction("disconnect") },
      ];
  }
}

function actionsFor(connector: Connector, onAction: (action: ConnectorAction) => void): MoreMenuProps["items"] {
  const hasRuntimeActions = connector.actions.validate || connector.actions.changeScope || connector.actions.rotateSecret;
  return [
    ...(connector.actions.validate ? [{ label: "Validate", onClick: () => onAction("validate") }] : []),
    ...(connector.actions.changeScope ? [{ label: "Change scope", onClick: () => onAction("scope") }] : []),
    ...(connector.actions.rotateSecret ? [{ label: "Rotate secret", onClick: () => onAction("rotate") }] : []),
    ...collectionActions(connector, onAction, hasRuntimeActions),
  ];
}

/** Every connector the release ships: its name opens its own page, Covers opens its tests peek, and enabled rows carry actions. */
export default function ConnectorTable({
  rows,
  allRows = rows,
  layout,
  coverageByProvider,
  hasFrameworks = false,
  inspectedProvider = null,
  onInspectCoverage,
  onAction,
  emptyState,
}: {
  rows: ConnectorRow[];
  /** Unfiltered rows used to keep column headers stable even when search or filters return zero matches. */
  allRows?: ConnectorRow[];
  layout: ConnectorLayout;
  coverageByProvider?: ReadonlyMap<ConnectorProvider, ConnectorCoverageSummary>;
  hasFrameworks?: boolean;
  inspectedProvider?: ConnectorProvider | null;
  onInspectCoverage?: (provider: ConnectorProvider) => void;
  onAction: (connector: Connector, action: ConnectorAction) => void;
  emptyState?: ReactNode;
}) {
  // Compute optional column visibility from unfiltered rows so filtering or empty search never drops headers or shifts columns.
  const hasActions = allRows.some((row) => row.kind === "inventory" && actionsFor(row.connector, () => undefined).length > 0);
  const ran = allRows.some(hasRunColumnContent);
  const referenced = allRows.some(hasSecretReference);
  const hasCoverage = Boolean(coverageByProvider && coverageByProvider.size > 0);

  const identity: TableColumn<ConnectorRow> = {
    key: "connector",
    header: "Connector",
    width: proportional(1.2, { minWidth: layout === "narrow" ? 0 : 170 }),
    renderCell: (row) => (
      <ConnectorIdentity
        row={row}
        layout={layout}
        ran={ran}
        coverage={coverageByProvider?.get(row.provider)}
        hasFrameworks={hasFrameworks}
        inspected={inspectedProvider === row.provider}
        onInspectCoverage={onInspectCoverage}
      />
    ),
  };
  const health: TableColumn<ConnectorRow> = {
    key: "health",
    header: "Health",
    width: pixel(180),
    renderCell: (row) => <StateCell row={row} />,
  };
  const covers: TableColumn<ConnectorRow> = {
    key: "covers",
    header: "Covers",
    width: proportional(1, { minWidth: 150 }),
    renderCell: (row) => (
      <CoversCell
        provider={row.provider}
        summary={coverageByProvider?.get(row.provider)}
        hasFrameworks={hasFrameworks}
        selected={inspectedProvider === row.provider}
        onInspect={onInspectCoverage}
      />
    ),
  };
  const actions: TableColumn<ConnectorRow> = {
    key: "actions",
    header: <VisuallyHidden>Actions</VisuallyHidden>,
    width: pixel(layout === "narrow" ? 80 : 56),
    align: "end",
    renderCell: (row) => {
      if (row.kind !== "inventory") return false;
      const items = actionsFor(row.connector, (action) => onAction(row.connector, action));
      return items.length > 0 && (
        <RowHoverActions>
          <MoreMenu
            label={`Actions for ${providerDisplay[row.provider].label}`}
            alignment="end"
            items={items}
          />
        </RowHoverActions>
      );
    },
  };
  const secret: TableColumn<ConnectorRow> = {
    key: "secret",
    header: "Secret reference",
    width: proportional(1, { minWidth: 150 }),
    renderCell: (row) => <SecretCell row={row} />,
  };
  const runs: TableColumn<ConnectorRow> = {
    key: "runs",
    header: "Runs",
    width: pixel(230),
    renderCell: (row) => <RunsCell row={row} />,
  };
  const columns: TableColumn<ConnectorRow>[] = layout === "narrow"
    ? [identity, ...(hasActions ? [actions] : [])]
    : layout === "medium"
      ? [identity, health, ...(hasCoverage ? [covers] : []), ...(referenced ? [secret] : []), ...(hasActions ? [actions] : [])]
      : [identity, health, ...(hasCoverage ? [covers] : []), ...(ran ? [runs] : []), ...(referenced ? [secret] : []), ...(hasActions ? [actions] : [])];
  return (
    <RegisterTable
      kind="records"
      aria-label="Connectors"
      data={rows}
      idKey="provider"
      verticalAlign="top"
      columns={columns}
      emptyState={emptyState}
    />
  );
}
