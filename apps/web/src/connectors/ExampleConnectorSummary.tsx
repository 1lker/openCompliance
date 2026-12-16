import { HStack } from "@astryxdesign/core/HStack";
import { Link } from "@astryxdesign/core/Link";
import { ListItem } from "@astryxdesign/core/List";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { useQuery } from "@tanstack/react-query";
import type { ReactNode } from "react";
import type { WorkspaceAccess } from "../api";
import { useExampleIdentity } from "../example-roles/useExampleRoster";
import { workspaceHref } from "../routes/paths";
import { reasonText, testEntryResult, testHref } from "../test-catalog/display";
import type { TestCatalogEntry } from "../test-catalog/transport";
import { useIsNarrow } from "../ui/breakpoints";
import { DateText } from "../ui/DateText";
import { Identifier } from "../ui/Identifier";
import { ActionLink, ContentStack, Facts, MachineText, PageFailure, Region, Rows, TightStack } from "../ui/layout";
import { CheckResultBadge } from "../ui/status/CheckResultBadge";
import { ConnectorHealthText } from "../ui/status/ConnectorHealthText";
import { Notice } from "../ui/states/Notice";
import { StatusMark } from "../ui/status/StatusMark";
import { WorkspacePending } from "../WorkspaceFeedback";
import { intervalText } from "./ScheduleDialog";
import { exampleInventoryQuery, exampleTestsQuery, INVENTORY_HEALTH, latestCheckedAt, testsOf } from "./exampleConnector";
import { providerDisplay } from "./providerDisplay";
import type { Connector, ConnectorProvider } from "./transport";

/** An AWS account ID is twelve digits; every other AWS resource the inventory lists is a Region. */
const AWS_ACCOUNT_ID = /^\d{12}$/;

/**
 * The provider's selected resources as facts, one `MetadataListItem` each, for `Facts` to lay out. AWS lists its account ID and its Regions together: they are two facts,
 * so the ID is copied on its own and neither value breaks inside a word on a phone.
 */
function resourceFacts(provider: ConnectorProvider, resources: readonly string[]) {
  const label = providerDisplay[provider].resources;
  if (resources.length === 0) {
    return (
      <MetadataListItem label={label}>
        <Text>Example account</Text>
      </MetadataListItem>
    );
  }
  if (provider !== "aws") {
    return (
      <MetadataListItem label={label}>
        <MachineText>{resources.join(", ")}</MachineText>
      </MetadataListItem>
    );
  }
  const accounts = resources.filter((resource) => AWS_ACCOUNT_ID.test(resource));
  const regions = resources.filter((resource) => !AWS_ACCOUNT_ID.test(resource));
  return (
    <>
      {accounts.map((account) => (
        <MetadataListItem key={account} label="Account">
          <Identifier value={account} label="account ID" />
        </MetadataListItem>
      ))}
      {regions.length > 0 && (
        <MetadataListItem label={regions.length === 1 ? "Region" : "Regions"}>
          <MachineText>{regions.join(", ")}</MachineText>
        </MetadataListItem>
      )}
    </>
  );
}

function TestRow({ entry, narrow }: { entry: TestCatalogEntry; narrow: boolean }) {
  const result = testEntryResult(entry);
  const checkedAt = latestCheckedAt([entry]);
  const status = result ? <CheckResultBadge result={result} size="supporting" /> : undefined;
  return (
    <ListItem
      align="first-line"
      label={<Link href={testHref(entry.ruleId)}>{entry.title}</Link>}
      description={(
        <TightStack>
          <Text type="supporting" color="secondary">
            {checkedAt ? <>Checked <DateText value={checkedAt} withTime /></> : "No run yet"}
          </Text>
          {narrow && status}
        </TightStack>
      )}
      endContent={narrow ? undefined : status}
    />
  );
}

/** The page's one notice (DESIGN.md pattern 18): says once that nothing here came from a real account. */
function ExampleNotice() {
  return (
    <Notice
      status="info"
      title="Example data: this connection reads a synthetic account"
      description="Every run and result below is example data. Connect your own account in your own workspace."
    />
  );
}

/** The synthetic connection's health as the inventory reports it; connected when the inventory does not list it. */
function ExampleHealth({ connector }: { connector: Connector | undefined }) {
  return (
    <ConnectorHealthText
      state={connector ? INVENTORY_HEALTH[connector.health] : "verified"}
      reason={connector?.healthReason ? reasonText([connector.healthReason]) : undefined}
    />
  );
}

/**
 * What the example connection puts in its page's header (DESIGN.md pattern 18): its health beside the title and the
 * page's one notice. Nothing outside the example workspace. A page that spreads this into its `Page` passes
 * `exampleInHeader` to `ConnectorNotSetUp`, so the content does not say either again.
 */
export function useExampleConnectorHeader(
  provider: ConnectorProvider,
  access: WorkspaceAccess,
): { status?: ReactNode; notice?: ReactNode } {
  const { isExampleWorkspace } = useExampleIdentity(access);
  const inventory = useQuery(exampleInventoryQuery(access, isExampleWorkspace));
  if (!isExampleWorkspace) return {};
  return {
    status: inventory.isPending
      ? undefined
      : <ExampleHealth connector={inventory.data?.find((item) => item.provider === provider)} />,
    notice: <ExampleNotice />,
  };
}

/**
 * A connector's own screen in the example workspace (DESIGN.md pattern 18, the connected state, read-only): the
 * connection to its synthetic account as the inventory reports it, and the connector's tests with their latest
 * example results, each linking to its record on Tests. Nothing here can run or change: the example never reads a
 * real account.
 */
export function ExampleConnectorSummary({ provider, access, inHeader = false }: {
  provider: ConnectorProvider;
  access: WorkspaceAccess;
  /** The page header already shows the connection's health and the example notice (`useExampleConnectorHeader`). */
  inHeader?: boolean;
}) {
  const narrow = useIsNarrow();
  const inventory = useQuery(exampleInventoryQuery(access, true));
  const catalog = useQuery(exampleTestsQuery(access, true));
  if (inventory.isPending || catalog.isPending) return <WorkspacePending />;
  if (catalog.isError) {
    return (
      <PageFailure
        kind="load"
        title="Could not load this connector's tests"
        onRetry={() => void catalog.refetch()}
        isRetrying={catalog.isFetching}
      />
    );
  }
  const display = providerDisplay[provider];
  const connector = inventory.data?.find((item) => item.provider === provider);
  const entries = testsOf(catalog.data.entries, provider);
  const latestRun = connector?.lastAttemptAt ?? latestCheckedAt(entries);
  const failing = entries.filter((entry) => {
    const result = testEntryResult(entry);
    return result === "failed" || result === "insufficient_evidence";
  }).length;
  const testsHref = workspaceHref("tests", { provider });

  return (
    <ContentStack>
      {!inHeader && <ExampleNotice />}
      <ContentStack as="section" aria-label="Connection">
        <Facts placement="page">
          {!inHeader && (
            <MetadataListItem label="Connection">
              <ExampleHealth connector={connector} />
            </MetadataListItem>
          )}
          {resourceFacts(provider, connector?.resources ?? [])}
          <MetadataListItem label="Schedule">
            {connector?.nextRunAt ? intervalText(24) : "On request"}
          </MetadataListItem>
          <MetadataListItem label="Latest run">
            {latestRun ? <DateText value={latestRun} withTime /> : "No run yet"}
          </MetadataListItem>
          {connector?.nextRunAt && (
            <MetadataListItem label="Next run">
              <DateText value={connector.nextRunAt} withTime />
            </MetadataListItem>
          )}
        </Facts>
      </ContentStack>
      <Region
        title="Tests"
        meta={(
          <HStack as="span" gap={2} vAlign="center" wrap="wrap">
            <span>{entries.length === 1 ? "1 test" : `${entries.length} tests`}</span>
            {failing > 0 && (
              <StatusMark form="attention" label={`${failing} ${failing === 1 ? "needs" : "need"} attention`} size="supporting" />
            )}
          </HStack>
        )}
        description={`The latest example result of each ${display.label} test. Open a test for its runs, settings and the controls it evidences.`}
        actions={entries.length > 0 ? <ActionLink href={testsHref} label="Open on Tests" /> : undefined}
      >
        {entries.length > 0 ? (
          <Rows aria-label={`${display.label} tests`}>
            {entries.map((entry) => <TestRow key={entry.ruleId} entry={entry} narrow={narrow} />)}
          </Rows>
        ) : (
          <Text color="secondary">This connector has no built-in test yet.</Text>
        )}
      </Region>
    </ContentStack>
  );
}
