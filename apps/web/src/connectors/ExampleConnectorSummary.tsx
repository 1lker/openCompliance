import { useTranslation } from "react-i18next";
import { connectorCount, connectorText } from "./connectorText";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { useQuery } from "@tanstack/react-query";
import type { WorkspaceAccess } from "../api";
import { workspaceHref } from "../routes/paths";
import { reasonText, testEntryResult, testHref } from "../test-catalog/display";
import type { TestCatalogEntry } from "../test-catalog/transport";
import { DateText } from "../ui/DateText";
import { Identifier } from "../ui/Identifier";
import { ActionLink, ContentStack, Facts, ListRow, MachineText, PageFailure, PageSlot, Region, Rows, RowSection, RowSections } from "../ui/layout";
import { SegmentedBar } from "../ui/SegmentedBar";
import { CHECK_RESULT_FORMS, CheckResultBadge, type CheckResult } from "../ui/status/CheckResultBadge";
import { ConnectorHealthText } from "../ui/status/ConnectorHealthText";
import { Notice } from "../ui/states/Notice";
import { WorkspacePending } from "../WorkspaceFeedback";
import { intervalText } from "./ScheduleDialog";
import { exampleInventoryQuery, exampleTestsQuery, INVENTORY_HEALTH, latestCheckedAt, testsOf } from "./exampleConnector";
import { providerDisplay } from "./providerDisplay";
import { ProtoTestList, protoVariant, type ProtoVariant } from "./ProtoTestList";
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
        <Text>{connectorText("connectors.exampleAccount")}</Text>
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
        <MetadataListItem key={account} label={connectorText("connectors.account")}>
          <Identifier value={account} label={connectorText("connectors.accountID")} />
        </MetadataListItem>
      ))}
      {regions.length > 0 && (
        <MetadataListItem label={connectorText("connectors.region", { count: regions.length })}>
          <MachineText>{regions.join(", ")}</MachineText>
        </MetadataListItem>
      )}
    </>
  );
}

type TestGroup = "attention" | "passed" | "other";

const TEST_GROUPS: readonly TestGroup[] = ["attention", "passed", "other"];
/** Up to this many passing tests stay open under the ones that need attention. */
const OPEN_PASSED_LIMIT = 10;

function groupLabel(group: TestGroup) {
  return group === "attention"
    ? connectorText("connectors.needsAttention")
    : group === "passed" ? CHECK_RESULT_FORMS.passed.label : CHECK_RESULT_FORMS.not_run.label;
}

function groupOf(entry: TestCatalogEntry): TestGroup {
  const result = testEntryResult(entry);
  return result === "failed" || result === "insufficient_evidence" ? "attention" : result === "passed" ? "passed" : "other";
}

/** One test: the whole row opens its record on Tests. A group named for its one result (Passed) drops the row's mark. */
function TestRow({ entry, hasResult }: { entry: TestCatalogEntry; hasResult: boolean }) {
  const { t } = useTranslation("evidence-connectors");
  const result = testEntryResult(entry);
  const checkedAt = latestCheckedAt([entry]);
  return (
    <ListRow
      href={testHref(entry.ruleId)}
      title={entry.title}
      status={hasResult && result ? <CheckResultBadge result={result} size="supporting" /> : undefined}
      meta={(
        <Text type="supporting" color="secondary">
          {checkedAt ? <>{t("connectors.checked")}{" "}<DateText value={checkedAt} withTime /></> : t("connectors.noRunYet")}
        </Text>
      )}
    />
  );
}

/** The page's one notice (DESIGN.md pattern 18): says once that nothing here came from a real account. */
function ExampleNotice() {
  const { t } = useTranslation("evidence-connectors");
  return (
    <Notice
      status="info"
      title={t("connectors.exampleDataThisConnectionReadsASynthetic")}
      description={t("connectors.everyRunAndResultBelowIsExample")}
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
 * A connector's own screen in the example workspace (DESIGN.md pattern 18, the connected state, read-only), laid out
 * as any connected connection page (Record page template): the connection's health beside the title, the page's one
 * notice, its facts in the Properties panel (`PageSlot`), and one card with the connector's tests and their latest
 * example results: what needs attention first, each row opening its record on Tests. Nothing here can run or change:
 * the example never reads a real account.
 */
export function ExampleConnectorSummary({ provider, access }: {
  provider: ConnectorProvider;
  access: WorkspaceAccess;
}) {
  const { t } = useTranslation("evidence-connectors");
  const inventory = useQuery(exampleInventoryQuery(access, true));
  const catalog = useQuery(exampleTestsQuery(access, true));
  const connector = inventory.data?.find((item) => item.provider === provider);
  const header = (
    <>
      {!inventory.isPending && <PageSlot name="status"><ExampleHealth connector={connector} /></PageSlot>}
      <PageSlot name="notice"><ExampleNotice /></PageSlot>
    </>
  );
  if (inventory.isPending || catalog.isPending) return <>{header}<WorkspacePending /></>;
  if (catalog.isError) {
    return (
      <>
        {header}
        <PageFailure
          kind="load"
          title={t("connectors.couldNotLoadThisConnectorSTests")}
          onRetry={() => void catalog.refetch()}
          isRetrying={catalog.isFetching}
        />
      </>
    );
  }
  const display = providerDisplay[provider];
  const stored = protoVariant("oc-proto-tests");
  const proto = stored === "a" || stored === "b" || stored === "c" || stored === "d" ? stored as ProtoVariant : null;
  const entries = testsOf(catalog.data.entries, provider);
  const latestRun = connector?.lastAttemptAt ?? latestCheckedAt(entries);
  const groups: Record<TestGroup, TestCatalogEntry[]> = { attention: [], passed: [], other: [] };
  for (const entry of entries) groups[groupOf(entry)].push(entry);
  // A failed test before one that could not be read in full; catalog order within each.
  groups.attention.sort((a, b) => Number(testEntryResult(b) === "failed") - Number(testEntryResult(a) === "failed"));
  const count = (result: CheckResult) => entries.filter((entry) => testEntryResult(entry) === result).length;
  const drawnGroups = TEST_GROUPS.filter((group) => groups[group].length > 0);
  const rows = (group: TestGroup) => (
    <Rows aria-label={`${t("connectors.providerTests", { provider: display.label })}: ${groupLabel(group)}`}>
      {groups[group].map((entry) => <TestRow key={entry.ruleId} entry={entry} hasResult={group !== "passed"} />)}
    </Rows>
  );

  return (
    <>
      {header}
      <PageSlot name="facts">
        <ContentStack as="section" aria-label={t("connectors.connection")}>
          <Facts placement="page">
            {resourceFacts(provider, connector?.resources ?? [])}
            <MetadataListItem label={t("connectors.schedule")}>
              {connector?.nextRunAt ? intervalText(24) : t("connectors.onRequest")}
            </MetadataListItem>
            <MetadataListItem label={t("connectors.latestRun")}>
              {latestRun ? <DateText value={latestRun} withTime /> : t("connectors.noRunYet")}
            </MetadataListItem>
            {connector?.nextRunAt && (
              <MetadataListItem label={t("connectors.nextRun")}>
                <DateText value={connector.nextRunAt} withTime />
              </MetadataListItem>
            )}
          </Facts>
        </ContentStack>
      </PageSlot>
      <Region
        title={t("connectors.testsDetail")}
        meta={connectorText("connectors.testsTotal", { count: entries.length, number: connectorCount(entries.length) })}
        actions={entries.length > 0 ? <ActionLink href={workspaceHref("tests", { provider })} label={t("connectors.openOnTests")} /> : undefined}
      >
        {entries.length === 0 ? (
          <Text color="secondary">{t("connectors.thisConnectorHasNoBuiltInTest")}</Text>
        ) : (
          <ContentStack>
            <SegmentedBar
              total={entries.length}
              tone="muted"
              segments={([
                ["failed", "error"],
                ["insufficient_evidence", "warning"],
                ["passed", "success"],
                ["not_run", "neutral"],
              ] as const).map(([result, variant]) => ({ label: CHECK_RESULT_FORMS[result].label, count: count(result), variant }))
                .filter((segment) => segment.count > 0)}
            />
            {proto ? (
              <ProtoTestList
                variant={proto}
                entries={entries}
                provider={display.label}
                groups={drawnGroups.map((group) => ({
                  key: group,
                  label: groupLabel(group),
                  entries: groups[group],
                  isOpen: group !== "passed" || groups.passed.length <= OPEN_PASSED_LIMIT,
                }))}
              />
            ) : <RowSections>
              {drawnGroups.map((group) => (
                <RowSection
                  key={group}
                  label={groupLabel(group)}
                  count={groups[group].length}
                  // Passing tests need nothing: a long list of them starts folded under the ones that need work.
                  defaultIsOpen={group !== "passed" || groups.passed.length <= OPEN_PASSED_LIMIT}
                >
                  {rows(group)}
                </RowSection>
              ))}
            </RowSections>}
          </ContentStack>
        )}
      </Region>
    </>
  );
}
