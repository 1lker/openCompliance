import { CHECKED_COLUMN_WIDTH, ConnectorTestsTable } from "./ConnectorTestsTable";
import { useTranslation } from "react-i18next";
import { connectorCount, connectorText } from "./connectorText";
import { Link } from "@astryxdesign/core/Link";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { pixel, proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { useQuery } from "@tanstack/react-query";
import type { WorkspaceAccess } from "../api";
import { workspaceHref } from "../routes/paths";
import { reasonText, testEntryResult, testHref } from "../test-catalog/display";
import { DateText, RelativeTime } from "../ui/DateText";
import { Identifier } from "../ui/Identifier";
import { ActionLink, ContentStack, Facts, InlineRow, MachineText, PageFailure, PageSlot, Region, RegisterTable, TightStack } from "../ui/layout";
import { SegmentedBar } from "../ui/SegmentedBar";
import { CHECK_RESULT_COLUMN_WIDTH, CHECK_RESULT_FORMS, CheckResultBadge, type CheckResult } from "../ui/status/CheckResultBadge";
import { runNeedsSettings } from "./runCoverage";
import { ConnectorHealthText } from "../ui/status/ConnectorHealthText";
import { Notice } from "../ui/states/Notice";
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

/** Worst result first: what failed, what could not be read in full, what has not run, then what passed. */
const RESULT_ORDER: readonly CheckResult[] = ["failed", "insufficient_evidence", "not_run", "not_applicable", "passed"];

/** Examples use the same check links as their connected tables. */
const CLOUD_TEST_TABLES: readonly ConnectorProvider[] = [
  "aws", "azure", "google_cloud", "render", "digitalocean", "mongodb_atlas",
];

type TestRow = { ruleId: string; title: string; result: CheckResult; checkedAt: string | null };

/**
 * A test's title without the connector's own name in front of it: on CrowdStrike Falcon's page "CrowdStrike Falcon
 * sensor coverage of managed computers" reads "Sensor coverage of managed computers". The page title names the
 * connector once; a name inside the sentence stays.
 */
export function titleWithoutProvider(title: string, provider: string) {
  if (title.length <= provider.length + 1 || !title.toLowerCase().startsWith(`${provider.toLowerCase()} `)) return title;
  const rest = title.slice(provider.length + 1);
  return rest.charAt(0).toUpperCase() + rest.slice(1);
}

/** The connector's tests as one compact table (DESIGN.md 4.3): the test, its latest result, how long ago it was checked. */
function TestsTable({ rows, label }: { rows: readonly TestRow[]; label: string }) {
  const { t } = useTranslation("evidence-connectors");
  const title = (row: TestRow) => <Link href={testHref(row.ruleId)} color="inherit">{row.title}</Link>;
  const checked = (row: TestRow) => (
    <Text type="supporting" color="secondary">
      {row.checkedAt ? <RelativeTime value={row.checkedAt} isCompact /> : t("connectors.noRunYet")}
    </Text>
  );
  const columns: TableColumn<TestRow>[] = [
    { key: "test", header: t("providers.common.test"), width: proportional(1, { minWidth: 0 }), renderCell: title },
    {
      key: "result",
      header: t("providers.common.result"),
      width: pixel(CHECK_RESULT_COLUMN_WIDTH),
      renderCell: (row) => <CheckResultBadge result={row.result} size="supporting" />,
    },
    { key: "checked", header: t("providers.common.checked"), width: pixel(CHECKED_COLUMN_WIDTH), align: "end", renderCell: checked },
  ];
  const narrowColumns: TableColumn<TestRow>[] = [
    {
      key: "test",
      header: t("providers.common.test"),
      width: proportional(1),
      renderCell: (row) => (
        <TightStack>
          {title(row)}
          <InlineRow>
            <CheckResultBadge result={row.result} size="supporting" />
            {checked(row)}
          </InlineRow>
        </TightStack>
      ),
    },
  ];
  return <RegisterTable kind="log" aria-label={label} data={rows} idKey="ruleId" columns={columns} narrowColumns={narrowColumns} />;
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
function ExampleHealth({ connector, settingsMissing }: { connector: Connector | undefined; settingsMissing: boolean }) {
  return (
    <ConnectorHealthText
      state={connector ? INVENTORY_HEALTH[connector.health] : "verified"}
      settingsMissing={settingsMissing}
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
  const entries = testsOf(catalog.data?.entries, provider);
  const settingsMissing = !connector?.disconnected && runNeedsSettings(entries.flatMap((entry) => entry.scopes));
  const header = (
    <>
      {!inventory.isPending && <PageSlot name="status"><ExampleHealth connector={connector} settingsMissing={settingsMissing} /></PageSlot>}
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
  const noRunYet = t("connectors.noRunYet");
  const latestRun = connector?.lastAttemptAt ?? latestCheckedAt(entries);
  const sharedTable = CLOUD_TEST_TABLES.includes(provider);
  const rows = entries
    .map((entry) => {
      const result = testEntryResult(entry) ?? "not_run";
      // A newer pass in another scope must not link a failure to the wrong check.
      const scope = sharedTable
        ? entry.scopes.filter((item) => item.result === result).sort((a, b) => b.checkedAt.localeCompare(a.checkedAt))[0]
        : undefined;
      return {
        ruleId: entry.ruleId,
        title: titleWithoutProvider(entry.title, display.label),
        result,
        checkedAt: latestCheckedAt([entry]),
        checkId: scope?.checkId ?? null,
        coverageReasons: scope?.coverageReasons,
        coverage: scope?.coverage === "partial" ? "partial" as const : null,
      };
    })
    // Catalog order within each result: `sort` is stable.
    .sort((a, b) => RESULT_ORDER.indexOf(a.result) - RESULT_ORDER.indexOf(b.result));
  const count = (result: CheckResult) => rows.filter((row) => row.result === result).length;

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
              {latestRun ? <DateText value={latestRun} withTime /> : noRunYet}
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
                ["insufficient_evidence", "info"],
                ["passed", "success"],
                ["not_run", "neutral"],
              ] as const).map(([result, variant]) => ({ label: CHECK_RESULT_FORMS[result].label, count: count(result), variant }))
                .filter((segment) => segment.count > 0)}
            />
            {sharedTable ? (
              <ConnectorTestsTable
                relativeTime
                checkAction="date"
                rows={rows}
                label={t("connectors.providerTests", { provider: display.label })}
                labels={{ notRun: noRunYet }}
                running={false}
              />
            ) : (
              <TestsTable rows={rows} label={t("connectors.providerTests", { provider: display.label })} />
            )}
          </ContentStack>
        )}
      </Region>
    </>
  );
}
