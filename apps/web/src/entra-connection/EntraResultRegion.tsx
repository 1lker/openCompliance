import { connectorText } from "../connectors/connectorText";
import { formatCount } from "../ui/format";
import { useTranslation } from "react-i18next";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { pixel, proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { evidenceHref } from "../overview-workflow/workflowState";
import { reasonText, testHref } from "../test-catalog/display";
import type { CoverageReason, TestCatalogEntry, TestScopeState } from "../test-catalog/transport";
import { DateText } from "../ui/DateText";
import { Facts, InlineRow, Region, RegisterTable, TightStack } from "../ui/layout";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { CHECK_RESULT_COLUMN_WIDTH, CheckResultBadge, type CheckResult } from "../ui/status/CheckResultBadge";
import { CoverageText, type Coverage } from "../ui/status/CoverageText";
import { LifecycleText } from "../ui/status/LifecycleText";
import type { EntraConnection, EntraEvidence, EntraResult } from "./transport";
import type { EntraCatalogState } from "./useEntraConnection";
import { TextLink } from "../ui/layout/TextLink";
import { ActionLink } from "../ui/layout/ActionLink";

const coverageKinds: Record<EntraResult["coverage"], Coverage> = {
  complete: "covered",
  partial: "partial",
  unknown: "not_assessed",
};

function partText({ satisfied, total }: EntraEvidence["capability"]) {
  if (total === 0) return connectorText("providers.entra.noAccountEvaluated");
  return connectorText("providers.entra.accountCount", { count: total, amount: formatCount(total), satisfied: formatCount(satisfied) });
}

function timestampMs(value: string): number {
  const parsed = Date.parse(value);
  return Number.isNaN(parsed) ? Number.NEGATIVE_INFINITY : parsed;
}

function latestScope(entry: TestCatalogEntry, tenantId: string | null): TestScopeState | undefined {
  if (entry.scopes.length === 0) return undefined;
  const scopes = tenantId === null
    ? entry.scopes
    : entry.scopes.filter((scope) => scope.targetId === tenantId);
  if (scopes.length === 0) return undefined;
  return [...scopes].sort((a, b) => timestampMs(a.checkedAt) - timestampMs(b.checkedAt)).at(-1);
}

type RowOutcome = {
  result: CheckResult;
  coverage: Coverage;
  coverageReasons: CoverageReason[];
  unsetSettings?: readonly string[];
  checkedAt: string;
  checkId: string | null;
};

type TestRow = {
  ruleId: string;
  title: string;
  outcome: RowOutcome | null;
};

function buildTestRows(
  connection: EntraConnection,
  catalogEntries?: readonly TestCatalogEntry[],
): TestRow[] {
  const primaryOutcome: RowOutcome | null = connection.result
    ? {
      result: connection.result.result,
      coverage: coverageKinds[connection.result.coverage],
      coverageReasons: connection.result.coverageReasons,
      checkedAt: connection.result.checkedAt,
      checkId: connection.result.checkId,
    }
    : null;
  const rows: TestRow[] = [{
    ruleId: connection.test.ruleId,
    title: connection.test.title,
    outcome: primaryOutcome,
  }];
  const seen = new Set<string>([connection.test.ruleId]);

  for (const entry of catalogEntries ?? []) {
    if (entry.provider !== "entra" || seen.has(entry.ruleId)) continue;
    seen.add(entry.ruleId);
    const scope = latestScope(entry, connection.tenantId);
    rows.push({
      ruleId: entry.ruleId,
      title: entry.title,
      outcome: scope
        ? {
          result: scope.result,
          coverage: coverageKinds[scope.coverage],
          coverageReasons: scope.coverageReasons,
          unsetSettings: scope.unsetSettings,
          checkedAt: scope.checkedAt,
          checkId: scope.checkId,
        }
        : null,
    });
  }
  return rows;
}

/** Two-item summary strip for `Selected accounts`: MFA capability and MFA enforcement counts. */
export function EntraAccountCounts({ evidence }: { evidence: EntraEvidence }) {
  const { t: tProvider } = useTranslation("evidence-connectors");
  return (
    <Facts placement="page">
      <MetadataListItem label={tProvider("providers.entra.mfaCapable")}>{partText(evidence.capability)}</MetadataListItem>
      <MetadataListItem label={tProvider("providers.entra.mfaEnforced")}>{partText(evidence.enforcement)}</MetadataListItem>
    </Facts>
  );
}

/** The Tests table (DESIGN.md pattern 18) for Microsoft Entra ID and Microsoft 365 checks. */
export default function EntraResultRegion({
  connection,
  catalogEntries,
  catalogState = "ready",
}: {
  connection: EntraConnection;
  catalogEntries?: readonly TestCatalogEntry[];
  catalogState?: EntraCatalogState;
}) {
  const { t: tProvider } = useTranslation("evidence-connectors");
  const running = connection.lastRun?.running ?? false;
  const rows = buildTestRows(connection, catalogEntries);

  const resultCell = (row: TestRow) => (
    row.outcome ? (
      <TightStack>
        <CheckResultBadge result={row.outcome.result} />
        <CoverageText
          coverage={row.outcome.coverage}
          detail={row.outcome.coverageReasons.length > 0
            ? reasonText(row.outcome.coverageReasons, row.outcome.unsetSettings)
            : undefined}
        />
      </TightStack>
    ) : <CheckResultBadge result="not_run" />
  );

  const checkedTime = (row: TestRow) => (
    row.outcome
      ? <DateText value={row.outcome.checkedAt} withTime />
      : running
        ? <LifecycleText kind="connector_run" state="running" />
        : null
  );

  const checkedCell = (row: TestRow) => (
    row.outcome ? (
      <TightStack>
        <DateText value={row.outcome.checkedAt} withTime />
        {row.outcome.checkId && <ActionLink isFlush href={evidenceHref(row.outcome.checkId)} label={tProvider("providers.common.openCheck2")} />}
      </TightStack>
    ) : checkedTime(row) ?? <Text color="secondary">{tProvider("providers.common.notRunYet")}</Text>
  );

  const narrowColumns: TableColumn<TestRow>[] = [{
    key: "test",
    header: tProvider("providers.common.test"),
    width: proportional(1),
    renderCell: (row) => {
      const time = checkedTime(row);
      return (
        <TightStack>
          <TextLink href={testHref(row.ruleId)}>{row.title}</TextLink>
          {time && <Text type="supporting" color="secondary">{time}</Text>}
          <InlineRow>
            {resultCell(row)}
            {row.outcome?.checkId && <ActionLink href={evidenceHref(row.outcome.checkId)} label={tProvider("providers.common.openCheck2")} />}
          </InlineRow>
        </TightStack>
      );
    },
  }];

  const columns: TableColumn<TestRow>[] = [
    {
      key: "test",
      header: tProvider("providers.common.test"),
      width: proportional(2, { minWidth: 0 }),
      renderCell: (row) => <TextLink href={testHref(row.ruleId)}>{row.title}</TextLink>,
    },
    { key: "result", header: tProvider("providers.common.result"), width: pixel(CHECK_RESULT_COLUMN_WIDTH), renderCell: resultCell },
    { key: "checked", header: tProvider("providers.common.checked"), width: proportional(1.1, { minWidth: 0 }), renderCell: checkedCell },
  ];

  const scheduleOn = connection.schedule?.enabled ?? false;
  const anyOutcome = rows.some((row) => row.outcome !== null);
  return (
    <Region
      title={tProvider("providers.common.tests")}
      meta={running ? <LifecycleText kind="connector_run" state="running" /> : undefined}
      description={!anyOutcome
        ? running
          ? tProvider("providers.common.theFirstRunIsInProgressResultsAppear")
          : scheduleOn
            ? tProvider("providers.entra.noResultYetTheFirstScheduledRunRecords3")
            : tProvider("providers.entra.noResultYetRunNowOrEnableThe3")
        : tProvider("providers.entra.theLatestResultsForTheTenantOpenA")}
    >
      <RegisterTable
        kind="log"
        aria-label={tProvider("providers.entra.microsoftEntraIDTests")}
        data={rows}
        idKey="ruleId"
        columns={columns}
        narrowColumns={narrowColumns}
      />
      {catalogState === "loading" && (
        <RegionSkeleton label={tProvider("providers.entra.loadingAdditionalMicrosoftEntraIDAndMicrosoft365")} />
      )}
    </Region>
  );
}
