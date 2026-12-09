import { Button } from "@astryxdesign/core/Button";
import { Link } from "@astryxdesign/core/Link";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { pixel, proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { evidenceHref } from "../overview-workflow/workflowState";
import { reasonText, testHref } from "../test-catalog/display";
import type { CoverageReason, TestCatalogEntry, TestScopeState } from "../test-catalog/transport";
import { DateText } from "../ui/DateText";
import { Facts, InlineRow, Region, RegisterTable, TightStack } from "../ui/layout";
import { CHECK_RESULT_COLUMN_WIDTH, CheckResultBadge, type CheckResult } from "../ui/status/CheckResultBadge";
import { CoverageText, type Coverage } from "../ui/status/CoverageText";
import { LifecycleText } from "../ui/status/LifecycleText";
import { EntraAccounts, EntraOtherHolders } from "./EntraAccounts";
import type { EntraConnection, EntraEvidence, EntraResult } from "./transport";
import type { EntraCatalogState } from "./useEntraConnection";

const coverageKinds: Record<EntraResult["coverage"], Coverage> = {
  complete: "covered",
  partial: "partial",
  unknown: "not_assessed",
};

function partText({ satisfied, total }: EntraEvidence["capability"]) {
  if (total === 0) return "No account evaluated";
  return `${satisfied} of ${total} ${total === 1 ? "account" : "accounts"}`;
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

function AccountCounts({ evidence }: { evidence: EntraEvidence }) {
  return (
    <Facts placement="page">
      <MetadataListItem label="MFA capable">{partText(evidence.capability)}</MetadataListItem>
      <MetadataListItem label="MFA enforced">{partText(evidence.enforcement)}</MetadataListItem>
    </Facts>
  );
}

/** The Tests table (DESIGN.md pattern 18) and the accounts and role holders the latest run read. */
export default function EntraResultRegion({
  connection,
  catalogEntries,
  catalogState = "ready",
  onRetryCatalog,
}: {
  connection: EntraConnection;
  catalogEntries?: readonly TestCatalogEntry[];
  catalogState?: EntraCatalogState;
  onRetryCatalog?: () => void;
}) {
  const { result } = connection;
  const running = connection.lastRun?.running ?? false;
  const rows = buildTestRows(connection, catalogState === "ready" ? catalogEntries : undefined);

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
        {row.outcome.checkId && <Link href={evidenceHref(row.outcome.checkId)} hasUnderline>Open check</Link>}
      </TightStack>
    ) : checkedTime(row) ?? <Text color="secondary">Not run yet</Text>
  );

  const narrowColumns: TableColumn<TestRow>[] = [{
    key: "test",
    header: "Test",
    width: proportional(1),
    renderCell: (row) => {
      const time = checkedTime(row);
      return (
        <TightStack>
          <Link href={testHref(row.ruleId)} hasUnderline>{row.title}</Link>
          {time && <Text type="supporting" color="secondary">{time}</Text>}
          <InlineRow>
            {resultCell(row)}
            {row.outcome?.checkId && <Link href={evidenceHref(row.outcome.checkId)} hasUnderline>Open check</Link>}
          </InlineRow>
        </TightStack>
      );
    },
  }];

  const columns: TableColumn<TestRow>[] = [
    {
      key: "test",
      header: "Test",
      width: proportional(2, { minWidth: 0 }),
      renderCell: (row) => <Link href={testHref(row.ruleId)} hasUnderline>{row.title}</Link>,
    },
    { key: "result", header: "Result", width: pixel(CHECK_RESULT_COLUMN_WIDTH), renderCell: resultCell },
    { key: "checked", header: "Checked", width: proportional(1.1, { minWidth: 0 }), renderCell: checkedCell },
  ];

  const scheduleOn = connection.schedule?.enabled ?? false;
  const anyOutcome = rows.some((row) => row.outcome !== null);
  return (
    <>
      <Region
        title="Tests"
        meta={running ? <LifecycleText kind="connector_run" state="running" /> : undefined}
        actions={catalogState === "error" && onRetryCatalog
          ? <Button label="Retry" variant="secondary" onClick={onRetryCatalog} />
          : undefined}
        aria-busy={catalogState === "loading" || undefined}
        description={!anyOutcome
          ? running
            ? "The first run is in progress. Results appear here when it finishes."
            : scheduleOn
              ? "No result yet. The first scheduled run records results for the tenant."
              : "No result yet. Run now, or enable the schedule, to record results for the tenant."
          : "The latest results for the tenant. Open a test to inspect its history or configure its settings; anything Microsoft could not read in full is insufficient evidence, not a pass."}
      >
        <RegisterTable
          kind="log"
          aria-label="Microsoft Entra ID tests"
          data={rows}
          idKey="ruleId"
          columns={columns}
          narrowColumns={narrowColumns}
        />
        {catalogState === "loading" && (
          <Text color="secondary">Loading additional Entra ID and Microsoft 365 tests…</Text>
        )}
        {catalogState === "error" && (
          <Text color="secondary">Additional Entra ID and Microsoft 365 tests could not be loaded.</Text>
        )}
      </Region>

      {result?.evidence && (
        <>
          <EntraAccounts
            accounts={result.evidence.accounts}
            lagHours={connection.registrationLagHours}
            summary={<AccountCounts evidence={result.evidence} />}
          />
          <EntraOtherHolders holders={result.evidence.otherHolders} />
        </>
      )}
    </>
  );
}
