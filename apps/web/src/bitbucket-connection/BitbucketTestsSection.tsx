import { Link } from "@astryxdesign/core/Link";
import { pixel, proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { isCheckStatus } from "../api";
import { evidenceHref } from "../overview-workflow/workflowState";
import { testHref } from "../test-catalog/display";
import { DateText } from "../ui/DateText";
import { InlineRow, MachineText, Region, RegisterTable, TightStack } from "../ui/layout";
import { CHECK_RESULT_COLUMN_WIDTH, CheckResultBadge, type CheckResult } from "../ui/status/CheckResultBadge";
import { BITBUCKET_RULES, type BitbucketRunSummary, type BitbucketTestResult } from "./transport";

type TestRow = {
  ruleId: string;
  title: string;
  outcome: CheckResult;
  checks: BitbucketTestResult[];
  checkedAt: string | null;
};

const OUTCOME_PRIORITY: Record<CheckResult, number> = {
  failed: 4,
  insufficient_evidence: 3,
  passed: 2,
  not_applicable: 1,
  not_run: 0,
};

function toCheckResult(outcome: string): CheckResult {
  return isCheckStatus(outcome) ? outcome : "not_run";
}

function summarizeChecks(checks: BitbucketTestResult[]): CheckResult {
  let worst: CheckResult = "not_run";
  for (const check of checks) {
    const current = toCheckResult(check.outcome);
    if (OUTCOME_PRIORITY[current] > OUTCOME_PRIORITY[worst]) {
      worst = current;
    }
  }
  return worst;
}

function buildRows(latestRun: BitbucketRunSummary | null): TestRow[] {
  const byRule = new Map<string, BitbucketTestResult[]>();
  for (const check of latestRun?.checks ?? []) {
    const existing = byRule.get(check.ruleId) ?? [];
    existing.push(check);
    byRule.set(check.ruleId, existing);
  }
  return BITBUCKET_RULES.map(({ ruleId, title }) => {
    const checks = byRule.get(ruleId) ?? [];
    return {
      ruleId,
      title,
      outcome: checks.length > 0 ? summarizeChecks(checks) : "not_run",
      checks,
      checkedAt: checks.length > 0 && latestRun ? latestRun.finishedAt : null,
    };
  });
}

function targetSummary(checks: BitbucketTestResult[]): string | null {
  if (checks.length === 0) return null;
  if (checks.length === 1) return checks[0]!.targetName;
  const failed = checks.filter((item) => item.outcome === "failed").length;
  const insufficient = checks.filter((item) => item.outcome === "insufficient_evidence").length;
  const parts = [`${checks.length} targets`];
  if (failed > 0) parts.push(`${failed} failed`);
  if (insufficient > 0) parts.push(`${insufficient} insufficient`);
  return parts.join(" · ");
}

/**
 * Lists all nine Bitbucket Cloud compliance rules with their latest outcomes from the most recent
 * collection run, linking each test to the test catalog and individual checks to the evidence view.
 */
export function BitbucketTestsSection({
  latestRun,
  connected,
  scheduleEnabled,
}: {
  latestRun: BitbucketRunSummary | null;
  connected: boolean;
  scheduleEnabled: boolean;
}) {
  const rows = buildRows(latestRun);

  const description = !connected
    ? "The nine tests Bitbucket Cloud runs once a workspace is connected. Open a test to inspect its rule definition and settings."
    : latestRun === null
      ? scheduleEnabled
        ? "No result yet. The first scheduled run records results for the workspace and selected repositories."
        : "No result yet. Run now, or enable the schedule, to record results for the workspace and selected repositories."
      : "Latest results from the most recent Bitbucket Cloud run. Open any test to inspect its history, rule version, and settings.";

  const resultCell = (row: TestRow) => {
    const summary = targetSummary(row.checks);
    return (
      <TightStack>
        <CheckResultBadge result={row.outcome} />
        {summary && (
          row.checks.length === 1
            ? <MachineText type="supporting" color="secondary">{summary}</MachineText>
            : <Text type="supporting" color="secondary">{summary}</Text>
        )}
      </TightStack>
    );
  };

  const checkedCell = (row: TestRow) => {
    if (!row.checkedAt) return <Text color="secondary">Not run yet</Text>;
    const singleCheck = row.checks.length === 1 ? row.checks[0] : null;
    return (
      <TightStack>
        <DateText value={row.checkedAt} withTime />
        {singleCheck && (
          <Link href={evidenceHref(singleCheck.checkId)} hasUnderline>
            Open check
          </Link>
        )}
      </TightStack>
    );
  };

  const narrowColumns: TableColumn<TestRow>[] = [
    {
      key: "test",
      header: "Test",
      width: proportional(1),
      renderCell: (row) => {
        const singleCheck = row.checks.length === 1 ? row.checks[0] : null;
        return (
          <TightStack>
            <Link href={testHref(row.ruleId)} hasUnderline>{row.title}</Link>
            {row.checkedAt && (
              <Text type="supporting" color="secondary">
                <DateText value={row.checkedAt} withTime />
              </Text>
            )}
            <InlineRow>
              {resultCell(row)}
              {singleCheck && (
                <Link href={evidenceHref(singleCheck.checkId)} hasUnderline>
                  Open check
                </Link>
              )}
            </InlineRow>
          </TightStack>
        );
      },
    },
  ];

  const columns: TableColumn<TestRow>[] = [
    {
      key: "test",
      header: "Test",
      width: proportional(2, { minWidth: 0 }),
      renderCell: (row) => <Link href={testHref(row.ruleId)} hasUnderline>{row.title}</Link>,
    },
    {
      key: "result",
      header: "Result",
      width: pixel(CHECK_RESULT_COLUMN_WIDTH),
      renderCell: resultCell,
    },
    {
      key: "checked",
      header: "Checked",
      width: proportional(1.1, { minWidth: 0 }),
      renderCell: checkedCell,
    },
  ];

  return (
    <Region title="Tests" description={description}>
      <RegisterTable
        kind="log"
        aria-label="Bitbucket Cloud tests"
        data={rows}
        idKey="ruleId"
        columns={columns}
        narrowColumns={narrowColumns}
      />
    </Region>
  );
}
