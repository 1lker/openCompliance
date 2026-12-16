import { connectorText } from "../connectors/connectorText";
import { useTranslation } from "react-i18next";
import { pixel, proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { isCheckStatus } from "../api";
import { evidenceHref } from "../overview-workflow/workflowState";
import { testHref } from "../test-catalog/display";
import { DateText } from "../ui/DateText";
import { InlineRow, MachineText, Region, RegisterTable, TightStack } from "../ui/layout";
import { CHECK_RESULT_COLUMN_WIDTH, CheckResultBadge, type CheckResult } from "../ui/status/CheckResultBadge";
import { BITBUCKET_RULES, type BitbucketRunSummary, type BitbucketTestResult } from "./transport";
import { TextLink } from "../ui/layout/TextLink";
import { ActionLink } from "../ui/layout/ActionLink";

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
  const parts = [connectorText("providers.common.targets", { v0: checks.length })];
  if (failed > 0) parts.push(connectorText("providers.common.failed2", { v0: failed }));
  if (insufficient > 0) parts.push(connectorText("providers.common.insufficient", { v0: insufficient }));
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
  const { t: tProvider } = useTranslation("evidence-connectors");
  const rows = buildRows(latestRun);

  const description = !connected
    ? tProvider("providers.bitbucket.theNineTestsBitbucketCloudRunsOnceA")
    : latestRun === null
      ? scheduleEnabled
        ? tProvider("providers.bitbucket.noResultYetTheFirstScheduledRunRecords2")
        : tProvider("providers.bitbucket.noResultYetRunNowOrEnableThe2")
      : tProvider("providers.bitbucket.latestResultsFromTheMostRecentBitbucketCloud");

  const testCell = (row: TestRow) => {
    const summary = targetSummary(row.checks);
    return (
      <TightStack>
        <TextLink href={testHref(row.ruleId)}>{row.title}</TextLink>
        {summary && (
          row.checks.length === 1
            ? <MachineText type="supporting" color="secondary">{summary}</MachineText>
            : <Text type="supporting" color="secondary">{summary}</Text>
        )}
      </TightStack>
    );
  };

  const resultCell = (row: TestRow) => <CheckResultBadge result={row.outcome} />;

  const checkedCell = (row: TestRow) => {
    if (!row.checkedAt) return <Text color="secondary">{tProvider("providers.common.notRunYet")}</Text>;
    const singleCheck = row.checks.length === 1 ? row.checks[0] : null;
    return (
      <TightStack>
        <DateText value={row.checkedAt} withTime />
        {singleCheck && (
          <ActionLink isFlush href={evidenceHref(singleCheck.checkId)} label={tProvider("providers.common.openCheck2")} />
        )}
      </TightStack>
    );
  };

  const narrowColumns: TableColumn<TestRow>[] = [
    {
      key: "test",
      header: tProvider("providers.common.test"),
      width: proportional(1),
      renderCell: (row) => {
        const singleCheck = row.checks.length === 1 ? row.checks[0] : null;
        return (
          <TightStack>
            {testCell(row)}
            {row.checkedAt && (
              <Text type="supporting" color="secondary">
                <DateText value={row.checkedAt} withTime />
              </Text>
            )}
            <InlineRow>
              {resultCell(row)}
              {singleCheck && (
                <ActionLink href={evidenceHref(singleCheck.checkId)} label={tProvider("providers.common.openCheck2")} />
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
      header: tProvider("providers.common.test"),
      width: proportional(2, { minWidth: 0 }),
      renderCell: testCell,
    },
    {
      key: "result",
      header: tProvider("providers.common.result"),
      width: pixel(CHECK_RESULT_COLUMN_WIDTH),
      renderCell: resultCell,
    },
    {
      key: "checked",
      header: tProvider("providers.common.checked"),
      width: proportional(1.1, { minWidth: 0 }),
      renderCell: checkedCell,
    },
  ];

  return (
    <Region title={tProvider("providers.common.tests")} description={description}>
      <RegisterTable
        kind="log"
        aria-label={tProvider("providers.bitbucket.bitbucketCloudTests")}
        data={rows}
        idKey="ruleId"
        columns={columns}
        narrowColumns={narrowColumns}
      />
    </Region>
  );
}
