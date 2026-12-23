import { connectorText } from "../connectors/connectorText";
import { isCheckStatus } from "../api";
import { type CheckResult } from "../ui/status/CheckResultBadge";
import { BITBUCKET_RULES, type BitbucketRunSummary, type BitbucketTestResult } from "./transport";
import type { ConnectorTestRow } from "../connectors/ConnectorTestsTable";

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

/** All nine Bitbucket Cloud tests with their outcomes from the most recent run, the worst target of each. */
export function bitbucketTestRows(latestRun: BitbucketRunSummary | null): ConnectorTestRow[] {
  return buildRows(latestRun).map(({ ruleId, title, outcome, checks, checkedAt }) => ({
    ruleId, title, result: outcome, checkedAt,
    checkId: checks.length === 1 ? checks[0]!.checkId : null,
    summary: targetSummary(checks),
  }));
}
