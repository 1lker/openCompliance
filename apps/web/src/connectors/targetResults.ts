import type { CheckResult } from "../ui/status/CheckResultBadge";
import type { ConnectorTestRow } from "./ConnectorTestsTable";
import { connectorText } from "./connectorText";

/** The most urgent result of a test's targets decides the test. */
const WORST_FIRST = ["failed", "insufficient_evidence", "passed", "not_applicable", "not_run"] as const satisfies readonly CheckResult[];

/**
 * One row for a test that ran on several targets (projects, subscriptions): the worst result, how many targets had
 * each one, and the newest day. It names no check, because each target has its own.
 */
export function summarizeTargets(
  test: { ruleId: string; title: string },
  results: readonly { result: CheckResult; checkedAt: string | null }[],
  targets: number,
): ConnectorTestRow {
  const count = (result: CheckResult) => results.filter((item) => item.result === result).length;
  const [failed, insufficient, passed] = [count("failed"), count("insufficient_evidence"), count("passed")];
  const missing = targets - results.length;
  return {
    ruleId: test.ruleId,
    title: test.title,
    result: WORST_FIRST.find((result) => count(result) > 0) ?? "not_run",
    facts: results.length === 0 ? [] : [
      failed > 0 ? connectorText("providers.common.failed2", { v0: failed }) : null,
      insufficient > 0 ? connectorText("providers.common.insufficient", { v0: insufficient }) : null,
      passed > 0 ? connectorText("providers.common.passed2", { v0: passed }) : null,
      missing > 0 ? connectorText("providers.googleCloud.notRun", { v0: missing }) : null,
    ],
    checkedAt: results.map((item) => item.checkedAt).filter((date) => date !== null).sort().at(-1) ?? null,
    checkId: null,
  };
}
