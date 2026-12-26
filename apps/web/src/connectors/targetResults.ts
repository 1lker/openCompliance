import type { CheckResult } from "../ui/status/CheckResultBadge";
import type { ConnectorTestRow } from "./connectorTestRow";
import { connectorText } from "./connectorText";

/** The most urgent result of a test's targets decides the test. One target without a result keeps it from passing. */
const WORST_FIRST = ["failed", "insufficient_evidence", "not_run", "passed", "not_applicable"] as const satisfies readonly CheckResult[];

/** How many targets a test ran on, and how many of them need someone. */
export function targetCountsText(results: readonly CheckResult[]): string {
  const count = (result: CheckResult) => results.filter((item) => item === result).length;
  const [failed, insufficient] = [count("failed"), count("insufficient_evidence")];
  return [
    connectorText("providers.common.targets", { v0: results.length }),
    failed > 0 && connectorText("providers.common.failed2", { v0: failed }),
    insufficient > 0 && connectorText("providers.common.insufficient", { v0: insufficient }),
  ].filter(Boolean).join(" · ");
}

const days = (results: readonly { checkedAt: string | null }[]) => results.map((item) => item.checkedAt).filter((date) => date !== null).sort();

/**
 * One row for a test that ran on several targets (projects, subscriptions, repositories): the worst result, how many
 * targets had each one, and the newest and oldest day. It names no check, because each target has its own.
 */
export function summarizeTargets(
  test: { ruleId: string; title: string },
  results: readonly { result: CheckResult; checkedAt: string | null; lapsed?: boolean }[],
  targets: number,
): ConnectorTestRow {
  const counted = results.filter((item) => !item.lapsed);
  const count = (result: CheckResult) => counted.filter((item) => item.result === result).length;
  const [failed, insufficient, passed] = [count("failed"), count("insufficient_evidence"), count("passed")];
  const lapsed = results.length - counted.length;
  const notRun = count("not_run") + Math.max(targets - results.length, 0);
  const result = WORST_FIRST.find((item) => (item === "not_run" ? notRun + lapsed : count(item)) > 0) ?? "not_run";
  return {
    ruleId: test.ruleId,
    title: test.title,
    result,
    isLapsed: result === "not_run" && lapsed > 0,
    facts: results.length === 0 ? [] : [
      failed > 0 ? connectorText("providers.common.failed2", { v0: failed }) : null,
      insufficient > 0 ? connectorText("providers.common.insufficient", { v0: insufficient }) : null,
      passed > 0 ? connectorText("providers.common.passed2", { v0: passed }) : null,
      lapsed > 0 ? connectorText("providers.common.outOfDate", { v0: lapsed }) : null,
      notRun > 0 ? connectorText("providers.googleCloud.notRun", { v0: notRun }) : null,
    ],
    checkedAt: days(results).at(-1) ?? null,
    oldestCheckedAt: days(counted).at(0) ?? null,
    checkId: null,
  };
}
