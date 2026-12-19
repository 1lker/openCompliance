import { InlineRow } from "../layout";
import { CheckResultBadge, type CheckResult } from "./CheckResultBadge";
import { coverageBesideResult, CoverageText, type Coverage } from "./CoverageText";

/**
 * A test's result in a connector's test table: one chip, on one line. Coverage stands beside it only when it says
 * something the result does not (a passed or failed result on a partial read); "Insufficient evidence" already says
 * the read was short. Why a result is short of decided goes under the test's title, never in this cell (Linear: one
 * line per row, product owner 18 Dec 2026).
 */
export function TestResultCell({ result, coverage }: { result: CheckResult; coverage?: Coverage | null }) {
  const shownCoverage = coverage ?? null;
  return (
    <InlineRow>
      <CheckResultBadge result={result} />
      {coverageBesideResult(result, shownCoverage) && <CoverageText coverage={shownCoverage} />}
    </InlineRow>
  );
}
