import { useQuery } from "@tanstack/react-query";
import type { WorkspaceAccess } from "../api";
import { i18n } from "../i18n";
import { workspaceHref } from "../routes/paths";
import { sessionScopeKey } from "../shared/access";
import { withRequestTimeout } from "../shared/timeouts";
import { COUNTED_RESULTS, countResults, oldestCountedRun, type CountedResult } from "../test-catalog/display";
import { readOutcomes } from "../test-catalog/transport";
import { RelativeTime } from "../ui/DateText";
import { formatCount } from "../ui/format";
import { EmptyState, HomeCard, HomeFigure, HomeNote, StackedBar, StatLines, type HomeSwatch } from "../ui/layout";
import { ActionLink } from "../ui/layout/ActionLink";
import { CHECK_RESULT_FORMS } from "../ui/status/CheckResultBadge";
import { isRoleRestricted } from "../workspace-session/selectors";

const t = i18n.getFixedT(null, "shell-home");

/** The test results Home counts, in the order and with the swatches of the Tests page's counts. */
const TEST_SWATCHES: Record<CountedResult, HomeSwatch> = {
  failed: "failed",
  insufficient_evidence: "insufficient",
  passed: "passed",
  not_run: "neutral",
};

/**
 * The tests, counted as the Tests page counts them (each test once, by the worst result of its latest runs, leaving out
 * the tests no active framework needs and those whose source is not connected), so both pages give the same numbers:
 * the failed ones as the figure, one bar of the results and a line for each other result, linked to its tests, and
 * the age of the oldest counted result, so a source that stopped reporting does not read as fresh. Before any test has
 * a result, the step that runs them. Until the catalog is read, or when it cannot be, the card is left out.
 */
export default function HomeTests({ access }: { access: WorkspaceAccess }) {
  const catalog = useQuery({
    queryKey: ["home-test-counts", ...sessionScopeKey(access)],
    queryFn: ({ signal }) => readOutcomes(access, withRequestTimeout(signal)),
    select: (data) => ({ counts: countResults(data.entries), oldestRun: oldestCountedRun(data.entries) }),
  });
  if (!catalog.data) return null;
  const { counts, oldestRun } = catalog.data;
  const results = COUNTED_RESULTS.map((result) => ({ key: result, count: counts[result], swatch: TEST_SWATCHES[result] }));
  const total = results.reduce((sum, part) => sum + part.count, 0);
  const hasRun = counts.failed + counts.insufficient_evidence + counts.passed > 0;
  return (
    <HomeCard
      title={t("home.tests")}
      level={3}
      actions={hasRun
        ? <ActionLink href={workspaceHref("tests")} label={t("home.viewAll")} />
        : !isRoleRestricted(access, "connectors") && <ActionLink href={workspaceHref("connectors")} label={t("home.setUpAConnector")} />}
    >
      {hasRun ? (
        <>
          <HomeFigure
            value={formatCount(counts.failed)}
            unit={`${CHECK_RESULT_FORMS.failed.label.toLocaleLowerCase(i18n.language)} · ${t("home.ofTotal", { total: formatCount(total) })}`}
            tone={counts.failed > 0 ? "danger" : "neutral"}
            href={workspaceHref("tests", { status: "failed" })}
            swatch="failed"
          />
          <StackedBar parts={results} />
          <StatLines
            label={t("home.tests")}
            items={results.filter((part) => part.key !== "failed" && part.count > 0).map((part) => ({
              ...part,
              label: CHECK_RESULT_FORMS[part.key].label,
              href: workspaceHref("tests", { status: part.key }),
            }))}
          />
          {oldestRun && <HomeNote>{t("home.oldestResult")} <RelativeTime value={oldestRun} isCompact /></HomeNote>}
        </>
      ) : <EmptyState variant="first-use" placement="region">{t("home.noTestHasRunYet")}</EmptyState>}
    </HomeCard>
  );
}
