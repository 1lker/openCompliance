import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { SegmentedControl, SegmentedControlItem } from "@astryxdesign/core/SegmentedControl";
import { Text } from "@astryxdesign/core/Text";
import { useMutation, useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import { auditsListTabs } from "../audits/AuditsShell";
import { providerDisplay } from "../connectors/providerDisplay";
import { familyPart, familyParts } from "../framework-packs/frameworkFamilies";
import { workspaceHref } from "../routes/paths";
import { useIncompletePdf } from "../pdf-characters/useIncompletePdf";
import { saveBlob } from "../shared/download";
import { downloadFailureText } from "../shared/downloadFailure";
import { LARGE_DOWNLOAD_TIMEOUT_MS, withRequestTimeout } from "../shared/timeouts";
import { ChartTable, comparedSteps, ProgressTrend, ProgressTrendGrid, ResultColumns, ResultSpark, type ChartStep, type ChartTableRow } from "../ui/charts";
import { useActionToast } from "../ui/feedback";
import { leftOutWords, outsideLevelWords } from "../framework-packs/pack-display";
import { formatCount, formatDate, formatDayMonth, formatDaySpan, formatNumberChange } from "../ui/format";
import { DateRangeFilter, Page, PageFailure, Region, TightStack } from "../ui/layout";
import { OutcomePanel } from "../ui/layout/OutcomePanel";
import { PageHostProvider } from "../ui/layout/PageHostContext";
import { Mark } from "../ui/marks/Mark";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import type { NavigateSearchOptions } from "../workspace-session/useWorkspaceNavigation";
import { COLLAPSED_ITEMS, PERIOD_MAX_DAYS } from "./constants";
import { trendsQuery } from "./queries";
import { parseTrendsRoute, trendsSearch, type TrendsBreakdown } from "./route";
import { downloadTrendsPdf, type TrendConnector, type TrendFramework, type Trends, type TrendTestCounts } from "./transport";

type Source = { key: string; name: string; mark?: { kind: "connector" | "framework"; id: string }; href?: string; tests: TrendTestCounts[] };

function chartSteps(trends: Trends): ChartStep[] {
  return trends.steps.map(({ from, to }) => ({ key: from, label: formatDaySpan(from, to), tick: formatDayMonth(to) }));
}

function tested({ failed, insufficientEvidence, passed }: TrendTestCounts): number {
  return failed + insufficientEvidence + passed;
}

/**
 * A source's failed tests at the end of the last period with results, and the change since the first one in which one of
 * its tests had a result. The periods are the whole report's, so the rows add up to the first sentence. A source left
 * without any result has neither.
 */
function failedTests(all: readonly TrendTestCounts[], tests: readonly TrendTestCounts[]): { failed?: number; change?: number } {
  const compared = comparedSteps(all);
  const last = compared && tests[compared.last];
  if (!last || tested(last) === 0) return {};
  const first = tests.findIndex((counts, index) => index >= compared.first && tested(counts) > 0 && !counts.resultsDeleted);
  const before = first >= 0 && first < compared.last && !last.resultsDeleted ? tests[first] : undefined;
  return { failed: last.failed, change: before && last.failed - before.failed };
}

function connectorSource({ provider, tests }: TrendConnector, custom: string): Source {
  if (!provider) return { key: "custom", name: custom, href: workspaceHref("tests", { tab: "custom" }), tests };
  return {
    key: provider, name: providerDisplay[provider].label, mark: { kind: "connector", id: provider },
    href: workspaceHref("tests", { provider }), tests,
  };
}

/** The framework's logo, which every part of a framework shipped in parts has. */
function frameworkMark({ framework, parts }: TrendFramework) {
  return { kind: "framework" as const, id: parts[0] ?? framework };
}

/** The categories of SOC 2 that are active, in the family's order; nothing for a framework shipped as one. */
function activeParts({ origin, parts }: TrendFramework): string | undefined {
  const found = parts.flatMap((framework) => familyPart({ origin, framework }) ?? []);
  const [first] = found;
  if (!first) return undefined;
  return familyParts(first.family).filter((part) => parts.includes(part.framework)).map((part) => part.label).join(", ");
}

function frameworkSource(trend: TrendFramework): Source {
  const { framework, edition, name, origin, tests } = trend;
  return {
    key: `${framework}:${edition}`, name, mark: frameworkMark(trend),
    href: origin === "shipped" ? workspaceHref("tests", { framework }) : undefined, tests,
  };
}

/** The first few of a list and a button for the rest. */
function useCollapsed<T>(items: readonly T[]) {
  const { t } = useTranslation("trends");
  const [all, setAll] = useState(false);
  return {
    shown: all ? items : items.slice(0, COLLAPSED_ITEMS),
    toggle: items.length > COLLAPSED_ITEMS && (
      <Button variant="ghost" label={all ? t("showFewer") : t("showAll", { value: formatCount(items.length) })}
        aria-expanded={all} onClick={() => setAll(!all)} />
    ),
  };
}

function TableToggle({ isTable, name, onChange }: { isTable: boolean; name: string; onChange: (isTable: boolean) => void }) {
  const { t } = useTranslation("trends");
  return (
    <SegmentedControl label={t("viewOf", { name })} value={isTable ? "table" : "chart"} onChange={(value) => onChange(value === "table")}>
      <SegmentedControlItem value="chart" label={t("chart")} />
      <SegmentedControlItem value="table" label={t("table")} />
    </SegmentedControl>
  );
}

/** The page's answer: how many tests were failing at the end of the last period with results, against the first. */
function TrendsOutcome({ trends }: { trends: Trends }) {
  const { t } = useTranslation("trends");
  const compared = comparedSteps(trends.tests);
  const last = compared && trends.tests[compared.last];
  const start = compared && trends.steps[compared.first]?.to;
  const day = compared && trends.steps[compared.last]?.to;
  if (!last || !start || !day || tested(last) === 0) return null;
  const { change } = failedTests(trends.tests, trends.tests);
  const since = { date: formatDate(start) };
  const rest = [
    change !== undefined && (change === 0
      ? t("outcome.same", since)
      : t(change < 0 ? "outcome.fewer" : "outcome.more", { value: formatCount(Math.abs(change)), ...since })),
    last.noResult > 0 && t("outcome.noResult", { count: last.noResult, value: formatCount(last.noResult) }),
  ].filter(Boolean).join(" ");
  return (
    <OutcomePanel
      isSlim
      lead={t("outcome.lead", { count: tested(last), value: formatCount(tested(last)), failed: formatCount(last.failed), date: formatDate(day) })}
      rest={rest || undefined}
    />
  );
}

function TestsOverTime({ trends, steps }: { trends: Trends; steps: readonly ChartStep[] }) {
  const { t } = useTranslation("trends");
  const [isTable, setIsTable] = useState(false);
  const title = t("tests.title");
  const hasResults = trends.tests.some((counts) => counts.collected);
  // Newest first, as every log in the app reads.
  const rows: ChartTableRow[] = steps.map((step, index) => {
    const counts = trends.tests[index];
    const period = counts?.resultsDeleted ? `${step.label} · ${t("resultsDeleted")}` : step.label;
    return {
      key: step.key,
      cells: counts?.collected
        ? [period, ...[counts.failed, counts.insufficientEvidence, counts.passed, counts.noResult].map(formatCount)]
        : [period, t("notCollected"), "–", "–", "–"],
    };
  }).reverse();
  return (
    <Region
      title={title}
      description={t("tests.help")}
      actions={hasResults && <TableToggle isTable={isTable} name={title} onChange={setIsTable} />}
    >
      {!hasResults ? (
        <EmptyState headingLevel={3} title={t("tests.none")} description={t("tests.noneHint")}
          actions={<Button variant="secondary" label={t("tests.openTests")} href={workspaceHref("tests")} />} />
      ) : isTable ? (
        <ChartTable
          label={title}
          columns={[
            { key: "period", header: t("period") },
            { key: "failed", header: t("result.failed"), kind: "number" },
            { key: "insufficient", header: t("result.insufficientEvidence"), kind: "number" },
            { key: "passed", header: t("result.passed"), kind: "number" },
            { key: "none", header: t("result.noResult"), kind: "number" },
          ]}
          rows={rows}
        />
      ) : <ResultColumns label={title} steps={steps} values={trends.tests} />}
      {trends.firstResultOn && trends.firstResultOn > trends.from && (
        <Text type="supporting" color="secondary">{t("tests.recordedSince", { date: formatDate(trends.firstResultOn) })}</Text>
      )}
    </Region>
  );
}

/** What the figure of one step leaves out, in words. */
function notCounted(point: { notApplicable: number; outsideLevel: number }): string | undefined {
  return [outsideLevelWords(point), leftOutWords(point)].filter(Boolean).join(" · ") || undefined;
}

function RequirementsOverTime({ trends, steps }: { trends: Trends; steps: readonly ChartStep[] }) {
  const { t } = useTranslation("trends");
  const [isTable, setIsTable] = useState(false);
  const { shown, toggle } = useCollapsed(trends.frameworks);
  const title = t("requirements.title");
  return (
    <Region
      title={title}
      description={t("requirements.help")}
      actions={trends.frameworks.length > 0 && <TableToggle isTable={isTable} name={title} onChange={setIsTable} />}
    >
      {trends.frameworks.length === 0 ? (
        <EmptyState headingLevel={3} title={t("requirements.none")} description={t("requirements.noneHint")}
          actions={<Button variant="secondary" label={t("requirements.openFrameworks")} href={workspaceHref("frameworks")} />} />
      ) : isTable ? (
        <ChartTable
          label={title}
          columns={[
            { key: "period", header: t("period") },
            ...shown.map(({ framework, edition, name }) => ({ key: `${framework}:${edition}`, header: <bdi>{name}</bdi>, kind: "number" as const })),
          ]}
          rows={steps.map((step, index) => ({
            key: step.key,
            cells: [step.label, ...shown.map(({ requirements }) => {
              const point = requirements[index];
              return point
                ? (
                  <TightStack>
                    <Text hasTabularNumbers>{t("requirements.metOf", { met: formatCount(point.met), total: formatCount(point.applicable) })}</Text>
                    {notCounted(point) && <Text type="supporting" color="secondary" hasTabularNumbers>{notCounted(point)}</Text>}
                  </TightStack>
                )
                : t("notRecorded");
            })],
          })).reverse()}
        />
      ) : (
        <ProgressTrendGrid>
          {shown.map((trend) => (
            <ProgressTrend
              key={`${trend.framework}:${trend.edition}`}
              title={<Mark {...frameworkMark(trend)}><bdi>{trend.name}</bdi></Mark>}
              detail={activeParts(trend)}
              label={t("requirements.of", { name: trend.name })}
              unit={(of) => t("requirements.unit", { total: formatCount(of) })}
              steps={steps}
              values={trend.requirements.map((point) => point && { done: point.met, of: point.applicable, note: notCounted(point) })}
            />
          ))}
        </ProgressTrendGrid>
      )}
      {toggle}
    </Region>
  );
}

function TestsBySource({ trends, by, onBy }: { trends: Trends; by: TrendsBreakdown; onBy: (by: TrendsBreakdown) => void }) {
  const { t } = useTranslation("trends");
  const sources = (by === "framework"
    ? trends.frameworks.map(frameworkSource)
    : trends.connectors.map((connector) => connectorSource(connector, t("breakdown.custom")))
  )
    // A source whose tests ran before the period and not in it stays listed: it stopped being read.
    .filter(({ tests }) => tests.some((counts) => counts.collected || tested(counts) + counts.noResult > 0))
    .map((source) => ({ ...source, ...failedTests(trends.tests, source.tests) }))
    // Failing sources first, the most failed tests on top, then by name.
    .sort((left, right) => (right.failed ?? -1) - (left.failed ?? -1) || left.name.localeCompare(right.name));
  const { shown, toggle } = useCollapsed(sources);
  const title = by === "framework" ? t("breakdown.byFramework") : t("breakdown.byConnector");
  return (
    <Region
      title={title}
      description={t("breakdown.help")}
      actions={(
        <SegmentedControl label={t("breakdown.label")} value={by} onChange={(value) => onBy(value === "framework" ? "framework" : "connector")}>
          <SegmentedControlItem value="connector" label={t("breakdown.connector")} />
          <SegmentedControlItem value="framework" label={t("breakdown.framework")} />
        </SegmentedControl>
      )}
    >
      {sources.length === 0 ? (
        <EmptyState headingLevel={3} title={t("tests.none")}
          description={by === "framework" ? t("breakdown.noneFramework") : t("tests.noneHint")} />
      ) : (
        <ChartTable
          label={title}
          columns={[
            { key: "source", header: by === "framework" ? t("breakdown.framework") : t("breakdown.connector") },
            { key: "trend", header: t("period"), kind: "spark" },
            { key: "failed", header: t("result.failed"), kind: "number" },
            { key: "change", header: t("breakdown.change"), kind: "number" },
          ]}
          rows={shown.map(({ key, name, mark, href, tests, failed, change }) => {
            const label = href ? <Link href={href} color="inherit"><bdi>{name}</bdi></Link> : <bdi>{name}</bdi>;
            return {
              key,
              cells: [
                mark ? <Mark key="name" {...mark}>{label}</Mark> : label,
                <ResultSpark key="trend" values={tests} />,
                failed === undefined ? "–" : formatCount(failed),
                change === undefined ? "–" : formatNumberChange(change),
              ],
            };
          })}
        />
      )}
      {toggle}
    </Region>
  );
}

/**
 * DESIGN.md "Charts over time": how the tests and each active framework stood over a period, read from the recorded
 * history, for a management review. Each measure stands on its own and no figure is given for the workspace.
 */
export default function TrendsView({ access, search, onNavigateSearch }: {
  access: WorkspaceAccess;
  search: string;
  onNavigateSearch: (search: string, options?: NavigateSearchOptions) => void;
}) {
  const { t } = useTranslation("trends");
  const toast = useActionToast();
  const route = parseTrendsRoute(search);
  const query = useQuery(trendsQuery(access, route));
  const trends = query.data;
  const shownPeriod = { from: route.from ?? trends?.from, to: route.to ?? trends?.to };
  const go = (next: Partial<typeof route>) => onNavigateSearch(trendsSearch({ ...route, ...next }), { replace: true, settled: true });
  const incompletePdf = useIncompletePdf();
  const download = useMutation({
    mutationFn: (allowMissingCharacters: boolean) => downloadTrendsPdf(route, withRequestTimeout(undefined, LARGE_DOWNLOAD_TIMEOUT_MS), allowMissingCharacters),
    onSuccess: ({ blob, filename }) => saveBlob(blob, filename),
    onError: (error) => {
      if (!incompletePdf.offer(error, () => download.mutate(true))) toast.failed(downloadFailureText(error, t("exportFailed")));
    },
  });

  const period = (
    <DateRangeFilter label={t("period")} from={shownPeriod.from} to={shownPeriod.to} isRequired maxDays={PERIOD_MAX_DAYS} onChange={(range) => go(range)} />
  );
  const steps = trends && chartSteps(trends);
  return (
    <PageHostProvider areaTabs={auditsListTabs(access, "trends", period)}>
      <Page
        type="register"
        title={t("title")}
        isBusy={query.isPlaceholderData}
        secondaryActions={(
          <Button variant="secondary" label={t("exportPdf")} isLoading={download.isPending} isDisabled={!trends}
            onClick={() => download.mutate(false)} />
        )}
      >
        {query.isError ? (
          <PageFailure
            kind="load"
            title={t("loadFailed")}
            action={<Button label={t("retry")} variant="secondary" isLoading={query.isFetching} onClick={() => void query.refetch()} />}
          />
        ) : !trends || !steps ? (
          <RegionSkeleton label={t("loading")} rows={6} />
        ) : (
          <>
            <TrendsOutcome trends={trends} />
            <TestsOverTime trends={trends} steps={steps} />
            <RequirementsOverTime trends={trends} steps={steps} />
            <TestsBySource key={route.by} trends={trends} by={route.by} onBy={(by) => go({ by })} />
          </>
        )}
        {incompletePdf.dialog}
      </Page>
    </PageHostProvider>
  );
}
