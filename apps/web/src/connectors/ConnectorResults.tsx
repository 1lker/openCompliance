import type { ReactNode } from "react";
import { useTranslation } from "react-i18next";
import { evidenceHref } from "../overview-workflow/workflowState";
import { enteredSettingsText, reasonText, testHref } from "../test-catalog/display";
import type { CoverageReason } from "../test-catalog/transport";
import { translate } from "../i18n/securityOperations";
import { testTitle } from "../i18n/testTitles";
import { gapStep } from "../test-catalog/gapSteps";
import { formatCount, formatDate } from "../ui/format";
import { DecisionGroup } from "../ui/layout/DecisionRows";
import { InlineFacts } from "../ui/layout/InlineFacts";
import { OutcomeBody, OutcomePanel } from "../ui/layout/OutcomePanel";
import { ProofList, ProofRow } from "../ui/layout/ProofRows";
import { SegmentedBar, type BarSegment } from "../ui/SegmentedBar";
import { CHECK_RESULT_FORMS, type CheckResult } from "../ui/status/CheckResultBadge";
import { COVERAGE_FORMS, coverageBesideResult } from "../ui/status/CoverageText";
import { RESULT_TONES } from "../ui/status/resultTones";
import type { ConnectorTestRow } from "./connectorTestRow";
import { asSentence, connectorText } from "./connectorText";
import { CountedRows, useCountedRow } from "./countedRows";
import type { ConnectorProvider } from "./transport";
import { findingText, useRowFindings } from "./rowFindings";

/** How many tests of a group show before the rest is one press away. What failed always shows in full. */
const PREVIEWS: Partial<Record<CheckResult, number>> = { insufficient_evidence: 10, not_run: 10, passed: 5, not_applicable: 5 };

/** What needs someone first, then what passed. */
const GROUPS = ["failed", "insufficient_evidence", "not_run", "passed", "not_applicable"] as const;

/** What a connector's page knows of its reads, besides the tests. */
export type ConnectorReads = {
  name: string;
  disconnected: boolean;
  running: boolean;
  /** The last run ended without reading anything. */
  lastRunFailed: boolean;
  /** What failed may have been a verification or a single capture, not a run. */
  isAnyAttempt?: boolean;
  /** Why it read nothing, where no notice on the page says it. */
  failureReason?: string | null;
  /** What a run that did read left out, such as one account of several: it leads, and the tests follow. */
  gap?: string | null;
  /** Null when no run is scheduled; left out by a connector that has no schedule. */
  nextRunAt?: string | null;
  /** The page has no rows to give yet: its results load, or could not be read, which a notice on the page says. */
  pending?: "loading" | "unavailable";
};

/** Whether the page's notice already says why this test is short of decided, with the step that settles it. */
export type IsReasonNamed = (row: ConnectorTestRow, reason: CoverageReason) => boolean;

/** What a connection's page gives to have its results shown. */
export type ConnectorPageResults = {
  rows: readonly ConnectorTestRow[];
  reasonOf?: (row: ConnectorTestRow) => string | null;
  settingsNamed?: ReadonlySet<string>;
  isReasonNamed?: IsReasonNamed;
  /** Each result's time of day stands beside its day. */
  withTime?: boolean;
  connection: {
    disconnected: boolean;
    running: boolean;
    nextRunAt?: string | null;
    /** `isAnyAttempt`: the page knows that the last attempt failed, which may not have been a run. */
    latestRun: { failure?: unknown; isAnyAttempt?: boolean } | null;
    pending?: ConnectorReads["pending"];
  };
  /** What a run that did read left out. */
  gap?: string | null;
  /** The page's rows come from the test catalogue, which already says what counts. */
  isCounted?: boolean;
  /** The page reads only some of this connector's tests itself; the rest come from the test catalogue. */
  completeFor?: ConnectorProvider;
};

const resultOf = (row: ConnectorTestRow): CheckResult => row.result ?? "not_run";

/** Whether every test without a result has older ones that no longer count. One of several says so on its own row. */
function isAllLapsed(rows: readonly ConnectorTestRow[]) {
  const without = rows.filter((row) => resultOf(row) === "not_run");
  return without.length > 0 && without.every((row) => row.isLapsed);
}

const notRunLabel = (rows: readonly ConnectorTestRow[]) => (isAllLapsed(rows)
  ? connectorText("connectors.say.noCurrentResult") : CHECK_RESULT_FORMS.not_run.label);
const byUrgency = (a: ConnectorTestRow, b: ConnectorTestRow) => GROUPS.indexOf(resultOf(a)) - GROUPS.indexOf(resultOf(b));

/** Each test's most urgent row: a page that lists a test once for each domain still counts it once. */
function testsOf(rows: readonly ConnectorTestRow[]): Map<string, ConnectorTestRow> {
  const tests = new Map<string, ConnectorTestRow>();
  for (const row of rows) {
    const known = tests.get(row.ruleId);
    if (!known || byUrgency(row, known) < 0) tests.set(row.ruleId, row);
  }
  return tests;
}

const isReady = (row: ConnectorTestRow) => (row.status ?? "ready") === "ready" && row.result !== null;

function counts(rows: readonly ConnectorTestRow[]) {
  const count = (result: CheckResult) => rows.filter((row) => row.result === result).length;
  const failed = count("failed");
  const insufficient = count("insufficient_evidence");
  const passed = count("passed");
  const notRun = count("not_run");
  return { failed, insufficient, passed, notRun, applicable: failed + insufficient + passed + notRun };
}

/** Tests that never ran are no share of anything: the bar waits for the first result. */
function hasResultBar(tests: readonly ConnectorTestRow[]) {
  const { applicable, notRun } = counts(tests);
  return tests.every(isReady) && applicable > notRun;
}

/** What the last read found, or why there is nothing newer, then when the next one comes. */
function sentence(reads: ConnectorReads, rows: readonly ConnectorTestRow[], listed: readonly ConnectorTestRow[]): { lead: string; rest?: string } {
  const say = (key: string, values: Record<string, unknown> = {}) => connectorText(`connectors.say.${key}`, values);
  const { failed, insufficient, passed, notRun, applicable } = counts(rows);
  const total = formatCount(applicable);
  const ofTotal = (count: number) => ({ count, value: formatCount(count), total });
  const newest = listed.map((row) => row.checkedAt).filter((date) => date !== null).sort().at(-1);
  const next = reads.running ? say("running")
    : reads.disconnected ? null
      : reads.nextRunAt === undefined ? null
        : reads.nextRunAt ? say("next", { date: formatDate(reads.nextRunAt) }) : say("unscheduled");
  const join = (...parts: (string | null | false | undefined)[]) => parts.filter(Boolean).join(" ") || undefined;

  if (reads.pending || rows.some((row) => !isReady(row))) {
    const waits = reads.pending ?? (rows.some((row) => row.status === "unavailable") ? "unavailable" : "loading");
    // A failed read has its own notice on the page, so beside the disconnect only the loading is said.
    return reads.disconnected
      ? { lead: say("disconnected", { name: reads.name }), rest: join(waits === "loading" && say(waits)) }
      : { lead: say(waits), rest: join(next) };
  }
  const results = failed > 0 && insufficient > 0
    ? say("failedAndInsufficient", { count: insufficient, failed: formatCount(failed), insufficient: formatCount(insufficient), total })
    : failed > 0 ? say("failed", ofTotal(failed))
      : insufficient > 0 ? say("insufficient", ofTotal(insufficient))
        : passed > 0 ? say("passed", { count: passed, value: formatCount(passed) }) : null;
  const hasLapsed = rows.some((row) => row.isLapsed);
  const missing = isAllLapsed(rows) ? "noCurrent" : "notRun";
  const without = notRun > 0 && say(results ? `${missing}Besides` : missing, { count: notRun, value: formatCount(notRun) });
  const waiting = results && without;
  if (reads.disconnected) {
    return { lead: say("disconnected", { name: reads.name }), rest: newest ? say("resultsFrom", { date: formatDate(newest) }) : say("noResults") };
  }
  if (reads.lastRunFailed) {
    // Without a pass or a failure, what stands below is the failed run's own, and a page that knows only its latest
    // run can't tell whether an earlier one had results: it says only that nothing was read.
    const hasOlder = failed + passed > 0;
    return {
      lead: say(reads.isAnyAttempt ? "attemptFailed" : "runFailed", { name: reads.name }),
      rest: join(
        reads.failureReason && asSentence(reads.failureReason),
        hasOlder && newest ? say("resultsFrom", { date: formatDate(newest) }) : null,
        next,
      ),
    };
  }
  // Some targets answered and others did not, or earlier results no longer count, so "no results yet" would be untrue.
  const isPartlyRead = rows.some((row) => row.result === "not_run" && row.checkedAt !== null);
  if (!results && without && (isPartlyRead || hasLapsed)) return { lead: without, rest: join(next) };
  if (!results) {
    const lead = rows.length === 0 ? (listed.length > 0 ? "noneNeeded" : "noTests") : applicable === 0 ? "noneApplies" : applicable < rows.length ? "noApplicableResults" : "noResults";
    return { lead: say(lead), rest: join(next) };
  }
  return reads.gap ? { lead: asSentence(reads.gap), rest: join(results, waiting, next) } : { lead: results, rest: join(waiting, next) };
}

/** The first thing on a connector's page: what its tests say, the bar that shows it, and when it reads again. */
export function ConnectorOutcome({ reads, rows: listed }: { reads: ConnectorReads; rows: readonly ConnectorTestRow[] }) {
  const rows = [...testsOf(listed.filter((row) => !row.isUncounted)).values()];
  const { failed, insufficient, passed, notRun, applicable } = counts(rows);
  const segment = (result: CheckResult, count: number, variant: BarSegment["variant"]) => ({ label: CHECK_RESULT_FORMS[result].label, count, variant });
  const segments = [
    segment("failed", failed, "error"),
    segment("insufficient_evidence", insufficient, "info"),
    { ...segment("not_run", notRun, "neutral"), label: notRunLabel(rows) },
    segment("passed", passed, "success"),
  ].filter(({ count }) => count > 0);
  return (
    <OutcomePanel isSlim {...sentence(reads, rows, listed)}>
      {hasResultBar(rows) && <SegmentedBar isLead tone="solid" total={applicable} segments={segments} />}
    </OutcomePanel>
  );
}

type TestRowsProps = {
  rows: readonly ConnectorTestRow[];
  /** Why a row's result is short of decided, where the page's notice does not say it already. */
  reasonOf?: (row: ConnectorTestRow) => string | null;
  /** The tests whose missing settings the page's notice names. */
  settingsNamed?: ReadonlySet<string>;
  isReasonNamed?: IsReasonNamed;
  withTime?: boolean;
};

/** The reason a page gave a row itself. */
export const rowReason = (row: ConnectorTestRow) => row.reason ?? null;

/** One test as a row, and why its result is short of decided. */
function useTestRow({ rows, reasonOf, settingsNamed, isReasonNamed, withTime }: TestRowsProps) {
  const { t } = useTranslation("evidence-connectors");
  const { t: steps } = useTranslation("security-operations");
  const findings = useRowFindings(rows);

  /** Why a result is short of decided, and what would settle it. */
  const gap = (row: ConnectorTestRow): string => {
    if (row.result === null) return "";
    const isNamed = settingsNamed?.has(row.ruleId) ?? false;
    const reasons = (row.coverageReasons ?? []).filter((reason) =>
      !(isNamed && (reason === "setting_not_set" || reason === "overlapping_settings")) && !isReasonNamed?.(row, reason));
    if (reasonOf && !reasonOf(row)) return "";
    const why = reasonOf ? reasonOf(row)
      : reasons.length > 0 ? reasonText([...reasons], row.unsetSettings, row.overlappingSettings, row.ruleId)
        : enteredSettingsText(row.enteredSettings);
    const next = row.result === "insufficient_evidence"
      ? [...new Set(reasons.map((reason) => gapStep(reason, row.ruleId)))].map((key) => steps(key)) : [];
    return [why, ...next].filter(Boolean).map((text) => asSentence(text!)).join(" ");
  };
  const row = (item: ConnectorTestRow, isGapShared: boolean, isResultNamed = false) => {
    const partial = coverageBesideResult(item.result, item.coverage ?? null) && item.coverage ? COVERAGE_FORMS[item.coverage].label : null;
    const finding = findingText(item, findings);
    const facts = [finding, ...(item.facts ?? []), !finding && item.summary].filter(Boolean);
    const why = isGapShared ? "" : gap(item);
    return (
      <ProofRow
        key={item.id ?? item.ruleId}
        // A result that counts nowhere is said in words and asks for nothing.
        tone={item.isUncounted ? "idle" : RESULT_TONES[item.result ?? "not_run"]}
        title={testTitle(item.title)}
        href={item.openRecords ? undefined : testHref(item.ruleId)}
        onOpen={item.openRecords}
        menu={item.menu}
        detail={(facts.length > 0 || why !== "") && (
          <>
            {facts.length > 0 && <InlineFacts items={facts} />}
            {why && <InlineFacts items={[why]} />}
          </>
        )}
        state={item.status === "unavailable" && item.result === null ? t("providers.common.notAvailable")
          : isResultNamed && item.result ? [item.result === "not_run" ? notRunLabel([item]) : CHECK_RESULT_FORMS[item.result].label, partial].filter(Boolean).join(" · ") : partial}
        date={item.oldestCheckedAt ?? item.checkedAt}
        withTime={withTime}
        dateLink={item.checkId ? { href: evidenceHref(item.checkId), label: item.checkLabel ?? t("providers.common.openCheck") } : undefined}
      />
    );
  };
  return { row, gap };
}

/**
 * A connector's tests by result, the ones that need someone first. The group says the result once; each row opens its
 * test, and its day opens the check behind the result.
 */
export function ConnectorTestGroups({ action, isUnderOutcome = false, ...props }: TestRowsProps & {
  action?: ReactNode;
  /** The page's `ConnectorOutcome` stands above with the same rows: a group its bar counts does not say its number again. */
  isUnderOutcome?: boolean;
}) {
  const { t } = useTranslation("evidence-connectors");
  const { t: steps } = useTranslation("security-operations");
  const { rows } = props;
  const { row, gap } = useTestRow(props);
  if (rows.length === 0) return null;
  if (!rows.every(isReady)) {
    const known = [...rows].sort((a, b) => Number(b.result !== null) - Number(a.result !== null) || byUrgency(a, b));
    return (
      <DecisionGroup title={t("providers.common.tests")} count={rows.some((item) => item.isPartOfList) ? undefined : testsOf(rows).size} action={action}>
        {known.map((item) => row(item, false, item.result !== null))}
      </DecisionGroup>
    );
  }
  const followed = rows.filter((item) => !item.isUncounted);
  const uncounted = rows.filter((item) => item.isUncounted).sort(byUrgency);
  const urgentUncounted = uncounted.filter((item) => item.result === "failed" || item.result === "insufficient_evidence").length;
  const tests = testsOf(followed);
  const isCountedAbove = isUnderOutcome && hasResultBar([...tests.values()]);
  // A test stands in one group, by its most urgent row; a row of it with another result says so itself.
  const groups = GROUPS
    .map((result) => ({ result, items: followed.filter((item) => resultOf(tests.get(item.ruleId)!) === result).sort(byUrgency) }))
    .filter(({ items }) => items.length > 0);
  const counted = groups.map(({ result, items }, index) => {
    const reason = gap(items[0]!);
    const isGapShared = reason !== "" && items.length > 1 && items.every((item) => gap(item) === reason);
    const isMixed = result === "not_run" && !isAllLapsed(items);
    return (
      <DecisionGroup key={result} title={result === "not_run" ? notRunLabel(items) : CHECK_RESULT_FORMS[result].label} count={isCountedAbove && result !== "not_applicable" ? undefined : testsOf(items).size}
        preview={PREVIEWS[result]}
        note={isGapShared ? reason : undefined} action={index === 0 ? action : undefined}>
        {items.map((item) => row(item, isGapShared, item.result !== result || (isMixed && item.isLapsed)))}
      </DecisionGroup>
    );
  });
  return (
    <>
      {counted}
      {uncounted.length > 0 && (
        <DecisionGroup title={steps("tests.notNeeded")} count={testsOf(uncounted).size} preview={Math.max(PREVIEWS.passed!, urgentUncounted)} action={groups.length === 0 ? action : undefined}>
          {uncounted.map((item) => row(item, false, true))}
        </DecisionGroup>
      )}
    </>
  );
}

/** The tests of one target of several (a project, a repository), the ones that need someone first, each with its result. */
export function ConnectorTestList({ label, ...props }: TestRowsProps & { label: string }) {
  const judge = useCountedRow();
  const { row } = useTestRow(props);
  return <ProofList label={label}>{props.rows.map(judge).sort(byUrgency).map((item) =>
    row(item.isUncounted ? { ...item, facts: [...(item.facts ?? []), translate("tests.notCounted")] } : item, false, true))}</ProofList>;
}

/** A connection page's body: what its tests say, the tests by result, then what else the page shows. */
export function ConnectorResults({ name, rows, reasonOf, settingsNamed, isReasonNamed, withTime, connection, gap, isCounted, completeFor, children }: ConnectorPageResults & {
  name: string;
  children?: ReactNode;
}) {
  const { disconnected, running, nextRunAt, latestRun, pending } = connection;
  const body = (shown: readonly ConnectorTestRow[]) => (
    <>
      <ConnectorOutcome
        rows={shown}
        reads={{ name, disconnected, running, gap, lastRunFailed: Boolean(latestRun?.failure), isAnyAttempt: latestRun?.isAnyAttempt, nextRunAt, pending }}
      />
      <OutcomeBody>
        <ConnectorTestGroups isUnderOutcome rows={shown} reasonOf={reasonOf} settingsNamed={settingsNamed} isReasonNamed={isReasonNamed} withTime={withTime} />
        {children}
      </OutcomeBody>
    </>
  );
  return isCounted ? body(rows) : <CountedRows rows={rows} disconnected={disconnected} completeFor={completeFor}>{body}</CountedRows>;
}
