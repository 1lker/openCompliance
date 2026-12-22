import { useQuery } from "@tanstack/react-query";
import type { NextAuditMilestone, Overview, WorkspaceAccess } from "../api";
import { i18n } from "../i18n";
import { phaseDays, phaseName } from "../audit-engagements/EngagementPlan";
import { listPhases, type EngagementPhases } from "../audit-engagements/phasesTransport";
import { auditEngagementKeys } from "../audit-engagements/queries";
import type { AuditEngagement } from "../audit-engagements/types";
import { myWorkQuery } from "../my-work/queries";
import { workspaceHref } from "../routes/paths";
import { sameMemberScope, sessionScopeKey } from "../shared/access";
import { withRequestTimeout } from "../shared/timeouts";
import { RelativeTime } from "../ui/DateText";
import { formatCount, formatDate } from "../ui/format";
import { HomeSummary, HomeLegend, HomeSummaryTile, StackedBar, UrgencyText, type HomeSwatch } from "../ui/layout";
import { ActionLink } from "../ui/layout/ActionLink";
import { COUNTED_RESULTS, countResults, type CountedResult } from "../test-catalog/display";
import { readCatalog } from "../test-catalog/transport";
import { CHECK_RESULT_FORMS } from "../ui/status/CheckResultBadge";
import { meets } from "../workspace-session/capabilities";
import { isRoleRestricted } from "../workspace-session/selectors";
import { AuditPhases, AuditPlanTrack, currentPhaseIndex } from "./AuditPhases";
import { useNextAudit } from "./HomeCounts";
import { waitingAudit } from "./waitingAudit";

const t = i18n.getFixedT(null, "shell-home");

/**
 * The audit's plan for the tile, once it is read: the first phase whose work is still open, how far its governing day
 * (its first day while it is ahead, else its last) lies from the server's day, and that milestone in words.
 */
function planMilestone(plan: EngagementPhases, assurance: AuditEngagement["assuranceType"]) {
  const phase = plan.phases[currentPhaseIndex(plan)];
  if (!plan.open || !phase) return null;
  const name = phaseName(phase.kind, assurance);
  const days = Math.abs(phaseDays(phase, plan.today));
  if (phase.status === "late") {
    return {
      late: true,
      value: formatCount(days),
      unit: t("home.daysLate", { count: days }),
      line: t("home.phaseWasDue", { phase: name, date: formatDate(phase.endsOn) }),
    };
  }
  const upcoming = phase.status === "upcoming";
  return {
    late: false,
    value: days === 0 ? t("home.today") : formatCount(days),
    unit: days === 0 ? undefined : t(upcoming ? "home.toGo" : "home.left", { count: days }),
    line: t(upcoming ? "home.phaseStarts" : "home.phaseEnds", { phase: name, date: formatDate(upcoming ? phase.startsOn : phase.endsOn) }),
  };
}

/**
 * The next audit: the time left in the phase its plan is in (or how late that phase is), the engagement, the phase's
 * milestone and the plan as a track with the next phase's first day; the tile opens the engagement. Until the plan is
 * read, or for a member who cannot read it, the nearest date of the engagement and its four general phases.
 */
function NextAuditTile({ access, milestone }: { access: WorkspaceAccess; milestone: NextAuditMilestone }) {
  const { title, href, audit, countdown, date, progress, flagged } = useNextAudit(access, milestone);
  // Optional: without the plan the tile keeps the engagement's own nearest date.
  const plan = useQuery({
    queryKey: auditEngagementKeys.phases(access, milestone.engagementId),
    enabled: Boolean(href),
    refetchOnWindowFocus: false,
    queryFn: ({ signal }) => listPhases(milestone.engagementId, withRequestTimeout(signal)),
  });
  const planned = audit && plan.data && sameMemberScope(access, plan.data.access) ? plan.data : undefined;
  const next = planned ? planMilestone(planned, audit?.assuranceType) : null;
  return (
    <HomeSummaryTile
      featured
      icon="oc:audits"
      label={t("home.nextAudit")}
      value={next ? next.value : countdown ? countdown.value : date}
      unit={next ? next.unit : countdown?.unit}
      tone={next?.late ? "danger" : "neutral"}
      href={href}
      details={[
        title,
        next ? next.line : countdown && date,
        progress && (
          <>
            {progress}
            {flagged > 0 && <>{" · "}<UrgencyText tone="danger">{t("home.flagged", { value: formatCount(flagged) })}</UrgencyText></>}
          </>
        ),
      ]}
      chart={planned && audit
        ? <AuditPlanTrack plan={planned} assurance={audit.assuranceType} />
        : audit ? <AuditPhases audit={audit} /> : undefined}
    />
  );
}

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
 * the count that needs work as the figure (failed tests, else tests with insufficient evidence, else the passed ones),
 * the other results that have any on one line, when the latest check ran, and one bar of the results. The tile opens
 * Tests filtered to the figure's result and `Open Tests` opens all of it. Before any test has a result, the step that
 * runs them. Until the catalog is read, or when it cannot be, the tile is left out.
 */
function TestsTile({ access, overview }: { access: WorkspaceAccess; overview: Overview | undefined }) {
  const catalog = useQuery({
    queryKey: ["home-test-counts", ...sessionScopeKey(access)],
    queryFn: ({ signal }) => readCatalog(access, withRequestTimeout(signal)),
    select: (data) => countResults(data.entries),
  });
  const counts = catalog.data;
  if (!counts) return null;
  const results = COUNTED_RESULTS.map((result) => [result, counts[result]] as const);
  const total = results.reduce((sum, [, part]) => sum + part, 0);
  if (counts.failed + counts.insufficient_evidence + counts.passed === 0) {
    return (
      <HomeSummaryTile
        label={t("home.tests")}
        details={[t("home.noTestHasRunYet")]}
        action={!isRoleRestricted(access, "connectors") && <ActionLink href={workspaceHref("connectors")} label={t("home.setUpAConnector")} />}
      />
    );
  }
  const lead: CountedResult = counts.failed > 0 ? "failed" : counts.insufficient_evidence > 0 ? "insufficient_evidence" : "passed";
  const others = results.filter(([result, part]) => result !== lead && part > 0)
    .map(([result, part]) => ({ key: result, label: CHECK_RESULT_FORMS[result].label, count: part, swatch: TEST_SWATCHES[result] }));
  const label = lead === "failed" ? t("home.failedTests") : lead === "insufficient_evidence" ? t("home.testsWithInsufficientEvidence") : t("home.passedTests");
  return (
    <HomeSummaryTile
      label={label}
      icon="oc:tests"
      value={formatCount(counts[lead])}
      unit={t("home.ofTotal", { total: formatCount(total) })}
      tone={lead === "failed" ? "danger" : "neutral"}
      href={workspaceHref("tests", { status: lead })}
      details={[
        others.length > 0 && <HomeLegend parts={others} />,
        overview?.latestCheckedAt && <>{t("home.checked")} <RelativeTime value={overview.latestCheckedAt} isCompact /></>,
      ]}
      chart={<StackedBar parts={results.map(([result, part]) => ({ key: result, count: part, swatch: TEST_SWATCHES[result] }))} />}
      action={<ActionLink href={workspaceHref("tests")} label={t("home.openTests")} />}
    />
  );
}

/**
 * Home's summary band (DESIGN.md pattern 4): the next audit, the failed tests and the open audit requests, each a
 * count with its noun and the link to the records counted. The late and due work is counted once, by the groups of
 * Needs attention under the band. It observes the queue's read and the
 * overview and reads only the audit's request list itself; a figure whose read has not answered, or that the member
 * may not see, is left out.
 */
export default function HomeSummaryBand({ access, overview }: { access: WorkspaceAccess; overview: Overview | undefined }) {
  const program = meets(access, "program_management:workspace");
  const scope = program ? "everyone" : "mine";
  const work = useQuery({ ...myWorkQuery(access, scope), enabled: false });
  // The open request list of one audit; optional, so its failure only leaves the tile out.
  const requests = useQuery({
    queryKey: ["home-waiting-audit", ...sessionScopeKey(access)],
    enabled: program && work.isSuccess,
    queryFn: ({ signal }) => waitingAudit(access, withRequestTimeout(signal)),
  });
  const milestone = overview?.nextAuditMilestone ?? undefined;
  const waiting = program && work.isSuccess && !requests.isError ? requests.data : null;
  return (
    <HomeSummary label={t("home.summary")}>
      {milestone && <NextAuditTile access={access} milestone={milestone} />}
      <TestsTile access={access} overview={overview} />
      {waiting && (
        <HomeSummaryTile
          label={t("home.auditRequests")}
          icon="oc:tasks"
          value={formatCount(waiting.waiting)}
          unit={t("home.waitingUnit")}
          href={workspaceHref("engagements", { engagement: waiting.id, section: "requests" })}
          details={[
            // The next audit's tile already names this engagement; a tile names it only when it is another one.
            waiting.id !== milestone?.engagementId && waiting.title,
            waiting.overdue > 0 && <UrgencyText tone="danger">{t("home.late", { total: formatCount(waiting.overdue) })}</UrgencyText>,
          ]}
        />
      )}
    </HomeSummary>
  );
}
