import { useQuery } from "@tanstack/react-query";
import type { NextAuditMilestone, Overview, WorkspaceAccess } from "../api";
import { phaseDays, phaseName } from "../audit-engagements/EngagementPlan";
import { listPhases, type EngagementPhases } from "../audit-engagements/phasesTransport";
import { auditEngagementKeys } from "../audit-engagements/queries";
import type { AuditEngagement } from "../audit-engagements/types";
import { i18n } from "../i18n";
import { myWorkQuery } from "../my-work/queries";
import { groupRecords, workRecordTotal, type MyWork } from "../my-work/transport";
import { workspaceHref } from "../routes/paths";
import { sameMemberScope, sessionScopeKey } from "../shared/access";
import { STALE_TIME } from "../shared/queryTiming";
import { withRequestTimeout } from "../shared/timeouts";
import { formatCount, formatDate } from "../ui/format";
import { HomeAuditPanel, HomeHeadline, HomePanelLink, PhaseList } from "../ui/layout";
import { meets } from "../workspace-session/capabilities";
import { currentPhaseIndex, generalSteps, planSteps } from "./auditPhases";
import { useNextAudit } from "./HomeCounts";
import { waitingAudit } from "./waitingAudit";

const t = i18n.getFixedT(null, "shell-home");

/**
 * The audit's plan for Home, once it is read: the first phase whose work is still open, how far its governing day
 * (its first day while it is ahead, else its last) lies from the server's day, and that milestone in words.
 */
function planSentence(plan: EngagementPhases, assurance: AuditEngagement["assuranceType"]) {
  const phase = plan.phases[currentPhaseIndex(plan)];
  if (!plan.open || !phase) return null;
  const name = phaseName(phase.kind, assurance);
  const days = Math.abs(phaseDays(phase, plan.today));
  if (phase.status === "late") {
    return t("home.phaseLateBy", { count: days, value: formatCount(days), phase: name });
  }
  const upcoming = phase.status === "upcoming";
  return days === 0
    ? `${t(upcoming ? "home.phaseStarts" : "home.phaseEnds", { phase: name, date: formatDate(phase.endsOn) })}.`
    : t(upcoming ? "home.phaseStartsIn" : "home.phaseEndsIn", { count: days, value: formatCount(days), phase: name });
}

/** The next audit with its plan, once read. Optional: without the plan Home keeps the engagement's own nearest date. */
function useAuditPlan(access: WorkspaceAccess, milestone: NextAuditMilestone) {
  const next = useNextAudit(access, milestone);
  const plan = useQuery({
    queryKey: auditEngagementKeys.phases(access, milestone.engagementId),
    enabled: Boolean(next.href),
    staleTime: STALE_TIME.sameScreen,
    refetchOnWindowFocus: false,
    queryFn: ({ signal }) => listPhases(milestone.engagementId, withRequestTimeout(signal)),
  });
  const planned = next.audit && plan.data && sameMemberScope(access, plan.data.access) ? plan.data : undefined;
  return { ...next, planned, phase: planned ? planSentence(planned, next.audit?.assuranceType) : null };
}

/** The queue HomeQueue reads, observed and never read a second time. */
function useObservedWork(access: WorkspaceAccess) {
  const program = meets(access, "program_management:workspace");
  return { program, work: useQuery({ ...myWorkQuery(access, program ? "everyone" : "mine"), enabled: false }) };
}

/** The open request list of one audit; optional, so its failure only leaves its line out. */
function useWaitingAudit(access: WorkspaceAccess) {
  const { program, work } = useObservedWork(access);
  const requests = useQuery({
    queryKey: ["home-waiting-audit", ...sessionScopeKey(access)],
    enabled: program && work.isSuccess,
    queryFn: ({ signal }) => waitingAudit(access, withRequestTimeout(signal)),
  });
  return program && work.isSuccess && !requests.isError ? requests.data ?? null : null;
}

/** The work in one sentence: what is late, else what is due today, else that nothing is late. An empty queue says so itself. */
function workSentence(work: MyWork): string | undefined {
  const late = groupRecords(work.groups.overdue);
  if (late > 0) return t("home.lateTasks", { count: late, value: formatCount(late) });
  const today = groupRecords(work.groups.dueToday);
  if (today > 0) return t("home.todayTasks", { count: today, value: formatCount(today) });
  return workRecordTotal(work.groups) > 0 ? t("home.nothingLate") : undefined;
}

function AuditHeadline({ access, milestone, lead }: { access: WorkspaceAccess; milestone: NextAuditMilestone; lead?: string }) {
  const { phase, date } = useAuditPlan(access, milestone);
  const next = phase ?? `${date}.`;
  return lead ? <HomeHeadline lead={lead} rest={next} /> : <HomeHeadline lead={next} />;
}

/** Home's opening sentence. When the queue cannot be read, or there is neither work nor an audit, the page keeps its title. */
export function HomeOpening({ access, overview }: { access: WorkspaceAccess; overview: Overview | undefined }) {
  const { work } = useObservedWork(access);
  if (!work.data) return work.isError ? null : <HomeHeadline />;
  const lead = workSentence(work.data);
  const milestone = overview?.nextAuditMilestone;
  return milestone ? <AuditHeadline access={access} milestone={milestone} lead={lead} /> : lead ? <HomeHeadline lead={lead} /> : null;
}

type Waiting = NonNullable<ReturnType<typeof useWaitingAudit>>;

function RequestsLine({ waiting, isOther }: { waiting: Waiting; isOther: boolean }) {
  return (
    <HomePanelLink
      href={workspaceHref("engagements", { engagement: waiting.id, section: "requests" })}
      urgent={waiting.overdue > 0 && t("home.late", { total: formatCount(waiting.overdue) })}
    >
      {t("home.requestsWaiting", { count: waiting.waiting, value: formatCount(waiting.waiting) })}
      {isOther && ` · ${waiting.title}`}
    </HomePanelLink>
  );
}

function NextAuditPanel({ access, milestone, waiting }: { access: WorkspaceAccess; milestone: NextAuditMilestone; waiting: Waiting | null }) {
  const { title, href, audit, progress, flagged, planned } = useAuditPlan(access, milestone);
  const steps = planned && audit ? planSteps(planned, audit.assuranceType) : audit ? generalSteps(audit) : [];
  return (
    <HomeAuditPanel
      label={t("home.nextAudit")}
      title={title}
      href={href}
      links={(progress || waiting) && (
        <>
          {progress && (
            <HomePanelLink
              href={href && workspaceHref("engagements", { engagement: milestone.engagementId, section: "evidence" })}
              urgent={flagged > 0 && t("home.flagged", { value: formatCount(flagged) })}
            >
              {progress}
            </HomePanelLink>
          )}
          {waiting && <RequestsLine waiting={waiting} isOther={waiting.id !== milestone.engagementId} />}
        </>
      )}
    >
      {steps.length > 0 && <PhaseList label={t("home.auditPhases")} steps={steps} />}
    </HomeAuditPanel>
  );
}

/**
 * What the work is for, beside it: the next audit with every phase of its plan and that phase's date, the review's
 * progress and the requests that wait. With no dated audit, the audit
 * whose requests wait; with neither, nothing.
 */
export default function HomeAudit({ access, overview }: { access: WorkspaceAccess; overview: Overview | undefined }) {
  const waiting = useWaitingAudit(access);
  const milestone = overview?.nextAuditMilestone;
  if (milestone) return <NextAuditPanel access={access} milestone={milestone} waiting={waiting} />;
  if (!waiting) return null;
  return (
    <HomeAuditPanel
      label={t("home.auditRequests")}
      title={waiting.title}
      href={workspaceHref("engagements", { engagement: waiting.id })}
      links={<RequestsLine waiting={waiting} isOther={false} />}
    />
  );
}
