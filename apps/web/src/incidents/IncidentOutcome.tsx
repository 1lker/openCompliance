import { useTranslation } from "react-i18next";
import { Text } from "@astryxdesign/core/Text";
import { DateText } from "../ui/DateText";
import { ListRow, Rows } from "../ui/layout";
import { OutcomePanel, OutcomeSection, OutcomeSteps, type OutcomeStep } from "../ui/layout/OutcomePanel";
import { inOrderOfEvents } from "../ui/layout/outcomeStepOrder";
import { SegmentedBar } from "../ui/SegmentedBar";
import { StatusMark } from "../ui/status/StatusMark";
import { BreachClockText } from "./display";
import { ReportClockMark } from "./reporting/ReportClock";
import { lawName, namedReport, nextReportOf } from "./reporting/words";
import { exerciseCloseBlocker } from "./exercise";
import { followUpCounts, incidentSentence } from "./incidentSentence";
import { isBreachKind, type IncidentDetail, type IncidentState } from "./types";
import type { IncidentTab } from "./route";

/** The section the steps that are done lead to: what was recorded, entry by entry. */
export const INCIDENT_TIMELINE_ID = "incident-timeline";

const ORDER: Record<IncidentState, number> = { open: 0, investigating: 0, contained: 1, resolved: 2, closed: 3 };

/**
 * An incident's answer first (DESIGN.md "The record page"): what happened and what it still needs in one sentence, its
 * follow-ups as a bar, and the times it went through as steps. Someone who manages incidents moves it on from the next
 * step, through the same dialog as the status menu.
 */
export function IncidentOutcome({ incident, asOf, canManage, onContain, onResolve, onClose, onSelectTab }: {
  incident: IncidentDetail;
  asOf: string;
  canManage: boolean;
  onContain: () => void;
  onResolve: () => void;
  onClose: () => void;
  onSelectTab: (tab: IncidentTab) => void;
}) {
  const { t } = useTranslation("incidents-actions-registers");
  const breach = isBreachKind(incident.kind) ? incident.breachAssessment ?? incident.breach : null;
  const decisions = canManage ? incident.breachAssessment : null;
  const isAuthorityPending = decisions?.authorityNotificationDecision === "pending";
  const areSubjectsPending = decisions?.dataSubjectsNotificationDecision === "pending";
  const isExerciseBlocked = canManage && incident.isExercise && Boolean(exerciseCloseBlocker(incident.exercise));
  const closeBlocker = incident.state !== "resolved" ? undefined
    : isAuthorityPending && areSubjectsPending ? t("incidentOutcome.closingNeedsDecisions")
      : isAuthorityPending ? t("supervisoryAuthorityNotificationDecisionIsPending")
      : areSubjectsPending ? t("dataSubjectNotificationDecisionIsPending")
      : isExerciseBlocked ? t("incidentOutcome.closingNeedsExercise") : undefined;
  const { lead, rest } = incidentSentence(incident, asOf, closeBlocker);
  const followUps = followUpCounts(incident);
  const position = ORDER[incident.state];
  const timeline: OutcomeStep["target"] = { sectionId: INCIDENT_TIMELINE_ID };

  const stage = (index: number, key: string, label: string, at: string | null, onNext: () => void): OutcomeStep => {
    if (position >= index) {
      return at
        ? { key, label, state: "done", date: at, target: timeline }
        : { key, label, state: "done", note: t("incidentOutcome.noTime"), target: timeline };
    }
    const isNext = position === index - 1;
    return { key, label, state: isNext ? "now" : "todo", note: isNext ? t("notRecordedYet") : undefined, target: isNext && canManage ? { onSelect: onNext } : undefined };
  };
  const authority: OutcomeStep[] = breach && breach.clockState !== "not_required" ? [{
    key: "authority",
    label: t("authorityNotified"),
    target: { onSelect: () => onSelectTab("breach") },
    ...(breach.authorityNotifiedAt
      ? { state: "done" as const, date: breach.authorityNotifiedAt, note: breach.isLate ? t("notifiedLate") : undefined }
      : {
        state: breach.clockState === "past_deadline" ? "late" as const : "todo" as const,
        date: breach.notificationDeadlineAt, isDue: true,
        note: breach.clockState === "past_deadline" ? t("pastDeadline")
          : breach.clockState === "unstarted" ? t("incidentOutcome.clockNotRunning") : t("clockRunning"),
      }),
  }] : [];
  const steps: OutcomeStep[] = [
    { key: "detected", label: t("detected"), state: "done", date: incident.detectedAt, target: timeline },
    ...authority,
    stage(1, "contained", t("contained"), incident.containedAt, onContain),
    stage(2, "resolved", t("resolved"), incident.resolvedAt, onResolve),
    stage(3, "closed", t("closed"), incident.closedAt, onClose),
  ];
  return (
    <OutcomePanel lead={lead} rest={rest}>
      {followUps.total > 0 && (
        <SegmentedBar
          isLead
          tone="solid"
          total={followUps.total}
          segments={[
            { label: t("incidentOutcome.followUpsDoneLabel"), count: followUps.total - followUps.open, variant: "success" },
            { label: t("incidentOutcome.followUpsOpenLabel"), count: followUps.open - followUps.overdue, variant: "neutral" },
            { label: t("incidentOutcome.followUpsOverdueLabel"), count: followUps.overdue, variant: "error" },
          ]}
        />
      )}
      <OutcomeSteps label={t("incidentOutcome.steps")} steps={inOrderOfEvents(steps)} />
    </OutcomePanel>
  );
}

type OpenPoint = { id: string; label: string; detail?: React.ReactNode; isUrgent: boolean; status?: string | null; tab: IncidentTab };

/** What the incident still needs, the deadline first, each row opening the tab where it is dealt with. */
export function IncidentOpenPoints({ incident, canManage, hrefOf, onSelectTab }: {
  incident: IncidentDetail;
  canManage: boolean;
  hrefOf: (tab: IncidentTab) => string;
  onSelectTab: (tab: IncidentTab) => void;
}) {
  const { t } = useTranslation("incidents-actions-registers");
  const breach = isBreachKind(incident.kind) ? incident.breachAssessment ?? incident.breach : null;
  const decisions = canManage ? incident.breachAssessment : null;
  const isRunning = breach && (["unstarted", "pending", "due_soon", "past_deadline"] as const).some((state) => state === breach.clockState);
  const open = incident.followUpItems.filter((item) => item.status === "open");
  const points: OpenPoint[] = [
    ...(breach && isRunning ? [{
      id: "deadline", label: t("label72HourDeadline"), detail: <BreachClockText breach={breach} />,
      // The clock's own mark says how urgent it is.
      isUrgent: true, status: null, tab: "breach" as const,
    }] : []),
    ...incident.reporting.flatMap((duty): OpenPoint[] => {
      const next = nextReportOf(duty);
      if (next) {
        return [{
          id: `report-${duty.law}`, label: namedReport(duty.law, next.report), detail: <ReportClockMark report={next} />,
          // The clock's own mark says how urgent it is.
          isUrgent: true, status: null, tab: "reporting",
        }];
      }
      return canManage && duty.needsDecision ? [{
        id: `reporting-${duty.law}`, label: t("reporting.doesItApply", { law: lawName(duty.law) }), detail: t("decisionPending"),
        isUrgent: true, tab: "reporting",
      }] : [];
    }),
    ...(decisions?.authorityNotificationDecision === "pending"
      ? [{ id: "authority", label: t("authorityNotificationDecision"), detail: t("decisionPending"), isUrgent: true, tab: "breach" as const }] : []),
    ...(decisions?.dataSubjectsNotificationDecision === "pending"
      ? [{ id: "subjects", label: t("dataSubjectsNotificationDecision"), detail: t("decisionPending"), isUrgent: true, tab: "breach" as const }] : []),
    ...(incident.isExercise && !incident.exercise
      ? [{ id: "exercise", label: t("incidentOutcome.exerciseNeedsRecord"), detail: t("theExerciseCannotCloseWithoutItsRecord"), isUrgent: true, tab: "exercise" as const }] : []),
    ...(incident.isExercise && incident.state === "closed" && incident.exercise && !incident.exercise.approval
      ? [{ id: "approval", label: t("approval"), detail: t("someoneOtherThanTheOwnerApproves"), isUrgent: false, tab: "exercise" as const }] : []),
    ...[...open].sort((a, b) => Number(b.overdue) - Number(a.overdue)).map((item) => ({
      id: item.id,
      label: item.title,
      detail: item.dueOn ? <>{t("due")} <DateText value={item.dueOn} /></> : undefined,
      isUrgent: item.overdue,
      status: item.overdue ? t("incidentOutcome.followUpsOverdueLabel") : undefined,
      tab: "details" as const,
    })),
  ];
  if (points.length === 0) return null;
  return (
    <OutcomeSection title={t("incidentOutcome.stillOpen")}>
      <Rows aria-label={t("incidentOutcome.stillOpen")}>
        {points.map(({ id, label, detail, isUrgent, status, tab }) => (
          <ListRow
            key={id}
            title={label}
            status={status !== null && <StatusMark form={isUrgent ? "attention" : "progress"} label={status ?? t(isUrgent ? "incidentOutcome.needsAttention" : "incidentOutcome.open")} />}
            meta={detail && <Text type="supporting" color="secondary">{detail}</Text>}
            href={hrefOf(tab)}
            onActivate={() => onSelectTab(tab)}
          />
        ))}
      </Rows>
    </OutcomeSection>
  );
}
