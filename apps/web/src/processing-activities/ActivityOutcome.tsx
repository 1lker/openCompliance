import { useTranslation } from "react-i18next";
import { OutcomePanel, OutcomeSteps, type OutcomeStep } from "../ui/layout/OutcomePanel";
import { inOrderOfEvents } from "../ui/layout/outcomeStepOrder";
import { personName } from "../ui/Person";
import { activityOpening } from "./openingSentence";
import type { ProcessingActivityRecordTab } from "./route";
import { effectiveDpiaStatus, isApprovedDpiaDecision, matchingCurrentDpia, type ProcessingActivityDetail } from "./types";

/** What a processing activity still needs and where its DPIA and review stand, first on its record page. */
export function ActivityOutcome({ detail, onSelectTab }: {
  detail: ProcessingActivityDetail;
  onSelectTab: (tab: ProcessingActivityRecordTab) => void;
}) {
  const { t } = useTranslation("privacy");
  const { activity, latestScreening } = detail;
  const { strong, calm } = activityOpening(detail);
  const isActive = activity.status === "active";
  const dpia = matchingCurrentDpia(latestScreening, detail.latestDpia);
  const status = effectiveDpiaStatus(activity.dpiaStatus, dpia);
  const isApproved = dpia !== null && isApprovedDpiaDecision(dpia.decision);
  const isLate = activity.reviewState === "overdue";
  const assessment: OutcomeStep["target"] = { onSelect: () => onSelectTab("dpia") };

  const screening: OutcomeStep[] = latestScreening
    ? [{
      key: "screening", label: t("processing.screening"), target: assessment,
      state: activity.dpiaScreeningStale && isActive ? "now" : "done",
      date: latestScreening.screenedAt,
      note: activity.dpiaScreeningStale ? t("processing.rescreen") : personName(latestScreening.screenedBy),
    }]
    : isActive ? [{ key: "screening", label: t("processing.screening"), state: "now", note: t("processing.assessmentStatus.unscreened"), target: assessment }]
      : [];
  const decision: OutcomeStep[] = status === "completed" || isApproved
    ? [{ key: "dpia", label: t("processing.dpia"), state: "done", date: dpia?.decidedAt, note: dpia ? personName(dpia.approver) : undefined, target: assessment }]
    : status === "required" && isActive
      ? [{
        key: "dpia", label: t("processing.dpia"), state: "now", date: dpia?.decidedAt,
        note: t(dpia ? `processing.decisions.${dpia.decision}` : "processing.assessmentStatus.required"), target: assessment,
      }]
      : [];
  const steps = inOrderOfEvents([
    {
      key: "created", label: t("processing.change.created"), state: "done", date: activity.createdAt,
      note: personName(activity.createdBy), target: { onSelect: () => onSelectTab("revisions") },
    },
    ...screening,
    ...decision,
    ...(activity.lastReviewedOn ? [{
      key: "reviewed", label: t("processing.lastReviewed"), state: "done" as const, date: activity.lastReviewedOn,
    }] : []),
    ...(isActive && activity.nextReviewDueOn ? [{
      key: "next", label: t("processing.nextReview"), state: isLate ? "late" as const : "todo" as const, date: activity.nextReviewDueOn,
      note: isLate ? t("processing.review.overdue") : undefined,
    }] : []),
    ...(activity.change === "retired" ? [{
      key: "retired", label: t("processing.status.retired"), state: "done" as const, date: activity.revisedAt, note: personName(activity.revisedBy),
    }] : []),
  ]);
  return (
    <OutcomePanel lead={strong} rest={calm.join(" ") || undefined}>
      <OutcomeSteps label={t("processing.opening.steps")} steps={steps} />
    </OutcomePanel>
  );
}
