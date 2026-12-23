import { useTranslation } from "react-i18next";
import { formatCount } from "../ui/format";
import { OutcomePanel, OutcomeSteps, type OutcomeStep } from "../ui/layout/OutcomePanel";
import { personName } from "../ui/personName";
import { managementReviewOpening } from "./openingSentence";
import type { ManagementReview, ManagementReviewAction } from "./types";

/** Where a management review stands, first on its record page: one sentence, then the meeting, the sign-off and its actions. */
export function ManagementReviewOutcome({ review, actions, isPinned, onOpenActions }: {
  review: ManagementReview;
  actions: readonly ManagementReviewAction[];
  isPinned: boolean;
  onOpenActions: () => void;
}) {
  const { t } = useTranslation("audit-review");
  const { strong, calm } = managementReviewOpening(review, actions, isPinned);
  const isCompleted = review.status === "completed";
  const done = actions.filter((action) => action.status !== "open").length;
  const steps: OutcomeStep[] = [
    {
      key: "meeting", label: t("opening.stepMeeting"), date: review.reviewDate,
      state: isCompleted ? "done" : review.overdue && !isPinned ? "late" : "now",
    },
    {
      key: "sign-off", label: t("opening.stepSignOff"), state: isCompleted ? "done" : "todo", date: review.completedAt,
      note: review.completedBy ? personName(review.completedBy) : undefined,
    },
  ];
  if (actions.length > 0) {
    steps.push({
      key: "actions", label: t("opening.stepActions"),
      state: done === actions.length ? "done" : !isPinned && actions.some((action) => action.overdue) ? "late" : "now",
      note: t("opening.actionsRatio", { done: formatCount(done), total: formatCount(actions.length) }),
      target: { onSelect: onOpenActions },
    });
  }
  return (
    <OutcomePanel lead={strong} rest={calm.join(" ") || undefined}>
      <OutcomeSteps label={t("opening.reviewSteps")} steps={steps} />
    </OutcomePanel>
  );
}
