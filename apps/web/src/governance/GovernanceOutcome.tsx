import { useTranslation } from "react-i18next";
import { OutcomePanel, OutcomeSteps, type OutcomeStep } from "../ui/layout/OutcomePanel";
import type { Revision } from "./api";
import { governanceOpening } from "./openingSentence";

/** Where an obligation, an AI system or a process stands, first on its page: one sentence, then its last and its next review. */
export function GovernanceOutcome({ record, shared }: { record: Revision; shared: boolean }) {
  const { t } = useTranslation("policies-risks-checks", { keyPrefix: "registers" });
  const { strong, calm } = governanceOpening(record, shared);
  const { details, reviewState } = record;
  const isLate = reviewState === "overdue";
  const steps: OutcomeStep[] = details && details.status !== "retired" ? [
    details.lastReviewed
      ? { key: "last", label: t("lastReviewed"), state: "done", date: details.lastReviewed }
      : { key: "last", label: t("lastReviewed"), state: "todo", note: t("notRecorded") },
    details.nextReview
      ? {
        key: "next", label: t("nextReview"), state: isLate ? "late" : reviewState === "due_today" ? "now" : "todo",
        date: details.nextReview, note: isLate ? t("overdue") : undefined,
      }
      : { key: "next", label: t("nextReview"), state: "todo", note: t("unscheduled") },
  ] : [];
  return (
    <OutcomePanel lead={strong} rest={calm.join(" ") || undefined}>
      {steps.length > 0 && <OutcomeSteps label={t("opening.steps")} steps={steps} />}
    </OutcomePanel>
  );
}
