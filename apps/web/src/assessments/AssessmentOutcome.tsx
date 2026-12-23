import { useTranslation } from "react-i18next";
import { OutcomePanel, OutcomeSteps, type OutcomeStep } from "../ui/layout/OutcomePanel";
import { personName } from "../ui/Person";
import { SegmentedBar } from "../ui/SegmentedBar";
import { assessmentOpening, isReviewLate } from "./openingSentence";
import type { Kind, Version } from "./queries";

/** A bar with one part only repeats the sections below it. */
const BAR_PARTS_MIN = 2;

/** One step alone is not a course of events: a replaced version has only its decision, which the facts date. */
const STEPS_MIN = 2;

/** The section with the decision, its reasons and the residual risk. */
export const ASSESSMENT_RESULT_ID = "assessment-result";

/** What an assessment came to, how severe its risks to people are and when it is due again, first on its record page. */
export function AssessmentOutcome({ kind, row }: { kind: Kind; row: Version }) {
  const { t } = useTranslation("privacy");
  const { fields, approver } = row;
  const { strong, calm } = assessmentOpening(kind, row);
  const harms = fields.harms ?? [];
  const segments = [
    { label: t("assessment.opening.highSeverity"), count: harms.filter((harm) => harm.severity === "high").length, variant: "error" as const },
    { label: t("assessment.opening.mediumSeverity"), count: harms.filter((harm) => harm.severity === "medium").length, variant: "warning" as const },
    { label: t("assessment.opening.lowSeverity"), count: harms.filter((harm) => harm.severity === "low").length, variant: "neutral" as const },
  ].filter((segment) => segment.count > 0);
  const isApproved = fields.status === "approved";
  const isLate = isReviewLate(row);
  const steps: OutcomeStep[] = [
    {
      key: "decision", label: t("assessment.opening.decision"), target: { sectionId: ASSESSMENT_RESULT_ID },
      ...(isApproved
        ? { state: "done" as const, date: fields.approvalDate, note: approver ? personName(approver) : undefined }
        : { state: "now" as const, note: t(`assessment.${fields.status}`) }),
    },
    // A replaced version is not reviewed again: the newer one is.
    ...(row.superseded ? [] : [{
      key: "review", label: t("assessment.reviewDate"), state: isLate ? "late" as const : "todo" as const, date: fields.reviewDate,
      note: fields.reviewDate ? undefined : t("assessment.unscheduled"),
    }]),
  ];
  return (
    <OutcomePanel lead={strong} rest={calm.join(" ") || undefined}>
      {segments.length >= BAR_PARTS_MIN && <SegmentedBar isLead tone="solid" total={harms.length} segments={segments} />}
      {steps.length >= STEPS_MIN && <OutcomeSteps label={t("assessment.opening.steps")} steps={steps} />}
    </OutcomePanel>
  );
}
