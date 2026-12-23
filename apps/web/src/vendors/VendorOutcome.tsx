import { useTranslation } from "react-i18next";
import { OutcomePanel, OutcomeSteps, type OutcomeStep } from "../ui/layout/OutcomePanel";
import { inOrderOfEvents } from "../ui/layout/outcomeStepOrder";
import { personName } from "../ui/Person";
import { SegmentedBar } from "../ui/SegmentedBar";
import { countFindings, vendorOpening } from "./openingSentence";
import type { VendorDetail } from "./transport";

/** A bar with one part only repeats the sentence above it. */
const BAR_PARTS_MIN = 2;

/** What the last review of a vendor came to, where its findings stand and when it is due again, first on its record page. */
export function VendorOutcome({ detail, onOpenDetails }: { detail: VendorDetail; onOpenDetails: () => void }) {
  const { t } = useTranslation("vendors");
  const { vendor, reviews } = detail;
  const { strong, calm } = vendorOpening(detail);
  const findings = countFindings(reviews.flatMap((review) => review.findings));
  const segments = [
    { label: t("opening.overdueFindings"), count: findings.overdue, variant: "error" as const },
    { label: t("opening.openFindings"), count: findings.open, variant: "info" as const },
    { label: t("opening.closedFindings"), count: findings.closed, variant: "success" as const },
  ].filter((segment) => segment.count > 0);
  const latest = reviews[0];
  const isLate = vendor.reviewState === "overdue";
  const steps: OutcomeStep[] = [
    ...(vendor.approvedOn ? [{
      key: "approved", label: t("approved"), state: "done" as const, date: vendor.approvedOn,
      note: vendor.approvedBy ? personName(vendor.approvedBy) : undefined, target: { onSelect: onOpenDetails },
    }] : []),
    ...(vendor.lastReviewedOn ? [{
      key: "reviewed", label: t("lastReviewed"), state: "done" as const, date: vendor.lastReviewedOn,
      note: latest ? personName(latest.reviewer) : undefined,
    }] : []),
    ...(vendor.status === "ended" ? (vendor.endedOn ? [{
      key: "ended", label: t("ended"), state: "done" as const, date: vendor.endedOn, target: { onSelect: onOpenDetails },
    }] : []) : vendor.nextReviewOn ? [{
      key: "next", label: t("nextReview"), state: isLate ? "late" as const : "todo" as const, date: vendor.nextReviewOn,
      note: isLate ? t("opening.late") : undefined,
    }] : []),
  ];
  return (
    <OutcomePanel lead={strong} rest={calm.join(" ") || undefined}>
      {segments.length >= BAR_PARTS_MIN && (
        <SegmentedBar isLead tone="solid" total={findings.overdue + findings.open + findings.closed} segments={segments} />
      )}
      {steps.length > 0 && <OutcomeSteps label={t("opening.steps")} steps={inOrderOfEvents(steps)} />}
    </OutcomePanel>
  );
}
