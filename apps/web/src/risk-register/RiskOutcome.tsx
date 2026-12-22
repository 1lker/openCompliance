import { useTranslation } from "react-i18next";
import { OutcomePanel } from "../ui/layout/OutcomePanel";
import { SegmentedBar } from "../ui/SegmentedBar";
import { riskOpening } from "./openingSentence";
import type { Risk } from "./transport";

/** A bar with one part only repeats the sentence above it. */
const BAR_PARTS_MIN = 2;

/** What a risk came to and how far its treatment plan is, first on its record page. */
export function RiskOutcome({ risk }: { risk: Risk }) {
  const { t } = useTranslation("policies-risks-checks");
  const { strong, calm } = riskOpening(risk);
  const items = risk.treatmentItemCounts;
  const overdue = items?.overdue ?? 0;
  const segments = items ? [
    { label: t("risks.overdueItems"), count: overdue, variant: "error" as const },
    { label: t("risks.openItems"), count: Math.max(0, items.open + items.inProgress - overdue), variant: "info" as const },
    { label: t("risks.completedItems"), count: items.completed, variant: "success" as const },
  ].filter((segment) => segment.count > 0) : [];
  return (
    <OutcomePanel lead={strong} rest={calm.join(" ") || undefined}>
      {items && segments.length >= BAR_PARTS_MIN && (
        <SegmentedBar isLead tone="solid" total={items.total} segments={segments} />
      )}
    </OutcomePanel>
  );
}
