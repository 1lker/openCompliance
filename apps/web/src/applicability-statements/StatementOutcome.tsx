import { useTranslation } from "react-i18next";
import { formatCount } from "../ui/format";
import { OutcomePanel } from "../ui/layout/OutcomePanel";
import { SegmentedBar } from "../ui/SegmentedBar";
import type { StatementStanding } from "./transport";

/** What the statement says as a whole, first on its page: how many applicable controls it records as implemented. */
export function StatementOutcome({ standing }: { standing: StatementStanding }) {
  const { t } = useTranslation("audit-review");
  const { excluded, implemented, inProgress, notImplemented, notRecorded } = standing;
  const applicable = implemented + inProgress + notImplemented + notRecorded;
  const excludedText = excluded > 0 ? t("statementExcluded", { count: excluded, total: formatCount(excluded) }) : undefined;
  if (applicable === 0) return <OutcomePanel isSlim lead={t("statementNothingApplies")} />;
  // A statement without a single status says so: "0 of 12 implemented" would claim an answer nobody gave.
  if (notRecorded === applicable) return <OutcomePanel isSlim lead={t("statementNoStatus")} rest={excludedText} />;
  return (
    <OutcomePanel
      lead={t("statementImplemented", { count: applicable, met: formatCount(implemented), total: formatCount(applicable) })}
      rest={excludedText}
    >
      <SegmentedBar
        isLead
        tone="solid"
        total={applicable}
        segments={[
          { label: t("implemented"), count: implemented, variant: "success" as const },
          { label: t("inProgress"), count: inProgress, variant: "info" as const },
          { label: t("notImplemented"), count: notImplemented, variant: "warning" as const },
          { label: t("statementStatusNotRecorded"), count: notRecorded, variant: "neutral" as const },
        ].filter((segment) => segment.count > 0)}
      />
    </OutcomePanel>
  );
}
