import type { TFunction } from "i18next";
import { useTranslation } from "react-i18next";
import { formatCount } from "../ui/format";
import { OutcomePanel } from "../ui/layout/OutcomePanel";
import { SegmentedBar, type BarSegment } from "../ui/SegmentedBar";
import type { ProwlerScanImportSummary, ProwlerScopeAssessmentView } from "./prowlerRecordTransport";

type Say = TFunction<"security-operations">;

/** What the scan found, the worst first. */
function findings(t: Say, scan: ProwlerScanImportSummary): string {
  const { findingCount, failedCount, insufficientEvidenceCount, passedCount } = scan;
  const of = (count: number) => ({ count: findingCount, value: formatCount(count), total: formatCount(findingCount) });
  if (findingCount === 0) return t("prowler.say.noFindings");
  if (failedCount > 0) return t("prowler.say.failed", of(failedCount));
  if (insufficientEvidenceCount > 0) return t("prowler.say.insufficient", of(insufficientEvidenceCount));
  return t("prowler.say.passed", of(passedCount));
}

/** How much of the expected scope the scan covered, or that nobody has said what it should cover. */
function scope(t: Say, assessments: readonly ProwlerScopeAssessmentView[]): string {
  if (assessments.length === 0) return t("prowler.say.noScope");
  const missing = assessments.filter((item) => item.assessmentState !== "assessed").length;
  return missing === 0 ? t("prowler.say.scopeAssessed") : t("prowler.say.scopeMissing", {
    count: assessments.length, value: formatCount(missing), total: formatCount(assessments.length),
  });
}

/** The first thing on a scan's page: what it found, then what it was expected to cover and did not. */
export function ProwlerScanOutcome({ scan, scopeAssessments }: {
  scan: ProwlerScanImportSummary;
  scopeAssessments: readonly ProwlerScopeAssessmentView[];
}) {
  const { t } = useTranslation("security-operations");
  const parts: BarSegment[] = [
    { label: t("prowler.fail"), count: scan.failedCount, variant: "error" },
    { label: t("prowler.insufficient"), count: scan.insufficientEvidenceCount, variant: "info" },
    { label: t("prowler.pass"), count: scan.passedCount, variant: "success" },
  ];
  const segments = parts.filter(({ count }) => count > 0);
  // A suppressed finding keeps the verdict the report gives it, so it is counted in the bar too.
  const suppressed = scan.mutedCount > 0 && t("prowler.say.suppressed", { count: scan.mutedCount, value: formatCount(scan.mutedCount) });
  return (
    <OutcomePanel isSlim lead={findings(t, scan)} rest={[suppressed, scope(t, scopeAssessments)].filter(Boolean).join(" ")}>
      {segments.length > 0 && <SegmentedBar isLead tone="solid" total={scan.findingCount} segments={segments} />}
    </OutcomePanel>
  );
}
