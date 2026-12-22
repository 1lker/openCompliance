import { translate, inlineCount } from "../i18n/auditEngagements";
import { useTranslation } from "react-i18next";
import { InlineFacts } from "../ui/layout";
import { SegmentedBar, type BarSegment } from "../ui/SegmentedBar";
import type { ReviewKindSummary, ReviewSummary } from "./types";

function formatKindSummary(entry: ReviewKindSummary): string {
  const base = translate(`counts.${entry.kind}`, { count: entry.total, value: inlineCount(entry.total) });
  const states: string[] = [];
  if (entry.accepted > 0) states.push(translate("acceptedAccepted", { accepted: inlineCount(entry.accepted) }));
  if (entry.flagged > 0) states.push(translate("flaggedFlagged", { flagged: inlineCount(entry.flagged) }));
  if (entry.notProvided > 0) states.push(translate("notprovidedNotProvided", { notProvided: inlineCount(entry.notProvided) }));
  return states.length > 0 ? translate("reviewSummaryWithStates", { base, states: states.join(", ") }) : base;
}

/**
 * What the audit team decided on everything pinned, as the bar of the record's outcome panel, with the breakdown by
 * evidence kind when there is more than one kind (one kind would repeat the totals).
 */
export function EngagementReviewShare({ summary }: { summary: ReviewSummary }) {
  const { t: auditT } = useTranslation("audit-engagements");
  const byKind = summary.byKind ?? [];
  const segments: BarSegment[] = [
    { label: auditT("accepted"), count: summary.accepted, variant: "success" },
    { label: auditT("flagged"), count: summary.flagged, variant: "error" },
    { label: auditT("notProvided"), count: summary.notProvided, variant: "info" },
    { label: auditT("waitingForReview"), count: summary.waitingForReview, variant: "neutral" },
  ];
  return (
    <>
      <SegmentedBar
        isLead
        tone="solid"
        total={summary.accepted + summary.flagged + summary.notProvided + summary.waitingForReview}
        segments={segments}
      />
      {byKind.length > 1 && <InlineFacts items={byKind.map(formatKindSummary)} />}
    </>
  );
}
