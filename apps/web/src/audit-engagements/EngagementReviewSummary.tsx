import { translate, inlineCount } from "../i18n/auditEngagements";
import { useTranslation } from "react-i18next";
import { Text } from "@astryxdesign/core/Text";
import { InlineFacts, InlineRow, TightStack } from "../ui/layout";
import { StackedBar, type HomeSwatch } from "../ui/layout/HomeCards";
import { Region } from "../ui/Region";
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
 * Engagement-wide review-state summary rendered above the active engagement section: counts across
 * every pinned reviewable evidence kind from the engagement's feedback ledger, plus a compact
 * breakdown by evidence kind.
 */
export function EngagementReviewSummary({ summary }: { summary: ReviewSummary }) {
  const { t: auditT } = useTranslation("audit-engagements");
  const byKind = summary.byKind ?? [];
  const parts: { key: string; label: string; count: number; swatch: HomeSwatch }[] = [
    { key: "accepted", label: auditT("accepted"), count: summary.accepted, swatch: "passed" },
    { key: "waiting", label: auditT("waitingForReview"), count: summary.waitingForReview, swatch: "neutral" },
    { key: "flagged", label: auditT("flagged"), count: summary.flagged, swatch: "insufficient" },
    { key: "notProvided", label: auditT("notProvided"), count: summary.notProvided, swatch: "failed" },
  ];
  return (
    <Region title={auditT("reviewSummary")} headingId="engagement-review-summary-heading" level={2}>
      <TightStack>
        <StackedBar parts={parts.map(({ key, count, swatch }) => ({ key, count, swatch }))} />
        <InlineRow role="group" aria-label={auditT("reviewSummary")}>
          {parts.map((part) => (
            <span key={part.key} className="oc-home-stat-line">
              <span className="oc-home-swatch" data-swatch={part.swatch} aria-hidden />
              <Text hasTabularNumbers>{part.label} {inlineCount(part.count)}</Text>
            </span>
          ))}
        </InlineRow>
        {byKind.length > 0 && (
          <InlineFacts items={byKind.map(formatKindSummary)} />
        )}
      </TightStack>
    </Region>
  );
}
