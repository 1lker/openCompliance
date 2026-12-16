import { translate, inlineCount } from "../i18n/auditEngagements";
import { useTranslation } from "react-i18next";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { Facts, InlineFacts, TightStack } from "../ui/layout";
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
  return (
    <Region title={auditT("reviewSummary")} headingId="engagement-review-summary-heading" level={2}>
      <TightStack>
        <Facts placement="page">
          <MetadataListItem label={auditT("accepted")}>
            <Text hasTabularNumbers>{inlineCount(summary.accepted)}</Text>
          </MetadataListItem>
          <MetadataListItem label={auditT("waitingForReview")}>
            <Text hasTabularNumbers>{inlineCount(summary.waitingForReview)}</Text>
          </MetadataListItem>
          <MetadataListItem label={auditT("flagged")}>
            <Text hasTabularNumbers>{inlineCount(summary.flagged)}</Text>
          </MetadataListItem>
          <MetadataListItem label={auditT("notProvided")}>
            <Text hasTabularNumbers>{inlineCount(summary.notProvided)}</Text>
          </MetadataListItem>
        </Facts>
        {byKind.length > 0 && (
          <InlineFacts items={byKind.map(formatKindSummary)} />
        )}
      </TightStack>
    </Region>
  );
}
