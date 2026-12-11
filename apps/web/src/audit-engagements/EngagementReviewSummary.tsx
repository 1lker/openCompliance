import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { Facts, InlineFacts, TightStack } from "../ui/layout";
import { Region } from "../ui/Region";
import type { ReviewEvidenceKind, ReviewKindSummary, ReviewSummary } from "./types";

const KIND_LABELS: Record<ReviewEvidenceKind, readonly [singular: string, plural: string]> = {
  check: ["check", "checks"],
  report: ["external report", "external reports"],
  policy: ["policy", "policies"],
  policy_roster: ["policy roster", "policy rosters"],
  document_version: ["document", "documents"],
  evidence_request_upload: ["evidence upload", "evidence uploads"],
  control: ["control", "controls"],
  manual_evidence: ["manual evidence item", "manual evidence items"],
  prowler_evidence: ["Prowler result", "Prowler results"],
  applicability_statement: ["applicability statement", "applicability statements"],
  iso27001_soa: ["ISO 27001 SoA", "ISO 27001 SoAs"],
  risk: ["risk", "risks"],
  risk_snapshot: ["risk snapshot", "risk snapshots"],
};

function formatKindSummary(entry: ReviewKindSummary): string {
  const [singular, plural] = KIND_LABELS[entry.kind];
  const base = `${entry.total} ${entry.total === 1 ? singular : plural}`;
  const states: string[] = [];
  if (entry.accepted > 0) states.push(`${entry.accepted} accepted`);
  if (entry.flagged > 0) states.push(`${entry.flagged} flagged`);
  if (entry.notProvided > 0) states.push(`${entry.notProvided} not provided`);
  return states.length > 0 ? `${base} (${states.join(", ")})` : base;
}

/**
 * Engagement-wide review-state summary rendered above the active engagement section: counts across
 * every pinned reviewable evidence kind from the engagement's feedback ledger, plus a compact
 * breakdown by evidence kind.
 */
export function EngagementReviewSummary({ summary }: { summary: ReviewSummary }) {
  const byKind = summary.byKind ?? [];
  return (
    <Region title="Review summary" headingId="engagement-review-summary-heading" level={2}>
      <TightStack>
        <Facts placement="page">
          <MetadataListItem label="Accepted">
            <Text hasTabularNumbers>{summary.accepted}</Text>
          </MetadataListItem>
          <MetadataListItem label="Waiting for review">
            <Text hasTabularNumbers>{summary.waitingForReview}</Text>
          </MetadataListItem>
          <MetadataListItem label="Flagged">
            <Text hasTabularNumbers>{summary.flagged}</Text>
          </MetadataListItem>
          <MetadataListItem label="Not provided">
            <Text hasTabularNumbers>{summary.notProvided}</Text>
          </MetadataListItem>
        </Facts>
        {byKind.length > 0 && (
          <InlineFacts items={byKind.map(formatKindSummary)} />
        )}
      </TightStack>
    </Region>
  );
}
