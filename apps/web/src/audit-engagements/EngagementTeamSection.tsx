import { AlertDialog } from "@astryxdesign/core/AlertDialog";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useState } from "react";
import { formatDate } from "../ui/format";
import { DateText } from "../ui/DateText";
import { Person } from "../ui/Person";
import type { AuditEngagement, EngagementReviewer } from "./types";

export function reviewerName(reviewer: EngagementReviewer) {
  return reviewer.displayName?.trim() || reviewer.memberId;
}

function reviewerSupport(reviewer: EngagementReviewer, currentMemberId: string) {
  if (reviewer.removedAt) {
    return `Removed on ${formatDate(reviewer.removedAt)}${reviewer.removedByDisplayName ? ` by ${reviewer.removedByDisplayName}` : ""}`;
  }
  return [
    reviewer.memberId === currentMemberId ? "You" : null,
    reviewer.lead ? "Lead" : null,
    reviewer.signedIn ? null : "Invited, not signed in yet",
  ].filter(Boolean).join(" · ") || undefined;
}

/** The audit team: one row per reviewer, current first, with the operator's row actions in a menu. */
export function EngagementTeamSection({ engagement, reviewers, currentMemberId, canManage, busy, onRemove }: {
  engagement: AuditEngagement;
  reviewers: readonly EngagementReviewer[];
  currentMemberId: string;
  canManage: boolean;
  busy: boolean;
  onRemove: (reviewer: EngagementReviewer) => Promise<boolean>;
}) {
  const [removing, setRemoving] = useState<EngagementReviewer>();
  const ordered = [...reviewers].sort((left, right) =>
    Number(left.removedAt !== null) - Number(right.removedAt !== null)
    || Number(right.lead) - Number(left.lead)
    || reviewerName(left).localeCompare(reviewerName(right)));

  return (
    <VStack as="section" gap={3} aria-labelledby="audit-team-heading">
      <VStack gap={1}>
        <Heading level={3} id="audit-team-heading">Audit team</Heading>
        <Text type="supporting" color="secondary">
          {engagement.accessStartsOn && engagement.accessEndsOn
            ? <>Access <DateText value={engagement.accessStartsOn} /> – <DateText value={engagement.accessEndsOn} /></>
            : "No access window"}
        </Text>
      </VStack>
      {ordered.length === 0 ? (
        <Text as="p" color="secondary">
          {canManage ? "No reviewers yet. Invite the audit firm's reviewers to this engagement." : "No reviewers yet."}
        </Text>
      ) : (
        <ul className="engagements-team-list" aria-labelledby="audit-team-heading">
          {ordered.map((reviewer) => (
            <li key={reviewer.memberId} className="engagements-team-row">
              <HStack gap={2} justify="between" vAlign="center">
                <Person
                  person={{ id: reviewer.memberId, displayName: reviewer.displayName ?? "", active: true }}
                  secondary={reviewerSupport(reviewer, currentMemberId)}
                />
                {canManage && reviewer.removedAt === null && (
                  <MoreMenu
                    label={`Actions for ${reviewerName(reviewer)}`}
                    size="lg"
                    alignment="end"
                    items={[{ label: "Remove reviewer", variant: "destructive", onClick: () => setRemoving(reviewer) }]}
                  />
                )}
              </HStack>
            </li>
          ))}
        </ul>
      )}
      <AlertDialog
        isOpen={Boolean(removing)}
        onOpenChange={(open) => { if (!open && !busy) setRemoving(undefined); }}
        title={removing ? `Remove ${reviewerName(removing)} from ${engagement.title}?` : "Remove reviewer?"}
        description="They lose access to this engagement now. Their recorded dispositions stay."
        actionLabel="Remove reviewer"
        actionVariant="destructive"
        isActionLoading={busy}
        onAction={() => {
          if (!removing) return;
          void onRemove(removing).then((done) => { if (done) setRemoving(undefined); });
        }}
      />
    </VStack>
  );
}
