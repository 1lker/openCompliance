import { Button } from "@astryxdesign/core/Button";
import { ListItem } from "@astryxdesign/core/List";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { Text } from "@astryxdesign/core/Text";
import { useState, type Ref } from "react";
import { memberInSentence, memberLabel } from "../people/personRecord";
import { DateText } from "../ui/DateText";
import { Rows } from "../ui/layout";
import { ConfirmDialog } from "../ui/overlay/Dialogs";
import { Person } from "../ui/Person";
import { Region } from "../ui/Region";
import type { AuditEngagement, EngagementReviewer } from "./types";

function reviewerSupport(reviewer: EngagementReviewer) {
  if (reviewer.removedAt) {
    return (
      <>
        Removed on <DateText value={reviewer.removedAt} />
        {reviewer.removedByDisplayName ? ` by ${reviewer.removedByDisplayName}` : ""}
      </>
    );
  }
  return [
    reviewer.lead ? "Lead" : null,
    reviewer.signedIn ? "Signed in" : "Invited, not signed in yet",
  ];
}

/** The audit team: one row per reviewer with inline relationship labels, and operator actions on the heading row and row menu. */
export function EngagementTeamSection({
  engagement,
  reviewers,
  currentMemberId,
  canManage,
  busy,
  inviteButtonRef,
  onInvite,
  onRemove,
  hasContentAbove = false,
}: {
  engagement: AuditEngagement;
  reviewers: readonly EngagementReviewer[];
  currentMemberId: string;
  canManage: boolean;
  busy: boolean;
  inviteButtonRef?: Ref<HTMLButtonElement>;
  onInvite?: () => void;
  onRemove: (reviewer: EngagementReviewer) => Promise<boolean>;
  /** Something sits right above the region (the review summary): keep the title drawn unless an action row separates it. */
  hasContentAbove?: boolean;
}) {
  const [removing, setRemoving] = useState<EngagementReviewer>();
  const ordered = [...reviewers].sort((left, right) =>
    Number(left.removedAt !== null) - Number(right.removedAt !== null)
    || Number(right.lead) - Number(left.lead)
    || memberLabel(left).localeCompare(memberLabel(right)));

  const inviteAction = canManage && onInvite ? (
    <Button
      ref={inviteButtonRef}
      label="Invite reviewer"
      variant="secondary"
      onClick={onInvite}
    />
  ) : undefined;

  return (
    <Region
      title="Audit team"
      headingId="audit-team-heading"
      level={2}
      isTitleHidden={!hasContentAbove || Boolean(inviteAction)}
      actions={inviteAction}
    >
      {ordered.length === 0 ? (
        <Text as="p" color="secondary">
          {canManage ? "No reviewers yet. Invite the audit firm's reviewers to this engagement." : "No reviewers yet."}
        </Text>
      ) : (
        <Rows aria-labelledby="audit-team-heading">
          {ordered.map((reviewer) => (
            <ListItem
              key={reviewer.memberId}
              label={(
                <Person
                  person={{ id: reviewer.memberId, displayName: reviewer.displayName ?? "", active: true }}
                  markers={!reviewer.removedAt && reviewer.memberId === currentMemberId ? "You" : undefined}
                  secondary={reviewerSupport(reviewer)}
                  inline
                />
              )}
              endContent={canManage && reviewer.removedAt === null ? (
                <MoreMenu
                  label={`Actions for ${memberInSentence(reviewer)}`}
                  alignment="end"
                  items={[{ label: "Remove reviewer", variant: "destructive", onClick: () => setRemoving(reviewer) }]}
                />
              ) : undefined}
            />
          ))}
        </Rows>
      )}
      <ConfirmDialog
        isOpen={Boolean(removing)}
        onClose={() => setRemoving(undefined)}
        title={removing ? `Remove ${memberInSentence(removing)} from ${engagement.title}?` : "Remove reviewer?"}
        description="They lose access to this engagement now. Their recorded dispositions stay."
        actionLabel="Remove reviewer"
        isBusy={busy}
        onConfirm={() => {
          if (!removing) return;
          void onRemove(removing).then((done) => { if (done) setRemoving(undefined); });
        }}
      />
    </Region>
  );
}
