import { AlertDialog } from "@astryxdesign/core/AlertDialog";
import { Button } from "@astryxdesign/core/Button";
import { List, ListItem } from "@astryxdesign/core/List";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { Text } from "@astryxdesign/core/Text";
import { useState, type Ref } from "react";
import { useIsNarrow } from "../my-work/useIsNarrow";
import { memberInSentence, memberLabel } from "../people/personRecord";
import { DateText } from "../ui/DateText";
import { Person } from "../ui/Person";
import { Region } from "../ui/Region";
import { isOpenEnded, NO_END_DATE } from "../ui/format";
import type { AuditEngagement, EngagementReviewer } from "./types";

function reviewerSupport(reviewer: EngagementReviewer, currentMemberId: string) {
  if (reviewer.removedAt) {
    return (
      <>
        Removed on <DateText value={reviewer.removedAt} />
        {reviewer.removedByDisplayName ? ` by ${reviewer.removedByDisplayName}` : ""}
      </>
    );
  }
  return [
    reviewer.memberId === currentMemberId ? "You" : null,
    reviewer.lead ? "Lead" : null,
    reviewer.signedIn ? null : "Invited, not signed in yet",
  ].filter(Boolean).join(" · ") || undefined;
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
}: {
  engagement: AuditEngagement;
  reviewers: readonly EngagementReviewer[];
  currentMemberId: string;
  canManage: boolean;
  busy: boolean;
  inviteButtonRef?: Ref<HTMLButtonElement>;
  onInvite?: () => void;
  onRemove: (reviewer: EngagementReviewer) => Promise<boolean>;
}) {
  const [removing, setRemoving] = useState<EngagementReviewer>();
  const narrow = useIsNarrow();
  const ordered = [...reviewers].sort((left, right) =>
    Number(left.removedAt !== null) - Number(right.removedAt !== null)
    || Number(right.lead) - Number(left.lead)
    || memberLabel(left).localeCompare(memberLabel(right)));

  const accessDescription = engagement.accessStartsOn && engagement.accessEndsOn
    ? isOpenEnded(engagement.accessEndsOn)
      ? <>Access from <DateText value={engagement.accessStartsOn} /> · {NO_END_DATE}</>
      : <>Access <DateText value={engagement.accessStartsOn} /> – <DateText value={engagement.accessEndsOn} /></>
    : "No access window";

  const inviteAction = canManage && onInvite ? (
    <Button
      ref={inviteButtonRef}
      label="Invite reviewer"
      variant="secondary"
      width={narrow ? "100%" : undefined}
      onClick={onInvite}
    />
  ) : undefined;

  return (
    <Region
      title="Audit team"
      headingId="audit-team-heading"
      level={2}
      description={accessDescription}
      actions={!narrow ? inviteAction : undefined}
    >
      {narrow && inviteAction}
      {ordered.length === 0 ? (
        <Text as="p" color="secondary">
          {canManage ? "No reviewers yet. Invite the audit firm's reviewers to this engagement." : "No reviewers yet."}
        </Text>
      ) : (
        <List hasDividers edge="flush" aria-labelledby="audit-team-heading">
          {ordered.map((reviewer) => (
            <ListItem
              key={reviewer.memberId}
              label={(
                <Person
                  person={{ id: reviewer.memberId, displayName: reviewer.displayName ?? "", active: true }}
                  secondary={reviewerSupport(reviewer, currentMemberId)}
                  inline
                />
              )}
              endContent={canManage && reviewer.removedAt === null ? (
                <MoreMenu
                  label={`Actions for ${memberInSentence(reviewer)}`}
                  size="lg"
                  alignment="end"
                  items={[{ label: "Remove reviewer", variant: "destructive", onClick: () => setRemoving(reviewer) }]}
                />
              ) : undefined}
            />
          ))}
        </List>
      )}
      <AlertDialog
        isOpen={Boolean(removing)}
        onOpenChange={(open) => { if (!open && !busy) setRemoving(undefined); }}
        title={removing ? `Remove ${memberInSentence(removing)} from ${engagement.title}?` : "Remove reviewer?"}
        description="They lose access to this engagement now. Their recorded dispositions stay."
        actionLabel="Remove reviewer"
        actionVariant="destructive"
        isActionLoading={busy}
        onAction={() => {
          if (!removing) return;
          void onRemove(removing).then((done) => { if (done) setRemoving(undefined); });
        }}
      />
    </Region>
  );
}
