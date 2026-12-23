import { translate } from "../i18n/auditEngagements";
import { translate as adminText } from "../i18n/workspaceAdmin";
import { useTranslation } from "react-i18next";
import { Button } from "@astryxdesign/core/Button";
import { ListItem } from "@astryxdesign/core/List";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { useState, type Ref } from "react";
import { linkActionLabel } from "../members/signInLinkText";
import { memberInSentence, memberLabel } from "../people/personRecord";
import { DateText } from "../ui/DateText";
import { Rows } from "../ui/layout";
import { ConfirmDialog } from "../ui/overlay/Dialogs";
import { Person } from "../ui/Person";
import { Region } from "../ui/Region";
import { wasInvited } from "./helpers";
import type { AuditEngagement, EngagementReviewer } from "./types";
import { EmptyState } from "../ui/states";

function reviewerSupport(reviewer: EngagementReviewer) {
  if (reviewer.removedAt) {
    return (
      <>{translate("removedOn")} <DateText value={reviewer.removedAt} />
        {reviewer.removedByDisplayName ? translate("byRemovedByDisplayName", { removedByDisplayName: reviewer.removedByDisplayName }) : ""}
      </>
    );
  }
  return [
    reviewer.lead ? translate("lead") : null,
    reviewer.signedIn ? translate("signedIn")
      : wasInvited(reviewer) ? translate("invitedNotSignedInYet") : adminText("members.notSignedIn"),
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
  onNewLink,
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
  /** Issues a reviewer's new one-time sign-in link; absent for a reader who may not change members. */
  onNewLink?: (reviewer: EngagementReviewer) => void;
  /** Something sits right above the region (the review summary): keep the title drawn unless an action row separates it. */
  hasContentAbove?: boolean;
}) {
  const { t: auditT } = useTranslation("audit-engagements");
  const [removing, setRemoving] = useState<EngagementReviewer>();
  const ordered = [...reviewers].sort((left, right) =>
    Number(left.removedAt !== null) - Number(right.removedAt !== null)
    || Number(right.lead) - Number(left.lead)
    || memberLabel(left).localeCompare(memberLabel(right)));

  const inviteAction = canManage && onInvite ? (
    <Button
      ref={inviteButtonRef}
      label={auditT("inviteReviewer")}
      variant="secondary"
      onClick={onInvite}
    />
  ) : undefined;

  return (
    <Region
      title={auditT("auditTeam")}
      headingId="audit-team-heading"
      level={2}
      isTitleHidden={!hasContentAbove && !inviteAction}
      actions={inviteAction}
    >
      {ordered.length === 0 ? (
        <EmptyState variant="first-use">
          {canManage ? auditT("noReviewersYetInviteTheAuditFirmSReviewers") : auditT("noReviewersYet")}
        </EmptyState>
      ) : (
        <Rows aria-labelledby="audit-team-heading">
          {ordered.map((reviewer) => (
            <ListItem
              key={reviewer.memberId}
              label={(
                <Person
                  person={{ id: reviewer.memberId, displayName: reviewer.displayName ?? "", active: true }}
                  markers={!reviewer.removedAt && reviewer.memberId === currentMemberId ? auditT("you") : undefined}
                  secondary={reviewerSupport(reviewer)}
                  inline
                />
              )}
              endContent={canManage && reviewer.removedAt === null ? (
                <MoreMenu
                  label={auditT("actionsForReviewer", { reviewer: memberInSentence(reviewer) })}
                  alignment="end"
                  items={[
                    ...(onNewLink && !reviewer.signsInWithProvider ? [
                      {
                        label: linkActionLabel({ signedIn: reviewer.signedIn, invitationIssued: wasInvited(reviewer) }),
                        isDisabled: busy,
                        onClick: () => onNewLink(reviewer),
                      },
                      { type: "divider" as const },
                    ] : []),
                    { label: auditT("removeReviewer"), variant: "destructive" as const, onClick: () => setRemoving(reviewer) },
                  ]}
                />
              ) : undefined}
            />
          ))}
        </Rows>
      )}
      <ConfirmDialog
        isOpen={Boolean(removing)}
        onClose={() => setRemoving(undefined)}
        title={removing ? auditT("removeRemovingFromTitle", { removing: memberInSentence(removing), title: engagement.title }) : auditT("removeReviewer2")}
        description={auditT("theyLoseAccessToThisEngagementNowTheirRecorded")}
        actionLabel={auditT("removeReviewer")}
        isBusy={busy}
        onConfirm={() => {
          if (!removing) return;
          void onRemove(removing).then((done) => { if (done) setRemoving(undefined); });
        }}
      />
    </Region>
  );
}
