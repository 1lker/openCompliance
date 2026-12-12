import type { ISODateString } from "@astryxdesign/core/Calendar";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { useEffect, useState, type RefObject } from "react";
import { memberInSentence, memberLabel } from "../people/personRecord";
import { codePointLength } from "../shared/decoders";
import { TEXT_MAX } from "../shared/limits";
import { DateField } from "../ui/DateField";
import { clearToasts } from "../ui/feedback";
import { formatDate, isOpenEnded } from "../ui/format";
import { ConfirmDialog, FormDialog } from "../ui/overlay/Dialogs";
import { isValidIsoDate } from "./helpers";
import type { AuditEngagement, EngagementReviewer, ReviewSummary } from "./types";

export type EngagementDialog = "release" | "extend" | "reopen" | "complete" | "revoke";

/** The help under the reason of every engagement command that asks for one. */
export const REASON_DESCRIPTION = "Recorded in the activity log with your name.";

const REVOKE_NO_ACTIVE_REVIEWERS =
  "No reviewers currently have access; revoking closes this engagement permanently and keeps recorded work read-only.";

function joinNames(names: readonly string[]): string {
  const last = names.at(-1);
  if (last === undefined) return "";
  if (names.length === 1) return last;
  return `${names.slice(0, -1).join(", ")} and ${last}`;
}

function activeReviewersSorted(reviewers: readonly EngagementReviewer[]): EngagementReviewer[] {
  const activeByMemberId = new Map<string, EngagementReviewer>();
  for (const reviewer of reviewers) {
    if (reviewer.removedAt != null) continue;
    const existing = activeByMemberId.get(reviewer.memberId);
    if (!existing) {
      activeByMemberId.set(reviewer.memberId, reviewer);
    } else {
      const preferred = reviewer.lead && !existing.lead ? reviewer : existing;
      activeByMemberId.set(reviewer.memberId, {
        ...preferred,
        lead: existing.lead || reviewer.lead,
        signedIn: existing.signedIn || reviewer.signedIn,
      });
    }
  }
  return [...activeByMemberId.values()].sort(
    (left, right) =>
      Number(right.lead) - Number(left.lead)
      || memberLabel(left).localeCompare(memberLabel(right))
      || left.memberId.localeCompare(right.memberId),
  );
}

/** One-sentence consequence copy for revoking an engagement, matching its real state and active reviewers. */
export function revokeConsequence(
  engagement: AuditEngagement,
  reviewers?: readonly EngagementReviewer[],
): string {
  if (engagement.state === "completed") {
    return "Reviewer access already ended at completion; revoking permanently prevents reopening this engagement.";
  }
  if (engagement.state === "access_ended") {
    return "Reviewer access has already ended; revoking closes this engagement permanently so access cannot be extended.";
  }
  if (engagement.state === "draft") {
    if (reviewers === undefined) {
      return engagement.activeReviewers > 0
        ? "This draft has not been released; revoking cancels pending reviewer access and closes it permanently."
        : "This draft has not been released; revoking closes it permanently so it cannot be released.";
    }
    const activeNames = activeReviewersSorted(reviewers).map((reviewer) => memberInSentence(reviewer));
    return activeNames.length > 0
      ? `This draft has not been released; revoking cancels pending access for ${joinNames(activeNames)} and closes it permanently.`
      : "This draft has not been released; revoking closes it permanently so it cannot be released.";
  }
  if (engagement.state === "access_scheduled") {
    if (reviewers === undefined) {
      return engagement.activeReviewers > 0
        ? "Scheduled reviewer access is cancelled before it begins, and this engagement closes permanently."
        : "Scheduled access is cancelled before it begins, and this engagement closes permanently.";
    }
    const activeNames = activeReviewersSorted(reviewers).map((reviewer) => memberInSentence(reviewer));
    return activeNames.length > 0
      ? `Scheduled access for ${joinNames(activeNames)} is cancelled before it begins, and this engagement closes permanently.`
      : "Scheduled access is cancelled before it begins, and this engagement closes permanently.";
  }
  if (engagement.state === "reviewer_removed") {
    return REVOKE_NO_ACTIVE_REVIEWERS;
  }
  if (reviewers === undefined) {
    if (engagement.activeReviewers <= 0) return REVOKE_NO_ACTIVE_REVIEWERS;
    return "Every reviewer loses access now; recorded work stays read-only.";
  }
  const active = activeReviewersSorted(reviewers);
  if (active.length === 0) return REVOKE_NO_ACTIVE_REVIEWERS;
  const signedIn = active.filter((reviewer) => reviewer.signedIn).map((reviewer) => memberInSentence(reviewer));
  const invitedOnly = active.filter((reviewer) => !reviewer.signedIn).map((reviewer) => memberInSentence(reviewer));
  if (signedIn.length > 0 && invitedOnly.length > 0) {
    const invitedClause = invitedOnly.length === 1
      ? `the pending invitation for ${joinNames(invitedOnly)} is`
      : `pending invitations for ${joinNames(invitedOnly)} are`;
    return `${joinNames(signedIn)} ${signedIn.length === 1 ? "loses" : "lose"} access now, and ${invitedClause} cancelled; recorded work stays read-only.`;
  }
  if (signedIn.length > 0) {
    return `${joinNames(signedIn)} ${signedIn.length === 1 ? "loses" : "lose"} access now; recorded work stays read-only.`;
  }
  const invitedClause = invitedOnly.length === 1
    ? `The pending invitation for ${joinNames(invitedOnly)} is`
    : `Pending invitations for ${joinNames(invitedOnly)} are`;
  return `${invitedClause} cancelled; recorded work stays read-only.`;
}

function ReasonDialog({ isOpen, engagementId, title, description, submitLabel, busy, error, withEndDate, currentEnd, returnFocusFallbackRef, onSubmit, onClose }: {
  isOpen: boolean;
  engagementId: string;
  title: string;
  description: string;
  submitLabel: string;
  busy: boolean;
  error: string;
  withEndDate: boolean;
  currentEnd?: string | null;
  returnFocusFallbackRef?: RefObject<HTMLElement | null>;
  onSubmit: (input: { reason: string; accessEndsOn?: string }) => void;
  onClose: () => void;
}) {
  const [reason, setReason] = useState("");
  const [endsOn, setEndsOn] = useState("");
  const [endTouched, setEndTouched] = useState(false);
  const [endDateRejected, setEndDateRejected] = useState(false);
  const [reasonTouched, setReasonTouched] = useState(false);
  const [submitted, setSubmitted] = useState(false);
  const openKey = isOpen ? engagementId : null;
  const [lastOpenKey, setLastOpenKey] = useState(openKey);
  const [openEpoch, setOpenEpoch] = useState(0);
  if (openKey !== lastOpenKey) {
    setLastOpenKey(openKey);
    if (openKey !== null) {
      setOpenEpoch(openEpoch + 1);
      setReason("");
      setEndsOn("");
      setEndTouched(false);
      setEndDateRejected(false);
      setReasonTouched(false);
      setSubmitted(false);
    }
  }
  const trimmedReason = reason.trim();
  const reasonError = trimmedReason === ""
    ? "Enter the reason."
    : codePointLength(trimmedReason) > TEXT_MAX
      ? `Use up to ${TEXT_MAX.toLocaleString("en")} characters.`
      : "";
  const endError = !withEndDate
    ? ""
    : endDateRejected
      ? "Enter a valid date."
      : !isValidIsoDate(endsOn)
        ? "Choose the new last day of access."
        : currentEnd && !isOpenEnded(currentEnd) && endsOn <= currentEnd
          ? `Choose a day after ${formatDate(currentEnd)}.`
          : "";
  const disabledReason = endError || reasonError || undefined;

  function submit() {
    setSubmitted(true);
    if (busy || reasonError || endError) return;
    onSubmit({ reason: trimmedReason, ...(withEndDate ? { accessEndsOn: endsOn } : {}) });
  }

  return (
    <FormDialog
      isOpen={isOpen}
      onClose={onClose}
      title={title}
      onSubmit={submit}
      submitLabel={submitLabel}
      isSubmitting={busy}
      disabledReason={disabledReason}
      error={error || undefined}
      returnFocusFallbackRef={returnFocusFallbackRef}
    >
      <Text as="p">{description}</Text>
      {withEndDate && (
        <DateField
          key={openEpoch}
          label="New last day of access"
          isDisabled={busy}
          description={!currentEnd ? "UTC." : isOpenEnded(currentEnd) ? "UTC. Access now has no end date." : `UTC. Access now ends ${formatDate(currentEnd)}.`}
          value={isValidIsoDate(endsOn) ? endsOn as ISODateString : undefined}
          onChange={(value) => {
            setEndsOn(value ?? "");
            setEndTouched(true);
          }}
          onBlur={() => setEndTouched(true)}
          onEntryErrorChange={(entry) => setEndDateRejected(entry !== null)}
          status={(submitted || endTouched || endDateRejected) && endError ? { type: "error", message: endError } : undefined}
        />
      )}
      <TextArea
        label="Reason"
        value={reason}
        onChange={(value) => {
          setReason(value);
          setReasonTouched(true);
        }}
        onBlur={() => setReasonTouched(true)}
        maxLength={TEXT_MAX}
        isDisabled={busy}
        description={REASON_DESCRIPTION}
        status={(submitted || reasonTouched) && reasonError ? { type: "error", message: reasonError } : undefined}
      />
    </FormDialog>
  );
}

/** What releasing shows the audit team, and when. */
function releaseConsequence({ accessStartsOn, accessEndsOn }: AuditEngagement) {
  const when = accessStartsOn && accessEndsOn
    ? isOpenEnded(accessEndsOn)
      ? ` from ${formatDate(accessStartsOn)}, with no end date`
      : ` from ${formatDate(accessStartsOn)} to ${formatDate(accessEndsOn)}`
    : "";
  return `Every reviewer on the audit team can open the selected evidence and record dispositions${when}. `
    + "A release cannot be undone; revoke the engagement to end access.";
}

/** Live consequence copy for completing an engagement, naming any unresolved work before locking. */
function completeConsequence(
  engagement: AuditEngagement,
  reviewSummary: ReviewSummary | undefined,
  isReviewer: boolean,
): string {
  const flagged = reviewSummary?.flagged ?? engagement.flaggedItems ?? 0;
  const openFollowUps = engagement.openFollowUps ?? 0;
  const unreviewed = reviewSummary?.waitingForReview ?? engagement.itemsToReview;
  const outstanding: string[] = [];
  if (flagged > 0) {
    outstanding.push(flagged === 1 ? "1 flagged item" : `${flagged} flagged items`);
  }
  if (openFollowUps > 0) {
    outstanding.push(openFollowUps === 1 ? "1 open follow-up" : `${openFollowUps} open follow-ups`);
  }
  if (unreviewed > 0) {
    outstanding.push(unreviewed === 1 ? "1 unreviewed item" : `${unreviewed} unreviewed items`);
  }
  const warning = outstanding.length > 0
    ? `This engagement still has ${joinNames(outstanding)}. `
    : "";
  if (isReviewer) {
    return `${warning}Completing ends your access immediately and makes selections and dispositions read-only. Only an operator can reopen it with a reason.`;
  }
  return `${warning}Selections and dispositions become read-only for everyone, and the audit team's access ends now. An operator can reopen it with a reason.`;
}

/**
 * The dialogs behind the engagement's header and More menu. Releasing, destructive and locking actions confirm with
 * their consequence.
 */
export function EngagementCommandDialogs({ open, engagement, reviewers, reviewSummary, isReviewer = false, menuTriggerRef, busy, error, onClose, onRelease, onExtend, onReopen, onComplete, onRevoke }: {
  open?: EngagementDialog;
  engagement: AuditEngagement;
  reviewers?: readonly EngagementReviewer[];
  reviewSummary?: ReviewSummary;
  isReviewer?: boolean;
  menuTriggerRef?: RefObject<HTMLElement | null>;
  busy: boolean;
  error: string;
  onClose: () => void;
  onRelease: () => void;
  onExtend: (input: { reason: string; accessEndsOn?: string }) => void;
  onReopen: (input: { reason: string }) => void;
  onComplete: () => void;
  onRevoke: () => void;
}) {
  useEffect(() => {
    if (open) clearToasts();
  }, [open]);

  return (
    <>
      <ConfirmDialog
        isOpen={open === "release"}
        onClose={onClose}
        title={`Release ${engagement.title} to the audit team?`}
        description={releaseConsequence(engagement)}
        actionLabel="Release"
        actionVariant="primary"
        isBusy={busy}
        onConfirm={onRelease}
      />
      <ReasonDialog isOpen={open === "extend"} engagementId={engagement.id} title="Extend access" submitLabel="Extend access" withEndDate
        currentEnd={engagement.accessEndsOn}
        description={`The audit team keeps access to ${engagement.title} until the new date.`}
        busy={busy} error={open === "extend" ? error : ""} returnFocusFallbackRef={menuTriggerRef}
        onSubmit={onExtend} onClose={onClose} />
      <ReasonDialog isOpen={open === "reopen"} engagementId={engagement.id} title={`Reopen ${engagement.title}?`} submitLabel="Reopen" withEndDate={false}
        description="Selections and dispositions can change again. Extend access if the audit team needs it again."
        busy={busy} error={open === "reopen" ? error : ""} returnFocusFallbackRef={menuTriggerRef}
        onSubmit={onReopen} onClose={onClose} />
      <ConfirmDialog
        isOpen={open === "complete"}
        onClose={onClose}
        title={`Complete ${engagement.title}?`}
        description={completeConsequence(engagement, reviewSummary, isReviewer)}
        error={open === "complete" && error ? error : undefined}
        actionLabel="Complete engagement"
        actionVariant="primary"
        isBusy={busy}
        returnFocusFallbackRef={menuTriggerRef}
        onConfirm={onComplete}
      />
      <ConfirmDialog
        isOpen={open === "revoke"}
        onClose={onClose}
        title={`Revoke ${engagement.title}?`}
        description={revokeConsequence(engagement, reviewers)}
        error={open === "revoke" && error ? error : undefined}
        actionLabel={open === "revoke" && error ? "Retry" : "Revoke engagement"}
        actionVariant="destructive"
        isBusy={busy}
        returnFocusFallbackRef={menuTriggerRef}
        onConfirm={onRevoke}
      />
    </>
  );
}
