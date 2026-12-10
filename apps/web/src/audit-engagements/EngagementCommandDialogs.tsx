import type { ISODateString } from "@astryxdesign/core/Calendar";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { useEffect, useLayoutEffect, useRef, useState, type RefObject } from "react";
import { captureExpandedMenuTrigger, restoreTriggerFocus } from "../evidence-retention/formFocus";
import { memberInSentence, memberLabel } from "../people/personRecord";
import { codePointLength } from "../shared/decoders";
import { TEXT_MAX } from "../shared/limits";
import { DateField } from "../ui/DateField";
import { clearToasts } from "../ui/feedback";
import { formatDate, isOpenEnded } from "../ui/format";
import { ConfirmDialog, FormDialog } from "../ui/overlay/Dialogs";
import { isValidIsoDate } from "./helpers";
import type { AuditEngagement, EngagementReviewer } from "./types";

export type EngagementDialog = "release" | "extend" | "reopen" | "complete" | "revoke";

/** The help under the reason of every engagement command that asks for one. */
export const REASON_DESCRIPTION = "Recorded in the activity log with your name.";

const ENGAGEMENT_ACTIONS_MENU_SELECTOR = 'button[aria-label="More engagement actions"]';
const REVOKE_STAYS = "Recorded dispositions stay, and you keep read-only access.";
const REVOKE_NO_ACTIVE_REVIEWERS =
  `No reviewers currently have access. Revoking closes this engagement permanently. ${REVOKE_STAYS}`;

function joinNames(names: readonly string[]): string {
  const last = names.at(-1);
  if (last === undefined) return "";
  if (names.length === 1) return last;
  return `${names.slice(0, -1).join(", ")} and ${last}`;
}

/** Consequence copy for revoking an engagement, naming active reviewers who lose access. */
export function revokeConsequence(
  engagement: AuditEngagement,
  reviewers?: readonly EngagementReviewer[],
): string {
  if (reviewers === undefined) {
    if (engagement.activeReviewers <= 0) return REVOKE_NO_ACTIVE_REVIEWERS;
    return `Every reviewer loses access to this engagement now. ${REVOKE_STAYS}`;
  }
  const activeByMemberId = new Map<string, EngagementReviewer>();
  for (const reviewer of reviewers) {
    if (reviewer.removedAt != null) continue;
    const existing = activeByMemberId.get(reviewer.memberId);
    if (!existing || (reviewer.lead && !existing.lead)) {
      activeByMemberId.set(reviewer.memberId, reviewer);
    }
  }
  const activeNames = [...activeByMemberId.values()]
    .sort(
      (left, right) =>
        Number(right.lead) - Number(left.lead)
        || memberLabel(left).localeCompare(memberLabel(right))
        || left.memberId.localeCompare(right.memberId),
    )
    .map((reviewer) => memberInSentence(reviewer));
  const [onlyReviewer] = activeNames;
  if (onlyReviewer === undefined) return REVOKE_NO_ACTIVE_REVIEWERS;
  if (activeNames.length === 1) {
    return `${onlyReviewer} loses access to this engagement now. ${REVOKE_STAYS}`;
  }
  return `${joinNames(activeNames)} lose access to this engagement now. ${REVOKE_STAYS}`;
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

/**
 * The dialogs behind the engagement's header and More menu. Releasing, destructive and locking actions confirm with
 * their consequence.
 */
export function EngagementCommandDialogs({ open, engagement, reviewers, headingRef, busy, error, onClose, onRelease, onExtend, onReopen, onComplete, onRevoke }: {
  open?: EngagementDialog;
  engagement: AuditEngagement;
  reviewers?: readonly EngagementReviewer[];
  headingRef?: RefObject<HTMLHeadingElement | null>;
  busy: boolean;
  error: string;
  onClose: () => void;
  onRelease: () => void;
  onExtend: (input: { reason: string; accessEndsOn?: string }) => void;
  onReopen: (input: { reason: string }) => void;
  onComplete: () => void;
  onRevoke: () => void;
}) {
  const menuOpenerRef = useRef<HTMLElement | null>(null);
  const revokeFallbackRef = useRef<HTMLElement | null>(null);
  const wasOpenRef = useRef<EngagementDialog | undefined>(undefined);
  const closedByCancelRef = useRef(false);

  useEffect(() => {
    if (open) clearToasts();
  }, [open]);

  useLayoutEffect(() => {
    if (open) closedByCancelRef.current = false;
    if (open === "extend" || open === "reopen" || open === "complete" || open === "revoke") {
      const trigger = captureExpandedMenuTrigger()
        ?? document.querySelector<HTMLElement>(ENGAGEMENT_ACTIONS_MENU_SELECTOR);
      menuOpenerRef.current = trigger;
      if (open === "revoke") revokeFallbackRef.current = trigger;
    } else if (engagement.revokedAt) {
      revokeFallbackRef.current = headingRef?.current ?? null;
    }
  }, [engagement.revokedAt, headingRef, open]);

  useEffect(() => {
    const prevOpen = wasOpenRef.current;
    wasOpenRef.current = open;
    if (open || !prevOpen) return;
    if (closedByCancelRef.current) {
      closedByCancelRef.current = false;
      return;
    }
    const confirmed = prevOpen === "revoke"
      ? Boolean(engagement.revokedAt)
      : prevOpen === "extend" || prevOpen === "reopen" || prevOpen === "complete";
    if (!confirmed || !headingRef) return;

    let frame = 0;
    let remainingFrames = 60;
    const focusHeading = () => {
      const heading = headingRef.current;
      if (!heading || !heading.isConnected) return;
      if (document.querySelector('dialog[aria-modal="true"][open]')) {
        if (remainingFrames > 0) {
          remainingFrames -= 1;
          frame = window.requestAnimationFrame(focusHeading);
        }
        return;
      }
      heading.focus();
      if (document.activeElement !== heading && remainingFrames > 0) {
        remainingFrames -= 1;
        frame = window.requestAnimationFrame(focusHeading);
      }
    };
    frame = window.requestAnimationFrame(focusHeading);
    return () => window.cancelAnimationFrame(frame);
  }, [engagement.revokedAt, headingRef, open]);

  function handleMenuDialogClose() {
    closedByCancelRef.current = true;
    const saved = menuOpenerRef.current;
    const trigger = (saved?.isConnected ? saved : null)
      ?? document.querySelector<HTMLElement>(ENGAGEMENT_ACTIONS_MENU_SELECTOR);
    onClose();
    restoreTriggerFocus(trigger);
  }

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
        busy={busy} error={open === "extend" ? error : ""} returnFocusFallbackRef={menuOpenerRef}
        onSubmit={onExtend} onClose={handleMenuDialogClose} />
      <ReasonDialog isOpen={open === "reopen"} engagementId={engagement.id} title={`Reopen ${engagement.title}?`} submitLabel="Reopen" withEndDate={false}
        description="Selections and dispositions can change again. Extend access if the audit team needs it again."
        busy={busy} error={open === "reopen" ? error : ""} returnFocusFallbackRef={menuOpenerRef}
        onSubmit={onReopen} onClose={handleMenuDialogClose} />
      <ConfirmDialog
        isOpen={open === "complete"}
        onClose={handleMenuDialogClose}
        title={`Complete ${engagement.title}?`}
        description="Selections and dispositions become read-only for everyone, and the audit team's access ends now. An operator can reopen it with a reason."
        actionLabel="Complete engagement"
        actionVariant="primary"
        isBusy={busy}
        returnFocusFallbackRef={menuOpenerRef}
        onConfirm={onComplete}
      />
      <ConfirmDialog
        isOpen={open === "revoke"}
        onClose={handleMenuDialogClose}
        title={`Revoke ${engagement.title}?`}
        description={revokeConsequence(engagement, reviewers)}
        error={open === "revoke" && error ? error : undefined}
        actionLabel={open === "revoke" && error ? "Retry" : "Revoke engagement"}
        actionVariant="destructive"
        isBusy={busy}
        returnFocusFallbackRef={revokeFallbackRef}
        onConfirm={onRevoke}
      />
    </>
  );
}
