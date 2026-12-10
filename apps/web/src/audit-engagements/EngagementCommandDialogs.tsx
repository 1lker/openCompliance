import type { ISODateString } from "@astryxdesign/core/Calendar";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { useEffect, useState } from "react";
import { codePointLength } from "../shared/decoders";
import { TEXT_MAX } from "../shared/limits";
import { DateField } from "../ui/DateField";
import { clearToasts } from "../ui/feedback";
import { formatDate, isOpenEnded } from "../ui/format";
import { ConfirmDialog, FormDialog } from "../ui/overlay/Dialogs";
import { isValidIsoDate } from "./helpers";
import type { AuditEngagement } from "./types";

export type EngagementDialog = "release" | "extend" | "reopen" | "complete" | "revoke";

/** The help under the reason of every engagement command that asks for one. */
export const REASON_DESCRIPTION = "Recorded in the activity log with your name.";

function ReasonDialog({ isOpen, engagementId, title, description, submitLabel, busy, error, withEndDate, currentEnd, onSubmit, onClose }: {
  isOpen: boolean;
  engagementId: string;
  title: string;
  description: string;
  submitLabel: string;
  busy: boolean;
  error: string;
  withEndDate: boolean;
  currentEnd?: string | null;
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
export function EngagementCommandDialogs({ open, engagement, busy, error, onClose, onRelease, onExtend, onReopen, onComplete, onRevoke }: {
  open?: EngagementDialog;
  engagement: AuditEngagement;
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
        busy={busy} error={error} onSubmit={onExtend} onClose={onClose} />
      <ReasonDialog isOpen={open === "reopen"} engagementId={engagement.id} title={`Reopen ${engagement.title}?`} submitLabel="Reopen" withEndDate={false}
        description="Selections and dispositions can change again. Extend access if the audit team needs it again."
        busy={busy} error={error} onSubmit={onReopen} onClose={onClose} />
      <ConfirmDialog
        isOpen={open === "complete"}
        onClose={onClose}
        title={`Complete ${engagement.title}?`}
        description="Selections and dispositions become read-only for everyone, and the audit team's access ends now. An operator can reopen it with a reason."
        actionLabel="Complete engagement"
        actionVariant="primary"
        isBusy={busy}
        onConfirm={onComplete}
      />
      <ConfirmDialog
        isOpen={open === "revoke"}
        onClose={onClose}
        title={`Revoke ${engagement.title}?`}
        description="Every reviewer loses access to this engagement and its selected evidence now. Recorded dispositions stay, and you keep read-only access."
        actionLabel="Revoke engagement"
        actionVariant="destructive"
        isBusy={busy}
        onConfirm={onRevoke}
      />
    </>
  );
}
