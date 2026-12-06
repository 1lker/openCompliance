import { AlertDialog } from "@astryxdesign/core/AlertDialog";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import type { ISODateString } from "@astryxdesign/core/Calendar";
import { Dialog, DialogHeader } from "@astryxdesign/core/Dialog";
import { FormLayout } from "@astryxdesign/core/FormLayout";
import { HStack } from "@astryxdesign/core/HStack";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { VStack } from "@astryxdesign/core/VStack";
import { useState, type FormEvent } from "react";
import { DateField } from "../ui/DateField";
import { formatDate, isOpenEnded } from "../ui/format";
import { isValidIsoDate } from "./helpers";
import type { AuditEngagement } from "./types";

export type EngagementDialog = "release" | "extend" | "reopen" | "complete" | "revoke";

/** The help under the reason of every engagement command that asks for one. */
export const REASON_DESCRIPTION = "Recorded in the activity log with your name.";

function ReasonDialog({ isOpen, title, description, submitLabel, busy, error, withEndDate, currentEnd, onSubmit, onClose }: {
  isOpen: boolean;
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
  const [submitted, setSubmitted] = useState(false);
  const [wasOpen, setWasOpen] = useState(isOpen);
  if (isOpen !== wasOpen) {
    setWasOpen(isOpen);
    if (isOpen) {
      setReason("");
      setEndsOn("");
      setSubmitted(false);
    }
  }
  const reasonError = reason.trim() === "" ? "Enter the reason." : "";
  const endError = !withEndDate ? ""
    : !isValidIsoDate(endsOn) ? "Choose the new last day of access."
      : currentEnd && !isOpenEnded(currentEnd) && endsOn <= currentEnd ? `Choose a day after ${formatDate(currentEnd)}.` : "";

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setSubmitted(true);
    if (busy || reasonError || endError) return;
    onSubmit({ reason: reason.trim(), ...(withEndDate ? { accessEndsOn: endsOn } : {}) });
  }

  return (
    <Dialog isOpen={isOpen} onOpenChange={(open) => { if (!open && !busy) onClose(); }} purpose="form" width="min(35rem, 100%)">
      <DialogHeader title={title} />
      <form noValidate onSubmit={submit}>
        <VStack gap={4} padding={4}>
          <Text as="p">{description}</Text>
          {error && <Banner status="error" role="alert" title={error} />}
          <FormLayout defaultOptionality="required">
            {withEndDate && (
              <DateField label="New last day of access" isDisabled={busy}
                description={!currentEnd ? "UTC." : isOpenEnded(currentEnd) ? "UTC. Access now has no end date." : `UTC. Access now ends ${formatDate(currentEnd)}.`}
                value={isValidIsoDate(endsOn) ? endsOn as ISODateString : undefined}
                onChange={(value) => setEndsOn(value ?? "")}
                status={submitted && endError ? { type: "error", message: endError } : undefined} />
            )}
            <TextArea label="Reason" value={reason} onChange={setReason} isDisabled={busy}
              description={REASON_DESCRIPTION}
              status={submitted && reasonError ? { type: "error", message: reasonError } : undefined} />
          </FormLayout>
          <HStack gap={2} wrap="wrap" justify="end">
            <Button type="button" label="Cancel" variant="ghost" isDisabled={busy} onClick={onClose} />
            <Button type="submit" label={submitLabel} variant="primary" isLoading={busy} isDisabled={busy} />
          </HStack>
        </VStack>
      </form>
    </Dialog>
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
  return (
    <>
      <AlertDialog
        isOpen={open === "release"}
        onOpenChange={(isOpen) => { if (!isOpen && !busy) onClose(); }}
        title={`Release ${engagement.title} to the audit team?`}
        description={releaseConsequence(engagement)}
        actionLabel="Release"
        actionVariant="primary"
        isActionLoading={busy}
        onAction={onRelease}
      />
      <ReasonDialog isOpen={open === "extend"} title="Extend access" submitLabel="Extend access" withEndDate
        currentEnd={engagement.accessEndsOn}
        description={`The audit team keeps access to ${engagement.title} until the new date.`}
        busy={busy} error={error} onSubmit={onExtend} onClose={onClose} />
      <ReasonDialog isOpen={open === "reopen"} title={`Reopen ${engagement.title}?`} submitLabel="Reopen" withEndDate={false}
        description="Selections and dispositions can change again. Extend access if the audit team needs it again."
        busy={busy} error={error} onSubmit={onReopen} onClose={onClose} />
      <AlertDialog
        isOpen={open === "complete"}
        onOpenChange={(isOpen) => { if (!isOpen && !busy) onClose(); }}
        title={`Complete ${engagement.title}?`}
        description="Selections and dispositions become read-only for everyone, and the audit team's access ends now. An operator can reopen it with a reason."
        actionLabel="Complete engagement"
        actionVariant="primary"
        isActionLoading={busy}
        onAction={onComplete}
      />
      <AlertDialog
        isOpen={open === "revoke"}
        onOpenChange={(isOpen) => { if (!isOpen && !busy) onClose(); }}
        title={`Revoke ${engagement.title}?`}
        description="Every reviewer loses access to this engagement and its selected evidence now. Recorded dispositions stay, and you keep read-only access."
        actionLabel="Revoke engagement"
        actionVariant="destructive"
        isActionLoading={busy}
        onAction={onRevoke}
      />
    </>
  );
}
