import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Dialog, DialogHeader } from "@astryxdesign/core/Dialog";
import { HStack } from "@astryxdesign/core/HStack";
import { NumberInput } from "@astryxdesign/core/NumberInput";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { TextArea } from "@astryxdesign/core/TextArea";
import { VStack } from "@astryxdesign/core/VStack";
import { useState, type FormEvent } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { AssignmentMemberSelector } from "../assignment-members/AssignmentMemberSelector";
import { SEVERITY_LABEL } from "../connector-remediation/AssignTaskDrawer";
import { severities, type Severity } from "../connector-remediation/transport";
import type { Control } from "../controls/transport";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { lifecycleEntry } from "../ui/status/LifecycleText";
import { reviewOutcomes, type ControlReviewOutcome } from "./transport";

/** An outcome's name, the same words its status mark shows in the review history. */
export const OUTCOME_LABEL = Object.fromEntries(
  reviewOutcomes.map((outcome) => [outcome, lifecycleEntry("control_review", outcome).label]),
) as Record<ControlReviewOutcome, string>;

const OUTCOME_DESCRIPTION: Record<ControlReviewOutcome, string> = {
  confirmed_unchanged: "The control still describes what is done. No new revision.",
  changed: "Edit the definition next. The saved revision is recorded with this review.",
  not_applicable: "The control is excluded from now on, with your note as the reason.",
  needs_work: "What is done falls short. A remediation item is opened for the fix.",
};

const OUTCOMES = reviewOutcomes;
const NOTE_LIMIT = 2_000;

/** What the review drawer hands back: the outcome, the note and, for "needs work", the remediation item. */
export type ReviewChoice = {
  outcome: ControlReviewOutcome;
  note: string;
  remediation?: { ownerMemberId: string; severity: Severity };
};

export function RecordReviewDrawer({ access, control, busy, error, onClose, onSubmit, onAccessChange }: {
  access: WorkspaceAccess; control: Control; busy: boolean; error: string;
  onClose: () => void; onSubmit: (choice: ReviewChoice) => void; onAccessChange: (error?: ApiError) => void;
}) {
  const [outcome, setOutcome] = useState<ControlReviewOutcome>("confirmed_unchanged");
  const [note, setNote] = useState("");
  const [owner, setOwner] = useState(control.ownerActive ? control.ownerMemberId : "");
  const [severity, setSeverity] = useState<Severity | null>(null);
  const needsWork = outcome === "needs_work";
  const trimmed = note.trim();
  const missing = !trimmed
    ? outcome === "not_applicable" ? "Enter why the control no longer applies." : "Enter what the review found."
    : [...trimmed].length > NOTE_LIMIT ? "Use up to 2,000 characters."
      : needsWork && !owner ? "Choose who owns the fix."
        : needsWork && !severity ? "Choose how urgent the fix is." : undefined;

  function submit() {
    if (missing) return;
    onSubmit({
      outcome,
      note: trimmed,
      ...(needsWork && severity ? { remediation: { ownerMemberId: owner, severity } } : {}),
    });
  }

  return (
    <FormDrawer title="Record review" subtitle={control.title} onClose={onClose} onSubmit={submit}
      submitLabel={outcome === "changed" ? "Continue" : "Record review"} isSubmitting={busy} error={error || undefined}
      disabledReason={missing} isDirty={Boolean(note) || outcome !== "confirmed_unchanged"}>
      <RadioList label="Outcome" value={outcome} isRequired isDisabled={busy}
        onChange={(value) => { if ((OUTCOMES as readonly string[]).includes(value)) setOutcome(value as ControlReviewOutcome); }}>
        {OUTCOMES.map((item) => (
          <RadioListItem key={item} value={item} label={OUTCOME_LABEL[item]} description={OUTCOME_DESCRIPTION[item]} />
        ))}
      </RadioList>
      <TextArea label={outcome === "not_applicable" ? "Reason" : "Note"} value={note} onChange={setNote} rows={3}
        maxLength={NOTE_LIMIT} isRequired isDisabled={busy} />
      {needsWork && (
        <>
          <AssignmentMemberSelector access={access} role="operator" label="Fix owner" value={owner}
            onChange={setOwner} onAuthFailure={onAccessChange} isRequired isDisabled={busy} width="100%"
            knownPeople={control.owner ? [control.owner] : undefined} />
          <RadioList label="Severity" value={severity ?? ""} isRequired isDisabled={busy}
            description="Sets the due date of the remediation item."
            onChange={(value) => { if ((severities as readonly string[]).includes(value)) setSeverity(value as Severity); }}>
            {severities.map((item) => <RadioListItem key={item} value={item} label={SEVERITY_LABEL[item]} />)}
          </RadioList>
        </>
      )}
    </FormDrawer>
  );
}

/** Sets the one fact of a control's review interval (DESIGN.md 1.6, single facts), in a dialog. */
export function ReviewIntervalDialog({ control, current, max, busy, error, onClose, onSubmit }: {
  control: Control; current: number | null;
  /** The longest interval the server accepts today: a review recorded today falls due by 31 Dec 9999. */
  max: number;
  busy: boolean; error: string;
  onClose: () => void; onSubmit: (months: number | null) => void;
}) {
  const [months, setMonths] = useState<number | null>(current);
  const invalid = months === null ? undefined
    : !Number.isInteger(months) || months < 1 ? "Enter a whole number of months, 1 or more."
      : months > max ? `Enter up to ${max.toLocaleString("en-GB")} months, so the next review falls due by 31 Dec 9999.`
        : undefined;

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!busy && !invalid) onSubmit(months);
  }

  return (
    <Dialog isOpen onOpenChange={(open) => { if (!open && !busy) onClose(); }} purpose="form" width="min(32rem, 100%)">
      <DialogHeader title="Set review interval" subtitle={control.title}
        onOpenChange={(open) => { if (!open && !busy) onClose(); }} />
      <form noValidate onSubmit={submit}>
        <VStack gap={4} padding={4}>
          <NumberInput label="Review every" units="months" value={months ?? undefined} onChange={(value) => setMonths(value ?? null)}
            description="The next review is due this long after the latest one. Leave empty to keep the next review date the control stores."
            hasClear min={1} max={max} isIntegerOnly isOptional isDisabled={busy}
            status={invalid ? { type: "error", message: invalid } : undefined} />
          {error && <Banner status="error" role="alert" title={error} />}
          <HStack gap={2} wrap="wrap" justify="end">
            <Button type="button" label="Cancel" variant="ghost" isDisabled={busy} onClick={onClose} />
            <Button type="submit" label="Save interval" variant="primary" isLoading={busy} isDisabled={busy || Boolean(invalid)} />
          </HStack>
        </VStack>
      </form>
    </Dialog>
  );
}
