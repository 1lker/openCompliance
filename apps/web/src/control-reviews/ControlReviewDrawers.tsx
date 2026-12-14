import type { ISODateString } from "@astryxdesign/core/Calendar";
import { NumberInput } from "@astryxdesign/core/NumberInput";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { TextArea } from "@astryxdesign/core/TextArea";
import { useState, type RefObject } from "react";
import type { WorkspaceAccess } from "../api";
import { SEVERITY_LABEL } from "../connector-remediation/AssignTaskDrawer";
import { severities, type Severity } from "../connector-remediation/transport";
import { isControlDate, type Control } from "../controls/transport";
import type { ApiError } from "../shared/apiError";
import { codePointLength } from "../shared/decoders";
import { TEXT_MAX } from "../shared/limits";
import { DateField } from "../ui/DateField";
import { FormDialog } from "../ui/overlay/Dialogs";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { PersonPicker } from "../ui/pickers/PersonPicker";
import { lifecycleEntry } from "../ui/status/LifecycleText";
import { reviewOutcomes, type ControlReviewOutcome, type ControlReviewSchedule } from "./transport";

/** An outcome's name shown in the review drawer, aligned with control applicability wording. */
export const OUTCOME_LABEL: Record<ControlReviewOutcome, string> = {
  ...(Object.fromEntries(
    reviewOutcomes.map((outcome) => [outcome, lifecycleEntry("control_review", outcome).label]),
  ) as Record<ControlReviewOutcome, string>),
  not_applicable: "Exclude control",
};

const OUTCOME_DESCRIPTION: Record<ControlReviewOutcome, string> = {
  confirmed_unchanged: "Still accurate. No new revision.",
  changed: "Edit the control next and save a new revision.",
  not_applicable: "Mark excluded using your note as the reason.",
  needs_work: "Open a remediation item for the gap.",
};

/** Default remediation due windows matching server SLA limits (`apps/api/crates/core/src/limits.rs`). */
const SEVERITY_SLA_DAYS: Record<Severity, number> = {
  critical: 30,
  high: 30,
  medium: 90,
  low: 180,
};

const OUTCOMES = reviewOutcomes;

/**
 * What the review drawer hands back: the outcome, the note, for "needs work" the remediation item, and for a
 * control without a review interval the day its next review is due (null for none).
 */
export type ReviewChoice = {
  outcome: ControlReviewOutcome;
  note: string;
  remediation?: { ownerMemberId: string; severity: Severity };
  nextReviewOn?: string | null;
};

/** The next review date a control without an interval keeps by default: one still ahead, never one that has come. */
function offeredDate(schedule: ControlReviewSchedule): ISODateString | undefined {
  const ahead = schedule.state !== "overdue" && schedule.state !== "due";
  return ahead && schedule.dueOn !== null && isControlDate(schedule.dueOn)
    ? schedule.dueOn as ISODateString : undefined;
}

export function RecordReviewDrawer({ access, control, schedule, busy, error, onClose, onSubmit, onAccessChange }: {
  access: WorkspaceAccess; control: Control; schedule: ControlReviewSchedule; busy: boolean; error: string;
  onClose: () => void; onSubmit: (choice: ReviewChoice) => void; onAccessChange: (error?: ApiError) => void;
}) {
  const [outcome, setOutcome] = useState<ControlReviewOutcome | null>(null);
  const [note, setNote] = useState("");
  // With an interval the review sets the next one itself; without, the reviewer says when it is due.
  const asksForDate = schedule.intervalMonths === null;
  const [nextReview, setNextReview] = useState<ISODateString | undefined>(() => offeredDate(schedule));
  // Text the date field holds and rejects never reaches onChange, so the date above is not what the field shows.
  const [dateRejected, setDateRejected] = useState(false);
  const [owner, setOwner] = useState(control.ownerActive ? control.ownerMemberId : "");
  const [severity, setSeverity] = useState<Severity | null>(null);
  const needsWork = outcome === "needs_work";
  const trimmed = note.trim();
  const missing = outcome === null ? "Choose the outcome of this review."
    : !trimmed
      ? outcome === "not_applicable" ? "Enter why the control no longer applies." : "Enter what the review found."
      : codePointLength(trimmed) > TEXT_MAX ? `Use up to ${TEXT_MAX.toLocaleString("en")} characters.`
        : asksForDate && dateRejected ? "Correct the next review date, or clear it."
          : needsWork && !owner ? "Choose who owns the fix."
            : needsWork && !severity ? "Choose how urgent the fix is." : undefined;

  function submit() {
    if (missing || outcome === null) return;
    onSubmit({
      outcome,
      note: trimmed,
      ...(needsWork && severity ? { remediation: { ownerMemberId: owner, severity } } : {}),
      ...(asksForDate ? { nextReviewOn: nextReview ?? null } : {}),
    });
  }

  return (
    <FormDrawer title="Record review" subtitle={control.title} size="wide" onClose={onClose} onSubmit={submit}
      submitLabel={outcome === "changed" ? "Continue" : "Record review"} isSubmitting={busy} error={error || undefined}
      disabledReason={missing}
      isDirty={Boolean(note) || outcome !== null || nextReview !== offeredDate(schedule)}>
      <RadioList label="Outcome" value={outcome ?? ""} isRequired isDisabled={busy}
        onChange={(value) => { if ((OUTCOMES as readonly string[]).includes(value)) setOutcome(value as ControlReviewOutcome); }}>
        {OUTCOMES.map((item) => (
          <RadioListItem key={item} value={item} label={OUTCOME_LABEL[item]} description={OUTCOME_DESCRIPTION[item]} />
        ))}
      </RadioList>
      <TextArea label={outcome === "not_applicable" ? "Reason" : "Note"} value={note} onChange={setNote} rows={3}
        maxLength={TEXT_MAX} isRequired isDisabled={busy} />
      {asksForDate && (
        <DateField label="Next review" value={nextReview} onChange={(value) => setNextReview(value ?? undefined)}
          onEntryErrorChange={(entry) => setDateRejected(entry !== null)}
          description="Leave empty if none." isOptional isDisabled={busy} />
      )}
      {needsWork && (
        <>
          <PersonPicker access={access} role="operator" label="Fix owner" value={owner}
            onChange={setOwner} onAuthFailure={onAccessChange} isRequired isDisabled={busy}
            knownPeople={control.owner ? [control.owner] : undefined} />
          <RadioList label="Severity" value={severity ?? ""} isRequired isDisabled={busy}
            onChange={(value) => { if ((severities as readonly string[]).includes(value)) setSeverity(value as Severity); }}>
            {severities.map((item) => (
              <RadioListItem key={item} value={item} label={`${SEVERITY_LABEL[item]} · ${SEVERITY_SLA_DAYS[item]} days`} />
            ))}
          </RadioList>
        </>
      )}
    </FormDrawer>
  );
}

/** Sets the one fact of a control's review interval (DESIGN.md 1.6, single facts), in a dialog. */
export function ReviewIntervalDialog({ control, current, max, busy, error, returnFocusFallbackRef, onClose, onSubmit }: {
  control: Control; current: number | null;
  /** The longest interval the server accepts today: a review recorded today falls due by 31 Dec 9999. */
  max: number;
  busy: boolean; error: string;
  returnFocusFallbackRef?: RefObject<HTMLElement | null>;
  onClose: () => void; onSubmit: (months: number | null) => void;
}) {
  const [months, setMonths] = useState<number | null>(current);
  const invalid = months === null ? undefined
    : !Number.isInteger(months) || months < 1 ? "Enter a whole number of months, 1 or more."
      : months > max ? `Enter up to ${max.toLocaleString("en-GB")} months, so the next review falls due by 31 Dec 9999.`
        : undefined;

  function submit() {
    if (!busy && !invalid) onSubmit(months);
  }

  return (
    <FormDialog
      title="Set review interval"
      subtitle={control.title}
      returnFocusFallbackRef={returnFocusFallbackRef}
      onClose={onClose}
      onSubmit={submit}
      submitLabel="Save interval"
      isSubmitting={busy}
      isSubmitDisabled={Boolean(invalid)}
      error={error || undefined}
    >
      <NumberInput label="Review every" units="months" value={months ?? undefined} onChange={(value) => setMonths(value ?? null)}
        description="Leave empty to set each review date manually."
        hasClear min={1} max={max} isIntegerOnly isOptional isDisabled={busy}
        status={invalid ? { type: "error", message: invalid } : undefined} />
    </FormDialog>
  );
}
