import { useTranslation } from "react-i18next";
import { translate } from "../i18n/controlsFrameworks";
import { formatCount } from "../ui/format";
import type { ISODateString } from "@astryxdesign/core/Calendar";
import { CheckboxInput } from "@astryxdesign/core/CheckboxInput";
import { NumberInput } from "@astryxdesign/core/NumberInput";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { TextArea } from "@astryxdesign/core/TextArea";
import { useState, type RefObject } from "react";
import type { WorkspaceAccess } from "../api";
import { severities, type Severity } from "../connector-remediation/transport";
import { isControlDate, type Control } from "../controls/transport";
import type { ApiError } from "../shared/apiError";
import { codePointLength } from "../shared/decoders";
import { TEXT_MAX } from "../shared/limits";
import { DateField } from "../ui/DateField";
import { FormDialog } from "../ui/overlay/Dialogs";
import { FormSection } from "../ui/forms/FormSection";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { PersonPicker } from "../ui/pickers/PersonPicker";
import { lifecycleEntry } from "../ui/status/LifecycleText";
import { reviewOutcomes, type ControlReviewOutcome, type ControlReviewSchedule } from "./transport";
import { TASK_OWNER } from "../shared/ownerEligibility";
import { useMissingInput } from "../ui/forms/useMissingInput";

const OUTCOME_DESCRIPTION: Record<ControlReviewOutcome, string> = {
  get confirmed_unchanged() { return translate("stillAccurateNoNewRevision"); },
  get changed() { return translate("editTheControlNextAndSaveANew"); },
  get not_applicable() { return translate("markExcludedUsingYourNoteAsTheReason"); },
  get needs_work() { return translate("openARemediationItemForTheGap"); },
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

/** A review recorded this many days before the due day, or fewer, answers that due day. */
const ANSWERS_DUE_DAY_WITHIN_DAYS = 30;
const DAY_MS = 86_400_000;

/**
 * The next review date a control without an interval keeps by default. A date this close is the review being recorded, so
 * keeping it would leave that review waiting.
 */
function offeredDate(schedule: ControlReviewSchedule): ISODateString | undefined {
  if (schedule.state !== null || schedule.dueOn === null || !isControlDate(schedule.dueOn)) return undefined;
  const daysAhead = (Date.parse(schedule.dueOn) - Date.now()) / DAY_MS;
  return daysAhead > ANSWERS_DUE_DAY_WITHIN_DAYS ? schedule.dueOn as ISODateString : undefined;
}

export function RecordReviewDrawer({ access, control, schedule, busy, error, onClose, onSubmit, onAccessChange }: {
  access: WorkspaceAccess; control: Control; schedule: ControlReviewSchedule; busy: boolean; error: string;
  onClose: () => void; onSubmit: (choice: ReviewChoice) => void; onAccessChange: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("controls-frameworks");
  const [outcome, setOutcome] = useState<ControlReviewOutcome | null>(null);
  const [note, setNote] = useState("");
  // With an interval the review sets the next one itself; without, the reviewer says when it is due.
  const asksForDate = schedule.intervalMonths === null;
  const [nextReview, setNextReview] = useState<ISODateString | undefined>(() => offeredDate(schedule));
  // The control had a due day that this review answers: leaving the date empty would take the control off every list, so
  // the reviewer says that they mean it.
  const asksForDecision = asksForDate && schedule.dueOn !== null && offeredDate(schedule) === undefined;
  const [noNextReview, setNoNextReview] = useState(false);
  // Text the date field holds and rejects never reaches onChange, so the date above is not what the field shows.
  const [dateRejected, setDateRejected] = useState(false);
  const [owner, setOwner] = useState(control.ownerActive ? control.ownerMemberId : "");
  const [severity, setSeverity] = useState<Severity | null>(null);
  const needsWork = outcome === "needs_work";
  const trimmed = note.trim();

  function submit() {
    if (outcome === null) return;
    onSubmit({
      outcome,
      note: trimmed,
      ...(needsWork && severity ? { remediation: { ownerMemberId: owner, severity } } : {}),
      ...(asksForDate ? { nextReviewOn: noNextReview ? null : nextReview ?? null } : {}),
    });
  }

  const { showMissing, missingStatus } = useMissingInput(outcome === null ? ["outcome", t("chooseTheOutcomeOfThisReview")]
    : !trimmed ? ["note", outcome === "not_applicable" ? t("enterWhyTheControlNoLongerApplies") : t("enterWhatTheReviewFound")]
      : codePointLength(trimmed) > TEXT_MAX ? ["note", t("useUpTo1Characters", { value: formatCount(TEXT_MAX) })]
        : asksForDate && !noNextReview && dateRejected ? ["nextReview", t("correctTheNextReviewDateOrClearIt")]
          : asksForDecision && !noNextReview && !nextReview ? ["nextReview", t("setTheNextReviewOrChooseNone")]
            : needsWork && !owner ? ["owner", t("chooseWhoOwnsTheFix")]
              : needsWork && !severity ? ["severity", t("chooseHowUrgentTheFixIs")] : null);
  return (
    <FormDrawer title={t("recordReview")} subtitle={control.title} size="wide" onClose={onClose} onSubmit={submit}
      submitLabel={outcome === "changed" ? t("continue") : t("recordReview")} isSubmitting={busy} error={error || undefined}
      onMissing={showMissing}
      isDirty={Boolean(note) || outcome !== null || noNextReview || nextReview !== offeredDate(schedule)}>
      <FormSection title={t("review")}>
      <RadioList label={t("outcome")} status={missingStatus("outcome")} value={outcome ?? ""} isRequired isDisabled={busy}
        onChange={(value) => { if ((OUTCOMES as readonly string[]).includes(value)) setOutcome(value as ControlReviewOutcome); }}>
        {OUTCOMES.map((item) => (
          <RadioListItem key={item} value={item} label={item === "not_applicable" ? t("excludeControl") : lifecycleEntry("control_review", item).label} description={OUTCOME_DESCRIPTION[item]} />
        ))}
      </RadioList>
      <TextArea label={outcome === "not_applicable" ? t("reason") : t("note")} status={missingStatus("note")} value={note} onChange={setNote} rows={3}
        maxLength={TEXT_MAX} isRequired isDisabled={busy} />
      {asksForDate && (
        <DateField label={t("nextReview")} status={missingStatus("nextReview")} value={nextReview} onChange={(value) => setNextReview(value ?? undefined)}
          onEntryErrorChange={(entry) => setDateRejected(entry !== null)}
          isOptional={!asksForDecision} isRequired={asksForDecision && !noNextReview} isDisabled={busy || noNextReview} />
      )}
      {asksForDecision && (
        <CheckboxInput label={t("noNextReview")} value={noNextReview} onChange={setNoNextReview} isDisabled={busy} />
      )}
      </FormSection>
      {needsWork && (
        <FormSection title={t("remediation")}>
          <PersonPicker access={access} role="operator" {...TASK_OWNER} label={t("fixOwner")} status={missingStatus("owner")} value={owner}
            onChange={setOwner} onAuthFailure={onAccessChange} isRequired isDisabled={busy}
            knownPeople={control.owner ? [control.owner] : undefined} />
          <RadioList label={t("severity")} status={missingStatus("severity")} value={severity ?? ""} isRequired isDisabled={busy}
            onChange={(value) => { if ((severities as readonly string[]).includes(value)) setSeverity(value as Severity); }}>
            {severities.map((item) => (
              <RadioListItem key={item} value={item} label={t("reviewDays", { severity: t(item), days: formatCount(SEVERITY_SLA_DAYS[item]) })} />
            ))}
          </RadioList>
        </FormSection>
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
  const { t } = useTranslation("controls-frameworks");
  const [months, setMonths] = useState<number | null>(current);
  const invalid = months === null ? undefined
    : !Number.isInteger(months) || months < 1 ? t("enterAWholeNumberOfMonths1Or")
      : months > max ? t("enterUpTo1MonthsSoTheNext", { value: formatCount(max) })
        : undefined;

  function submit() {
    if (!busy && !invalid) onSubmit(months);
  }

  return (
    <FormDialog
      title={t("setReviewInterval")}
      subtitle={control.title}
      returnFocusFallbackRef={returnFocusFallbackRef}
      onClose={onClose}
      onSubmit={submit}
      submitLabel={t("saveInterval")}
      isSubmitting={busy}
      isSubmitDisabled={Boolean(invalid)}
      error={error || undefined}
    >
      <NumberInput label={t("reviewEvery")} units="months" value={months ?? undefined} onChange={(value) => setMonths(value ?? null)}
        labelTooltip={t("leaveEmptyToSetEachReviewDateManually")}
        hasClear min={1} max={max} isIntegerOnly isOptional isDisabled={busy}
        status={invalid ? { type: "error", message: invalid } : undefined} />
    </FormDialog>
  );
}
