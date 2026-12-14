import type { DateInputProps } from "@astryxdesign/core/DateInput";
import { TextArea } from "@astryxdesign/core/TextArea";
import { useEffect, useRef, useState } from "react";
import { codePointLength, trimProgramText } from "../shared/decoders";
import { TEXT_MAX } from "../shared/limits";
import { DateField } from "../ui/DateField";
import { formatDate } from "../ui/format";
import { FormDialog } from "../ui/overlay/Dialogs";
import { isScopeDay, type ScopePeriod, type ScopeRegisterEntry } from "./transport";

function focusFirstInvalid(form: HTMLFormElement | null) {
  const target = form?.querySelector<HTMLElement>('[aria-invalid="true"]');
  if (!target) return;
  if (target.matches("input, textarea, select, button, [tabindex]")) {
    target.focus();
  } else {
    (target.querySelector<HTMLElement>("textarea, input, select, button") ?? target).focus();
  }
}

/**
 * Corrects a scope entry's first in-scope day with a required written reason. Stays mounted while
 * closed so initial focus and form reset behave consistently across reopenings.
 */
export default function CorrectScopeFirstDayDialog({
  isOpen, entry, firstPeriod, busy, error, confirm, close,
}: {
  isOpen: boolean;
  entry: ScopeRegisterEntry;
  firstPeriod: ScopePeriod;
  busy: boolean;
  error: string;
  confirm: (input: { inScopeFrom: string; reason: string }) => void;
  close: () => void;
}) {
  const [inScopeFrom, setInScopeFrom] = useState(firstPeriod.inScopeFrom);
  const [reason, setReason] = useState("");
  const [submitted, setSubmitted] = useState(false);
  const [focusInvalid, setFocusInvalid] = useState(0);
  const [wasOpen, setWasOpen] = useState(isOpen);
  const formRef = useRef<HTMLFormElement>(null);
  if (isOpen !== wasOpen) {
    setWasOpen(isOpen);
    if (isOpen) {
      setInScopeFrom(firstPeriod.inScopeFrom);
      setReason("");
      setSubmitted(false);
      setFocusInvalid(0);
    }
  }

  useEffect(() => {
    if (focusInvalid > 0) focusFirstInvalid(formRef.current);
  }, [focusInvalid]);

  const trimmed = trimProgramText(reason);
  const dayError = !isScopeDay(inScopeFrom)
    ? "Choose the first day in scope."
    : inScopeFrom === firstPeriod.inScopeFrom
      ? "Choose a different day from the current first day in scope."
      : firstPeriod.retiredOn !== null && inScopeFrom > firstPeriod.retiredOn
        ? "Choose a day on or before the first period's retirement day."
        : "";
  const reasonError = trimmed === ""
    ? "Enter the reason for correcting the first day in scope."
    : codePointLength(trimmed) > TEXT_MAX
      ? `Use up to ${TEXT_MAX.toLocaleString("en")} characters.`
      : "";

  const dateDescription = firstPeriod.retiredOn
    ? `Currently ${formatDate(firstPeriod.inScopeFrom)} · On or before ${formatDate(firstPeriod.retiredOn)}.`
    : `Currently ${formatDate(firstPeriod.inScopeFrom)}.`;

  function submit() {
    setSubmitted(true);
    if (busy) return;
    if (dayError || reasonError) {
      setFocusInvalid((count) => count + 1);
      return;
    }
    confirm({ inScopeFrom, reason: trimmed });
  }

  return (
    <FormDialog
      isOpen={isOpen}
      onClose={close}
      title="Correct first day in scope"
      subtitle={entry.name}
      onSubmit={submit}
      submitLabel="Save correction"
      submitVariant="primary"
      isSubmitting={busy}
      error={error || undefined}
      formRef={formRef}
    >
      <DateField
        label="First day in scope (UTC)"
        isRequired
        isDisabled={busy}
        value={(inScopeFrom || undefined) as DateInputProps["value"]}
        onChange={(value) => setInScopeFrom(value ?? "")}
        description={dateDescription}
        status={submitted && dayError ? { type: "error", message: dayError } : undefined}
      />
      <TextArea
        label="Reason"
        description="Recorded on this entry and in Activity log."
        value={reason}
        onChange={setReason}
        isRequired
        isDisabled={busy}
        status={submitted && reasonError ? { type: "error", message: reasonError } : undefined}
      />
    </FormDialog>
  );
}
