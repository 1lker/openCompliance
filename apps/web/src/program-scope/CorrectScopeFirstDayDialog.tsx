import type { DateInputProps } from "@astryxdesign/core/DateInput";
import { FormLayout } from "@astryxdesign/core/FormLayout";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { useState } from "react";
import { codePointLength, trimProgramText } from "../shared/decoders";
import { TEXT_MAX } from "../shared/limits";
import { DateField } from "../ui/DateField";
import { formatDate } from "../ui/format";
import { FormDialog } from "../ui/overlay/Dialogs";
import { isScopeDay, type ScopePeriod, type ScopeRegisterEntry } from "./transport";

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
  const [wasOpen, setWasOpen] = useState(isOpen);
  if (isOpen !== wasOpen) {
    setWasOpen(isOpen);
    if (isOpen) {
      setInScopeFrom(firstPeriod.inScopeFrom);
      setReason("");
      setSubmitted(false);
    }
  }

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
      ? "Use up to 2,000 characters."
      : "";

  const dateDescription = firstPeriod.retiredOn
    ? `UTC, inclusive. Currently ${formatDate(firstPeriod.inScopeFrom)}. Must be on or before ${formatDate(firstPeriod.retiredOn)} (the first period's retirement day).`
    : `UTC, inclusive. Currently ${formatDate(firstPeriod.inScopeFrom)}.`;

  function submit() {
    setSubmitted(true);
    if (!busy && !dayError && !reasonError) confirm({ inScopeFrom, reason: trimmed });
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
      useFormLayout={false}
    >
      <Text as="p">
        Changes only the first day {entry.name} entered scope; retirement days and later periods stay unchanged.
        The previous day and your written reason stay recorded on this entry and in Activity.
      </Text>
      <FormLayout defaultOptionality="required">
        <DateField
          label="First day in scope (UTC)"
          presentation="native"
          isRequired
          isDisabled={busy}
          value={(inScopeFrom || undefined) as DateInputProps["value"]}
          onChange={(value) => setInScopeFrom(value ?? "")}
          description={dateDescription}
          status={submitted && dayError ? { type: "error", message: dayError } : undefined}
        />
        <TextArea
          label="Reason"
          value={reason}
          onChange={setReason}
          isRequired
          isDisabled={busy}
          status={submitted && reasonError ? { type: "error", message: reasonError } : undefined}
        />
      </FormLayout>
    </FormDialog>
  );
}
