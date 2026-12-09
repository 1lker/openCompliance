import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { useEffect, useRef, useState, type ComponentProps } from "react";
import { isControlDate } from "../controls/transport";
import { codePointLength, trimProgramText } from "../shared/decoders";
import { REGISTER_PAGE_SIZE, TEXT_MAX } from "../shared/limits";
import { DateField } from "../ui/DateField";
import { FormDialog } from "../ui/overlay/Dialogs";
import type { WorkItem } from "./transport";

type DateValue = ComponentProps<typeof DateField>["value"];

function itemCount(count: number): string {
  return `${count} ${count === 1 ? "item" : "items"}`;
}

/**
 * Moves the due date of up to 30 selected work items to one UTC date (today or later), recording
 * the reason with each updated item.
 */
export default function BulkDueDateDialog({
  items,
  totalSelectedCount,
  busy,
  error,
  onCancel,
  onConfirm,
}: {
  items: readonly WorkItem[];
  totalSelectedCount: number;
  busy: boolean;
  error: string;
  onCancel: () => void;
  onConfirm: (input: { dueOn: string; reason: string }) => void;
}) {
  const [today] = useState(() => new Date().toISOString().slice(0, 10));
  const [dueOn, setDueOn] = useState<DateValue>();
  const [reason, setReason] = useState("");
  const [submitted, setSubmitted] = useState(false);
  const [validationTick, setValidationTick] = useState(0);
  const formRef = useRef<HTMLFormElement>(null);

  const trimmed = trimProgramText(reason);
  const dueError = !isControlDate(dueOn)
    ? "Enter a valid UTC due date."
    : dueOn < today
      ? "Choose today or a later UTC date."
      : "";
  const reasonError = !trimmed || trimmed.includes("\0")
    ? "Enter the reason for the new due date."
    : codePointLength(trimmed) > TEXT_MAX
      ? "Use up to 2,000 characters."
      : "";

  const tooMany = items.length > REGISTER_PAGE_SIZE;
  const disabledReason = tooMany
    ? `Select up to ${REGISTER_PAGE_SIZE} items at a time.`
    : undefined;

  useEffect(() => {
    if (validationTick === 0) return;
    formRef.current?.querySelector<HTMLElement>('[aria-invalid="true"]')?.focus();
  }, [validationTick]);

  function submit() {
    setSubmitted(true);
    if (busy || tooMany || items.length === 0) return;
    if (dueError || reasonError || !isControlDate(dueOn)) {
      setValidationTick((tick) => tick + 1);
      return;
    }
    onConfirm({ dueOn, reason: trimmed });
  }

  const subtitle = items.length < totalSelectedCount
    ? `${items.length} of ${totalSelectedCount} selected items allow moving due dates`
    : items.length === 1
      ? items[0]!.title
      : `${itemCount(items.length)} selected`;
  const description = items.length === 1
    ? "Choose today or a later UTC date for this item."
    : `Choose today or a later UTC date for ${itemCount(items.length)}. Items already set to this date or no longer movable are skipped.`;

  return (
    <FormDialog
      isOpen
      title="Move due date"
      subtitle={subtitle}
      onClose={onCancel}
      onSubmit={submit}
      submitLabel={items.length > 1 ? `Move ${items.length} due dates` : "Move due date"}
      isSubmitting={busy}
      isSubmitDisabled={items.length === 0 || tooMany}
      disabledReason={disabledReason}
      error={error || undefined}
      formRef={formRef}
    >
      <Text color="secondary">{description}</Text>
      <DateField
        label="New due date (UTC)"
        value={dueOn}
        onChange={setDueOn}
        isDisabled={busy}
        status={submitted && dueError ? { type: "error", message: dueError } : undefined}
      />
      <TextArea
        label="Reason"
        value={reason}
        onChange={setReason}
        isDisabled={busy}
        status={submitted && reasonError ? { type: "error", message: reasonError } : undefined}
      />
    </FormDialog>
  );
}
