import { TextArea } from "@astryxdesign/core/TextArea";
import { useEffect, useRef, useState, type ComponentProps, type RefObject } from "react";
import { isControlDate } from "../controls/transport";
import { codePointLength, trimProgramText } from "../shared/decoders";
import { REGISTER_PAGE_SIZE, TEXT_MAX } from "../shared/limits";
import { DateField } from "../ui/DateField";
import { FormDialog } from "../ui/overlay/Dialogs";
import { BulkSkippedList, type BulkSkippedEntry } from "./BulkSkippedList";
import { workItemKey, type WorkItem } from "./transport";

type DateValue = ComponentProps<typeof DateField>["value"];

function itemCount(count: number): string {
  return `${count} ${count === 1 ? "item" : "items"}`;
}

function dueDateSkipReason(item: WorkItem): string {
  return item.kind === "control_review"
    ? "Due date is set by a review schedule"
    : "Due date cannot be moved in bulk";
}

/**
 * Moves the due date of up to 30 selected work items to one UTC date (today or later), recording
 * the reason with each updated item.
 */
export default function BulkDueDateDialog({
  items,
  skippedItems = [],
  asOf,
  busy,
  error,
  returnFocusFallbackRef,
  onCancel,
  onConfirm,
}: {
  items: readonly WorkItem[];
  skippedItems?: readonly WorkItem[];
  asOf: string;
  busy: boolean;
  error: string;
  returnFocusFallbackRef?: RefObject<HTMLElement | null>;
  onCancel: () => void;
  onConfirm: (input: { dueOn: string; reason: string }) => void;
}) {
  const totalSelectedCount = items.length + skippedItems.length;
  const [dueOn, setDueOn] = useState<DateValue>();
  const [reason, setReason] = useState("");
  const [submitted, setSubmitted] = useState(false);
  const [validationTick, setValidationTick] = useState(0);
  const formRef = useRef<HTMLFormElement>(null);

  const serverToday =
    typeof asOf === "string" && isControlDate(asOf.slice(0, 10))
      ? asOf.slice(0, 10)
      : null;
  const trimmed = trimProgramText(reason);
  const dueError = !isControlDate(dueOn)
    ? "Enter a valid UTC due date."
    : serverToday !== null && dueOn < serverToday
      ? "Choose today or a later UTC date."
      : "";
  const reasonError = !trimmed || trimmed.includes("\0")
    ? "Enter the reason for the new due date."
    : codePointLength(trimmed) > TEXT_MAX
      ? `Use up to ${TEXT_MAX.toLocaleString("en")} characters.`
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

  const skippedEntries: BulkSkippedEntry[] = skippedItems.map((item) => ({
    key: workItemKey(item),
    title: item.title,
    reason: dueDateSkipReason(item),
  }));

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
      returnFocusFallbackRef={returnFocusFallbackRef}
    >
      <BulkSkippedList items={skippedEntries} />
      <DateField
        label="New due date (UTC)"
        description="Today or later."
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
