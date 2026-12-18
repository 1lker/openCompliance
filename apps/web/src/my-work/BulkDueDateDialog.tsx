import { useTranslation } from "react-i18next";
import { formatInlineCount, translate } from "../i18n/workspaceAdmin";
import { formatCount } from "../ui/format";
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

function dueDateSkipReason(item: WorkItem): string {
  return item.kind === "control_review"
    ? translate("myWork.bulk.scheduled")
    : translate("myWork.bulk.dateFixed");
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
  const { t } = useTranslation("workspace-admin");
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
    ? t("myWork.date.invalid")
    : serverToday !== null && dueOn < serverToday
      ? t("myWork.date.tooEarly")
      : "";
  const reasonError = !trimmed || trimmed.includes("\0")
    ? t("myWork.bulk.dateReason")
    : codePointLength(trimmed) > TEXT_MAX
      ? t("myWork.bulk.limit", { limit: formatCount(TEXT_MAX) })
      : "";

  const tooMany = items.length > REGISTER_PAGE_SIZE;
  const disabledReason = tooMany
    ? t("myWork.bulk.maxItems", { limit: formatInlineCount(REGISTER_PAGE_SIZE) })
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
    ? t("myWork.bulk.eligibleDate", { eligible: formatInlineCount(items.length), total: formatInlineCount(totalSelectedCount) })
    : items.length === 1
      ? items[0]!.title
      : t("myWork.bulk.selected", { count: items.length, value: formatInlineCount(items.length) });

  const skippedEntries: BulkSkippedEntry[] = skippedItems.map((item) => ({
    key: workItemKey(item),
    title: item.title,
    reason: dueDateSkipReason(item),
  }));

  return (
    <FormDialog
      cancelLabel={t("cancel")}
      isOpen
      title={t("myWork.bulk.moveDueDate")}
      subtitle={subtitle}
      onClose={onCancel}
      onSubmit={submit}
      submitLabel={t("myWork.bulk.move", { count: items.length, value: formatInlineCount(items.length) })}
      isSubmitting={busy}
      isSubmitDisabled={items.length === 0 || tooMany}
      disabledReason={disabledReason}
      error={error || undefined}
      formRef={formRef}
      returnFocusFallbackRef={returnFocusFallbackRef}
    >
      <BulkSkippedList items={skippedEntries} />
      <DateField
        label={t("myWork.bulk.newDate")}
        labelTooltip={t("myWork.bulk.dateHint")}
        value={dueOn}
        onChange={setDueOn}
        isDisabled={busy}
        status={submitted && dueError ? { type: "error", message: dueError } : undefined}
      />
      <TextArea
        label={t("myWork.reason")}
        value={reason}
        onChange={setReason}
        isDisabled={busy}
        status={submitted && reasonError ? { type: "error", message: reasonError } : undefined}
      />
    </FormDialog>
  );
}
