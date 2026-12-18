import type { DateInputProps } from "@astryxdesign/core/DateInput";
import { TextArea } from "@astryxdesign/core/TextArea";
import { useEffect, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { codePointLength, trimProgramText } from "../shared/decoders";
import { TEXT_MAX } from "../shared/limits";
import { DateField } from "../ui/DateField";
import { formatNumber } from "../i18n";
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
 * Records a first-day correction or a new period with a required written reason. Stays mounted while
 * closed so initial focus and form reset behave consistently across reopenings.
 */
export default function CorrectScopeFirstDayDialog({
  isOpen, entry, firstPeriod, reenter, busy, error, confirm, close,
}: {
  isOpen: boolean;
  entry: ScopeRegisterEntry;
  firstPeriod: ScopePeriod;
  reenter: boolean;
  busy: boolean;
  error: string;
  confirm: (input: { inScopeFrom: string; reason: string }) => void;
  close: () => void;
}) {
  const { t } = useTranslation("workspace-admin");
  const initialDay = reenter ? "" : firstPeriod.inScopeFrom;
  const retirement = entry.retiredOn ? formatDate(entry.retiredOn) : "";
  const [inScopeFrom, setInScopeFrom] = useState(initialDay);
  const [reason, setReason] = useState("");
  const [submitted, setSubmitted] = useState(false);
  const [focusInvalid, setFocusInvalid] = useState(0);
  const [wasOpen, setWasOpen] = useState(isOpen);
  const formRef = useRef<HTMLFormElement>(null);
  if (isOpen !== wasOpen) {
    setWasOpen(isOpen);
    if (isOpen) {
      setInScopeFrom(initialDay);
      setReason("");
      setSubmitted(false);
      setFocusInvalid(0);
    }
  }

  useEffect(() => {
    if (focusInvalid > 0) focusFirstInvalid(formRef.current);
  }, [focusInvalid]);

  const trimmed = trimProgramText(reason);
  const correctionError = !isScopeDay(inScopeFrom)
    ? t("scope.chooseFirstDay")
    : inScopeFrom === firstPeriod.inScopeFrom
      ? t("scope.differentDay")
      : firstPeriod.retiredOn !== null && inScopeFrom > firstPeriod.retiredOn
        ? t("scope.beforeRetirement")
        : "";
  const dayError = reenter
    ? isScopeDay(inScopeFrom) && entry.retiredOn && inScopeFrom >= entry.retiredOn
      ? ""
      : t("translation:scopeReturn.dateError", { date: retirement })
    : correctionError;
  const reasonError = trimmed === ""
    ? reenter ? t("translation:scopeReturn.reasonError") : t("scope.correctionReason")
    : codePointLength(trimmed) > TEXT_MAX
      ? t("translation:scopeReturn.length", { limit: formatNumber(TEXT_MAX) })
      : "";

  const dateDescription = firstPeriod.retiredOn
    ? t("scope.currentDayBounded", { date: formatDate(firstPeriod.inScopeFrom), limit: formatDate(firstPeriod.retiredOn) })
    : t("scope.currentDay", { date: formatDate(firstPeriod.inScopeFrom) });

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
      cancelLabel={t("cancel")}
      isOpen={isOpen}
      onClose={close}
      title={reenter ? t("translation:scopeReturn.action") : t("scope.correct")}
      subtitle={entry.name}
      onSubmit={submit}
      submitLabel={reenter ? t("translation:scopeReturn.action") : t("scope.saveCorrection")}
      submitVariant="primary"
      isSubmitting={busy}
      error={error || undefined}
      formRef={formRef}
    >
      <DateField
        label={reenter ? t("translation:scopeReturn.day") : t("scope.firstDay")}
        isRequired
        isDisabled={busy}
        value={(inScopeFrom || undefined) as DateInputProps["value"]}
        onChange={(value) => setInScopeFrom(value ?? "")}
        labelTooltip={reenter ? t("translation:scopeReturn.dateHint", { date: retirement }) : dateDescription}
        status={submitted && dayError ? { type: "error", message: dayError } : undefined}
      />
      <TextArea
        label={t("translation:scopeReturn.reason")}
        labelTooltip={reenter ? t("translation:scopeReturn.reasonHint") : t("scope.reasonHint")}
        value={reason}
        onChange={setReason}
        isRequired
        isDisabled={busy}
        status={submitted && reasonError ? { type: "error", message: reasonError } : undefined}
      />
    </FormDialog>
  );
}
