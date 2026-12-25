import { useTranslation } from "react-i18next";
import { formatNumber } from "../i18n";
import { translate } from "../i18n/workspaceAdmin";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { ApiError } from "../shared/apiError";
import { codePointLength } from "../shared/decoders";
import { useActionToast } from "../ui/feedback";
import { FormSection } from "../ui/forms/FormSection";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { focusFirstInvalidNextFrame } from "../shared/formFocus";
import { useUpdateRetentionRuleMutation } from "./queries";
import { isRetentionScopeFailure, retentionErrorKey, RetentionScopeError } from "./transport";
import {
  formatRetentionDays,
  isKeptRecordsKind,
  MAX_KEPT_RECORDS_DAYS,
  MAX_RETENTION_DAYS,
  MIN_RETENTION_DAYS,
  RETENTION_REASON_MAX,
  type RetentionSubject,
} from "./types";

const WHOLE_NUMBER_RE = /^[0-9]+$/;

function validateDays(raw: string, limit: number): string | null {
  const trimmed = raw.trim();
  if (!trimmed) return translate("retention.configure.daysRequired");
  if (!WHOLE_NUMBER_RE.test(trimmed)) return translate("retention.configure.wholeDays");
  const parsed = Number.parseInt(trimmed, 10);
  if (!Number.isSafeInteger(parsed) || parsed < MIN_RETENTION_DAYS) {
    return translate("retention.configure.positiveDays");
  }
  if (parsed > limit) {
    return translate("retention.configure.limit", { limit: formatNumber(limit) });
  }
  return null;
}

export function ConfigureRetentionDrawer({
  open,
  rule,
  access,
  onClose,
  onAccessChange,
}: {
  open: boolean;
  rule: RetentionSubject | null;
  access: WorkspaceAccess;
  onClose: () => void;
  onAccessChange?: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("workspace-admin");
  const toast = useActionToast();
  const mutation = useUpdateRetentionRuleMutation(access);
  const formRef = useRef<HTMLFormElement | null>(null);

  const [keepIndefinitely, setKeepIndefinitely] = useState(true);
  const [daysText, setDaysText] = useState("");
  const [reason, setReason] = useState("");
  const [submitted, setSubmitted] = useState(false);
  const [daysTouched, setDaysTouched] = useState(false);
  const [error, setError] = useState("");

  useEffect(() => {
    if (!open || !rule) return;
    setKeepIndefinitely(rule.retentionDays === null);
    setDaysText(rule.retentionDays === null ? "" : String(rule.retentionDays));
    setReason("");
    setSubmitted(false);
    setDaysTouched(false);
    setError("");
  }, [open, rule]);

  const classLabel = rule ? t(`retention.classes.${rule.evidenceClass}`) : t("retention.evidenceClass");
  const initialKeep = rule ? rule.retentionDays === null : true;
  const initialDays = rule && rule.retentionDays !== null ? String(rule.retentionDays) : "";
  const isDirty = Boolean(
    rule && (
      keepIndefinitely !== initialKeep
      || (!keepIndefinitely && daysText.trim() !== initialDays)
      || reason.trim().length > 0
    ),
  );

  const keptRecords = rule !== null && isKeptRecordsKind(rule.evidenceClass) ? rule.evidenceClass : null;
  const daysError = keepIndefinitely ? null : validateDays(daysText, keptRecords ? MAX_KEPT_RECORDS_DAYS : MAX_RETENTION_DAYS);
  const reasonError = codePointLength(reason.trim()) > RETENTION_REASON_MAX
    ? t("retention.error.limit", { limit: formatNumber(RETENTION_REASON_MAX) })
    : null;

  function handleSubmit() {
    if (!rule) return;
    setSubmitted(true);
    setError("");
    if (daysError || reasonError) {
      focusFirstInvalidNextFrame(formRef.current);
      return;
    }
    const nextDays = keepIndefinitely ? null : Number.parseInt(daysText.trim(), 10);
    mutation.mutate(
      {
        evidenceClass: rule.evidenceClass,
        retentionDays: nextDays,
        reason: reason.trim() || null,
      },
      {
        onSuccess: (saved) => {
          toast.done(
            saved.retentionDays === null
              ? t("retention.configure.cleared", { name: classLabel })
              : t("retention.configure.saved", {
                name: classLabel, duration: formatRetentionDays(saved.retentionDays),
              }),
          );
          onClose();
        },
        onError: (failure) => {
          if (isRetentionScopeFailure(failure)) {
            if (failure instanceof RetentionScopeError) {
              onAccessChange?.();
            } else if (failure instanceof ApiError) {
              onAccessChange?.(failure);
            }
          }
          setError(retentionErrorKey(failure, "retention.configure.failed"));
        },
      },
    );
  }

  return (
    <FormDrawer
      cancelLabel={t("cancel")}
      title={t("retention.configure.title", { name: classLabel.toLowerCase() })}
      size="default"
      isOpen={open && rule !== null}
      onClose={onClose}
      onSubmit={handleSubmit}
      submitLabel={t("retention.configure.save")}
      isSubmitting={mutation.isPending}
      disabledReason={!isDirty ? t("common:field.changeToSave") : undefined}
      isDirty={isDirty}
      error={error ? t(error) : undefined}
      onFormChange={() => { if (error) setError(""); }}
      formRef={formRef}
    >
      <FormSection title={t("connections.schedule")} description={rule ? t(`retention.classesHint.${rule.evidenceClass}`) : undefined}>
      {keptRecords ? !keepIndefinitely && (
        <Text color="secondary">{t(`retention.configure.olderHint.${keptRecords}`)}</Text>
      ) : (
        <Text color="secondary">{t("retention.configure.hint")}</Text>
      )}

      <RadioList
        label={t("retention.configure.schedule")}
        isLabelHidden
        value={keepIndefinitely ? "indefinite" : "days"}
        onChange={(value) => {
          setKeepIndefinitely(value !== "days");
          if (error) setError("");
        }}
        isDisabled={mutation.isPending}
      >
        <RadioListItem value="indefinite" label={t("retention.configure.keep")} />
        <RadioListItem value="days" label={t("retention.configure.delete")} />
      </RadioList>

      {!keepIndefinitely && (
        <TextInput
          label={t("retention.configure.period")}
          inputMode="numeric"
          value={daysText}
          onChange={(value) => {
            setDaysText(value);
            if (error) setError("");
          }}
          onBlur={() => setDaysTouched(true)}
          status={(submitted || daysTouched) && daysError ? { type: "error", message: daysError } : undefined}
          isDisabled={mutation.isPending}
        />
      )}

      <TextArea
        label={t("retention.reason")}
        isOptional
        value={reason}
        onChange={(value) => {
          setReason(value);
          if (error) setError("");
        }}
        rows={3}
        maxLength={RETENTION_REASON_MAX}
        status={submitted && reasonError ? { type: "error", message: reasonError } : undefined}
        isDisabled={mutation.isPending}
      />
      </FormSection>
    </FormDrawer>
  );
}
