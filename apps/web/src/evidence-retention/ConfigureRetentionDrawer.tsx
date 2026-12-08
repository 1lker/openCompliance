import { CheckboxInput } from "@astryxdesign/core/CheckboxInput";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useEffect, useRef, useState } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { useActionToast } from "../ui/feedback";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { useUpdateRetentionRuleMutation } from "./queries";
import { isRetentionScopeFailure, retentionErrorMessage, RetentionScopeError } from "./transport";
import {
  EVIDENCE_CLASS_DESCRIPTIONS,
  EVIDENCE_CLASS_LABELS,
  formatRetentionDays,
  MAX_RETENTION_DAYS,
  MIN_RETENTION_DAYS,
  RETENTION_REASON_MAX,
  type RetentionRuleResponse,
  type RetentionRuleSummary,
} from "./types";

const WHOLE_NUMBER_RE = /^[0-9]+$/;

function focusFirstInvalid(form: HTMLFormElement | null) {
  if (!form) return;
  requestAnimationFrame(() => {
    const target = form.querySelector<HTMLElement>("[aria-invalid='true'], [data-invalid='true']");
    target?.focus();
  });
}

function validateDays(raw: string): string | null {
  const trimmed = raw.trim();
  if (!trimmed) return "Enter a retention period in days, or keep indefinitely.";
  if (!WHOLE_NUMBER_RE.test(trimmed)) return "Enter a whole number of days.";
  const parsed = Number.parseInt(trimmed, 10);
  if (!Number.isSafeInteger(parsed) || parsed < MIN_RETENTION_DAYS || parsed > MAX_RETENTION_DAYS) {
    return `Enter a number between ${MIN_RETENTION_DAYS} and ${MAX_RETENTION_DAYS.toLocaleString()} days.`;
  }
  return null;
}

export function ConfigureRetentionDrawer({
  open,
  rule,
  access,
  onClose,
  onSaved,
  onAccessChange,
}: {
  open: boolean;
  rule: RetentionRuleSummary | null;
  access: WorkspaceAccess;
  onClose: () => void;
  onSaved?: (response: RetentionRuleResponse) => void;
  onAccessChange?: (error?: ApiError) => void;
}) {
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

  const classLabel = rule ? EVIDENCE_CLASS_LABELS[rule.evidenceClass] : "Evidence class";
  const initialKeep = rule ? rule.retentionDays === null : true;
  const initialDays = rule && rule.retentionDays !== null ? String(rule.retentionDays) : "";
  const isDirty = Boolean(
    rule && (
      keepIndefinitely !== initialKeep
      || (!keepIndefinitely && daysText.trim() !== initialDays)
      || reason.trim().length > 0
    ),
  );

  const daysError = keepIndefinitely ? null : validateDays(daysText);
  const reasonError = reason.trim().length > RETENTION_REASON_MAX
    ? `Enter at most ${RETENTION_REASON_MAX.toLocaleString()} characters.`
    : null;

  function handleSubmit() {
    if (!rule) return;
    setSubmitted(true);
    setError("");
    if (daysError || reasonError) {
      focusFirstInvalid(formRef.current);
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
        onSuccess: (response) => {
          toast.done(
            response.rule.retentionDays === null
              ? `${classLabel} retention rule cleared.`
              : `${classLabel} retention set to ${formatRetentionDays(response.rule.retentionDays)}.`,
          );
          onSaved?.(response);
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
          setError(retentionErrorMessage(failure, "Retention rule could not be saved. Try again."));
        },
      },
    );
  }

  return (
    <FormDrawer
      title={`Configure ${classLabel.toLowerCase()}`}
      subtitle={rule ? EVIDENCE_CLASS_DESCRIPTIONS[rule.evidenceClass] : undefined}
      isOpen={open && rule !== null}
      onClose={onClose}
      onSubmit={handleSubmit}
      submitLabel="Save retention rule"
      isSubmitting={mutation.isPending}
      isDirty={isDirty}
      error={error || undefined}
      onFormChange={() => { if (error) setError(""); }}
      formRef={formRef}
    >
      <Text color="secondary">
        Saving updates scheduled deletion dates on existing non-tombstoned records and applies automatically to new
        records in this class. Records pinned to a control, selected in an open audit engagement, published on the
        Trust Center, or under legal hold are skipped until released.
      </Text>

      <CheckboxInput
        label="No retention rule (keep indefinitely)"
        value={keepIndefinitely}
        onChange={(checked) => {
          setKeepIndefinitely(checked);
          if (error) setError("");
        }}
        isDisabled={mutation.isPending}
      />

      {!keepIndefinitely && (
        <TextInput
          label="Retention period (days)"
          description="Whole number of days from 1 to 65,535. Retention periods are set by the workspace operator with no default."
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
        label="Reason"
        isOptional
        description="Recorded in Activity alongside this retention schedule change."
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
    </FormDrawer>
  );
}
