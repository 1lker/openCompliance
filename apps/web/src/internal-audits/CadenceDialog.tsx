import type { DateInputProps } from "@astryxdesign/core/DateInput";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useEffect, useRef, useState } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { withRequestTimeout } from "../requestTimeout";
import { DateField } from "../ui/DateField";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { CADENCE_HELPER_NOTE } from "./constants";
import { updateGovernanceCadence } from "./transport";
import type { GovernanceCadence, UpdateCadenceInput } from "./types";

const ISO_DATE = /^\d{4}-\d{2}-\d{2}$/;

function toDateValue(value: string): DateInputProps["value"] {
  return ISO_DATE.test(value) ? (value as DateInputProps["value"]) : undefined;
}

function parseOptionalPositiveInt(raw: string): { value: number | null; valid: boolean } {
  const trimmed = raw.trim();
  if (trimmed === "") return { value: null, valid: true };
  if (!/^[0-9]+$/.test(trimmed)) return { value: null, valid: false };
  const parsed = Number(trimmed);
  return { value: parsed, valid: Number.isSafeInteger(parsed) && parsed >= 1 };
}

/**
 * Multi-field form drawer for workspace review cadences (DESIGN.md 1.6).
 * Cadences ship unset (null) until the operator sets them; leaving a field empty clears it.
 */
export default function CadenceDialog({
  access,
  cadence,
  onSaved,
  onClose,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  cadence: GovernanceCadence | undefined;
  onSaved: (updated: GovernanceCadence) => void;
  onClose: () => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const initialRef = useRef({
    auditMonths: cadence?.internalAudit.intervalMonths != null ? String(cadence.internalAudit.intervalMonths) : "",
    auditNextDue: cadence?.internalAudit.nextDueOn ?? "",
    reviewMonths: cadence?.managementReview.intervalMonths != null ? String(cadence.managementReview.intervalMonths) : "",
    reviewNextDue: cadence?.managementReview.nextDueOn ?? "",
    effectDays: cadence?.effectivenessCheckDays != null ? String(cadence.effectivenessCheckDays) : "",
  });

  const [auditMonths, setAuditMonths] = useState(initialRef.current.auditMonths);
  const [auditNextDue, setAuditNextDue] = useState(initialRef.current.auditNextDue);
  const [reviewMonths, setReviewMonths] = useState(initialRef.current.reviewMonths);
  const [reviewNextDue, setReviewNextDue] = useState(initialRef.current.reviewNextDue);
  const [effectDays, setEffectDays] = useState(initialRef.current.effectDays);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const controllerRef = useRef<AbortController | null>(null);
  useEffect(() => () => controllerRef.current?.abort(), []);

  const parsedAuditMonths = parseOptionalPositiveInt(auditMonths);
  const parsedReviewMonths = parseOptionalPositiveInt(reviewMonths);
  const parsedEffectDays = parseOptionalPositiveInt(effectDays);
  const auditDateValid = auditNextDue === "" || ISO_DATE.test(auditNextDue);
  const reviewDateValid = reviewNextDue === "" || ISO_DATE.test(reviewNextDue);
  const allValid = parsedAuditMonths.valid && parsedReviewMonths.valid && parsedEffectDays.valid
    && auditDateValid && reviewDateValid;

  const isDirty = auditMonths !== initialRef.current.auditMonths
    || auditNextDue !== initialRef.current.auditNextDue
    || reviewMonths !== initialRef.current.reviewMonths
    || reviewNextDue !== initialRef.current.reviewNextDue
    || effectDays !== initialRef.current.effectDays;

  async function submit() {
    if (!allValid || busy) return;
    const controller = new AbortController();
    controllerRef.current = controller;
    setBusy(true);
    setError("");
    const input: UpdateCadenceInput = {
      internalAuditIntervalMonths: parsedAuditMonths.value,
      internalAuditNextDueOn: auditNextDue || null,
      managementReviewIntervalMonths: parsedReviewMonths.value,
      managementReviewNextDueOn: reviewNextDue || null,
      effectivenessCheckDays: parsedEffectDays.value,
    };
    try {
      const updated = await updateGovernanceCadence(access, input, withRequestTimeout(controller.signal));
      if (!controller.signal.aborted) onSaved(updated);
    } catch (failure: unknown) {
      if (controller.signal.aborted) return;
      if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) {
        onAccessChange(failure);
        return;
      }
      if (failure instanceof ApiError && failure.status === 400) {
        setError("That interval goes past the supported calendar date range.");
        return;
      }
      setError("Could not save review cadences. Try again.");
    } finally {
      if (!controller.signal.aborted) setBusy(false);
    }
  }

  return (
    <FormDrawer
      title="Set review cadences"
      subtitle="Leave any field blank to keep it unset."
      isOpen
      onClose={onClose}
      onSubmit={() => void submit()}
      submitLabel="Save cadences"
      isSubmitting={busy}
      isDirty={isDirty}
      disabledReason={!allValid ? "Fix the invalid cadence values before saving." : undefined}
      error={error || undefined}
    >
      <Text as="p" color="secondary">{CADENCE_HELPER_NOTE}</Text>
      <TextInput
        label="Internal audit interval (months)"
        type="text"
        inputMode="numeric"
        description="Positive whole number of months."
        value={auditMonths}
        onChange={setAuditMonths}
        isOptional
        isDisabled={busy}
        width="100%"
        status={!parsedAuditMonths.valid ? { type: "error", message: "Enter a whole number of 1 or greater." } : undefined}
      />
      <DateField
        label="Next internal audit due (UTC)"
        description="Used to surface upcoming and overdue internal audits."
        value={toDateValue(auditNextDue)}
        onChange={(value) => setAuditNextDue(value ?? "")}
        isOptional
        isDisabled={busy}
        width="100%"
      />
      <TextInput
        label="Management review interval (months)"
        type="text"
        inputMode="numeric"
        description="Positive whole number of months."
        value={reviewMonths}
        onChange={setReviewMonths}
        isOptional
        isDisabled={busy}
        width="100%"
        status={!parsedReviewMonths.valid ? { type: "error", message: "Enter a whole number of 1 or greater." } : undefined}
      />
      <DateField
        label="Next management review due (UTC)"
        description="Used to surface overdue management reviews in Overview."
        value={toDateValue(reviewNextDue)}
        onChange={(value) => setReviewNextDue(value ?? "")}
        isOptional
        isDisabled={busy}
        width="100%"
      />
      <TextInput
        label="Effectiveness check target (days)"
        type="text"
        inputMode="numeric"
        description="Positive whole number of days."
        value={effectDays}
        onChange={setEffectDays}
        isOptional
        isDisabled={busy}
        width="100%"
        status={!parsedEffectDays.valid ? { type: "error", message: "Enter a whole number of 1 or greater." } : undefined}
      />
    </FormDrawer>
  );
}
