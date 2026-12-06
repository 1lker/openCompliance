import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import type { DateInputProps } from "@astryxdesign/core/DateInput";
import { Dialog, DialogHeader } from "@astryxdesign/core/Dialog";
import { FormLayout } from "@astryxdesign/core/FormLayout";
import { HStack } from "@astryxdesign/core/HStack";
import { Layout, LayoutContent, LayoutFooter } from "@astryxdesign/core/Layout";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VStack } from "@astryxdesign/core/VStack";
import { useEffect, useRef, useState, type FormEvent } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { DateField } from "../ui/DateField";
import { CADENCE_HELPER_NOTE } from "./constants";
import { updateGovernanceCadence } from "./transport";
import type { GovernanceCadence, UpdateCadenceInput } from "./types";

const ISO_DATE = /^\d{4}-\d{2}-\d{2}$/;

function toDateValue(value: string): DateInputProps["value"] {
  return ISO_DATE.test(value) ? (value as DateInputProps["value"]) : undefined;
}

function parseOptionalInt(raw: string, min: number, max: number): { value: number | null; valid: boolean } {
  const trimmed = raw.trim();
  if (trimmed === "") return { value: null, valid: true };
  if (!/^[0-9]+$/.test(trimmed)) return { value: null, valid: false };
  const parsed = Number(trimmed);
  return { value: parsed, valid: Number.isSafeInteger(parsed) && parsed >= min && parsed <= max };
}

/**
 * Single-fact dialog for workspace review cadences (DESIGN-GATE #3).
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
  const [auditMonths, setAuditMonths] = useState(
    cadence?.internalAudit.intervalMonths != null ? String(cadence.internalAudit.intervalMonths) : "",
  );
  const [auditNextDue, setAuditNextDue] = useState(cadence?.internalAudit.nextDueOn ?? "");
  const [reviewMonths, setReviewMonths] = useState(
    cadence?.managementReview.intervalMonths != null ? String(cadence.managementReview.intervalMonths) : "",
  );
  const [reviewNextDue, setReviewNextDue] = useState(cadence?.managementReview.nextDueOn ?? "");
  const [effectDays, setEffectDays] = useState(
    cadence?.effectivenessCheckDays != null ? String(cadence.effectivenessCheckDays) : "",
  );
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const controllerRef = useRef<AbortController | null>(null);
  useEffect(() => () => controllerRef.current?.abort(), []);

  const parsedAuditMonths = parseOptionalInt(auditMonths, 1, 120);
  const parsedReviewMonths = parseOptionalInt(reviewMonths, 1, 120);
  const parsedEffectDays = parseOptionalInt(effectDays, 1, 3650);
  const auditDateValid = auditNextDue === "" || ISO_DATE.test(auditNextDue);
  const reviewDateValid = reviewNextDue === "" || ISO_DATE.test(reviewNextDue);
  const allValid = parsedAuditMonths.valid && parsedReviewMonths.valid && parsedEffectDays.valid
    && auditDateValid && reviewDateValid;

  const close = () => {
    if (!busy) onClose();
  };

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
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
      const updated = await updateGovernanceCadence(
        access,
        input,
        AbortSignal.any([controller.signal, AbortSignal.timeout(10_000)]),
      );
      if (!controller.signal.aborted) onSaved(updated);
    } catch (failure: unknown) {
      if (controller.signal.aborted) return;
      if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) {
        onAccessChange(failure);
        return;
      }
      setError("Could not save review cadences. Try again.");
    } finally {
      if (!controller.signal.aborted) setBusy(false);
    }
  }

  return (
    <Dialog isOpen onOpenChange={(open) => { if (!open) close(); }} purpose="form">
      <form noValidate onSubmit={(event) => void submit(event)}>
        <Layout
          header={(
            <DialogHeader
              title="Set review cadences"
              subtitle="Leave any field blank to keep it unset."
              onOpenChange={(open) => { if (!open) close(); }}
            />
          )}
          content={(
            <LayoutContent>
              <FormLayout defaultOptionality="optional">
                {error && <Banner status="error" role="alert" title={error} />}
                <Text as="p" type="supporting" color="secondary">{CADENCE_HELPER_NOTE}</Text>
                <TextInput
                  label="Internal audit interval (months)"
                  type="text"
                  inputMode="numeric"
                  description="Whole number from 1 to 120."
                  value={auditMonths}
                  onChange={setAuditMonths}
                  isOptional
                  isDisabled={busy}
                  width="100%"
                  status={!parsedAuditMonths.valid ? { type: "error", message: "Enter a whole number from 1 to 120." } : undefined}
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
                  description="Whole number from 1 to 120."
                  value={reviewMonths}
                  onChange={setReviewMonths}
                  isOptional
                  isDisabled={busy}
                  width="100%"
                  status={!parsedReviewMonths.valid ? { type: "error", message: "Enter a whole number from 1 to 120." } : undefined}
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
                  description="Whole number from 1 to 3650."
                  value={effectDays}
                  onChange={setEffectDays}
                  isOptional
                  isDisabled={busy}
                  width="100%"
                  status={!parsedEffectDays.valid ? { type: "error", message: "Enter a whole number from 1 to 3650." } : undefined}
                />
              </FormLayout>
            </LayoutContent>
          )}
          footer={(
            <LayoutFooter hasDivider>
              <VStack gap={2}>
                {!allValid && <Text type="supporting" role="status">Fix the invalid cadence values before saving.</Text>}
                <HStack gap={2} justify="end" vAlign="center" wrap="wrap">
                  <Button label="Cancel" variant="ghost" isDisabled={busy} onClick={close} />
                  <Button
                    type="submit"
                    label="Save cadences"
                    variant="primary"
                    isLoading={busy}
                    isDisabled={!allValid || busy}
                  />
                </HStack>
              </VStack>
            </LayoutFooter>
          )}
        />
      </form>
    </Dialog>
  );
}
