import { auditText } from "../i18n/audit-review";
import { useTranslation } from "react-i18next";
import type { DateInputProps } from "@astryxdesign/core/DateInput";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { ApiError } from "../shared/apiError";
import {
  hasSavedChanges, mergeSavedChanges, RecordChangedError, saveOverRead, type SavedChange, type SavedField,
} from "../shared/savedChanges";
import { withRequestTimeout } from "../shared/timeouts";
import { DateField } from "../ui/DateField";
import { DateText } from "../ui/DateText";
import { clearFieldProblem, fieldStatus, hasFieldProblems, type FieldProblems } from "../ui/feedback";
import { FieldPair, FormSection } from "../ui/forms/FormSection";
import { SavedChangesNotice } from "../ui/forms/SavedChangesNotice";
import { formatCount } from "../ui/format";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { readGovernanceCadence, updateGovernanceCadence } from "./transport";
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

type CadenceField = "auditMonths" | "reviewMonths" | "effectDays";

type CadenceFields = Record<CadenceField | "auditNextDue" | "reviewNextDue", string>;

const CADENCE_FIELDS: readonly (keyof CadenceFields)[] = ["auditMonths", "auditNextDue", "reviewMonths", "reviewNextDue", "effectDays"];

function cadenceFields(cadence: GovernanceCadence | undefined): CadenceFields {
  return {
    auditMonths: String(cadence?.internalAudit.intervalMonths ?? ""),
    auditNextDue: cadence?.internalAudit.nextDueOn ?? "",
    reviewMonths: String(cadence?.managementReview.intervalMonths ?? ""),
    reviewNextDue: cadence?.managementReview.nextDueOn ?? "",
    effectDays: String(cadence?.effectivenessCheckDays ?? ""),
  };
}

function wholeNumberRule() { return auditText("enterAWholeNumberOf1OrGreater"); }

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
  const { t } = useTranslation("audit-review");
  // The cadences as the form opened them, not as a background refresh has them: a save must not replace a change unseen.
  const [read, setRead] = useState(cadence);
  const [savedChanges, setSavedChanges] = useState<SavedChange[]>([]);
  const opened = cadenceFields(read);
  const [auditMonths, setAuditMonths] = useState(opened.auditMonths);
  const [auditNextDue, setAuditNextDue] = useState(opened.auditNextDue);
  const [reviewMonths, setReviewMonths] = useState(opened.reviewMonths);
  const [reviewNextDue, setReviewNextDue] = useState(opened.reviewNextDue);
  const [effectDays, setEffectDays] = useState(opened.effectDays);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [problems, setProblems] = useState<FieldProblems<CadenceField>>({});
  const controllerRef = useRef<AbortController | null>(null);
  useEffect(() => () => controllerRef.current?.abort(), []);

  const parsedAuditMonths = parseOptionalPositiveInt(auditMonths);
  const parsedReviewMonths = parseOptionalPositiveInt(reviewMonths);
  const parsedEffectDays = parseOptionalPositiveInt(effectDays);
  const auditDateValid = auditNextDue === "" || ISO_DATE.test(auditNextDue);
  const reviewDateValid = reviewNextDue === "" || ISO_DATE.test(reviewNextDue);
  const allValid = parsedAuditMonths.valid && parsedReviewMonths.valid && parsedEffectDays.valid
    && auditDateValid && reviewDateValid;

  const draft: CadenceFields = { auditMonths, auditNextDue, reviewMonths, reviewNextDue, effectDays };
  const isDirty = hasSavedChanges(opened, draft, CADENCE_FIELDS);

  const numbers: Record<CadenceField, string> = { auditMonths, reviewMonths, effectDays };

  /** What a field's text still needs; nothing is said about a field the person has not left or submitted. */
  function checkField(field: CadenceField, raw: string) {
    setProblems((current) => {
      const rest = clearFieldProblem(current, field);
      return parseOptionalPositiveInt(raw).valid ? rest : { ...rest, [field]: wholeNumberRule() };
    });
  }

  function change(field: CadenceField, set: (value: string) => void, value: string) {
    set(value);
    setProblems((current) => clearFieldProblem(current, field));
  }

  /** Brings the form up to date after a refused save: what the person entered stays, and the changes are named. */
  function showSavedChanges(saved: GovernanceCadence) {
    const shown = (key: keyof CadenceFields, label: string): SavedField<CadenceFields> => ({
      key,
      label,
      show: (values) => (!values[key]
        ? t("notSet")
        : ISO_DATE.test(values[key]) ? <DateText value={values[key]} /> : formatCount(Number(values[key]))),
    });
    const merged = mergeSavedChanges(opened, cadenceFields(saved), draft, [
      shown("auditMonths", t("internalAuditIntervalMonths")),
      shown("auditNextDue", t("nextInternalAuditDueUTC")),
      shown("effectDays", t("effectivenessCheckTargetDays")),
      shown("reviewMonths", t("managementReviewIntervalMonths")),
      shown("reviewNextDue", t("nextManagementReviewDueUTC")),
    ]);
    setRead(saved);
    setAuditMonths(merged.draft.auditMonths);
    setAuditNextDue(merged.draft.auditNextDue);
    setReviewMonths(merged.draft.reviewMonths);
    setReviewNextDue(merged.draft.reviewNextDue);
    setEffectDays(merged.draft.effectDays);
    setSavedChanges(merged.changes);
  }

  async function submit() {
    if (busy) return;
    setSavedChanges([]);
    const found: FieldProblems<CadenceField> = {};
    for (const field of Object.keys(numbers) as CadenceField[]) {
      if (!parseOptionalPositiveInt(numbers[field]).valid) found[field] = wholeNumberRule();
    }
    setProblems(found);
    if (hasFieldProblems(found) || !allValid) return;
    const controller = new AbortController();
    controllerRef.current = controller;
    setBusy(true);
    setError("");
    const input: Omit<UpdateCadenceInput, "expectedUpdatedAt"> = {
      internalAuditIntervalMonths: parsedAuditMonths.value,
      internalAuditNextDueOn: auditNextDue || null,
      managementReviewIntervalMonths: parsedReviewMonths.value,
      managementReviewNextDueOn: reviewNextDue || null,
      effectivenessCheckDays: parsedEffectDays.value,
    };
    try {
      const updated = await saveOverRead({
        opened: read,
        save: (last) => updateGovernanceCadence(
          access, { ...input, expectedUpdatedAt: last?.updatedAt ?? null }, withRequestTimeout(controller.signal),
        ),
        reload: () => readGovernanceCadence(access, withRequestTimeout(controller.signal)),
        changesForm: (saved) => hasSavedChanges(opened, cadenceFields(saved), CADENCE_FIELDS),
      });
      if (!controller.signal.aborted) onSaved(updated);
    } catch (failure: unknown) {
      if (controller.signal.aborted) return;
      if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) {
        onAccessChange(failure);
        return;
      }
      if (failure instanceof RecordChangedError) {
        showSavedChanges(failure.saved);
        return;
      }
      if (failure instanceof ApiError && failure.status === 400) {
        setError(t("thatIntervalGoesPastTheSupportedCalendarDate"));
        return;
      }
      setError(t("couldNotSaveReviewCadencesTryAgain"));
    } finally {
      if (!controller.signal.aborted) setBusy(false);
    }
  }

  return (
    <FormDrawer
      title={t("setReviewCadences")}
      size="wide"
      isOpen
      onClose={onClose}
      onSubmit={() => void submit()}
      submitLabel={t("saveCadences")}
      isSubmitting={busy}
      isDirty={isDirty}
      error={error || undefined}
    >
      {savedChanges.length > 0 && (
        <SavedChangesNotice changes={savedChanges}
          lastChange={read?.updatedBy ? { by: read.updatedBy, at: read.updatedAt ?? undefined } : undefined} />
      )}
      <FormSection title={t("internalAudits")} description={t("intervalsStayUnsetUntilYourTeamSetsThem")}>
        <FieldPair>
          <TextInput
            label={t("internalAuditIntervalMonths")}
            type="text"
            inputMode="numeric"
            value={auditMonths}
            onChange={(value) => change("auditMonths", setAuditMonths, value)}
            onBlur={() => checkField("auditMonths", auditMonths)}
            isDisabled={busy}
            status={fieldStatus(problems, "auditMonths")}
          />
          <DateField
            label={t("nextInternalAuditDueUTC")}
            value={toDateValue(auditNextDue)}
            onChange={(value) => setAuditNextDue(value ?? "")}
            isDisabled={busy}
          />
        </FieldPair>
        <TextInput
          label={t("effectivenessCheckTargetDays")}
          type="text"
          inputMode="numeric"
          value={effectDays}
          onChange={(value) => change("effectDays", setEffectDays, value)}
          onBlur={() => checkField("effectDays", effectDays)}
          isDisabled={busy}
          status={fieldStatus(problems, "effectDays")}
        />
      </FormSection>
      <FormSection title={t("managementReviews")}>
        <FieldPair>
          <TextInput
            label={t("managementReviewIntervalMonths")}
            type="text"
            inputMode="numeric"
            value={reviewMonths}
            onChange={(value) => change("reviewMonths", setReviewMonths, value)}
            onBlur={() => checkField("reviewMonths", reviewMonths)}
            isDisabled={busy}
            status={fieldStatus(problems, "reviewMonths")}
          />
          <DateField
            label={t("nextManagementReviewDueUTC")}
            value={toDateValue(reviewNextDue)}
            onChange={(value) => setReviewNextDue(value ?? "")}
            isDisabled={busy}
          />
        </FieldPair>
      </FormSection>
    </FormDrawer>
  );
}
