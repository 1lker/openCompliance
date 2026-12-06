import { Button } from "@astryxdesign/core/Button";
import { CheckboxList, CheckboxListItem } from "@astryxdesign/core/CheckboxList";
import type { DateInputProps } from "@astryxdesign/core/DateInput";
import { HStack } from "@astryxdesign/core/HStack";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { Selector } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useEffect, useMemo, useRef, useState } from "react";
import { ApiError } from "../api";
import { DateField } from "../ui/DateField";
import { fieldStatus, useServerError, type FieldProblem } from "../ui/feedback";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import {
  CHANGE_CATEGORIES,
  CHANGE_CATEGORY_LABELS,
  CHANGE_CHECKLIST_STEPS,
  CHANGE_SYSTEM_KIND_LABELS,
  CHANGE_TYPES,
  CHANGE_TYPE_DESCRIPTIONS,
  CHANGE_TYPE_LABELS,
  emptyChecklist,
} from "./constants";
import { useChangeSystemsQuery } from "./queries";
import {
  ChangeApiError,
  ChangeScopeError,
  createChangeRecord,
  newChangeRequestId,
  updateChangeRecord,
} from "./transport";
import type {
  ChangeCategory,
  ChangeRecord,
  ChangeRecordFormDrawerProps,
  ChangeType,
} from "./types";

type FormField =
  | "title"
  | "description"
  | "category"
  | "changeType"
  | "plannedDate"
  | "plannedTime"
  | "riskImpactNote"
  | "testingNote"
  | "rollbackPlan"
  | "linkedTicketRef";

interface FormValues {
  title: string;
  description: string;
  systemScopeEntryId: string;
  category: ChangeCategory | "";
  changeType: ChangeType;
  plannedDate: string;
  plannedTime: string;
  riskImpactNote: string;
  testingNote: string;
  rollbackPlan: string;
  linkedTicketRef: string;
  checklist: boolean[];
}

const ISO_DATE_PATTERN = /^(\d{4})-(\d{2})-(\d{2})$/;
const UTC_TIME_PATTERN = /^([01]\d|2[0-3]):([0-5]\d)$/;
const TITLE_MAX = 200;
const DESCRIPTION_MAX = 4000;
const NOTE_MAX = 4000;
const TICKET_MAX = 200;

const CATEGORY_OPTIONS = CHANGE_CATEGORIES.map((value) => ({
  value,
  label: CHANGE_CATEGORY_LABELS[value],
}));

const CHECKLIST_INDICES = CHANGE_CHECKLIST_STEPS.map((_, index) => String(index));

function isValidIsoCalendarDate(value: string): boolean {
  const match = ISO_DATE_PATTERN.exec(value);
  if (!match) return false;
  const year = Number(match[1]);
  const month = Number(match[2]);
  const day = Number(match[3]);
  const date = new Date(Date.UTC(year, month - 1, day));
  return date.getUTCFullYear() === year && date.getUTCMonth() === month - 1 && date.getUTCDate() === day;
}

function toDateFieldValue(value: string): DateInputProps["value"] {
  return isValidIsoCalendarDate(value) ? (value as DateInputProps["value"]) : undefined;
}

function splitUtcTimestamp(value: string | null | undefined): { date: string; time: string } {
  if (!value) return { date: "", time: "" };
  const parsed = new Date(value);
  if (Number.isNaN(parsed.getTime())) return { date: "", time: "" };
  const iso = parsed.toISOString();
  return { date: iso.slice(0, 10), time: iso.slice(11, 16) };
}

function combineUtcTimestamp(date: string, time: string): string | null {
  if (!date) return null;
  const hhmm = time.trim() || "00:00";
  return `${date}T${hhmm}:00Z`;
}

function initialValues(record: ChangeRecord | null | undefined): FormValues {
  const planned = splitUtcTimestamp(record?.plannedAt);
  const checklist = record?.checklist && record.checklist.length === CHANGE_CHECKLIST_STEPS.length
    ? [...record.checklist]
    : emptyChecklist();
  return {
    title: record?.title ?? "",
    description: record?.description ?? "",
    systemScopeEntryId: record?.systemScopeEntryId ?? "",
    category: record?.category ?? "",
    changeType: record?.changeType ?? "normal",
    plannedDate: planned.date,
    plannedTime: planned.time,
    riskImpactNote: record?.riskImpactNote ?? "",
    testingNote: record?.testingNote ?? "",
    rollbackPlan: record?.rollbackPlan ?? "",
    linkedTicketRef: record?.linkedTicketRef ?? "",
    checklist,
  };
}

function valuesEqual(left: FormValues, right: FormValues): boolean {
  return left.title === right.title
    && left.description === right.description
    && left.systemScopeEntryId === right.systemScopeEntryId
    && left.category === right.category
    && left.changeType === right.changeType
    && left.plannedDate === right.plannedDate
    && left.plannedTime === right.plannedTime
    && left.riskImpactNote === right.riskImpactNote
    && left.testingNote === right.testingNote
    && left.rollbackPlan === right.rollbackPlan
    && left.linkedTicketRef === right.linkedTicketRef
    && left.checklist.length === right.checklist.length
    && left.checklist.every((checked, index) => checked === right.checklist[index]);
}

function focusFirstInvalid(form: HTMLFormElement | null) {
  const target = form?.querySelector<HTMLElement>('[aria-invalid="true"]');
  if (!target) return;
  if (target.matches("input, textarea, select, button, [tabindex]")) {
    target.focus();
  } else {
    (target.querySelector<HTMLElement>("input:checked, input, textarea, select, button") ?? target).focus();
  }
}

function validateField(
  field: FormField,
  values: FormValues,
  dateRejected: boolean,
): FieldProblem<FormField> | null {
  switch (field) {
    case "title": {
      const trimmed = values.title.trim();
      if (!trimmed) return { field, message: "Enter a change title." };
      if ([...trimmed].length > TITLE_MAX) {
        return { field, message: `Use ${TITLE_MAX} characters or fewer.` };
      }
      return null;
    }
    case "description": {
      const trimmed = values.description.trim();
      if (!trimmed) return { field, message: "Enter a description of the change." };
      if ([...trimmed].length > DESCRIPTION_MAX) {
        return { field, message: `Use ${DESCRIPTION_MAX.toLocaleString("en")} characters or fewer.` };
      }
      return null;
    }
    case "category":
      return values.category ? null : { field, message: "Choose a change category." };
    case "changeType":
      return CHANGE_TYPES.includes(values.changeType) ? null : { field, message: "Choose a change type." };
    case "plannedDate": {
      if (dateRejected) return { field, message: "Enter a valid planned date (UTC)." };
      if (values.plannedDate && !isValidIsoCalendarDate(values.plannedDate)) {
        return { field, message: "Enter a valid planned date (UTC)." };
      }
      if (!values.plannedDate && values.plannedTime.trim()) {
        return { field, message: "Choose a planned date for the planned time." };
      }
      return null;
    }
    case "plannedTime": {
      const trimmed = values.plannedTime.trim();
      if (trimmed && !UTC_TIME_PATTERN.test(trimmed)) {
        return { field, message: "Enter a 24-hour UTC time as HH:MM, such as 14:30." };
      }
      return null;
    }
    case "riskImpactNote":
      return [...values.riskImpactNote.trim()].length > NOTE_MAX
        ? { field, message: `Use ${NOTE_MAX.toLocaleString("en")} characters or fewer.` }
        : null;
    case "testingNote":
      return [...values.testingNote.trim()].length > NOTE_MAX
        ? { field, message: `Use ${NOTE_MAX.toLocaleString("en")} characters or fewer.` }
        : null;
    case "rollbackPlan":
      return [...values.rollbackPlan.trim()].length > NOTE_MAX
        ? { field, message: `Use ${NOTE_MAX.toLocaleString("en")} characters or fewer.` }
        : null;
    case "linkedTicketRef":
      return [...values.linkedTicketRef.trim()].length > TICKET_MAX
        ? { field, message: `Use ${TICKET_MAX} characters or fewer.` }
        : null;
  }
}

const VALIDATION_ORDER: readonly FormField[] = [
  "title",
  "description",
  "category",
  "changeType",
  "plannedDate",
  "plannedTime",
  "riskImpactNote",
  "testingNote",
  "rollbackPlan",
  "linkedTicketRef",
];

function errorMessageForCode(error: ChangeApiError): string {
  switch (error.code) {
    case "emergency_type_permanent":
      return "Emergency changes stay marked emergency permanently and cannot be changed to another type.";
    case "unknown_system":
      return "The selected Program scope system is no longer available. Choose another system or clear it.";
    case "invalid_state_transition":
      return "This change record can no longer be edited in its current state.";
    case "request_id_reused":
      return "This request was already used for a different change. Try saving again.";
    case "invalid_request":
      return error.message || "Check the entered fields and try again.";
    default:
      return error.message || "The change record could not be saved. Try again.";
  }
}

/**
 * Form drawer for requesting a new non-code change or editing an existing one (DESIGN.md 1.6).
 * Reads Program scope systems through the change-records systems endpoint, enforces immutable
 * emergency type on edit, validates on blur and submit, and guards unsaved input on close.
 */
export function ChangeRecordFormDrawer({
  isOpen,
  access,
  record,
  onClose,
  onSaved,
  onAccessChange,
}: ChangeRecordFormDrawerProps) {
  const isEditing = Boolean(record);
  const isEmergencyLocked = Boolean(record && record.changeType === "emergency");
  const [opened, setOpened] = useState<FormValues>(() => initialValues(record));
  const [values, setValues] = useState<FormValues>(() => initialValues(record));
  const [dateRejected, setDateRejected] = useState(false);
  const [problem, setProblem] = useState<FieldProblem<FormField> | null>(null);
  const [errorText, setErrorText] = useState("");
  const [busyMode, setBusyMode] = useState<"idle" | "save" | "submit">("idle");
  const [focusTick, setFocusTick] = useState(0);
  const formRef = useRef<HTMLFormElement>(null);
  const requestIdRef = useRef<string>(newChangeRequestId());
  const controllerRef = useRef<AbortController | null>(null);
  const committedDateRef = useRef<{ value: string; rejected: boolean }>({ value: "", rejected: false });

  const systemsQuery = useChangeSystemsQuery(access, isOpen);

  useEffect(() => {
    if (!isOpen) {
      controllerRef.current?.abort();
      return;
    }
    const next = initialValues(record);
    setOpened(next);
    setValues(next);
    setDateRejected(false);
    committedDateRef.current = { value: next.plannedDate, rejected: false };
    setProblem(null);
    setErrorText("");
    setBusyMode("idle");
    requestIdRef.current = newChangeRequestId();
  }, [isOpen, record]);

  useEffect(() => () => controllerRef.current?.abort(), []);

  useEffect(() => {
    if (focusTick > 0) focusFirstInvalid(formRef.current);
  }, [focusTick]);

  const busy = busyMode !== "idle";
  const serverError = useServerError(errorText, problem);
  const isDirty = !valuesEqual(values, opened) || dateRejected;

  const systemOptions = useMemo(() => {
    const items = (systemsQuery.data ?? []).map((entry) => ({
      value: entry.id,
      label: entry.name,
      description: CHANGE_SYSTEM_KIND_LABELS[entry.kind],
    }));
    if (
      record?.systemScopeEntryId
      && !items.some((item) => item.value === record.systemScopeEntryId)
    ) {
      items.unshift({
        value: record.systemScopeEntryId,
        label: record.systemName ?? "Recorded system",
        description: record.systemKind ? CHANGE_SYSTEM_KIND_LABELS[record.systemKind] : "Program scope",
      });
    }
    return items;
  }, [systemsQuery.data, record?.systemScopeEntryId, record?.systemName, record?.systemKind]);

  function clearProblem(field: FormField) {
    setProblem((current) => (current?.field === field ? null : current));
  }

  function updateField<K extends keyof FormValues>(key: K, value: FormValues[K]) {
    setValues((current) => ({ ...current, [key]: value }));
    requestIdRef.current = newChangeRequestId();
  }

  function validateOnBlur(field: FormField, override?: Partial<FormValues>, overrideDateRejected?: boolean) {
    const candidate = override ? { ...values, ...override } : values;
    const rejected = overrideDateRejected ?? dateRejected;
    const next = validateField(field, candidate, rejected);
    if (next) {
      setProblem((current) => current ?? next);
    } else if (problem?.field === field) {
      setProblem(null);
    }
  }

  async function runSave(submitForApproval: boolean) {
    if (busy) return;
    for (const field of VALIDATION_ORDER) {
      const next = validateField(field, values, dateRejected);
      if (next) {
        setProblem(next);
        setFocusTick((count) => count + 1);
        return;
      }
    }
    if (!values.category) return;

    setProblem(null);
    setErrorText("");
    serverError.submitted();
    setBusyMode(submitForApproval ? "submit" : "save");
    controllerRef.current?.abort();
    const controller = new AbortController();
    controllerRef.current = controller;

    const plannedAt = combineUtcTimestamp(values.plannedDate, values.plannedTime);
    const sharedPayload = {
      title: values.title.trim(),
      description: values.description.trim(),
      systemScopeEntryId: values.systemScopeEntryId || null,
      category: values.category,
      changeType: isEmergencyLocked ? ("emergency" as const) : values.changeType,
      plannedAt,
      riskImpactNote: values.riskImpactNote.trim() || null,
      testingNote: values.testingNote.trim() || null,
      rollbackPlan: values.rollbackPlan.trim() || null,
      linkedTicketRef: values.linkedTicketRef.trim() || null,
      checklist: values.checklist,
    };

    try {
      const saved = record
        ? await updateChangeRecord(access, record.id, sharedPayload, controller.signal)
        : await createChangeRecord(
          access,
          {
            ...sharedPayload,
            requestId: requestIdRef.current,
            submit: submitForApproval,
          },
          controller.signal,
        );
      if (controller.signal.aborted) return;
      requestIdRef.current = newChangeRequestId();
      const message = record
        ? `${saved.title} updated.`
        : submitForApproval
          ? saved.changeType === "standard"
            ? `${saved.title} recorded as pre-approved.`
            : `${saved.title} submitted for approval.`
          : `${saved.title} saved as draft.`;
      onSaved(saved, message);
    } catch (failure) {
      if (controller.signal.aborted) return;
      if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) {
        onAccessChange(failure);
        return;
      }
      if (failure instanceof ChangeScopeError) {
        onAccessChange();
        return;
      }
      if (failure instanceof ChangeApiError) {
        if (failure.code === "request_id_reused") {
          requestIdRef.current = newChangeRequestId();
        }
        setErrorText(errorMessageForCode(failure));
      } else {
        setErrorText("The change record could not be saved. Try again.");
      }
    } finally {
      if (controllerRef.current === controller) {
        controllerRef.current = null;
        setBusyMode("idle");
      }
    }
  }

  const selectedChecklistValues = CHECKLIST_INDICES.filter((_, index) => values.checklist[index]);

  const systemDescription = systemsQuery.isPending
    ? "Loading systems from Program scope."
    : systemsQuery.isError
      ? "Program scope systems could not be loaded. You can continue without selecting a system."
      : systemOptions.length === 0
        ? "No systems are recorded in Program scope yet. You can still save this change without selecting one."
        : "System or environment from Program scope affected by this change.";

  return (
    <FormDrawer
      isOpen={isOpen}
      title={isEditing ? "Edit change record" : "New change record"}
      subtitle={isEditing
        ? (isEmergencyLocked
          ? "Emergency changes remain marked emergency permanently."
          : "Update the change details before implementation.")
        : "Record a change outside a code host with its impact note, testing note and rollback plan."}
      size="wide"
      onClose={onClose}
      onSubmit={() => void runSave(false)}
      submitLabel="Save change"
      isSubmitting={busyMode === "save"}
      isSubmitDisabled={busy}
      isDirty={isDirty}
      error={serverError.shown || undefined}
      onFormChange={serverError.edited}
      formRef={formRef}
      secondaryActions={!isEditing ? (
        <Button
          type="button"
          label="Save and submit for approval"
          variant="secondary"
          isLoading={busyMode === "submit"}
          isDisabled={busy}
          onClick={() => void runSave(true)}
        />
      ) : undefined}
    >
      <TextInput
        label="Title"
        description="Short plain-language summary of the change."
        value={values.title}
        maxLength={TITLE_MAX}
        hasAutoFocus
        isDisabled={busy}
        onChange={(next) => {
          updateField("title", next);
          clearProblem("title");
        }}
        onBlur={() => validateOnBlur("title")}
        status={fieldStatus(problem, "title")}
      />

      <TextArea
        label="Description"
        description="What is changing and why it is made outside a code host."
        value={values.description}
        rows={3}
        isDisabled={busy}
        onChange={(next) => {
          updateField("description", next);
          clearProblem("description");
        }}
        onBlur={() => validateOnBlur("description")}
        status={fieldStatus(problem, "description")}
      />

      <Selector
        label="System"
        description={systemDescription}
        placeholder={systemOptions.length === 0 ? "No Program scope systems available" : "Choose a system"}
        value={values.systemScopeEntryId || undefined}
        options={systemOptions}
        hasClear
        isOptional
        width="100%"
        isDisabled={busy || systemOptions.length === 0}
        onChange={(next) => updateField("systemScopeEntryId", next ?? "")}
      />

      <Selector
        label="Category"
        placeholder="Choose a category"
        value={values.category || undefined}
        options={CATEGORY_OPTIONS}
        width="100%"
        isDisabled={busy}
        onChange={(next) => {
          updateField("category", (next ?? "") as ChangeCategory | "");
          clearProblem("category");
        }}
        status={fieldStatus(problem, "category")}
      />

      <RadioList
        label="Change type"
        description={isEmergencyLocked
          ? "Emergency changes stay marked emergency permanently and cannot be changed to another type."
          : "Choose whether this change is pre-approved standard, requires pre-approval, or is an urgent emergency."}
        value={values.changeType}
        width="100%"
        isDisabled={busy || isEmergencyLocked}
        status={fieldStatus(problem, "changeType")}
        onChange={(next) => {
          if (isEmergencyLocked) return;
          if (CHANGE_TYPES.includes(next as ChangeType)) {
            updateField("changeType", next as ChangeType);
            clearProblem("changeType");
          }
        }}
      >
        {CHANGE_TYPES.map((type) => (
          <RadioListItem
            key={type}
            value={type}
            label={CHANGE_TYPE_LABELS[type]}
            description={CHANGE_TYPE_DESCRIPTIONS[type]}
            align="first-line"
          />
        ))}
      </RadioList>

      <HStack gap={3} wrap="wrap" vAlign="start">
        <DateField
          label="Planned date (UTC)"
          description="Scheduled execution day."
          isOptional
          value={toDateFieldValue(values.plannedDate)}
          isDisabled={busy}
          onChange={(next) => {
            const str = next ?? "";
            committedDateRef.current.value = str;
            updateField("plannedDate", str);
            clearProblem("plannedDate");
          }}
          onEntryErrorChange={(entry) => {
            const rejected = entry !== null;
            committedDateRef.current.rejected = rejected;
            setDateRejected(rejected);
            if (!rejected) clearProblem("plannedDate");
          }}
          onBlur={() => {
            const { value, rejected } = committedDateRef.current;
            validateOnBlur("plannedDate", { plannedDate: value }, rejected);
          }}
          status={fieldStatus(problem, "plannedDate")
            ?? (dateRejected ? { type: "error", message: "Enter a valid planned date (UTC)." } : undefined)}
        />
        <TextInput
          label="Planned time (UTC)"
          description="24-hour HH:MM (e.g. 14:30)."
          placeholder="09:00"
          isOptional
          value={values.plannedTime}
          isDisabled={busy}
          onChange={(next) => {
            updateField("plannedTime", next);
            clearProblem("plannedTime");
            if (next.trim() === "") clearProblem("plannedDate");
          }}
          onBlur={() => {
            validateOnBlur("plannedTime");
            if (!values.plannedDate && values.plannedTime.trim()) {
              validateOnBlur("plannedDate");
            }
          }}
          status={fieldStatus(problem, "plannedTime")}
        />
      </HStack>

      <TextArea
        label="Risk and impact note"
        description="Impact on authentication, encryption, logging, availability, or personal data."
        isOptional
        value={values.riskImpactNote}
        rows={3}
        isDisabled={busy}
        onChange={(next) => {
          updateField("riskImpactNote", next);
          clearProblem("riskImpactNote");
        }}
        onBlur={() => validateOnBlur("riskImpactNote")}
        status={fieldStatus(problem, "riskImpactNote")}
      />

      <TextArea
        label="Testing note"
        description="Pre-change validation or staging test results, or why staging was infeasible."
        isOptional
        value={values.testingNote}
        rows={3}
        isDisabled={busy}
        onChange={(next) => {
          updateField("testingNote", next);
          clearProblem("testingNote");
        }}
        onBlur={() => validateOnBlur("testingNote")}
        status={fieldStatus(problem, "testingNote")}
      />

      <TextArea
        label="Rollback plan"
        description="Step-by-step instructions to revert the change if post-change verification fails."
        isOptional
        value={values.rollbackPlan}
        rows={3}
        isDisabled={busy}
        onChange={(next) => {
          updateField("rollbackPlan", next);
          clearProblem("rollbackPlan");
        }}
        onBlur={() => validateOnBlur("rollbackPlan")}
        status={fieldStatus(problem, "rollbackPlan")}
      />

      <TextInput
        label="Linked ticket reference"
        description="External ticket ID or URL reference, such as OPS-412."
        isOptional
        value={values.linkedTicketRef}
        maxLength={TICKET_MAX}
        isDisabled={busy}
        onChange={(next) => {
          updateField("linkedTicketRef", next);
          clearProblem("linkedTicketRef");
        }}
        onBlur={() => validateOnBlur("linkedTicketRef")}
        status={fieldStatus(problem, "linkedTicketRef")}
      />

      <CheckboxList
        label="Approval and rollback checklist"
        description="Optional six-step non-code change management checklist."
        value={selectedChecklistValues}
        hasDividers
        isDisabled={busy}
        onChange={(checkedIndices) => {
          const selected = new Set(checkedIndices);
          updateField("checklist", CHECKLIST_INDICES.map((index) => selected.has(index)));
        }}
      >
        {CHANGE_CHECKLIST_STEPS.map((step, index) => (
          <CheckboxListItem
            key={step}
            value={String(index)}
            align="first-line"
            label={<Text as="span" dir="auto">{step}</Text>}
          />
        ))}
      </CheckboxList>
    </FormDrawer>
  );
}

export default ChangeRecordFormDrawer;
