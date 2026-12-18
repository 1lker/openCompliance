import { useTranslation } from "react-i18next";
import { formatInlineCount } from "../i18n/securityOperations";
import { formatCount } from "../ui/format";
import { Button } from "@astryxdesign/core/Button";
import type { DateInputProps } from "@astryxdesign/core/DateInput";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { Selector } from "@astryxdesign/core/Selector";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useEffect, useMemo, useRef, useState } from "react";
import { ApiError } from "../shared/apiError";
import { createRequestId } from "../shared/requestId";
import { DateField } from "../ui/DateField";
import { fieldStatus, useServerError, type FieldProblem } from "../ui/feedback";
import { FieldPair, FormSection } from "../ui/forms/FormSection";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import {
  CHANGE_ACTION_NOT_FOUND_KEYS,
  CHANGE_CATEGORIES,
  CHANGE_CATEGORY_LABEL_KEYS,
  CHANGE_SYSTEM_KIND_LABEL_KEYS,
  CHANGE_TEXT_MAX,
  CHANGE_TICKET_MAX,
  CHANGE_TITLE_MAX,
  CHANGE_TYPES,
  CHANGE_TYPE_DESCRIPTION_KEYS,
  CHANGE_TYPE_LABEL_KEYS,
} from "./constants";
import { useChangeSystemsQuery } from "./queries";
import {
  ChangeApiError,
  ChangeScopeError,
  changeErrorKey,
  createChangeRecord,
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
}

const ISO_DATE_PATTERN = /^(\d{4})-(\d{2})-(\d{2})$/;
const UTC_TIME_PATTERN = /^([01]\d|2[0-3]):([0-5]\d)$/;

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
    && left.linkedTicketRef === right.linkedTicketRef;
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
      if (!trimmed) return { field, message: "changes.titleRequired" };
      if ([...trimmed].length > CHANGE_TITLE_MAX) {
        return { field, message: "changes.maxCharacters" };
      }
      return null;
    }
    case "description": {
      const trimmed = values.description.trim();
      if (!trimmed) return { field, message: "changes.descriptionRequired" };
      if ([...trimmed].length > CHANGE_TEXT_MAX) {
        return { field, message: "changes.maxCharacters" };
      }
      return null;
    }
    case "category":
      return values.category ? null : { field, message: "changes.categoryRequired" };
    case "changeType":
      return CHANGE_TYPES.includes(values.changeType) ? null : { field, message: "changes.typeRequired" };
    case "plannedDate": {
      if (dateRejected) return { field, message: "changes.invalidPlannedDate" };
      if (values.plannedDate && !isValidIsoCalendarDate(values.plannedDate)) {
        return { field, message: "changes.invalidPlannedDate" };
      }
      if (!values.plannedDate && values.plannedTime.trim()) {
        return { field, message: "changes.missingPlannedDate" };
      }
      return null;
    }
    case "plannedTime": {
      const trimmed = values.plannedTime.trim();
      if (trimmed && !UTC_TIME_PATTERN.test(trimmed)) {
        return { field, message: "changes.invalidTime" };
      }
      return null;
    }
    case "riskImpactNote":
      return [...values.riskImpactNote.trim()].length > CHANGE_TEXT_MAX
        ? { field, message: "changes.maxCharacters" }
        : null;
    case "testingNote":
      return [...values.testingNote.trim()].length > CHANGE_TEXT_MAX
        ? { field, message: "changes.maxCharacters" }
        : null;
    case "rollbackPlan":
      return [...values.rollbackPlan.trim()].length > CHANGE_TEXT_MAX
        ? { field, message: "changes.maxCharacters" }
        : null;
    case "linkedTicketRef":
      return [...values.linkedTicketRef.trim()].length > CHANGE_TICKET_MAX
        ? { field, message: "changes.maxCharacters" }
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

const SAVE_ERROR_OVERRIDES: Readonly<Record<string, string>> = {
  invalid_state_transition: "changes.editBlocked",
  request_id_reused: "changes.saveReused",
};

const CREATE_ERROR_OVERRIDES: Readonly<Record<string, string>> = {
  ...SAVE_ERROR_OVERRIDES,
  not_found: CHANGE_ACTION_NOT_FOUND_KEYS.create,
};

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
  const { t } = useTranslation("security-operations");
  const isEditing = Boolean(record);
  const isEmergencyLocked = Boolean(record && record.changeType === "emergency");
  const [opened, setOpened] = useState<FormValues>(() => initialValues(record));
  const [values, setValues] = useState<FormValues>(() => initialValues(record));
  const [dateRejected, setDateRejected] = useState(false);
  const [problemKey, setProblem] = useState<FieldProblem<FormField> | null>(null);
  const [errorKey, setErrorKey] = useState("");
  const [busyMode, setBusyMode] = useState<"idle" | "save" | "submit">("idle");
  const [focusTick, setFocusTick] = useState(0);
  const formRef = useRef<HTMLFormElement>(null);
  const requestIdRef = useRef<string>(createRequestId());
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
    setErrorKey("");
    setBusyMode("idle");
    requestIdRef.current = createRequestId();
  }, [isOpen, record]);

  useEffect(() => () => controllerRef.current?.abort(), []);

  useEffect(() => {
    if (focusTick > 0) focusFirstInvalid(formRef.current);
  }, [focusTick]);

  const busy = busyMode !== "idle";
  const problem = problemKey && {
    field: problemKey.field,
    message: t(problemKey.message, {
      limit: problemKey.field === "title" ? formatInlineCount(CHANGE_TITLE_MAX)
        : problemKey.field === "linkedTicketRef" ? formatInlineCount(CHANGE_TICKET_MAX)
        : formatCount(CHANGE_TEXT_MAX),
    }),
  };
  const serverError = useServerError(errorKey ? t(errorKey) : "", problem);
  const isDirty = !valuesEqual(values, opened) || dateRejected;

  const systemOptions = useMemo(() => {
    const items = (systemsQuery.data ?? []).map((entry) => ({
      value: entry.id,
      label: entry.name,
      description: t(CHANGE_SYSTEM_KIND_LABEL_KEYS[entry.kind]),
    }));
    if (
      record?.systemScopeEntryId
      && !items.some((item) => item.value === record.systemScopeEntryId)
    ) {
      items.unshift({
        value: record.systemScopeEntryId,
        label: record.systemName ?? t("changes.recordedSystem"),
        description: record.systemKind ? t(CHANGE_SYSTEM_KIND_LABEL_KEYS[record.systemKind]) : t("changes.programScope"),
      });
    }
    return items;
  }, [t, systemsQuery.data, record?.systemScopeEntryId, record?.systemName, record?.systemKind]);

  function clearProblem(field: FormField) {
    setProblem((current) => (current?.field === field ? null : current));
  }

  function updateField<K extends keyof FormValues>(key: K, value: FormValues[K]) {
    setValues((current) => ({ ...current, [key]: value }));
    requestIdRef.current = createRequestId();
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
    setErrorKey("");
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
      requestIdRef.current = createRequestId();
      const message = record
        ? t("changes.recordUpdated", { title: saved.title })
        : submitForApproval
          ? saved.changeType === "standard"
            ? t("changes.recordPreApproved", { title: saved.title })
            : t("changes.submittedForApproval", { title: saved.title })
          : t("changes.draftSaved", { title: saved.title });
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
      if (failure instanceof ChangeApiError && failure.code === "request_id_reused") {
        requestIdRef.current = createRequestId();
      }
      setErrorKey(
        changeErrorKey(
          failure,
          "changes.saveFailed",
          record ? SAVE_ERROR_OVERRIDES : CREATE_ERROR_OVERRIDES,
        ),
      );
    } finally {
      if (controllerRef.current === controller) {
        controllerRef.current = null;
        setBusyMode("idle");
      }
    }
  }

  const systemDescription = systemsQuery.isPending
    ? t("changes.loadingSystems")
    : systemsQuery.isError
      ? t("changes.systemsLoadFailed")
      : systemOptions.length === 0
        ? t("changes.noSystemsYet")
        : undefined;

  return (
    <FormDrawer
      isOpen={isOpen}
      title={isEditing ? t("changes.editRecord") : t("changes.newRecord")}
      size="wide"
      onClose={onClose}
      onSubmit={() => void runSave(false)}
      submitLabel={t("changes.save")}
      isSubmitting={busyMode === "save"}
      isSecondarySubmitting={busyMode === "submit"}
      isSubmitDisabled={busy}
      isDirty={isDirty}
      error={serverError.shown || undefined}
      onFormChange={serverError.edited}
      formRef={formRef}
      secondaryActions={!isEditing ? (
        <Button
          type="button"
          label={t("changes.saveAndSubmit")}
          variant="secondary"
          isLoading={busyMode === "submit"}
          isDisabled={busy}
          onClick={() => void runSave(true)}
        />
      ) : undefined}
    >
      <FormSection title={t("changes.sectionBasics")}>
      <TextInput
        label={t("changes.title")}
        value={values.title}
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
        label={t("changes.description")}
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

      </FormSection>

      <FormSection title={t("changes.classification")}>
      <FieldPair>
      <Selector
        label={t("changes.system")}
        labelTooltip={systemDescription}
        placeholder={systemOptions.length === 0 ? t("changes.noSystems") : t("changes.chooseSystem")}
        value={values.systemScopeEntryId || null}
        options={systemOptions}
        hasClear
        isOptional
        isDisabled={busy || systemOptions.length === 0}
        onChange={(next) => updateField("systemScopeEntryId", next ?? "")}
      />

      <Selector
        label={t("changes.category")}
        placeholder={t("changes.chooseCategory")}
        value={values.category}
        options={CHANGE_CATEGORIES.map((value) => ({ value, label: t(CHANGE_CATEGORY_LABEL_KEYS[value]) }))}
        isDisabled={busy}
        onChange={(next) => {
          updateField("category", (next ?? "") as ChangeCategory | "");
          clearProblem("category");
        }}
        status={fieldStatus(problem, "category")}
      />
      </FieldPair>

      <RadioList
        label={t("changes.changeType")}
        labelTooltip={isEmergencyLocked
          ? t("changes.emergencyPermanent")
          : undefined}
        value={values.changeType}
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
            label={t(CHANGE_TYPE_LABEL_KEYS[type])}
            description={t(CHANGE_TYPE_DESCRIPTION_KEYS[type])}
            align="first-line"
          />
        ))}
      </RadioList>

      </FormSection>

      <FormSection title={t("changes.sectionPlanning")}>
      <FieldPair>
        <DateField
          label={t("changes.plannedDate")}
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
            ?? (dateRejected ? { type: "error", message: t("changes.invalidPlannedDate") } : undefined)}
        />
        <TextInput
          label={t("changes.plannedTimeUTC")}
          placeholder={t("changes.examplePlanned")}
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
      </FieldPair>

      <TextInput
        label={t("changes.ticketReference")}
        labelTooltip={t("changes.ticketHelp")}
        isOptional
        value={values.linkedTicketRef}
        isDisabled={busy}
        onChange={(next) => {
          updateField("linkedTicketRef", next);
          clearProblem("linkedTicketRef");
        }}
        onBlur={() => validateOnBlur("linkedTicketRef")}
        status={fieldStatus(problem, "linkedTicketRef")}
      />
      </FormSection>

      <FormSection title={t("changes.sectionRiskAndRollback")}>
      <TextArea
        label={t("changes.impactNote")}
        labelTooltip={t("changes.impactHelp")}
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
        label={t("changes.testingNote")}
        labelTooltip={t("changes.testingHelp")}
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
        label={t("changes.rollbackPlan")}
        labelTooltip={t("changes.rollbackHelp")}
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
      </FormSection>

    </FormDrawer>
  );
}

export default ChangeRecordFormDrawer;
