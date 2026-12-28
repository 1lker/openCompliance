import { CheckboxInput } from "@astryxdesign/core/CheckboxInput";
import type { DateInputProps } from "@astryxdesign/core/DateInput";
import { NumberInput } from "@astryxdesign/core/NumberInput";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { Selector, SelectorOption, type SelectorOptionData } from "@astryxdesign/core/Selector";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useEffect, useMemo, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { formatInlineCount } from "../i18n/privacy";
import type { WorkspaceAccess } from "../api";
import { isControlDate } from "../controls/transport";
import { scopeKinds } from "../program-scope/transport";
import { ApiError } from "../shared/apiError";
import { createRequestId } from "../shared/requestId";
import {
  hasSavedChanges, mergeSavedChanges, RecordChangedError, saveOverRead, type SavedChange, type SavedField,
} from "../shared/savedChanges";
import { DateField } from "../ui/DateField";
import { useActionToast } from "../ui/feedback";
import { FieldPair, FormSection } from "../ui/forms/FormSection";
import { SavedChangesNotice } from "../ui/forms/SavedChangesNotice";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { Person } from "../ui/Person";
import {
  ActivityPersonPicker,
  ProcessorVendorsPicker,
  SecurityMeasureControlsPicker,
  SystemScopePicker,
  type LinkedRecordOption,
} from "./ProcessingActivityLinksPicker";
import { useCreateProcessingActivityMutation, useReviseProcessingActivityMutation } from "./queries";
import { getProcessingActivity } from "./transport";
import {
  LEGAL_BASES,
  MAX_ENGAGEMENT_SELECTIONS,
  MAX_WHOLE_NUMBER,
  PROCESSING_ROLES,
  TEXT_MAX,
  TITLE_MAX,
  legalBasisArticleKeys,
  legalBasisKeys,
  errorStatus,
  processingActivityErrorKey,
  processingActivityErrorKeys,
  processingRoleKeys,
  type CreateProcessingActivityInput,
  type LegalBasis,
  type ProcessingActivity,
  type ProcessingRole,
  type ReviseProcessingActivityInput,
} from "./types";

type FormField =
  | "name"
  | "purpose"
  | "role"
  | "controllerDetails"
  | "legalBasisNotes"
  | "categoriesOfDataSubjects"
  | "categoriesOfPersonalData"
  | "recipients"
  | "processorVendorIds"
  | "thirdCountryTransfers"
  | "transferSafeguard"
  | "retentionPeriod"
  | "securityControlIds"
  | "systemScopeEntryIds"
  | "ownerMemberId"
  | "reviewIntervalDays"
  | "lastReviewedOn";

type FieldErrors = Partial<Record<FormField, string>>;

interface ActivityDraft {
  name: string;
  purpose: string;
  role: ProcessingRole | "";
  controllerDetails: string;
  legalBasis: LegalBasis | null;
  legalBasisNotes: string;
  categoriesOfDataSubjectsText: string;
  categoriesOfPersonalDataText: string;
  specialCategories: boolean;
  largeScale: boolean;
  recipientsText: string;
  processorVendorIds: string[];
  thirdCountryTransfers: string;
  transferSafeguard: string;
  retentionPeriod: string;
  securityControlIds: string[];
  systemScopeEntryIds: string[];
  ownerMemberId: string;
  reviewIntervalDays: number | undefined;
  lastReviewedOn: DateInputProps["value"];
}

/** The fields of an activity's edit form; the last review is asked only for a new activity. */
const EDIT_FIELDS: readonly (keyof ActivityDraft)[] = [
  "name", "purpose", "role", "controllerDetails", "ownerMemberId", "reviewIntervalDays", "legalBasis", "legalBasisNotes",
  "categoriesOfDataSubjectsText", "categoriesOfPersonalDataText", "specialCategories", "largeScale", "recipientsText",
  "retentionPeriod", "thirdCountryTransfers", "transferSafeguard", "processorVendorIds", "securityControlIds",
  "systemScopeEntryIds",
];

const ROLE_DESCRIPTION_KEYS: Record<ProcessingRole, string> = {
  controller: "processing.roleHint.controller",
  processor: "processing.roleHint.processor",
};

function todayUtc(): string {
  return new Date().toISOString().slice(0, 10);
}

function charLen(value: string): number {
  return [...value].length;
}

function parseLines(text: string): string[] {
  return text
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line.length > 0);
}

function initialDraft(access: WorkspaceAccess, activity: ProcessingActivity | null): ActivityDraft {
  if (!activity) {
    return {
      name: "",
      purpose: "",
      role: "",
      controllerDetails: "",
      legalBasis: null,
      legalBasisNotes: "",
      categoriesOfDataSubjectsText: "",
      categoriesOfPersonalDataText: "",
      specialCategories: false,
      largeScale: false,
      recipientsText: "",
      processorVendorIds: [],
      thirdCountryTransfers: "",
      transferSafeguard: "",
      retentionPeriod: "",
      securityControlIds: [],
      systemScopeEntryIds: [],
      ownerMemberId: access.memberId,
      reviewIntervalDays: undefined,
      lastReviewedOn: undefined,
    };
  }
  return {
    name: activity.name,
    purpose: activity.purpose,
    role: activity.role,
    controllerDetails: activity.controllerDetails ?? "",
    legalBasis: activity.legalBasis,
    legalBasisNotes: activity.legalBasisNotes ?? "",
    categoriesOfDataSubjectsText: activity.categoriesOfDataSubjects.join("\n"),
    categoriesOfPersonalDataText: activity.categoriesOfPersonalData.join("\n"),
    specialCategories: activity.specialCategories,
    largeScale: activity.largeScale,
    recipientsText: activity.recipients.join("\n"),
    processorVendorIds: activity.processors.map((vendor) => vendor.id),
    thirdCountryTransfers: activity.thirdCountryTransfers ?? "",
    transferSafeguard: activity.transferSafeguard ?? "",
    retentionPeriod: activity.retentionPeriod ?? "",
    securityControlIds: activity.securityMeasures.map((control) => control.id),
    systemScopeEntryIds: activity.systems.map((system) => system.id),
    ownerMemberId: activity.ownerMemberId,
    reviewIntervalDays: activity.reviewIntervalDays,
    lastReviewedOn: undefined,
  };
}

function sameIdList(left: readonly string[], right: readonly string[]): boolean {
  return left.length === right.length && left.every((id, index) => id === right[index]);
}

function isDraftDirty(draft: ActivityDraft, opened: ActivityDraft, intervalRejected: boolean, dateRejected: boolean): boolean {
  return (
    intervalRejected
    || dateRejected
    || draft.name !== opened.name
    || draft.purpose !== opened.purpose
    || draft.role !== opened.role
    || draft.controllerDetails !== opened.controllerDetails
    || draft.legalBasis !== opened.legalBasis
    || draft.legalBasisNotes !== opened.legalBasisNotes
    || draft.categoriesOfDataSubjectsText !== opened.categoriesOfDataSubjectsText
    || draft.categoriesOfPersonalDataText !== opened.categoriesOfPersonalDataText
    || draft.specialCategories !== opened.specialCategories
    || draft.largeScale !== opened.largeScale
    || draft.recipientsText !== opened.recipientsText
    || !sameIdList(draft.processorVendorIds, opened.processorVendorIds)
    || draft.thirdCountryTransfers !== opened.thirdCountryTransfers
    || draft.transferSafeguard !== opened.transferSafeguard
    || draft.retentionPeriod !== opened.retentionPeriod
    || !sameIdList(draft.securityControlIds, opened.securityControlIds)
    || !sameIdList(draft.systemScopeEntryIds, opened.systemScopeEntryIds)
    || draft.ownerMemberId !== opened.ownerMemberId
    || draft.reviewIntervalDays !== opened.reviewIntervalDays
    || (draft.lastReviewedOn ?? undefined) !== (opened.lastReviewedOn ?? undefined)
  );
}

function validateLineList(text: string): string | undefined {
  const items = parseLines(text);
  if (items.length > MAX_ENGAGEMENT_SELECTIONS) return "processing.limits.items";
  if (items.some((item) => charLen(item) > TITLE_MAX || item.includes("\0"))) {
    return "processing.limits.item";
  }
  return undefined;
}

function validateOptionalText(value: string): string | undefined {
  const trimmed = value.trim();
  if (!trimmed) return undefined;
  if (trimmed.includes("\0") || charLen(trimmed) > TEXT_MAX) {
    return "processing.limits.note";
  }
  return undefined;
}

function validateInterval(days: number | undefined, rejected: boolean): string | undefined {
  if (
    rejected
    || days === undefined
    || !Number.isSafeInteger(days)
    || days < 1
  ) {
    return "processing.wholeDays";
  }
  if (days > MAX_WHOLE_NUMBER) {
    return "processing.shorterInterval";
  }
  return undefined;
}

function validateLastReviewedOn(value: DateInputProps["value"], rejected: boolean): string | undefined {
  if (rejected) return "processing.calendarDate";
  if (!value) return undefined;
  if (!isControlDate(value)) return "processing.calendarDate";
  if (value > todayUtc()) return processingActivityErrorKeys.reviewed_on_in_future;
  return undefined;
}

function validateAll(
  draft: ActivityDraft,
  editing: boolean,
  intervalRejected: boolean,
  dateRejected: boolean,
): FieldErrors {
  const errors: FieldErrors = {};
  const name = draft.name.trim();
  if (!name || name.includes("\0") || charLen(name) > TITLE_MAX) {
    errors.name = "processing.limits.name";
  }
  const purpose = draft.purpose.trim();
  if (!purpose || purpose.includes("\0") || charLen(purpose) > TEXT_MAX) {
    errors.purpose = "processing.limits.purpose";
  }
  if (!draft.role) {
    errors.role = "processing.chooseRole";
  }
  const controllerDetailsError = validateOptionalText(draft.controllerDetails);
  if (controllerDetailsError) errors.controllerDetails = controllerDetailsError;

  const legalBasisNotesError = validateOptionalText(draft.legalBasisNotes);
  if (legalBasisNotesError) errors.legalBasisNotes = legalBasisNotesError;

  const subjectsError = validateLineList(draft.categoriesOfDataSubjectsText);
  if (subjectsError) errors.categoriesOfDataSubjects = subjectsError;

  const personalDataError = validateLineList(draft.categoriesOfPersonalDataText);
  if (personalDataError) errors.categoriesOfPersonalData = personalDataError;

  const recipientsError = validateLineList(draft.recipientsText);
  if (recipientsError) errors.recipients = recipientsError;

  if (draft.processorVendorIds.length > MAX_ENGAGEMENT_SELECTIONS) {
    errors.processorVendorIds = "processing.limits.processors";
  }

  const transfersError = validateOptionalText(draft.thirdCountryTransfers);
  if (transfersError) errors.thirdCountryTransfers = transfersError;

  const safeguardError = validateOptionalText(draft.transferSafeguard);
  if (safeguardError) {
    errors.transferSafeguard = safeguardError;
  } else if (draft.transferSafeguard.trim() && !draft.thirdCountryTransfers.trim()) {
    errors.transferSafeguard = processingActivityErrorKeys.transfer_safeguard_requires_transfers;
  }

  const retentionError = validateOptionalText(draft.retentionPeriod);
  if (retentionError) errors.retentionPeriod = retentionError;

  if (draft.securityControlIds.length > MAX_ENGAGEMENT_SELECTIONS) {
    errors.securityControlIds = "processing.limits.controls";
  }
  if (draft.systemScopeEntryIds.length > MAX_ENGAGEMENT_SELECTIONS) {
    errors.systemScopeEntryIds = "processing.limits.systems";
  }
  if (!draft.ownerMemberId.trim()) {
    errors.ownerMemberId = "processing.chooseActivityOwner";
  }

  const intervalError = validateInterval(draft.reviewIntervalDays, intervalRejected);
  if (intervalError) errors.reviewIntervalDays = intervalError;

  if (!editing) {
    const dateError = validateLastReviewedOn(draft.lastReviewedOn, dateRejected);
    if (dateError) errors.lastReviewedOn = dateError;
  }

  return errors;
}

/**
 * Form drawer for creating a processing activity or saving a new revision (DESIGN.md 1.6).
 * A save over a newer revision is refused once: the form keeps what was typed and names what changed.
 */
function ProcessingActivityFormDrawer({
  access,
  isOpen = true,
  activity: current,
  onClose,
  onSaved,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  isOpen?: boolean;
  activity: ProcessingActivity | null;
  onClose: () => void;
  onSaved?: (saved: ProcessingActivity) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("privacy");
  const legalBasisOptions: SelectorOptionData[] = LEGAL_BASES.map((value) => ({
    value,
    label: t(legalBasisKeys[value]),
    description: t(legalBasisArticleKeys[value]),
  }));
  const toast = useActionToast();
  const createMutation = useCreateProcessingActivityMutation(access);
  const reviseMutation = useReviseProcessingActivityMutation(access);

  // The activity as the form opened it, not as a background refresh has it: a save must not write over a change unseen.
  const [activity, setActivity] = useState(current);
  const [savedChanges, setSavedChanges] = useState<SavedChange[]>([]);
  const [opened, setOpened] = useState<ActivityDraft>(() => initialDraft(access, activity));
  const [draft, setDraft] = useState<ActivityDraft>(opened);
  const [errors, setErrors] = useState<FieldErrors>({});
  const [serverError, setServerError] = useState("");
  const [intervalRejected, setIntervalRejected] = useState(false);
  const [dateRejected, setDateRejected] = useState(false);
  const [focusInvalidCount, setFocusInvalidCount] = useState(0);

  const formRef = useRef<HTMLFormElement>(null);
  const committedInterval = useRef<{ days: number | undefined; rejected: boolean }>({
    days: opened.reviewIntervalDays,
    rejected: false,
  });
  const committedDate = useRef<{ value: DateInputProps["value"]; rejected: boolean }>({
    value: opened.lastReviewedOn,
    rejected: false,
  });
  const requestTracker = useRef<{ key: string; id: string } | null>(null);
  const submitController = useRef<AbortController | null>(null);

  useEffect(() => () => submitController.current?.abort(), [access.workspaceId, access.memberId, access.role]);

  useEffect(() => {
    if (!focusInvalidCount) return;
    const form = formRef.current;
    if (!form) return;
    const target = form.querySelector<HTMLElement>('[aria-invalid="true"]')
      ?? form.querySelector<HTMLElement>('[role="radiogroup"] input');
    target?.focus();
  }, [focusInvalidCount]);

  const knownVendors = useMemo<LinkedRecordOption[] | undefined>(
    () => activity?.processors.map((vendor) => ({
      id: vendor.id,
      label: vendor.name,
      description: vendor.country || undefined,
    })),
    [activity],
  );
  const knownControls = useMemo<LinkedRecordOption[] | undefined>(
    () => activity?.securityMeasures.map((control) => ({
      id: control.id,
      label: control.title,
    })),
    [activity],
  );
  const knownSystems = useMemo<LinkedRecordOption[] | undefined>(
    () => activity?.systems.map((system) => ({
      id: system.id,
      label: system.name,
      description: Object.hasOwn(scopeKinds, system.kind)
        ? t(`processing.scope.${system.kind}`)
        : system.kind,
    })),
    [activity, t],
  );

  // A refused save reads the record again: the form stays busy, so nothing typed meanwhile is lost.
  const [saving, setSaving] = useState(false);
  const busy = createMutation.isPending || reviseMutation.isPending || saving;
  const dirty = isDraftDirty(draft, opened, intervalRejected, dateRejected);

  function clearError(field: FormField) {
    setErrors((current) => {
      if (!current[field]) return current;
      const next = { ...current };
      delete next[field];
      return next;
    });
  }

  function validateFieldOnBlur(field: FormField, valuePresent: boolean) {
    if (!valuePresent) return;
    const all = validateAll(draft, activity !== null, intervalRejected, dateRejected);
    if (all[field]) {
      setErrors((current) => ({ ...current, [field]: all[field] }));
    }
  }

  /** Brings the form up to date after a refused save: what the person entered stays, and the changes are named. */
  function showSavedChanges(saved: ProcessingActivity) {
    const text = (value: string) => value || t("processing.notSet");
    const list = (value: string) => text(parseLines(value).join(", "));
    const yesNo = (value: boolean) => t(value ? "processing.yes" : "processing.no");
    const named = (ids: readonly string[], names: ReadonlyMap<string, string>) =>
      (ids.every((id) => names.has(id)) ? text(ids.map((id) => names.get(id)).join(", ")) : null);
    const names = (key: "processors" | "securityMeasures" | "systems") => new Map(
      [...(activity?.[key] ?? []), ...saved[key]].map((record) => [record.id, "title" in record ? record.title : record.name]),
    );
    const vendors = names("processors");
    const controls = names("securityMeasures");
    const systems = names("systems");
    const shown: SavedField<ActivityDraft>[] = [
      { key: "name", label: t("processing.name"), show: (values) => values.name },
      { key: "purpose", label: t("processing.purpose"), show: (values) => values.purpose },
      { key: "role", label: t("processing.role"), show: (values) => (values.role ? t(processingRoleKeys[values.role]) : t("processing.notSet")) },
      { key: "controllerDetails", label: t("processing.controllerDetails"), show: (values) => text(values.controllerDetails) },
      { key: "ownerMemberId", label: t("processing.owner"), show: (values) => (values.ownerMemberId === saved.owner.id ? <Person person={saved.owner} inline /> : null) },
      { key: "reviewIntervalDays", label: t("processing.reviewInterval"), show: (values) => (values.reviewIntervalDays === undefined ? null : `${formatInlineCount(values.reviewIntervalDays)} ${t("processing.days")}`) },
      { key: "legalBasis", label: t("processing.legalBasis"), show: (values) => (values.legalBasis ? t(legalBasisKeys[values.legalBasis]) : t("processing.notSet")) },
      { key: "legalBasisNotes", label: t("processing.legalBasisNotes"), show: (values) => text(values.legalBasisNotes) },
      { key: "categoriesOfDataSubjectsText", label: t("processing.dataSubjects"), show: (values) => list(values.categoriesOfDataSubjectsText) },
      { key: "categoriesOfPersonalDataText", label: t("processing.personalData"), show: (values) => list(values.categoriesOfPersonalDataText) },
      { key: "specialCategories", label: t("processing.sensitive"), show: (values) => yesNo(values.specialCategories) },
      { key: "largeScale", label: t("processing.largeScale"), show: (values) => yesNo(values.largeScale) },
      { key: "recipientsText", label: t("processing.recipients"), show: (values) => list(values.recipientsText) },
      { key: "retentionPeriod", label: t("processing.retentionPeriod"), show: (values) => text(values.retentionPeriod) },
      { key: "thirdCountryTransfers", label: t("processing.outsideEea"), show: (values) => text(values.thirdCountryTransfers) },
      { key: "transferSafeguard", label: t("processing.safeguard"), show: (values) => text(values.transferSafeguard) },
      { key: "processorVendorIds", label: t("processing.processors"), show: (values) => named(values.processorVendorIds, vendors) },
      { key: "securityControlIds", label: t("processing.securityMeasures"), show: (values) => named(values.securityControlIds, controls) },
      { key: "systemScopeEntryIds", label: t("processing.systems"), show: (values) => named(values.systemScopeEntryIds, systems) },
    ];
    const next = initialDraft(access, saved);
    const merged = mergeSavedChanges(opened, next, draft, shown);
    committedInterval.current = { days: merged.draft.reviewIntervalDays, rejected: false };
    setActivity(saved);
    setOpened(next);
    setDraft(merged.draft);
    setSavedChanges(merged.changes);
  }

  async function submit() {
    if (busy) return;
    const currentDays = committedInterval.current.days;
    const currentIntervalRejected = committedInterval.current.rejected || intervalRejected;
    const currentDate = committedDate.current.value;
    const currentDateRejected = committedDate.current.rejected || dateRejected;
    const currentDraft: ActivityDraft = {
      ...draft,
      reviewIntervalDays: currentDays,
      lastReviewedOn: currentDate,
    };
    const found = validateAll(currentDraft, activity !== null, currentIntervalRejected, currentDateRejected);
    if (Object.keys(found).length > 0 || !currentDraft.role || currentDays === undefined) {
      setErrors(found);
      setFocusInvalidCount((count) => count + 1);
      return;
    }

    setErrors({});
    setServerError("");
    setSavedChanges([]);

    const sharedFields = {
      name: currentDraft.name.trim(),
      purpose: currentDraft.purpose.trim(),
      role: currentDraft.role,
      legalBasis: currentDraft.legalBasis,
      legalBasisNotes: currentDraft.legalBasisNotes.trim() || null,
      controllerDetails: currentDraft.controllerDetails.trim() || null,
      categoriesOfDataSubjects: parseLines(currentDraft.categoriesOfDataSubjectsText),
      categoriesOfPersonalData: parseLines(currentDraft.categoriesOfPersonalDataText),
      specialCategories: currentDraft.specialCategories,
      largeScale: currentDraft.largeScale,
      recipients: parseLines(currentDraft.recipientsText),
      processorVendorIds: currentDraft.processorVendorIds,
      thirdCountryTransfers: currentDraft.thirdCountryTransfers.trim() || null,
      transferSafeguard: currentDraft.transferSafeguard.trim() || null,
      retentionPeriod: currentDraft.retentionPeriod.trim() || null,
      securityControlIds: currentDraft.securityControlIds,
      systemScopeEntryIds: currentDraft.systemScopeEntryIds,
      ownerMemberId: currentDraft.ownerMemberId.trim(),
      reviewIntervalDays: currentDays,
    };

    const payloadKey = JSON.stringify({
      activityId: activity?.id ?? "new",
      expectedRevision: activity?.revision ?? null,
      sharedFields,
      lastReviewedOn: activity ? null : (currentDate ?? null),
    });
    if (requestTracker.current?.key !== payloadKey) {
      requestTracker.current = { key: payloadKey, id: createRequestId("ropa") };
    }

    const controller = new AbortController();
    submitController.current = controller;

    setSaving(true);
    try {
      let saved: ProcessingActivity;
      if (activity) {
        const requestId = requestTracker.current.id;
        saved = await saveOverRead({
          opened: activity,
          save: (read) => {
            const input: ReviseProcessingActivityInput = { ...sharedFields, expectedRevision: read.revision };
            return reviseMutation.mutateAsync({ activityId: read.id, input, requestId, signal: controller.signal });
          },
          reload: async () => (await getProcessingActivity(access, activity.id, controller.signal)).activity,
          changesForm: (read) => hasSavedChanges(opened, initialDraft(access, read), EDIT_FIELDS),
        });
      } else {
        const input: CreateProcessingActivityInput = {
          ...sharedFields,
          lastReviewedOn: currentDate ?? null,
        };
        saved = await createMutation.mutateAsync({
          input,
          requestId: requestTracker.current.id,
          signal: controller.signal,
        });
      }
      if (controller.signal.aborted) return;
      requestTracker.current = null;
      toast.done(activity ? t("processing.revisionSaved") : t("processing.activityAdded"));
      onSaved?.(saved);
      onClose();
    } catch (failure) {
      if (controller.signal.aborted) return;
      if (failure instanceof RecordChangedError) {
        showSavedChanges(failure.saved as ProcessingActivity);
        return;
      }
      if (failure instanceof ApiError) {
        if (failure.code === "request_id_reused") {
          requestTracker.current = null;
        }
        if (failure.code === "transfer_safeguard_requires_transfers") {
          setErrors({ transferSafeguard: processingActivityErrorKeys.transfer_safeguard_requires_transfers });
          setFocusInvalidCount((count) => count + 1);
          return;
        }
        if (failure.code === "reviewed_on_in_future") {
          setErrors({ lastReviewedOn: processingActivityErrorKeys.reviewed_on_in_future });
          setFocusInvalidCount((count) => count + 1);
          return;
        }
      }
      setServerError(
        processingActivityErrorKey(failure, "processing.saveFailed"),
      );
    } finally {
      setSaving(false);
    }
  }

  return (
    <FormDrawer
      isOpen={isOpen}
      title={activity ? t("processing.editActivity") : t("processing.newActivity")}
      subtitle={activity ? t("processing.revisionHint", { number: formatInlineCount(activity.revision + 1) }) : undefined}
      size="wide"
      onClose={onClose}
      onSubmit={() => void submit()}
      cancelLabel={t("actions.cancel")}
      submitLabel={activity ? t("processing.saveRevision") : t("processing.addActivity")}
      isSubmitting={busy}
      isDirty={dirty}
      error={serverError ? t(serverError) : undefined}
      onFormChange={() => {
        if (serverError) setServerError("");
      }}
      formRef={formRef}
    >
      {activity && savedChanges.length > 0 && (
        <SavedChangesNotice changes={savedChanges} lastChange={{ by: activity.revisedBy, at: activity.revisedAt }} />
      )}
      <FormSection title={t("processing.basics")}>
      <TextInput
        label={t("processing.name")}
        value={draft.name}
        isDisabled={busy}
        hasAutoFocus
        onChange={(value) => {
          setDraft((prev) => ({ ...prev, name: value }));
          clearError("name");
        }}
        onBlur={() => validateFieldOnBlur("name", draft.name.trim().length > 0)}
        status={errorStatus(errors.name)}
      />

      <TextArea
        label={t("processing.purpose")}
        value={draft.purpose}
        rows={3}
        isDisabled={busy}
        onChange={(value) => {
          setDraft((prev) => ({ ...prev, purpose: value }));
          clearError("purpose");
        }}
        onBlur={() => validateFieldOnBlur("purpose", draft.purpose.trim().length > 0)}
        status={errorStatus(errors.purpose)}
      />

      <RadioList
        label={t("processing.role")}
        value={draft.role}
        isDisabled={busy}
        status={errorStatus(errors.role)}
        onChange={(value) => {
          setDraft((prev) => ({ ...prev, role: value as ProcessingRole }));
          clearError("role");
        }}
      >
        {PROCESSING_ROLES.map((roleOption) => (
          <RadioListItem
            key={roleOption}
            value={roleOption}
            label={t(processingRoleKeys[roleOption])}
            description={t(ROLE_DESCRIPTION_KEYS[roleOption])}
            align="first-line"
          />
        ))}
      </RadioList>

      <TextArea
        label={t("processing.controllerDetails")}
        isOptional
        value={draft.controllerDetails}
        rows={2}
        isDisabled={busy}
        labelTooltip={t("processing.controllerHint")}
        onChange={(value) => {
          setDraft((prev) => ({ ...prev, controllerDetails: value }));
          clearError("controllerDetails");
        }}
        onBlur={() => validateFieldOnBlur("controllerDetails", draft.controllerDetails.trim().length > 0)}
        status={errorStatus(errors.controllerDetails)}
      />
      </FormSection>

      <FormSection title={t("processing.sectionOwnershipReview")}>
      <ActivityPersonPicker
        access={access}
        label={t("processing.owner")}
        value={draft.ownerMemberId}
        onChange={(memberId) => {
          setDraft((prev) => ({ ...prev, ownerMemberId: memberId }));
          clearError("ownerMemberId");
        }}
        onAuthFailure={onAccessChange}
        knownPeople={activity ? [activity.owner] : undefined}
        isRequired
        isDisabled={busy}
        status={errorStatus(errors.ownerMemberId)}
      />

      <FieldPair>
      <NumberInput
        label={t("processing.reviewInterval")}
        units={t("processing.days")}
        value={draft.reviewIntervalDays}
        isIntegerOnly
        isDisabled={busy}
        onChange={(value) => {
          committedInterval.current.days = value ?? undefined;
          setDraft((prev) => ({ ...prev, reviewIntervalDays: value ?? undefined }));
          clearError("reviewIntervalDays");
        }}
        onEntryErrorChange={(entry) => {
          committedInterval.current.rejected = entry !== null;
          setIntervalRejected(entry !== null);
          if (entry === null) clearError("reviewIntervalDays");
        }}
        onBlur={() => {
          const { days, rejected } = committedInterval.current;
          if (days !== undefined || rejected) {
            const message = validateInterval(days, rejected);
            if (message) setErrors((current) => ({ ...current, reviewIntervalDays: message }));
          }
        }}
        status={errorStatus(errors.reviewIntervalDays)}
      />
      {!activity && (
        <DateField
          label={t("processing.lastReviewedUtc")}
          isOptional
          labelTooltip={t("processing.lastReviewedHint")}
          value={draft.lastReviewedOn}
          isDisabled={busy}
          onChange={(value) => {
            committedDate.current.value = value;
            setDraft((prev) => ({ ...prev, lastReviewedOn: value }));
            clearError("lastReviewedOn");
          }}
          onEntryErrorChange={(entry) => {
            committedDate.current.rejected = entry !== null;
            setDateRejected(entry !== null);
            if (entry === null) clearError("lastReviewedOn");
          }}
          onBlur={() => {
            const { value, rejected } = committedDate.current;
            if (value !== undefined || rejected) {
              const message = validateLastReviewedOn(value, rejected);
              if (message) setErrors((current) => ({ ...current, lastReviewedOn: message }));
            }
          }}
          status={errorStatus(errors.lastReviewedOn)}
        />
      )}
      </FieldPair>
      </FormSection>

      <FormSection title={t("processing.lawfulness")}>
      <Selector
        label={t("processing.legalBasis")}
        isOptional
        hasClear
        placeholder={t("processing.notSet")}
        labelTooltip={t("processing.legalBasisHint")}
        options={legalBasisOptions}
        renderOption={(option) => (
          <SelectorOption label={option.label ?? option.value} description={option.description} />
        )}
        value={draft.legalBasis}
        isDisabled={busy}
        onChange={(value) => {
          setDraft((prev) => ({ ...prev, legalBasis: (value ?? null) as LegalBasis | null }));
        }}
      />

      <TextArea
        label={t("processing.legalBasisNotes")}
        isOptional
        value={draft.legalBasisNotes}
        rows={2}
        isDisabled={busy}
        labelTooltip={t("processing.legalBasisNotesHint")}
        onChange={(value) => {
          setDraft((prev) => ({ ...prev, legalBasisNotes: value }));
          clearError("legalBasisNotes");
        }}
        onBlur={() => validateFieldOnBlur("legalBasisNotes", draft.legalBasisNotes.trim().length > 0)}
        status={errorStatus(errors.legalBasisNotes)}
      />
      </FormSection>

      <FormSection title={t("processing.data")}>
      <TextArea
        label={t("processing.dataSubjects")}
        isOptional
        value={draft.categoriesOfDataSubjectsText}
        rows={3}
        isDisabled={busy}
        labelTooltip={t("processing.dataSubjectsHint")}
        onChange={(value) => {
          setDraft((prev) => ({ ...prev, categoriesOfDataSubjectsText: value }));
          clearError("categoriesOfDataSubjects");
        }}
        onBlur={() => validateFieldOnBlur("categoriesOfDataSubjects", draft.categoriesOfDataSubjectsText.trim().length > 0)}
        status={errorStatus(errors.categoriesOfDataSubjects)}
      />

      <TextArea
        label={t("processing.personalData")}
        isOptional
        value={draft.categoriesOfPersonalDataText}
        rows={3}
        isDisabled={busy}
        labelTooltip={t("processing.personalDataHint")}
        onChange={(value) => {
          setDraft((prev) => ({ ...prev, categoriesOfPersonalDataText: value }));
          clearError("categoriesOfPersonalData");
        }}
        onBlur={() => validateFieldOnBlur("categoriesOfPersonalData", draft.categoriesOfPersonalDataText.trim().length > 0)}
        status={errorStatus(errors.categoriesOfPersonalData)}
      />

      <CheckboxInput
        label={t("processing.sensitive")}
        description={t("processing.sensitiveHint")}
        value={draft.specialCategories}
        isDisabled={busy}
        onChange={(checked) => setDraft((prev) => ({ ...prev, specialCategories: checked }))}
      />

      <CheckboxInput
        label={t("processing.largeScale")}
        description={t("processing.largeScaleHint")}
        value={draft.largeScale}
        isDisabled={busy}
        onChange={(checked) => setDraft((prev) => ({ ...prev, largeScale: checked }))}
      />

      <TextArea
        label={t("processing.recipients")}
        isOptional
        value={draft.recipientsText}
        rows={3}
        isDisabled={busy}
        labelTooltip={t("processing.onePerLine")}
        onChange={(value) => {
          setDraft((prev) => ({ ...prev, recipientsText: value }));
          clearError("recipients");
        }}
        onBlur={() => validateFieldOnBlur("recipients", draft.recipientsText.trim().length > 0)}
        status={errorStatus(errors.recipients)}
      />

      <TextInput
        label={t("processing.retentionPeriod")}
        isOptional
        value={draft.retentionPeriod}
        isDisabled={busy}
        onChange={(value) => {
          setDraft((prev) => ({ ...prev, retentionPeriod: value }));
          clearError("retentionPeriod");
        }}
        onBlur={() => validateFieldOnBlur("retentionPeriod", draft.retentionPeriod.trim().length > 0)}
        status={errorStatus(errors.retentionPeriod)}
      />
      </FormSection>

      <FormSection title={t("processing.sectionTransfers")}>
      <TextArea
        label={t("processing.outsideEea")}
        isOptional
        value={draft.thirdCountryTransfers}
        rows={2}
        isDisabled={busy}
        labelTooltip={t("processing.outsideEeaHint")}
        onChange={(value) => {
          setDraft((prev) => ({ ...prev, thirdCountryTransfers: value }));
          clearError("thirdCountryTransfers");
          if (value.trim()) clearError("transferSafeguard");
        }}
        onBlur={() => validateFieldOnBlur("thirdCountryTransfers", draft.thirdCountryTransfers.trim().length > 0)}
        status={errorStatus(errors.thirdCountryTransfers)}
      />

      <TextArea
        label={t("processing.safeguard")}
        isOptional
        value={draft.transferSafeguard}
        rows={2}
        isDisabled={busy}
        labelTooltip={t("processing.safeguardHint")}
        onChange={(value) => {
          setDraft((prev) => ({ ...prev, transferSafeguard: value }));
          clearError("transferSafeguard");
        }}
        onBlur={() => validateFieldOnBlur("transferSafeguard", draft.transferSafeguard.trim().length > 0)}
        status={errorStatus(errors.transferSafeguard)}
      />
      </FormSection>

      <FormSection title={t("processing.sectionLinks")}>
      <ProcessorVendorsPicker
        access={access}
        value={draft.processorVendorIds}
        onChange={(ids) => {
          setDraft((prev) => ({ ...prev, processorVendorIds: ids }));
          clearError("processorVendorIds");
        }}
        knownRecords={knownVendors}
        onAuthFailure={onAccessChange}
        enabled={isOpen}
        isOptional
        isDisabled={busy}
        status={errorStatus(errors.processorVendorIds)}
      />

      <SecurityMeasureControlsPicker
        access={access}
        value={draft.securityControlIds}
        onChange={(ids) => {
          setDraft((prev) => ({ ...prev, securityControlIds: ids }));
          clearError("securityControlIds");
        }}
        knownRecords={knownControls}
        onAuthFailure={onAccessChange}
        enabled={isOpen}
        isOptional
        isDisabled={busy}
        status={errorStatus(errors.securityControlIds)}
      />

      <SystemScopePicker
        access={access}
        value={draft.systemScopeEntryIds}
        onChange={(ids) => {
          setDraft((prev) => ({ ...prev, systemScopeEntryIds: ids }));
          clearError("systemScopeEntryIds");
        }}
        knownRecords={knownSystems}
        onAuthFailure={onAccessChange}
        enabled={isOpen}
        isOptional
        isDisabled={busy}
        status={errorStatus(errors.systemScopeEntryIds)}
      />
      </FormSection>
    </FormDrawer>
  );
}

export default ProcessingActivityFormDrawer;
