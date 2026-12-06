import { CheckboxInput } from "@astryxdesign/core/CheckboxInput";
import type { DateInputProps } from "@astryxdesign/core/DateInput";
import { NumberInput } from "@astryxdesign/core/NumberInput";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { Selector } from "@astryxdesign/core/Selector";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useEffect, useMemo, useRef, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { createRequestId } from "../audit-engagements/helpers";
import { isControlDate } from "../controls/transport";
import { scopeKinds } from "../program-scope/transport";
import { DateField } from "../ui/DateField";
import { useActionToast } from "../ui/feedback";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import {
  ActivityPersonPicker,
  ProcessorVendorsPicker,
  SecurityMeasureControlsPicker,
  SystemScopePicker,
  type LinkedRecordOption,
} from "./ProcessingActivityLinksPicker";
import { useCreateProcessingActivityMutation, useReviseProcessingActivityMutation } from "./queries";
import {
  LEGAL_BASES,
  MAX_ENGAGEMENT_SELECTIONS,
  MAX_WHOLE_NUMBER,
  PROCESSING_ROLES,
  ProcessingActivityApiError,
  TEXT_MAX,
  TITLE_MAX,
  legalBasisLabels,
  processingActivityErrorMessage,
  processingActivityErrorMessages,
  processingRoleArticleLabels,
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

const ROLE_DESCRIPTIONS: Record<ProcessingRole, string> = {
  controller: "You determine the purposes and means of processing (GDPR Art. 30(1)).",
  processor: "You process personal data on behalf of a controller (GDPR Art. 30(2)).",
};

const LEGAL_BASIS_OPTIONS = LEGAL_BASES.map((value) => ({ value, label: legalBasisLabels[value] }));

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

function errorStatus(message: string | undefined) {
  return message ? { type: "error" as const, message } : undefined;
}

function validateLineList(text: string): string | undefined {
  const items = parseLines(text);
  if (items.length > MAX_ENGAGEMENT_SELECTIONS) return `List up to ${MAX_ENGAGEMENT_SELECTIONS} items.`;
  if (items.some((item) => charLen(item) > TITLE_MAX || item.includes("\0"))) {
    return `Keep each item to ${TITLE_MAX} characters or fewer.`;
  }
  return undefined;
}

function validateOptionalText(value: string, max: number): string | undefined {
  const trimmed = value.trim();
  if (!trimmed) return undefined;
  if (trimmed.includes("\0") || charLen(trimmed) > max) {
    return `Use ${max.toLocaleString("en")} characters or fewer.`;
  }
  return undefined;
}

function validateInterval(days: number | undefined, rejected: boolean): string | undefined {
  if (
    rejected
    || days === undefined
    || !Number.isSafeInteger(days)
    || days < 1
    || days > MAX_WHOLE_NUMBER
  ) {
    return `Enter a whole number of days from 1 to ${MAX_WHOLE_NUMBER.toLocaleString("en")}.`;
  }
  return undefined;
}

function validateLastReviewedOn(value: DateInputProps["value"], rejected: boolean): string | undefined {
  if (rejected) return "Enter a valid calendar date.";
  if (!value) return undefined;
  if (!isControlDate(value)) return "Enter a valid calendar date.";
  if (value > todayUtc()) return processingActivityErrorMessages.reviewed_on_in_future;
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
    errors.name = `Enter a name of up to ${TITLE_MAX} characters.`;
  }
  const purpose = draft.purpose.trim();
  if (!purpose || purpose.includes("\0") || charLen(purpose) > TEXT_MAX) {
    errors.purpose = `Describe the processing purpose in up to ${TEXT_MAX.toLocaleString("en")} characters.`;
  }
  if (!draft.role) {
    errors.role = "Choose whether the organisation acts as controller or processor.";
  }
  const controllerDetailsError = validateOptionalText(draft.controllerDetails, TEXT_MAX);
  if (controllerDetailsError) errors.controllerDetails = controllerDetailsError;

  const legalBasisNotesError = validateOptionalText(draft.legalBasisNotes, TEXT_MAX);
  if (legalBasisNotesError) errors.legalBasisNotes = legalBasisNotesError;

  const subjectsError = validateLineList(draft.categoriesOfDataSubjectsText);
  if (subjectsError) errors.categoriesOfDataSubjects = subjectsError;

  const personalDataError = validateLineList(draft.categoriesOfPersonalDataText);
  if (personalDataError) errors.categoriesOfPersonalData = personalDataError;

  const recipientsError = validateLineList(draft.recipientsText);
  if (recipientsError) errors.recipients = recipientsError;

  if (draft.processorVendorIds.length > MAX_ENGAGEMENT_SELECTIONS) {
    errors.processorVendorIds = `Choose up to ${MAX_ENGAGEMENT_SELECTIONS} processors.`;
  }

  const transfersError = validateOptionalText(draft.thirdCountryTransfers, TEXT_MAX);
  if (transfersError) errors.thirdCountryTransfers = transfersError;

  const safeguardError = validateOptionalText(draft.transferSafeguard, TEXT_MAX);
  if (safeguardError) {
    errors.transferSafeguard = safeguardError;
  } else if (draft.transferSafeguard.trim() && !draft.thirdCountryTransfers.trim()) {
    errors.transferSafeguard = processingActivityErrorMessages.transfer_safeguard_requires_transfers;
  }

  const retentionError = validateOptionalText(draft.retentionPeriod, TEXT_MAX);
  if (retentionError) errors.retentionPeriod = retentionError;

  if (draft.securityControlIds.length > MAX_ENGAGEMENT_SELECTIONS) {
    errors.securityControlIds = `Choose up to ${MAX_ENGAGEMENT_SELECTIONS} controls.`;
  }
  if (draft.systemScopeEntryIds.length > MAX_ENGAGEMENT_SELECTIONS) {
    errors.systemScopeEntryIds = `Choose up to ${MAX_ENGAGEMENT_SELECTIONS} systems.`;
  }
  if (!draft.ownerMemberId.trim()) {
    errors.ownerMemberId = "Choose an active operator as the activity owner.";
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
 * Preserves input on 409 stale-revision conflicts and confirms before discarding unsaved edits.
 */
export function ProcessingActivityFormDrawer({
  access,
  isOpen = true,
  activity,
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
  const toast = useActionToast();
  const createMutation = useCreateProcessingActivityMutation(access, onAccessChange);
  const reviseMutation = useReviseProcessingActivityMutation(access, onAccessChange);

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

  const activityKey = activity ? `${activity.id}:${activity.revision}` : "new";
  useEffect(() => {
    if (!isOpen) return;
    const next = initialDraft(access, activity);
    setOpened(next);
    setDraft(next);
    setErrors({});
    setServerError("");
    setIntervalRejected(false);
    setDateRejected(false);
    committedInterval.current = { days: next.reviewIntervalDays, rejected: false };
    committedDate.current = { value: next.lastReviewedOn, rejected: false };
    requestTracker.current = null;
    return () => {
      submitController.current?.abort();
    };
  }, [access.workspaceId, access.memberId, access.role, activityKey, isOpen]);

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
        ? scopeKinds[system.kind as keyof typeof scopeKinds]
        : system.kind,
    })),
    [activity],
  );

  const busy = createMutation.isPending || reviseMutation.isPending;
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

    try {
      let saved: ProcessingActivity;
      if (activity) {
        const input: ReviseProcessingActivityInput = {
          ...sharedFields,
          expectedRevision: activity.revision,
        };
        saved = await reviseMutation.mutateAsync({
          activityId: activity.id,
          input,
          requestId: requestTracker.current.id,
          signal: controller.signal,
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
      toast.done(activity ? "Processing activity revision saved." : "Processing activity added.");
      onSaved?.(saved);
      onClose();
    } catch (failure) {
      if (controller.signal.aborted) return;
      if (failure instanceof ProcessingActivityApiError) {
        if (failure.code === "request_id_reused") {
          requestTracker.current = null;
        }
        if (failure.code === "transfer_safeguard_requires_transfers") {
          setErrors({ transferSafeguard: processingActivityErrorMessages.transfer_safeguard_requires_transfers });
          setFocusInvalidCount((count) => count + 1);
          return;
        }
        if (failure.code === "reviewed_on_in_future") {
          setErrors({ lastReviewedOn: processingActivityErrorMessages.reviewed_on_in_future });
          setFocusInvalidCount((count) => count + 1);
          return;
        }
      }
      setServerError(
        processingActivityErrorMessage(failure, "Could not save the processing activity. Try again."),
      );
    }
  }

  return (
    <FormDrawer
      isOpen={isOpen}
      title={activity ? "Edit processing activity" : "New processing activity"}
      subtitle={activity ? `Saves revision ${activity.revision + 1}` : undefined}
      size="wide"
      onClose={onClose}
      onSubmit={() => void submit()}
      submitLabel={activity ? "Save revision" : "Add processing activity"}
      isSubmitting={busy}
      isDirty={dirty}
      error={serverError || undefined}
      onFormChange={() => {
        if (serverError) setServerError("");
      }}
      formRef={formRef}
    >
      <TextInput
        label="Name"
        value={draft.name}
        isDisabled={busy}
        width="100%"
        hasAutoFocus
        description={`Short name for this processing activity, up to ${TITLE_MAX} characters.`}
        onChange={(value) => {
          setDraft((prev) => ({ ...prev, name: value }));
          clearError("name");
        }}
        onBlur={() => validateFieldOnBlur("name", draft.name.trim().length > 0)}
        status={errorStatus(errors.name)}
      />

      <TextArea
        label="Purpose"
        value={draft.purpose}
        rows={3}
        isDisabled={busy}
        description="Why personal data are processed for this activity."
        onChange={(value) => {
          setDraft((prev) => ({ ...prev, purpose: value }));
          clearError("purpose");
        }}
        onBlur={() => validateFieldOnBlur("purpose", draft.purpose.trim().length > 0)}
        status={errorStatus(errors.purpose)}
      />

      <RadioList
        label="Role"
        value={draft.role}
        isDisabled={busy}
        width="100%"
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
            label={processingRoleArticleLabels[roleOption]}
            description={ROLE_DESCRIPTIONS[roleOption]}
            align="first-line"
          />
        ))}
      </RadioList>

      <TextArea
        label="Controller details"
        isOptional
        value={draft.controllerDetails}
        rows={2}
        isDisabled={busy}
        description="Name and contact details of the controller, joint controller or representative where applicable."
        onChange={(value) => {
          setDraft((prev) => ({ ...prev, controllerDetails: value }));
          clearError("controllerDetails");
        }}
        onBlur={() => validateFieldOnBlur("controllerDetails", draft.controllerDetails.trim().length > 0)}
        status={errorStatus(errors.controllerDetails)}
      />

      <Selector
        label="Legal basis"
        isOptional
        hasClear
        placeholder="Not set"
        description="Leave empty if not yet established; controller activities without a legal basis are flagged for review."
        options={LEGAL_BASIS_OPTIONS}
        value={draft.legalBasis}
        isDisabled={busy}
        width="100%"
        onChange={(value) => {
          setDraft((prev) => ({ ...prev, legalBasis: (value ?? null) as LegalBasis | null }));
        }}
      />

      <TextArea
        label="Legal basis notes"
        isOptional
        value={draft.legalBasisNotes}
        rows={2}
        isDisabled={busy}
        description="Reference to the contract, statutory duty, legitimate interest assessment or consent notice."
        onChange={(value) => {
          setDraft((prev) => ({ ...prev, legalBasisNotes: value }));
          clearError("legalBasisNotes");
        }}
        onBlur={() => validateFieldOnBlur("legalBasisNotes", draft.legalBasisNotes.trim().length > 0)}
        status={errorStatus(errors.legalBasisNotes)}
      />

      <TextArea
        label="Categories of data subjects"
        isOptional
        value={draft.categoriesOfDataSubjectsText}
        rows={3}
        isDisabled={busy}
        description="One category per line, such as Customers, Employees or Job applicants."
        onChange={(value) => {
          setDraft((prev) => ({ ...prev, categoriesOfDataSubjectsText: value }));
          clearError("categoriesOfDataSubjects");
        }}
        onBlur={() => validateFieldOnBlur("categoriesOfDataSubjects", draft.categoriesOfDataSubjectsText.trim().length > 0)}
        status={errorStatus(errors.categoriesOfDataSubjects)}
      />

      <TextArea
        label="Categories of personal data"
        isOptional
        value={draft.categoriesOfPersonalDataText}
        rows={3}
        isDisabled={busy}
        description="One category per line, such as Contact details, Billing records or Account identifiers."
        onChange={(value) => {
          setDraft((prev) => ({ ...prev, categoriesOfPersonalDataText: value }));
          clearError("categoriesOfPersonalData");
        }}
        onBlur={() => validateFieldOnBlur("categoriesOfPersonalData", draft.categoriesOfPersonalDataText.trim().length > 0)}
        status={errorStatus(errors.categoriesOfPersonalData)}
      />

      <CheckboxInput
        label="Special categories of personal data (Art. 9)"
        description="Health, biometric, genetic, racial or ethnic origin, political opinions, religious beliefs, trade union membership or sexual orientation data."
        value={draft.specialCategories}
        isDisabled={busy}
        onChange={(checked) => setDraft((prev) => ({ ...prev, specialCategories: checked }))}
      />

      <CheckboxInput
        label="Large-scale processing"
        description="When combined with special categories, marking no DPIA needed requires a recorded reason and approver."
        value={draft.largeScale}
        isDisabled={busy}
        onChange={(checked) => setDraft((prev) => ({ ...prev, largeScale: checked }))}
      />

      <TextArea
        label="Recipients"
        isOptional
        value={draft.recipientsText}
        rows={3}
        isDisabled={busy}
        description="Categories of recipients to whom personal data have been or will be disclosed, one per line."
        onChange={(value) => {
          setDraft((prev) => ({ ...prev, recipientsText: value }));
          clearError("recipients");
        }}
        onBlur={() => validateFieldOnBlur("recipients", draft.recipientsText.trim().length > 0)}
        status={errorStatus(errors.recipients)}
      />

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

      <TextArea
        label="Third-country transfers"
        isOptional
        value={draft.thirdCountryTransfers}
        rows={2}
        isDisabled={busy}
        description="Countries or international organisations outside the EEA receiving personal data."
        onChange={(value) => {
          setDraft((prev) => ({ ...prev, thirdCountryTransfers: value }));
          clearError("thirdCountryTransfers");
          if (value.trim()) clearError("transferSafeguard");
        }}
        onBlur={() => validateFieldOnBlur("thirdCountryTransfers", draft.thirdCountryTransfers.trim().length > 0)}
        status={errorStatus(errors.thirdCountryTransfers)}
      />

      <TextArea
        label="Transfer safeguard"
        isOptional
        value={draft.transferSafeguard}
        rows={2}
        isDisabled={busy}
        description="Safeguard relied on for third-country transfers, such as Standard Contractual Clauses or adequacy decision."
        onChange={(value) => {
          setDraft((prev) => ({ ...prev, transferSafeguard: value }));
          clearError("transferSafeguard");
        }}
        onBlur={() => validateFieldOnBlur("transferSafeguard", draft.transferSafeguard.trim().length > 0)}
        status={errorStatus(errors.transferSafeguard)}
      />

      <TextInput
        label="Retention period"
        isOptional
        value={draft.retentionPeriod}
        isDisabled={busy}
        width="100%"
        description="Envisaged time limits for erasure. Leave empty if not yet established."
        onChange={(value) => {
          setDraft((prev) => ({ ...prev, retentionPeriod: value }));
          clearError("retentionPeriod");
        }}
        onBlur={() => validateFieldOnBlur("retentionPeriod", draft.retentionPeriod.trim().length > 0)}
        status={errorStatus(errors.retentionPeriod)}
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

      <ActivityPersonPicker
        access={access}
        label="Owner"
        description="Active operator responsible for maintaining and reviewing this activity."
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

      <NumberInput
        label="Review interval"
        units="days"
        value={draft.reviewIntervalDays}
        isIntegerOnly
        isDisabled={busy}
        description={`How often this activity must be reviewed (1 to ${MAX_WHOLE_NUMBER.toLocaleString("en")} days).`}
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
          label="Last reviewed on (UTC)"
          isOptional
          description="UTC date on or before today. Leave empty if this activity has not been reviewed yet."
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
    </FormDrawer>
  );
}

export default ProcessingActivityFormDrawer;
