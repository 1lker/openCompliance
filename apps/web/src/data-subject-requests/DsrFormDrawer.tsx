import type { ISODateString } from "@astryxdesign/core/Calendar";
import { CheckboxList, CheckboxListItem } from "@astryxdesign/core/CheckboxList";
import { Divider } from "@astryxdesign/core/Divider";
import { Heading } from "@astryxdesign/core/Heading";
import { MultiSelector } from "@astryxdesign/core/MultiSelector";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { Selector } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VStack } from "@astryxdesign/core/VStack";
import { useEffect, useMemo, useRef, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { listScopeEntries, scopeKinds, type ScopeEntry } from "../program-scope/transport";
import { DateField } from "../ui/DateField";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { PersonPicker } from "../ui/pickers/PersonPicker";
import {
  createDataSubjectRequest,
  DsrApiError,
  dsrErrorMessage,
  dsrRequestId,
  updateDataSubjectRequest,
} from "./api";
import {
  DSR_INTAKE_CHANNELS,
  DSR_PROCESSING_ROLES,
  DSR_REQUESTER_TYPES,
  DSR_RIGHT_TYPES,
  DSR_VERIFICATION_STATUSES,
  INTAKE_CHANNEL_LABELS,
  PROCESSING_ROLE_LABELS,
  REQUESTER_TYPE_LABELS,
  rightTypeWithArticle,
  todayUtcDate,
  VERIFICATION_STATUS_LABELS,
} from "./format";
import type {
  DataSubjectRequestDetail,
  DsrIntakeChannel,
  DsrProcessingRole,
  DsrRequesterDetails,
  DsrRequesterType,
  DsrRightType,
  DsrVerificationStatus,
} from "./types";

const ISO_DATE_RE = /^\d{4}-\d{2}-\d{2}$/;
const SUMMARY_MAX = 2000;
const REF_MAX = 80;

function isIsoDate(value: string): boolean {
  return ISO_DATE_RE.test(value) && Number.isFinite(Date.parse(`${value}T00:00:00Z`));
}

function asIsoDate(value: string): ISODateString | undefined {
  return isIsoDate(value) ? (value as ISODateString) : undefined;
}

function sortedIds(ids: readonly string[]): string {
  return [...ids].sort().join(",");
}

type FormState = {
  requesterRef: string;
  receivedOn: string;
  intakeChannel: DsrIntakeChannel;
  processingRole: DsrProcessingRole;
  requesterType: DsrRequesterType;
  requestTypes: DsrRightType[];
  summary: string;
  ownerMemberId: string;
  identityVerificationStatus: DsrVerificationStatus;
  identityVerificationMethod: string;
  affectedSystemIds: string[];
  fullName: string;
  contactEmail: string;
  contactDetails: string;
  identifyingNotes: string;
};

function initialFormState(access: WorkspaceAccess, request: DataSubjectRequestDetail | null): FormState {
  return {
    requesterRef: request?.requesterRef ?? "",
    receivedOn: request?.receivedOn ?? todayUtcDate(),
    intakeChannel: request?.intakeChannel ?? "email",
    processingRole: request?.processingRole ?? "controller",
    requesterType: request?.requesterType ?? "customer_user",
    requestTypes: request ? [...request.requestTypes] : ["access"],
    summary: request?.summary ?? "",
    ownerMemberId: request?.ownerMemberId ?? access.memberId,
    identityVerificationStatus: request?.identityVerificationStatus ?? "pending",
    identityVerificationMethod: request?.identityVerificationMethod ?? "",
    affectedSystemIds: request ? request.affectedSystems.map((system) => system.scopeEntryId) : [],
    fullName: request?.requesterDetails?.fullName ?? "",
    contactEmail: request?.requesterDetails?.contactEmail ?? "",
    contactDetails: request?.requesterDetails?.contactDetails ?? "",
    identifyingNotes: request?.requesterDetails?.identifyingNotes ?? "",
  };
}

function buildRequesterDetails(state: FormState): Partial<DsrRequesterDetails> | null {
  const fullName = state.fullName.trim() || null;
  const contactEmail = state.contactEmail.trim() || null;
  const contactDetails = state.contactDetails.trim() || null;
  const identifyingNotes = state.identifyingNotes.trim() || null;
  if (!fullName && !contactEmail && !contactDetails && !identifyingNotes) return null;
  return { fullName, contactEmail, contactDetails, identifyingNotes };
}

function useScopeChoices(access: WorkspaceAccess, isOpen: boolean) {
  const [entries, setEntries] = useState<ScopeEntry[]>([]);
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    if (!isOpen) return;
    const controller = new AbortController();
    setLoading(true);
    listScopeEntries(access, null, controller.signal)
      .then((page) => {
        if (!controller.signal.aborted) setEntries(page.items);
      })
      .catch(() => {
        if (!controller.signal.aborted) setEntries([]);
      })
      .finally(() => {
        if (!controller.signal.aborted) setLoading(false);
      });
    return () => controller.abort();
  }, [access, isOpen]);

  return { entries, loading };
}

export type DsrFormDrawerProps = {
  access: WorkspaceAccess;
  request: DataSubjectRequestDetail | null;
  canReadRequesterDetails: boolean;
  isOpen: boolean;
  onClose: () => void;
  onSaved: (detail: DataSubjectRequestDetail, message: string) => void;
  onAccessChange: (error?: ApiError) => void;
};

/**
 * Create and edit form drawer for data subject requests (DESIGN.md Pattern 2 / §1.6).
 * Uses `FormDrawer` so footer layout, validation banner, and dirty-close confirmation stay uniform.
 */
export function DsrFormDrawer(props: DsrFormDrawerProps) {
  if (!props.isOpen) return null;
  return <DsrFormDrawerBody key={props.request?.id ?? "new"} {...props} />;
}

function DsrFormDrawerBody({
  access,
  request,
  canReadRequesterDetails,
  isOpen,
  onClose,
  onSaved,
  onAccessChange,
}: DsrFormDrawerProps) {
  const isEdit = request !== null;
  const [opened] = useState<FormState>(() => initialFormState(access, request));
  const [fields, setFields] = useState<FormState>(opened);
  const [submitted, setSubmitted] = useState(false);
  const [touchedSummary, setTouchedSummary] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const formRef = useRef<HTMLFormElement>(null);
  const idempotencyKey = useRef(dsrRequestId());
  const writeController = useRef<AbortController | null>(null);
  const scope = useScopeChoices(access, isOpen);

  useEffect(() => () => writeController.current?.abort(), []);

  const set = <K extends keyof FormState>(key: K) => (value: FormState[K]) => {
    setFields((current) => ({ ...current, [key]: value }));
    setError("");
  };

  const scopeOptions = useMemo(() => {
    const byId = new Map<string, { value: string; label: string; description?: string }>();
    for (const entry of scope.entries) {
      byId.set(entry.id, { value: entry.id, label: entry.name, description: scopeKinds[entry.kind] });
    }
    for (const existing of request?.affectedSystems ?? []) {
      if (!byId.has(existing.scopeEntryId)) {
        byId.set(existing.scopeEntryId, {
          value: existing.scopeEntryId,
          label: existing.name,
          description: existing.kind,
        });
      }
    }
    return [...byId.values()];
  }, [scope.entries, request]);

  const receivedDateError = !isEdit && !isIsoDate(fields.receivedOn)
    ? "Enter the UTC date the request was received."
    : "";
  const rightsError = fields.requestTypes.length === 0
    ? "Select at least one GDPR right requested."
    : "";
  const summaryTrimmed = fields.summary.trim();
  const summaryError = !summaryTrimmed
    ? "Enter a short summary of the request."
    : [...summaryTrimmed].length > SUMMARY_MAX
      ? `Keep the summary to ${SUMMARY_MAX.toLocaleString("en")} characters or fewer.`
      : "";
  const refTrimmed = fields.requesterRef.trim();
  const refError = !isEdit && [...refTrimmed].length > REF_MAX
    ? `Keep the pseudonymous reference to ${REF_MAX} characters or fewer.`
    : "";
  const ownerError = !fields.ownerMemberId ? "Choose an owner." : "";

  const isDirty =
    fields.requesterRef !== opened.requesterRef
    || fields.receivedOn !== opened.receivedOn
    || fields.intakeChannel !== opened.intakeChannel
    || fields.processingRole !== opened.processingRole
    || fields.requesterType !== opened.requesterType
    || sortedIds(fields.requestTypes) !== sortedIds(opened.requestTypes)
    || fields.summary !== opened.summary
    || fields.ownerMemberId !== opened.ownerMemberId
    || fields.identityVerificationStatus !== opened.identityVerificationStatus
    || fields.identityVerificationMethod !== opened.identityVerificationMethod
    || sortedIds(fields.affectedSystemIds) !== sortedIds(opened.affectedSystemIds)
    || fields.fullName !== opened.fullName
    || fields.contactEmail !== opened.contactEmail
    || fields.contactDetails !== opened.contactDetails
    || fields.identifyingNotes !== opened.identifyingNotes;

  const canEditRequesterDetails = canReadRequesterDetails && !(request && request.anonymisedAt !== null);

  function focusInvalid() {
    requestAnimationFrame(() => {
      const target = formRef.current?.querySelector<HTMLElement>("[aria-invalid='true'], [data-invalid='true']");
      target?.focus();
    });
  }

  async function submit() {
    setSubmitted(true);
    if (receivedDateError || rightsError || summaryError || refError || ownerError) {
      focusInvalid();
      return;
    }

    setBusy(true);
    setError("");
    const controller = new AbortController();
    writeController.current = controller;

    try {
      const requesterDetails = canEditRequesterDetails ? buildRequesterDetails(fields) : undefined;
      const response = isEdit
        ? await updateDataSubjectRequest(
          access,
          request.id,
          {
            intakeChannel: fields.intakeChannel,
            processingRole: fields.processingRole,
            requesterType: fields.requesterType,
            requestTypes: fields.requestTypes,
            summary: summaryTrimmed,
            ownerMemberId: fields.ownerMemberId,
            affectedSystemIds: fields.affectedSystemIds,
            ...(canEditRequesterDetails ? { requesterDetails } : {}),
          },
          controller.signal,
        )
        : await createDataSubjectRequest(
          access,
          idempotencyKey.current,
          {
            requesterRef: refTrimmed || null,
            receivedOn: fields.receivedOn,
            intakeChannel: fields.intakeChannel,
            processingRole: fields.processingRole,
            requesterType: fields.requesterType,
            requestTypes: fields.requestTypes,
            summary: summaryTrimmed,
            ownerMemberId: fields.ownerMemberId,
            identityVerificationStatus: fields.identityVerificationStatus,
            identityVerificationMethod: fields.identityVerificationMethod.trim() || null,
            affectedSystemIds: fields.affectedSystemIds,
            ...(canEditRequesterDetails ? { requesterDetails } : {}),
          },
          controller.signal,
        );

      if (controller.signal.aborted) return;
      idempotencyKey.current = dsrRequestId();
      onSaved(
        response.request,
        isEdit
          ? `${response.request.requesterRef} updated.`
          : `${response.request.requesterRef} logged.`,
      );
    } catch (failure) {
      if (controller.signal.aborted) return;
      if (failure instanceof DsrApiError && (failure.status === 401 || failure.status === 403)) {
        onAccessChange(failure);
        return;
      }
      setError(
        dsrErrorMessage(
          failure,
          isEdit
            ? "Changes to this request could not be saved. Try again."
            : "The data subject request could not be logged. Try again.",
        ),
      );
    } finally {
      if (writeController.current === controller) writeController.current = null;
      setBusy(false);
    }
  }

  return (
    <FormDrawer
      title={isEdit ? "Edit data subject request" : "Log data subject request"}
      subtitle={isEdit
        ? request.requesterRef
        : "Statutory one-month deadline runs from the UTC receipt date (GDPR Art. 12(3))."}
      size="wide"
      controlSize="lg"
      isOpen={isOpen}
      onClose={onClose}
      onSubmit={() => void submit()}
      submitLabel={isEdit ? "Save changes" : "Log request"}
      isSubmitting={busy}
      isDirty={isDirty}
      error={error || undefined}
      formRef={formRef}
    >
      {!isEdit && (
        <>
          <DateField
            label="Received on (UTC)"
            presentation="native"
            description="Calendar date the request arrived. Sets the one-month statutory due date."
            value={asIsoDate(fields.receivedOn)}
            onChange={(value) => set("receivedOn")(value ?? "")}
            status={submitted && receivedDateError ? { type: "error", message: receivedDateError } : undefined}
            isDisabled={busy}
          />
          <TextInput
            label="Pseudonymous reference"
            isOptional
            description="Leave blank to generate a reference automatically. Never enter a name or email here."
            value={fields.requesterRef}
            onChange={set("requesterRef")}
            status={submitted && refError ? { type: "error", message: refError } : undefined}
            isDisabled={busy}
            width="100%"
          />
        </>
      )}

      <CheckboxList
        label="Rights requested"
        description="Select every GDPR right included in this request."
        value={fields.requestTypes}
        onChange={(values) => set("requestTypes")(values as DsrRightType[])}
        status={submitted && rightsError ? { type: "error", message: rightsError } : undefined}
        isDisabled={busy}
      >
        {DSR_RIGHT_TYPES.map((right) => (
          <CheckboxListItem key={right} value={right} label={rightTypeWithArticle(right)} />
        ))}
      </CheckboxList>

      <TextArea
        label="Request summary"
        description="Describe the scope of the request using minimal personal data."
        value={fields.summary}
        onChange={set("summary")}
        onBlur={() => setTouchedSummary(true)}
        rows={3}
        maxLength={SUMMARY_MAX}
        status={(submitted || touchedSummary) && summaryError ? { type: "error", message: summaryError } : undefined}
        isDisabled={busy}
      />

      <Selector
        label="Intake channel"
        value={fields.intakeChannel}
        options={DSR_INTAKE_CHANNELS.map((value) => ({ value, label: INTAKE_CHANNEL_LABELS[value] }))}
        onChange={(value) => { if (value) set("intakeChannel")(value as DsrIntakeChannel); }}
        isDisabled={busy}
        width="100%"
      />

      <RadioList
        label="Role in processing"
        description="If acting strictly as a processor for a B2B customer, forward the request to the controller rather than responding directly."
        value={fields.processingRole}
        onChange={(value) => set("processingRole")(value as DsrProcessingRole)}
        isDisabled={busy}
      >
        {DSR_PROCESSING_ROLES.map((value) => (
          <RadioListItem key={value} value={value} label={PROCESSING_ROLE_LABELS[value]} />
        ))}
      </RadioList>

      <Selector
        label="Requester category"
        value={fields.requesterType}
        options={DSR_REQUESTER_TYPES.map((value) => ({ value, label: REQUESTER_TYPE_LABELS[value] }))}
        onChange={(value) => { if (value) set("requesterType")(value as DsrRequesterType); }}
        isDisabled={busy}
        width="100%"
      />

      <PersonPicker
        access={access}
        role="operator"
        label="Owner"
        value={fields.ownerMemberId}
        onChange={set("ownerMemberId")}
        onAuthFailure={onAccessChange}
        isRequired
        isDisabled={busy}
        knownPeople={request?.owner ? [request.owner] : undefined}
        status={submitted && ownerError ? { type: "error", message: ownerError } : undefined}
      />

      {!isEdit && (
        <>
          <Selector
            label="Identity verification status"
            value={fields.identityVerificationStatus}
            options={DSR_VERIFICATION_STATUSES.map((value) => ({
              value,
              label: VERIFICATION_STATUS_LABELS[value],
            }))}
            onChange={(value) => {
              if (value) set("identityVerificationStatus")(value as DsrVerificationStatus);
            }}
            isDisabled={busy}
            width="100%"
          />
          <TextInput
            label="Verification method"
            isOptional
            description="How identity will be or was verified (for example authenticated session or account email)."
            value={fields.identityVerificationMethod}
            onChange={set("identityVerificationMethod")}
            isDisabled={busy}
            width="100%"
          />
        </>
      )}

      <MultiSelector
        label="Affected systems"
        isOptional
        description="Program scope systems that must be searched, updated, or erased for this request."
        placeholder={scopeOptions.length > 0 ? "Choose affected systems" : "No program scope entries yet"}
        options={scopeOptions}
        value={fields.affectedSystemIds}
        onChange={set("affectedSystemIds")}
        hasClear
        isLoading={scope.loading}
        isDisabled={busy || (scope.loading && scopeOptions.length === 0)}
        width="100%"
      />

      {canReadRequesterDetails && (
        <>
          <Divider />
          <VStack gap={1}>
            <Heading level={3} accessibilityLevel={2}>Restricted requester details</Heading>
            <Text type="supporting" color="secondary">
              {request?.anonymisedAt
                ? "Identifying details for this closed request have been anonymised and cannot be restored."
                : "Visible only to members with privacy access. Excluded from list views, auditor views, and exports."}
            </Text>
          </VStack>
          {canEditRequesterDetails && (
            <>
              <TextInput
                label="Full name"
                isOptional
                value={fields.fullName}
                onChange={set("fullName")}
                isDisabled={busy}
                width="100%"
              />
              <TextInput
                label="Contact email"
                isOptional
                type="email"
                value={fields.contactEmail}
                onChange={set("contactEmail")}
                isDisabled={busy}
                width="100%"
              />
              <TextInput
                label="Contact details"
                isOptional
                description="Postal address, support handle, or preferred response channel if different from email."
                value={fields.contactDetails}
                onChange={set("contactDetails")}
                isDisabled={busy}
                width="100%"
              />
              <TextArea
                label="Identifying notes"
                isOptional
                description="Minimal account reference needed to locate the person's records."
                value={fields.identifyingNotes}
                onChange={set("identifyingNotes")}
                rows={2}
                maxLength={2000}
                isDisabled={busy}
              />
            </>
          )}
        </>
      )}
    </FormDrawer>
  );
}
