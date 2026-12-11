import type { ISODateString } from "@astryxdesign/core/Calendar";
import { CheckboxList, CheckboxListItem } from "@astryxdesign/core/CheckboxList";
import { Divider } from "@astryxdesign/core/Divider";
import { MultiSelector } from "@astryxdesign/core/MultiSelector";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { Selector } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { type ApiError, isAuthError } from "../shared/apiError";
import { createRequestId } from "../shared/requestId";
import { listScopeEntries, scopeKinds, type ScopeEntry } from "../program-scope/transport";
import { DateField } from "../ui/DateField";
import { InlineFacts, PageFailure } from "../ui/layout";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { PersonPicker } from "../ui/pickers/PersonPicker";
import {
  createDataSubjectRequest,
  dsrErrorMessage,
  updateDataSubjectRequest,
} from "./api";
import {
  DSR_EMAIL_MAX,
  DSR_INTAKE_CHANNELS,
  DSR_MAX_AFFECTED_SYSTEMS,
  DSR_PROCESSING_ROLES,
  DSR_REF_MAX,
  DSR_REQUESTER_TYPES,
  DSR_RIGHT_TYPES,
  DSR_TEXT_MAX,
  DSR_TITLE_MAX,
  DSR_VERIFICATION_STATUSES,
  INTAKE_CHANNEL_LABELS,
  PROCESSING_ROLE_LABELS,
  REQUESTER_TYPE_LABELS,
  RIGHT_TYPE_ARTICLES,
  RIGHT_TYPE_HINTS,
  RIGHT_TYPE_LABELS,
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

function isIsoDate(value: string): boolean {
  return ISO_DATE_RE.test(value) && Number.isFinite(Date.parse(`${value}T00:00:00Z`));
}

function asIsoDate(value: string): ISODateString | undefined {
  return isIsoDate(value) ? (value as ISODateString) : undefined;
}

function sortedIds(ids: readonly string[]): string {
  return [...ids].sort().join(",");
}

function scopeKindLabel(kind: string): string {
  if (Object.hasOwn(scopeKinds, kind)) return scopeKinds[kind as keyof typeof scopeKinds];
  const spaced = kind.replaceAll("_", " ").trim();
  return spaced ? `${spaced[0]!.toUpperCase()}${spaced.slice(1)}` : kind;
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

/**
 * Loads all Program scope entries by following `nextBefore` cursors to the end, surfacing
 * retryable errors instead of silently returning an empty or truncated list.
 */
function useScopeChoices(
  access: WorkspaceAccess,
  isOpen: boolean,
  onAccessChange: (error?: ApiError) => void,
) {
  const [entries, setEntries] = useState<ScopeEntry[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [attempt, setAttempt] = useState(0);

  const retry = useCallback(() => {
    setAttempt((count) => count + 1);
  }, []);

  useEffect(() => {
    if (!isOpen) return;
    const controller = new AbortController();
    setLoading(true);
    setError("");

    void (async () => {
      const collected: ScopeEntry[] = [];
      const seenIds = new Set<string>();
      const seenCursors = new Set<string>();
      let cursor: string | null = null;

      try {
        while (!controller.signal.aborted) {
          const page = await listScopeEntries(access, cursor, controller.signal);
          if (controller.signal.aborted) return;
          for (const item of page.items) {
            if (!seenIds.has(item.id)) {
              seenIds.add(item.id);
              collected.push(item);
            }
          }
          if (!page.nextBefore || seenCursors.has(page.nextBefore)) break;
          seenCursors.add(page.nextBefore);
          cursor = page.nextBefore;
        }
        if (!controller.signal.aborted) {
          setEntries(collected);
        }
      } catch (failure: unknown) {
        if (controller.signal.aborted) return;
        if (isAuthError(failure)) {
          onAccessChange(failure);
          return;
        }
        if (collected.length > 0) setEntries(collected);
        setError("Program scope entries could not be loaded. Try again.");
      } finally {
        if (!controller.signal.aborted) setLoading(false);
      }
    })();

    return () => controller.abort();
  }, [access, attempt, isOpen, onAccessChange]);

  return { entries, loading, error, retry };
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
 * Create and edit form drawer for data subject requests (DESIGN.md Pattern 2 / §1.6; Astryx `DrawerForm`).
 * Uses `FormDrawer` so footer layout, validation banner, and dirty-close confirmation stay uniform.
 */
export function DsrFormDrawer(props: DsrFormDrawerProps) {
  return (
    <OverlayPresence value={props.isOpen ? (props.request ?? "new") : null}>
      {(active) => {
        const activeRequest = typeof active === "string" ? null : active;
        return (
          <DsrFormDrawerBody
            key={activeRequest?.id ?? "new"}
            {...props}
            request={activeRequest}
          />
        );
      }}
    </OverlayPresence>
  );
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
  const idempotencyKey = useRef(createRequestId());
  const writeController = useRef<AbortController | null>(null);
  const scope = useScopeChoices(access, isOpen, onAccessChange);

  useEffect(() => () => writeController.current?.abort(), []);

  const set = <K extends keyof FormState>(key: K) => (value: FormState[K]) => {
    setFields((current) => ({ ...current, [key]: value }));
    setError("");
  };

  const scopeOptions = useMemo(() => {
    const byId = new Map<string, { value: string; label: string }>();
    for (const entry of scope.entries) {
      byId.set(entry.id, { value: entry.id, label: `${entry.name} · ${scopeKindLabel(entry.kind)}` });
    }
    for (const existing of request?.affectedSystems ?? []) {
      if (!byId.has(existing.scopeEntryId)) {
        byId.set(existing.scopeEntryId, {
          value: existing.scopeEntryId,
          label: `${existing.name} · ${scopeKindLabel(existing.kind)}`,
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
    : [...summaryTrimmed].length > DSR_TEXT_MAX
      ? `Keep the summary to ${DSR_TEXT_MAX.toLocaleString("en")} characters or fewer.`
      : "";
  const refTrimmed = fields.requesterRef.trim();
  const refError = !isEdit && [...refTrimmed].length > DSR_REF_MAX
    ? `Keep the pseudonymous reference to ${DSR_REF_MAX} characters or fewer.`
    : "";
  const ownerError = !fields.ownerMemberId ? "Choose an owner." : "";
  const systemsError = fields.affectedSystemIds.length > DSR_MAX_AFFECTED_SYSTEMS
    ? `Select ${DSR_MAX_AFFECTED_SYSTEMS} affected systems or fewer.`
    : "";
  const methodError = !isEdit && [...fields.identityVerificationMethod.trim()].length > DSR_TEXT_MAX
    ? `Keep the verification method to ${DSR_TEXT_MAX.toLocaleString("en")} characters or fewer.`
    : "";
  const fullNameError = [...fields.fullName.trim()].length > DSR_TITLE_MAX
    ? `Keep the full name to ${DSR_TITLE_MAX} characters or fewer.`
    : "";
  const emailError = [...fields.contactEmail.trim()].length > DSR_EMAIL_MAX
    ? `Keep the contact email to ${DSR_EMAIL_MAX} characters or fewer.`
    : "";
  const contactDetailsError = [...fields.contactDetails.trim()].length > DSR_TEXT_MAX
    ? `Keep contact details to ${DSR_TEXT_MAX.toLocaleString("en")} characters or fewer.`
    : "";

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
    if (
      receivedDateError
      || rightsError
      || summaryError
      || refError
      || ownerError
      || systemsError
      || methodError
      || (canEditRequesterDetails && (fullNameError || emailError || contactDetailsError))
    ) {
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
      idempotencyKey.current = createRequestId();
      onSaved(
        response.request,
        isEdit
          ? `${response.request.requesterRef} updated.`
          : `${response.request.requesterRef} logged.`,
      );
    } catch (failure) {
      if (controller.signal.aborted) return;
      if (isAuthError(failure)) {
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
        : "One-month statutory deadline starts on the receipt date."}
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
            description="Calendar date the request arrived."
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
          />
        </>
      )}

      <CheckboxList
        label="Rights requested"
        description="Select every right included in this request."
        value={fields.requestTypes}
        onChange={(values) => set("requestTypes")(values as DsrRightType[])}
        status={submitted && rightsError ? { type: "error", message: rightsError } : undefined}
        isDisabled={busy}
      >
        {DSR_RIGHT_TYPES.map((right) => (
          <CheckboxListItem
            key={right}
            value={right}
            label={RIGHT_TYPE_LABELS[right]}
            align="first-line"
            description={<InlineFacts items={[RIGHT_TYPE_HINTS[right], RIGHT_TYPE_ARTICLES[right]]} />}
          />
        ))}
      </CheckboxList>

      <TextArea
        label="Request summary"
        description="Describe the scope of the request using minimal personal data."
        value={fields.summary}
        onChange={set("summary")}
        onBlur={() => setTouchedSummary(true)}
        rows={3}
        maxLength={DSR_TEXT_MAX}
        status={(submitted || touchedSummary) && summaryError ? { type: "error", message: summaryError } : undefined}
        isDisabled={busy}
      />

      <Selector
        label="Intake channel"
        value={fields.intakeChannel}
        options={DSR_INTAKE_CHANNELS.map((value) => ({ value, label: INTAKE_CHANNEL_LABELS[value] }))}
        onChange={(value) => { if (value) set("intakeChannel")(value as DsrIntakeChannel); }}
        isDisabled={busy}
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
          />
          <TextInput
            label="Verification method"
            isOptional
            description="How identity will be or was verified (for example authenticated session or account email)."
            value={fields.identityVerificationMethod}
            onChange={set("identityVerificationMethod")}
            status={submitted && methodError ? { type: "error", message: methodError } : undefined}
            isDisabled={busy}
          />
        </>
      )}

      {scope.error && (
        <PageFailure
          kind="load"
          announcement="status"
          title="Could not load program scope"
          description={scope.error}
          onRetry={scope.retry}
        />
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
        status={submitted && systemsError ? { type: "error", message: systemsError } : undefined}
      />

      {canReadRequesterDetails && (
        <>
          <Divider />
          <PeekBlock title="Restricted requester details">
            <Text color="secondary">
              {request?.anonymisedAt
                ? "Identifying details for this closed request have been anonymized and cannot be restored."
                : "Visible only to members with privacy access. Excluded from list views, auditor views, and exports."}
            </Text>
          </PeekBlock>
          {canEditRequesterDetails && (
            <>
              <TextInput
                label="Full name"
                isOptional
                value={fields.fullName}
                onChange={set("fullName")}
                status={submitted && fullNameError ? { type: "error", message: fullNameError } : undefined}
                isDisabled={busy}
              />
              <TextInput
                label="Contact email"
                isOptional
                type="email"
                value={fields.contactEmail}
                onChange={set("contactEmail")}
                status={submitted && emailError ? { type: "error", message: emailError } : undefined}
                isDisabled={busy}
              />
              <TextInput
                label="Contact details"
                isOptional
                description="Postal address, support handle, or preferred response channel if different from email."
                value={fields.contactDetails}
                onChange={set("contactDetails")}
                status={submitted && contactDetailsError ? { type: "error", message: contactDetailsError } : undefined}
                isDisabled={busy}
              />
              <TextArea
                label="Identifying notes"
                isOptional
                description="Minimal account reference needed to locate the person's records."
                value={fields.identifyingNotes}
                onChange={set("identifyingNotes")}
                rows={2}
                maxLength={DSR_TEXT_MAX}
                isDisabled={busy}
              />
            </>
          )}
        </>
      )}
    </FormDrawer>
  );
}
