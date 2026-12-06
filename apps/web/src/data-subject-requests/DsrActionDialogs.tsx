import { AlertDialog } from "@astryxdesign/core/AlertDialog";
import { Banner } from "@astryxdesign/core/Banner";
import type { ISODateString } from "@astryxdesign/core/Calendar";
import { Button } from "@astryxdesign/core/Button";
import { CheckboxInput } from "@astryxdesign/core/CheckboxInput";
import { Dialog, DialogHeader } from "@astryxdesign/core/Dialog";
import { FormLayout } from "@astryxdesign/core/FormLayout";
import { HStack } from "@astryxdesign/core/HStack";
import { Layout, LayoutContent, LayoutFooter } from "@astryxdesign/core/Layout";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { Selector } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VStack } from "@astryxdesign/core/VStack";
import { useEffect, useRef, useState, type FormEvent } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { DateField } from "../ui/DateField";
import { DateText } from "../ui/DateText";
import { formatDate } from "../ui/format";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { PersonPicker } from "../ui/pickers/PersonPicker";
import {
  anonymiseDataSubjectRequest,
  changeDataSubjectRequestOwner,
  DsrApiError,
  dsrErrorMessage,
  extendDataSubjectRequestDeadline,
  pauseDataSubjectRequestClock,
  recordDataSubjectRequestResponse,
  resumeDataSubjectRequestClock,
  runDataSubjectRequestRetention,
  updateDataSubjectRequestIdentity,
  updateDataSubjectRequestSettings,
} from "./api";
import {
  ART19_STATUS_LABELS,
  DSR_ART19_STATUSES,
  DSR_MAX_RETENTION_DAYS,
  DSR_MIN_RETENTION_DAYS,
  DSR_OUTCOMES,
  DSR_TEXT_MAX,
  DSR_VERIFICATION_STATUSES,
  OUTCOME_LABELS,
  todayUtcDate,
  VERIFICATION_STATUS_LABELS,
} from "./format";
import type {
  DataSubjectRequestDetail,
  DsrArt19Status,
  DsrOutcome,
  DsrRetentionRunResponse,
  DsrSettings,
  DsrVerificationStatus,
} from "./types";

const ISO_DATE_RE = /^\d{4}-\d{2}-\d{2}$/;
const WHOLE_NUMBER_RE = /^[0-9]+$/;

function isIsoDate(value: string): boolean {
  return ISO_DATE_RE.test(value) && Number.isFinite(Date.parse(`${value}T00:00:00Z`));
}

function asIsoDate(value: string): ISODateString | undefined {
  return isIsoDate(value) ? (value as ISODateString) : undefined;
}

function focusFirstInvalid(form: HTMLFormElement | null) {
  if (!form) return;
  requestAnimationFrame(() => {
    const target = form.querySelector<HTMLElement>("[aria-invalid='true'], [data-invalid='true']");
    target?.focus();
  });
}

function useDialogMutation(onAccessChange: (error?: ApiError) => void) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [reasonCode, setReasonCode] = useState<string | null>(null);
  const controller = useRef<AbortController | null>(null);

  useEffect(() => () => controller.current?.abort(), []);

  async function run<T>(
    execute: (signal: AbortSignal) => Promise<T>,
    fallbackMessage: string,
    onSuccess: (result: T) => void,
    fieldReasonCodes: readonly string[] = [],
  ) {
    setBusy(true);
    setError("");
    setReasonCode(null);
    const next = new AbortController();
    controller.current = next;
    try {
      const result = await execute(next.signal);
      if (next.signal.aborted) return;
      onSuccess(result);
    } catch (failure) {
      if (next.signal.aborted) return;
      if (failure instanceof DsrApiError && (failure.status === 401 || failure.status === 403)) {
        onAccessChange(failure);
        return;
      }
      const code = failure instanceof DsrApiError ? (failure.reason ?? null) : null;
      if (code && fieldReasonCodes.includes(code)) {
        setReasonCode(code);
      } else {
        setError(dsrErrorMessage(failure, fallbackMessage));
      }
    } finally {
      if (controller.current === next) controller.current = null;
      setBusy(false);
    }
  }

  return {
    busy,
    error,
    reasonCode,
    clearErrors: () => {
      setError("");
      setReasonCode(null);
    },
    run,
  };
}

export type VerifyIdentityDialogProps = {
  access: WorkspaceAccess;
  request: DataSubjectRequestDetail;
  isOpen: boolean;
  onClose: () => void;
  onSaved: (detail: DataSubjectRequestDetail, message: string) => void;
  onAccessChange: (error?: ApiError) => void;
};

/** Updates identity verification status, method, and verification date (GDPR Art. 12(6)) in `FormDrawer`. */
export function VerifyIdentityDialog(props: VerifyIdentityDialogProps) {
  if (!props.isOpen) return null;
  return <VerifyIdentityDialogBody {...props} />;
}

function VerifyIdentityDialogBody({ access, request, onClose, onSaved, onAccessChange }: VerifyIdentityDialogProps) {
  const initialStatus: DsrVerificationStatus =
    request.identityVerificationStatus === "pending" || request.identityVerificationStatus === "requested"
      ? "verified"
      : request.identityVerificationStatus;
  const initialMethod = request.identityVerificationMethod ?? "";
  const initialVerifiedOn = request.identityVerifiedOn ?? todayUtcDate();

  const [status, setStatus] = useState<DsrVerificationStatus>(initialStatus);
  const [method, setMethod] = useState(initialMethod);
  const [verifiedOn, setVerifiedOn] = useState(initialVerifiedOn);
  const [submitted, setSubmitted] = useState(false);
  const formRef = useRef<HTMLFormElement>(null);
  const mutation = useDialogMutation(onAccessChange);

  const isDirty = status !== initialStatus || method !== initialMethod || verifiedOn !== initialVerifiedOn;

  const verifiedDateError = status === "verified" && !isIsoDate(verifiedOn)
    ? "Enter the UTC date identity was verified."
    : status === "verified" && verifiedOn < request.receivedOn
      ? `Verification date cannot be before receipt (${formatDate(request.receivedOn)}).`
      : "";

  function submit() {
    setSubmitted(true);
    if (verifiedDateError) {
      focusFirstInvalid(formRef.current);
      return;
    }
    void mutation.run(
      (signal) => updateDataSubjectRequestIdentity(
        access,
        request.id,
        {
          status,
          method: method.trim() || null,
          verifiedOn: status === "verified" ? verifiedOn : null,
        },
        signal,
      ),
      "Identity verification could not be updated. Try again.",
      (response) => onSaved(response.request, "Identity verification updated."),
    );
  }

  return (
    <FormDrawer
      title="Update identity verification"
      subtitle={`${request.requesterRef} · Verify identity proportionally under GDPR Art. 12(6).`}
      isOpen
      onClose={onClose}
      onSubmit={submit}
      submitLabel="Save verification"
      isSubmitting={mutation.busy}
      isDirty={isDirty}
      error={mutation.error || undefined}
      formRef={formRef}
    >
      <Selector
        label="Verification status"
        value={status}
        options={DSR_VERIFICATION_STATUSES.map((value) => ({
          value,
          label: VERIFICATION_STATUS_LABELS[value],
        }))}
        onChange={(value) => {
          if (value) {
            setStatus(value as DsrVerificationStatus);
            mutation.clearErrors();
          }
        }}
        isDisabled={mutation.busy}
        width="100%"
      />
      <TextInput
        label="Verification method"
        isOptional
        description="Prefer an authenticated account session or verified account email over government ID."
        value={method}
        maxLength={DSR_TEXT_MAX}
        onChange={(value) => { setMethod(value); mutation.clearErrors(); }}
        isDisabled={mutation.busy}
        width="100%"
      />
      {status === "verified" && (
        <DateField
          label="Verified on (UTC)"
          presentation="native"
          value={asIsoDate(verifiedOn)}
          onChange={(value) => { setVerifiedOn(value ?? ""); mutation.clearErrors(); }}
          status={submitted && verifiedDateError ? { type: "error", message: verifiedDateError } : undefined}
          isDisabled={mutation.busy}
        />
      )}
    </FormDrawer>
  );
}

export type PauseClockDialogProps = {
  access: WorkspaceAccess;
  request: DataSubjectRequestDetail;
  isOpen: boolean;
  onClose: () => void;
  onSaved: (detail: DataSubjectRequestDetail, message: string) => void;
  onAccessChange: (error?: ApiError) => void;
};

/** Pauses the statutory clock solely for a recorded identity-verification wait (2 fields -> Dialog width 480). */
export function PauseClockDialog(props: PauseClockDialogProps) {
  if (!props.isOpen) return null;
  return <PauseClockDialogBody {...props} />;
}

function PauseClockDialogBody({ access, request, onClose, onSaved, onAccessChange }: PauseClockDialogProps) {
  const [pausedOn, setPausedOn] = useState(todayUtcDate());
  const [note, setNote] = useState("");
  const [submitted, setSubmitted] = useState(false);
  const formRef = useRef<HTMLFormElement>(null);
  const mutation = useDialogMutation(onAccessChange);

  const dateError = !isIsoDate(pausedOn)
    ? "Enter the UTC date the identity-verification wait started."
    : pausedOn < request.receivedOn
      ? `Pause date cannot be before receipt (${formatDate(request.receivedOn)}).`
      : mutation.reasonCode === "invalid_pause_date" || mutation.reasonCode === "pause_interval_overlaps"
        ? dsrErrorMessage(new DsrApiError(400, mutation.reasonCode), "Enter a valid pause date.")
        : "";

  const close = () => {
    if (!mutation.busy) onClose();
  };

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setSubmitted(true);
    if (dateError) {
      focusFirstInvalid(formRef.current);
      return;
    }
    void mutation.run(
      (signal) => pauseDataSubjectRequestClock(
        access,
        request.id,
        { reason: "identity_verification_wait", pausedOn, note: note.trim() || null },
        signal,
      ),
      "The statutory clock could not be paused. Try again.",
      (response) => onSaved(response.request, "Clock paused for identity verification."),
      ["invalid_pause_date", "pause_interval_overlaps"],
    );
  }

  return (
    <Dialog isOpen onOpenChange={(open) => { if (!open) close(); }} purpose="form" width={480}>
      <form ref={formRef} noValidate onSubmit={submit}>
        <Layout
          header={(
            <DialogHeader
              title="Pause clock for identity verification"
              subtitle={`${request.requesterRef} · Permitted only while waiting to verify identity (EDPB Guidelines 01/2022).`}
              onOpenChange={(open) => { if (!open) close(); }}
            />
          )}
          content={(
            <LayoutContent>
              <VStack gap={4}>
                {mutation.error && <Banner status="error" role="alert" title={mutation.error} />}
                <Text color="secondary">
                  Verified wait days are added to the statutory deadline once the clock is resumed, and the pause stays in the audit trail.
                </Text>
                <FormLayout defaultOptionality="required">
                  <DateField
                    label="Paused on (UTC)"
                    presentation="native"
                    value={asIsoDate(pausedOn)}
                    onChange={(value) => { setPausedOn(value ?? ""); mutation.clearErrors(); }}
                    status={(submitted || mutation.reasonCode) && dateError ? { type: "error", message: dateError } : undefined}
                    isDisabled={mutation.busy}
                  />
                  <TextArea
                    label="Wait note"
                    isOptional
                    description="Record what verification proof was requested without storing government IDs."
                    value={note}
                    onChange={(value) => { setNote(value); mutation.clearErrors(); }}
                    rows={3}
                    maxLength={DSR_TEXT_MAX}
                    isDisabled={mutation.busy}
                  />
                </FormLayout>
              </VStack>
            </LayoutContent>
          )}
          footer={(
            <LayoutFooter hasDivider>
              <HStack gap={2} justify="end" vAlign="center" wrap="wrap">
                <Button type="button" label="Cancel" variant="ghost" isDisabled={mutation.busy} onClick={close} />
                <Button
                  type="submit"
                  label="Pause clock"
                  variant="primary"
                  isLoading={mutation.busy}
                  isDisabled={mutation.busy}
                />
              </HStack>
            </LayoutFooter>
          )}
        />
      </form>
    </Dialog>
  );
}

export type ResumeClockDialogProps = {
  access: WorkspaceAccess;
  request: DataSubjectRequestDetail;
  isOpen: boolean;
  onClose: () => void;
  onSaved: (detail: DataSubjectRequestDetail, message: string) => void;
  onAccessChange: (error?: ApiError) => void;
};

/** Resumes an active identity-verification pause and adds verified wait days to the deadline (1 field -> Dialog width 480). */
export function ResumeClockDialog(props: ResumeClockDialogProps) {
  if (!props.isOpen) return null;
  return <ResumeClockDialogBody {...props} />;
}

function ResumeClockDialogBody({ access, request, onClose, onSaved, onAccessChange }: ResumeClockDialogProps) {
  const pausedOn = request.activePause?.pausedOn ?? request.receivedOn;
  const [resumedOn, setResumedOn] = useState(todayUtcDate() >= pausedOn ? todayUtcDate() : pausedOn);
  const [submitted, setSubmitted] = useState(false);
  const formRef = useRef<HTMLFormElement>(null);
  const mutation = useDialogMutation(onAccessChange);

  const dateError = !isIsoDate(resumedOn)
    ? "Enter the UTC date the statutory clock resumed."
    : resumedOn < pausedOn
      ? `Resume date cannot be before pause started (${formatDate(pausedOn)}).`
      : mutation.reasonCode === "invalid_resume_date"
        ? dsrErrorMessage(new DsrApiError(400, "invalid_resume_date"), "Enter a valid resume date.")
        : "";

  const close = () => {
    if (!mutation.busy) onClose();
  };

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setSubmitted(true);
    if (dateError) {
      focusFirstInvalid(formRef.current);
      return;
    }
    void mutation.run(
      (signal) => resumeDataSubjectRequestClock(access, request.id, { resumedOn }, signal),
      "The statutory clock could not be resumed. Try again.",
      (response) => onSaved(response.request, "Statutory clock resumed."),
      ["invalid_resume_date"],
    );
  }

  return (
    <Dialog isOpen onOpenChange={(open) => { if (!open) close(); }} purpose="form" width={480}>
      <form ref={formRef} noValidate onSubmit={submit}>
        <Layout
          header={(
            <DialogHeader
              title="Resume statutory clock"
              subtitle={request.requesterRef}
              onOpenChange={(open) => { if (!open) close(); }}
            />
          )}
          content={(
            <LayoutContent>
              <VStack gap={4}>
                {mutation.error && <Banner status="error" role="alert" title={mutation.error} />}
                <Text color="secondary">
                  Paused for identity verification since <DateText value={pausedOn} />. Resuming recalculates the statutory deadline with the exact wait days.
                </Text>
                <FormLayout defaultOptionality="required">
                  <DateField
                    label="Resumed on (UTC)"
                    presentation="native"
                    value={asIsoDate(resumedOn)}
                    onChange={(value) => { setResumedOn(value ?? ""); mutation.clearErrors(); }}
                    status={(submitted || mutation.reasonCode) && dateError ? { type: "error", message: dateError } : undefined}
                    isDisabled={mutation.busy}
                  />
                </FormLayout>
              </VStack>
            </LayoutContent>
          )}
          footer={(
            <LayoutFooter hasDivider>
              <HStack gap={2} justify="end" vAlign="center" wrap="wrap">
                <Button type="button" label="Cancel" variant="ghost" isDisabled={mutation.busy} onClick={close} />
                <Button
                  type="submit"
                  label="Resume clock"
                  variant="primary"
                  isLoading={mutation.busy}
                  isDisabled={mutation.busy}
                />
              </HStack>
            </LayoutFooter>
          )}
        />
      </form>
    </Dialog>
  );
}

export type ExtendDeadlineDialogProps = {
  access: WorkspaceAccess;
  request: DataSubjectRequestDetail;
  isOpen: boolean;
  onClose: () => void;
  onSaved: (detail: DataSubjectRequestDetail, message: string) => void;
  onAccessChange: (error?: ApiError) => void;
};

const EXTENSION_FIELD_REASONS = [
  "extension_reason_required",
  "extension_notification_date_required",
  "extension_notice_outside_initial_month",
  "invalid_extension_months",
] as const;

/**
 * Extends the GDPR Art. 12(3) deadline once by 1 or 2 months inside `FormDrawer` (3 fields,
 * dirty-close guard, pause-adjusted initial month cutoff).
 */
export function ExtendDeadlineDialog(props: ExtendDeadlineDialogProps) {
  if (!props.isOpen) return null;
  return <ExtendDeadlineDialogBody {...props} />;
}

function ExtendDeadlineDialogBody({ access, request, onClose, onSaved, onAccessChange }: ExtendDeadlineDialogProps) {
  const [additionalMonths, setAdditionalMonths] = useState<"1" | "2">("2");
  const [reason, setReason] = useState("");
  const [notifiedOn, setNotifiedOn] = useState("");
  const [submitted, setSubmitted] = useState(false);
  const [touchedReason, setTouchedReason] = useState(false);
  const [touchedDate, setTouchedDate] = useState(false);
  const formRef = useRef<HTMLFormElement>(null);
  const mutation = useDialogMutation(onAccessChange);

  const noticeDeadline = request.extensionNoticeDueOn;
  const pauseAdjusted = noticeDeadline > request.initialDueOn;
  const isDirty = additionalMonths !== "2" || reason !== "" || notifiedOn !== "";

  const trimmedReason = reason.trim();
  const reasonError = !trimmedReason
    ? "Enter the reason for extending the statutory deadline."
    : mutation.reasonCode === "extension_reason_required"
      ? dsrErrorMessage(new DsrApiError(400, "extension_reason_required"), "Enter the reason for extending the statutory deadline.")
      : "";

  const dateError = !isIsoDate(notifiedOn)
    ? "Enter the date the requester was notified of the extension."
    : notifiedOn < request.receivedOn
      ? `Notification date cannot be before receipt (${formatDate(request.receivedOn)}).`
      : notifiedOn > noticeDeadline
        ? pauseAdjusted
          ? `Notify the requester on or before the pause-adjusted initial deadline (${formatDate(noticeDeadline)}).`
          : `Notify the requester on or before the initial one-month deadline (${formatDate(noticeDeadline)}).`
        : mutation.reasonCode === "extension_notification_date_required"
          || mutation.reasonCode === "extension_notice_outside_initial_month"
          ? dsrErrorMessage(new DsrApiError(400, mutation.reasonCode), "Enter a valid notification date.")
          : "";

  function submit() {
    setSubmitted(true);
    if (reasonError || dateError) {
      focusFirstInvalid(formRef.current);
      return;
    }
    void mutation.run(
      (signal) => extendDataSubjectRequestDeadline(
        access,
        request.id,
        {
          additionalMonths: additionalMonths === "1" ? 1 : 2,
          extensionReason: trimmedReason,
          extensionNotifiedOn: notifiedOn,
        },
        signal,
      ),
      "The statutory deadline could not be extended. Try again.",
      (response) => onSaved(response.request, "Statutory deadline extended."),
      EXTENSION_FIELD_REASONS,
    );
  }

  return (
    <FormDrawer
      title="Extend statutory deadline"
      subtitle={`${request.requesterRef} · GDPR Art. 12(3) allows one extension of up to 2 months with notice inside the first month.`}
      isOpen
      onClose={onClose}
      onSubmit={submit}
      submitLabel="Extend deadline"
      isSubmitting={mutation.busy}
      isDirty={isDirty}
      error={mutation.error || undefined}
      formRef={formRef}
    >
      <RadioList
        label="Additional months"
        value={additionalMonths}
        onChange={(value) => {
          if (value === "1" || value === "2") {
            setAdditionalMonths(value);
            mutation.clearErrors();
          }
        }}
        isDisabled={mutation.busy}
      >
        <RadioListItem value="1" label="1 further calendar month" />
        <RadioListItem value="2" label="2 further calendar months" />
      </RadioList>
      <DateField
        label="Requester notified on (UTC)"
        presentation="native"
        description={pauseAdjusted
          ? `Must be on or before ${formatDate(noticeDeadline)} (initial one-month deadline adjusted for completed verification pauses).`
          : `Must be on or before the initial one-month deadline (${formatDate(noticeDeadline)}).`}
        value={asIsoDate(notifiedOn)}
        onChange={(value) => {
          setNotifiedOn(value ?? "");
          mutation.clearErrors();
        }}
        onBlur={() => setTouchedDate(true)}
        status={(submitted || touchedDate || mutation.reasonCode === "extension_notification_date_required"
          || mutation.reasonCode === "extension_notice_outside_initial_month") && dateError
          ? { type: "error", message: dateError }
          : undefined}
        isDisabled={mutation.busy}
      />
      <TextArea
        label="Extension reason"
        description="Explain why the request is complex or numerous under GDPR Art. 12(3)."
        value={reason}
        onChange={(value) => {
          setReason(value);
          mutation.clearErrors();
        }}
        onBlur={() => setTouchedReason(true)}
        rows={3}
        maxLength={DSR_TEXT_MAX}
        status={(submitted || touchedReason || mutation.reasonCode === "extension_reason_required") && reasonError
          ? { type: "error", message: reasonError }
          : undefined}
        isDisabled={mutation.busy}
      />
    </FormDrawer>
  );
}

export type RecordOutcomeDialogProps = {
  access: WorkspaceAccess;
  request: DataSubjectRequestDetail;
  isOpen: boolean;
  onClose: () => void;
  onSaved: (detail: DataSubjectRequestDetail, message: string) => void;
  onAccessChange: (error?: ApiError) => void;
};

const RESPONSE_FIELD_REASONS = ["refusal_reason_required", "invalid_response_date"] as const;

/**
 * Records the final outcome, response date, evidence reference, and Art. 19 notice to close the
 * request inside `FormDrawer` (DESIGN.md §1.1 & §1.6: multi-field form with dirty-close guard).
 */
export function RecordOutcomeDialog(props: RecordOutcomeDialogProps) {
  if (!props.isOpen) return null;
  return <RecordOutcomeDialogBody {...props} />;
}

function RecordOutcomeDialogBody({ access, request, onClose, onSaved, onAccessChange }: RecordOutcomeDialogProps) {
  const initialRespondedOn = todayUtcDate();
  const initialEvidenceRef = request.responseEvidenceRef ?? "";
  const initialArt19Status = request.art19NoticeStatus;
  const initialArt19NotifiedOn = request.art19NotifiedOn ?? "";
  const initialArt19Note = request.art19RecipientsNote ?? "";
  const initialRedacted = request.thirdPartyRightsRedacted;

  const [outcome, setOutcome] = useState<DsrOutcome>("fulfilled");
  const [respondedOn, setRespondedOn] = useState(initialRespondedOn);
  const [refusalReason, setRefusalReason] = useState("");
  const [refusalLegalBasis, setRefusalLegalBasis] = useState("");
  const [evidenceRef, setEvidenceRef] = useState(initialEvidenceRef);
  const [art19Status, setArt19Status] = useState<DsrArt19Status>(initialArt19Status);
  const [art19NotifiedOn, setArt19NotifiedOn] = useState(initialArt19NotifiedOn);
  const [art19RecipientsNote, setArt19RecipientsNote] = useState(initialArt19Note);
  const [thirdPartyRedacted, setThirdPartyRedacted] = useState(initialRedacted);
  const [submitted, setSubmitted] = useState(false);
  const [touchedRefusal, setTouchedRefusal] = useState(false);
  const formRef = useRef<HTMLFormElement>(null);
  const mutation = useDialogMutation(onAccessChange);

  const isDirty =
    outcome !== "fulfilled"
    || respondedOn !== initialRespondedOn
    || refusalReason !== ""
    || refusalLegalBasis !== ""
    || evidenceRef !== initialEvidenceRef
    || art19Status !== initialArt19Status
    || art19NotifiedOn !== initialArt19NotifiedOn
    || art19RecipientsNote !== initialArt19Note
    || thirdPartyRedacted !== initialRedacted;

  const dateError = !isIsoDate(respondedOn)
    ? "Enter the UTC date the response was sent."
    : respondedOn < request.receivedOn
      ? `Response date cannot be before receipt (${formatDate(request.receivedOn)}).`
      : mutation.reasonCode === "invalid_response_date"
        ? dsrErrorMessage(new DsrApiError(400, "invalid_response_date"), "Enter a valid response date.")
        : "";

  const refusalError = outcome === "refused" && !refusalReason.trim()
    ? "Enter the reason for refusing this request."
    : mutation.reasonCode === "refusal_reason_required"
      ? dsrErrorMessage(new DsrApiError(400, "refusal_reason_required"), "Enter the reason for refusing this request.")
      : "";

  const art19DateError = request.art19Applicable && art19Status === "sent" && art19NotifiedOn !== ""
    ? !isIsoDate(art19NotifiedOn)
      ? "Enter a valid UTC notification date."
      : art19NotifiedOn < request.receivedOn
        ? `Notification date cannot be before receipt (${formatDate(request.receivedOn)}).`
        : ""
    : "";

  const willBeLate = isIsoDate(respondedOn) && respondedOn > request.effectiveDueOn;

  function submit() {
    setSubmitted(true);
    if (request.clockPaused || dateError || refusalError || art19DateError) {
      focusFirstInvalid(formRef.current);
      return;
    }
    void mutation.run(
      (signal) => recordDataSubjectRequestResponse(
        access,
        request.id,
        {
          outcome,
          respondedOn,
          refusalReason: outcome === "refused" ? refusalReason.trim() : null,
          refusalLegalBasis: outcome === "refused" ? (refusalLegalBasis.trim() || null) : null,
          responseEvidenceRef: evidenceRef.trim() || null,
          ...(request.art19Applicable ? {
            art19NoticeStatus: art19Status,
            art19RecipientsNote: art19RecipientsNote.trim() || null,
            art19NotifiedOn: art19Status === "sent" && isIsoDate(art19NotifiedOn) ? art19NotifiedOn : null,
          } : {}),
          thirdPartyRightsRedacted: thirdPartyRedacted,
        },
        signal,
      ),
      "The response could not be recorded. Try again.",
      (response) => onSaved(response.request, "Response recorded and request closed."),
      RESPONSE_FIELD_REASONS,
    );
  }

  return (
    <FormDrawer
      title="Record response and close request"
      subtitle={`${request.requesterRef} · Statutory deadline ${formatDate(request.effectiveDueOn)}`}
      size="wide"
      isOpen
      onClose={onClose}
      onSubmit={submit}
      submitLabel="Record response"
      isSubmitting={mutation.busy}
      isSubmitDisabled={request.clockPaused}
      disabledReason={request.clockPaused
        ? "Resume the identity-verification pause before recording the final response."
        : undefined}
      isDirty={isDirty}
      error={mutation.error || undefined}
      formRef={formRef}
    >
      {request.clockPaused && (
        <Banner
          status="warning"
          role="status"
          title="Clock is paused"
          description="Resume the identity-verification pause before recording the final response."
        />
      )}
      <RadioList
        label="Outcome"
        value={outcome}
        onChange={(value) => {
          setOutcome(value as DsrOutcome);
          mutation.clearErrors();
        }}
        isDisabled={mutation.busy || request.clockPaused}
      >
        {DSR_OUTCOMES.map((value) => (
          <RadioListItem key={value} value={value} label={OUTCOME_LABELS[value]} />
        ))}
      </RadioList>
      <DateField
        label="Response date (UTC)"
        presentation="native"
        value={asIsoDate(respondedOn)}
        onChange={(value) => {
          setRespondedOn(value ?? "");
          mutation.clearErrors();
        }}
        status={(submitted || mutation.reasonCode === "invalid_response_date") && dateError
          ? { type: "error", message: dateError }
          : undefined}
        isDisabled={mutation.busy || request.clockPaused}
      />
      {willBeLate && (
        <Text color="secondary">
          This date is after the statutory deadline ({formatDate(request.effectiveDueOn)}). The request will stay permanently marked as answered late.
        </Text>
      )}
      {outcome === "refused" && (
        <>
          <TextArea
            label="Refusal reason"
            description="State the reasons communicated to the requester, including complaint and judicial remedy rights under GDPR Art. 12(4)."
            value={refusalReason}
            onChange={(value) => { setRefusalReason(value); mutation.clearErrors(); }}
            onBlur={() => setTouchedRefusal(true)}
            rows={3}
            maxLength={DSR_TEXT_MAX}
            status={(submitted || touchedRefusal || mutation.reasonCode === "refusal_reason_required") && refusalError
              ? { type: "error", message: refusalError }
              : undefined}
            isDisabled={mutation.busy || request.clockPaused}
          />
          <TextInput
            label="Refusal legal basis"
            isOptional
            description="For example GDPR Art. 12(5) manifestly unfounded or Art. 17(3) statutory retention."
            value={refusalLegalBasis}
            maxLength={DSR_TEXT_MAX}
            onChange={(value) => { setRefusalLegalBasis(value); mutation.clearErrors(); }}
            isDisabled={mutation.busy || request.clockPaused}
            width="100%"
          />
        </>
      )}
      <TextInput
        label="Evidence reference"
        isOptional
        description="Delivery proof, ticket ID, or document reference for what was sent. Never paste personal data."
        value={evidenceRef}
        maxLength={DSR_TEXT_MAX}
        onChange={(value) => { setEvidenceRef(value); mutation.clearErrors(); }}
        isDisabled={mutation.busy || request.clockPaused}
        width="100%"
      />
      {request.art19Applicable && (
        <>
          <Selector
            label="Article 19 recipient notice"
            value={art19Status}
            options={DSR_ART19_STATUSES.map((value) => ({
              value,
              label: ART19_STATUS_LABELS[value],
            }))}
            onChange={(value) => {
              if (value) {
                setArt19Status(value as DsrArt19Status);
                mutation.clearErrors();
              }
            }}
            isDisabled={mutation.busy || request.clockPaused}
            width="100%"
          />
          {art19Status === "sent" && (
            <DateField
              label="Recipients notified on (UTC)"
              isOptional
              presentation="native"
              value={asIsoDate(art19NotifiedOn)}
              onChange={(value) => { setArt19NotifiedOn(value ?? ""); mutation.clearErrors(); }}
              status={submitted && art19DateError ? { type: "error", message: art19DateError } : undefined}
              isDisabled={mutation.busy || request.clockPaused}
            />
          )}
          <TextArea
            label="Article 19 recipient note"
            isOptional
            description="List downstream subprocessors or recipients notified, or why notice was impossible or disproportionate."
            value={art19RecipientsNote}
            onChange={(value) => { setArt19RecipientsNote(value); mutation.clearErrors(); }}
            rows={2}
            maxLength={DSR_TEXT_MAX}
            isDisabled={mutation.busy || request.clockPaused}
          />
        </>
      )}
      <CheckboxInput
        label="Third-party rights and personal data redacted"
        description="Confirm that other individuals' data and secrets were redacted where required (GDPR Art. 15(4))."
        value={thirdPartyRedacted}
        onChange={(checked) => { setThirdPartyRedacted(checked); mutation.clearErrors(); }}
        isDisabled={mutation.busy || request.clockPaused}
      />
    </FormDrawer>
  );
}

export type ChangeOwnerDialogProps = {
  access: WorkspaceAccess;
  request: DataSubjectRequestDetail;
  isOpen: boolean;
  onClose: () => void;
  onSaved: (detail: DataSubjectRequestDetail, message: string) => void;
  onAccessChange: (error?: ApiError) => void;
};

/** Single-fact dialog opened from MoreMenu to reassign a request owner (DESIGN-GATE check 3, Dialog width 480). */
export function ChangeOwnerDialog(props: ChangeOwnerDialogProps) {
  if (!props.isOpen) return null;
  return <ChangeOwnerDialogBody {...props} />;
}

function ChangeOwnerDialogBody({ access, request, onClose, onSaved, onAccessChange }: ChangeOwnerDialogProps) {
  const [ownerMemberId, setOwnerMemberId] = useState(request.ownerMemberId ?? "");
  const [submitted, setSubmitted] = useState(false);
  const mutation = useDialogMutation(onAccessChange);

  const ownerError = !ownerMemberId ? "Choose an owner." : "";
  const unchanged = ownerMemberId === (request.ownerMemberId ?? "");

  const close = () => {
    if (!mutation.busy) onClose();
  };

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setSubmitted(true);
    if (ownerError) return;
    void mutation.run(
      (signal) => changeDataSubjectRequestOwner(access, request.id, { ownerMemberId }, signal),
      "The owner could not be updated. Try again.",
      (response) => onSaved(response.request, "Owner updated."),
    );
  }

  return (
    <Dialog isOpen onOpenChange={(open) => { if (!open) close(); }} purpose="form" width={480}>
      <form noValidate onSubmit={submit}>
        <Layout
          header={(
            <DialogHeader
              title="Change owner"
              subtitle={request.requesterRef}
              onOpenChange={(open) => { if (!open) close(); }}
            />
          )}
          content={(
            <LayoutContent>
              <FormLayout defaultOptionality="required">
                {mutation.error && <Banner status="error" role="alert" title={mutation.error} />}
                <PersonPicker
                  access={access}
                  role="operator"
                  label="Owner"
                  value={ownerMemberId}
                  onChange={(value) => { setOwnerMemberId(value); mutation.clearErrors(); }}
                  onAuthFailure={onAccessChange}
                  isRequired
                  isDisabled={mutation.busy}
                  knownPeople={request.owner ? [request.owner] : undefined}
                  status={submitted && ownerError ? { type: "error", message: ownerError } : undefined}
                />
              </FormLayout>
            </LayoutContent>
          )}
          footer={(
            <LayoutFooter hasDivider>
              <VStack gap={2}>
                {unchanged && ownerMemberId !== "" && (
                  <Text type="supporting" role="status">Choose a different operator to reassign this request.</Text>
                )}
                <HStack gap={2} justify="end" vAlign="center" wrap="wrap">
                  <Button type="button" label="Cancel" variant="ghost" isDisabled={mutation.busy} onClick={close} />
                  <Button
                    type="submit"
                    label="Save owner"
                    variant="primary"
                    isLoading={mutation.busy}
                    isDisabled={mutation.busy || unchanged}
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

export type AnonymiseRequestDialogProps = {
  access: WorkspaceAccess;
  request: DataSubjectRequestDetail;
  isOpen: boolean;
  onClose: () => void;
  onSaved: (detail: DataSubjectRequestDetail, message: string) => void;
  onAccessChange: (error?: ApiError) => void;
};

/** Destructive AlertDialog opened only from MoreMenu to permanently strip identifying details (Pattern 11). */
export function AnonymiseRequestDialog(props: AnonymiseRequestDialogProps) {
  if (!props.isOpen) return null;
  return <AnonymiseRequestDialogBody {...props} />;
}

function AnonymiseRequestDialogBody({ access, request, onClose, onSaved, onAccessChange }: AnonymiseRequestDialogProps) {
  const mutation = useDialogMutation(onAccessChange);

  const description = [
    mutation.error,
    "Identifying requester details will be permanently removed. The pseudonymous reference, statutory deadline, response date, and compliance audit trail stay recorded.",
  ].filter(Boolean).join(" ");

  return (
    <AlertDialog
      isOpen
      onOpenChange={(open) => { if (!open && !mutation.busy) onClose(); }}
      title={`Anonymise ${request.requesterRef}?`}
      description={description}
      actionLabel={mutation.error ? "Retry anonymisation" : "Anonymise request"}
      cancelLabel="Cancel"
      isActionLoading={mutation.busy}
      onAction={() => {
        void mutation.run(
          (signal) => anonymiseDataSubjectRequest(access, request.id, signal),
          "This request could not be anonymised. Try again.",
          (response) => onSaved(response.request, `${request.requesterRef} anonymised.`),
        );
      }}
    />
  );
}

export type DsrSettingsDialogProps = {
  access: WorkspaceAccess;
  settings: DsrSettings;
  isOpen: boolean;
  onClose: () => void;
  onSaved: (settings: DsrSettings, message: string) => void;
  onAccessChange: (error?: ApiError) => void;
};

/**
 * Single-field workspace retention settings dialog (Dialog width 480).
 * Retention has no default (`null` when unset) and accepts 1..=65,535 days (`DueSoonWindow` `u16` bound).
 */
export function DsrSettingsDialog(props: DsrSettingsDialogProps) {
  if (!props.isOpen) return null;
  return <DsrSettingsDialogBody {...props} />;
}

function DsrSettingsDialogBody({ access, settings, onClose, onSaved, onAccessChange }: DsrSettingsDialogProps) {
  const [retentionText, setRetentionText] = useState(
    settings.retentionDays === null ? "" : String(settings.retentionDays),
  );
  const [submitted, setSubmitted] = useState(false);
  const formRef = useRef<HTMLFormElement>(null);
  const mutation = useDialogMutation(onAccessChange);

  const retentionTrimmed = retentionText.trim();
  const parsedRetention = retentionTrimmed === "" ? null : Number(retentionTrimmed);
  const retentionError = parsedRetention !== null
    && (
      !WHOLE_NUMBER_RE.test(retentionTrimmed)
      || parsedRetention < DSR_MIN_RETENTION_DAYS
      || parsedRetention > DSR_MAX_RETENTION_DAYS
    )
    ? `Leave blank for no retention period, or enter a whole number from ${DSR_MIN_RETENTION_DAYS} to ${DSR_MAX_RETENTION_DAYS.toLocaleString("en")} days.`
    : "";

  const close = () => {
    if (!mutation.busy) onClose();
  };

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setSubmitted(true);
    if (retentionError) {
      focusFirstInvalid(formRef.current);
      return;
    }
    void mutation.run(
      (signal) => updateDataSubjectRequestSettings(access, { retentionDays: parsedRetention }, signal),
      "Retention settings could not be saved. Try again.",
      (response) => onSaved(
        response.settings,
        response.settings.retentionDays === null
          ? "Retention period cleared."
          : "Retention settings saved.",
      ),
    );
  }

  return (
    <Dialog isOpen onOpenChange={(open) => { if (!open) close(); }} purpose="form" width={480}>
      <form ref={formRef} noValidate onSubmit={submit}>
        <Layout
          header={(
            <DialogHeader
              title="Retention settings"
              subtitle="Workspace retention period before closed requests can be anonymised."
              onOpenChange={(open) => { if (!open) close(); }}
            />
          )}
          content={(
            <LayoutContent>
              <VStack gap={4}>
                {mutation.error && <Banner status="error" role="alert" title={mutation.error} />}
                <Text color="secondary">
                  {settings.retentionDays === null
                    ? "The retention period is currently not set. No closed requests are anonymised until a period is configured."
                    : `Closed requests older than ${settings.retentionDays.toLocaleString("en")} ${settings.retentionDays === 1 ? "day" : "days"} become eligible for anonymisation while keeping the statutory deadline audit trail.`}
                </Text>
                <FormLayout defaultOptionality="required">
                  <TextInput
                    label="Closed-request retention (days)"
                    isOptional
                    type="text"
                    inputMode="numeric"
                    placeholder="Not set"
                    description={`Enter ${DSR_MIN_RETENTION_DAYS} to ${DSR_MAX_RETENTION_DAYS.toLocaleString("en")} days after closure, or leave blank to keep unset.`}
                    value={retentionText}
                    onChange={(value) => { setRetentionText(value); mutation.clearErrors(); }}
                    status={submitted && retentionError ? { type: "error", message: retentionError } : undefined}
                    isDisabled={mutation.busy}
                    width="100%"
                  />
                </FormLayout>
              </VStack>
            </LayoutContent>
          )}
          footer={(
            <LayoutFooter hasDivider>
              <HStack gap={2} justify="end" vAlign="center" wrap="wrap">
                <Button type="button" label="Cancel" variant="ghost" isDisabled={mutation.busy} onClick={close} />
                <Button
                  type="submit"
                  label="Save settings"
                  variant="primary"
                  isLoading={mutation.busy}
                  isDisabled={mutation.busy}
                />
              </HStack>
            </LayoutFooter>
          )}
        />
      </form>
    </Dialog>
  );
}

export type RunRetentionDialogProps = {
  access: WorkspaceAccess;
  eligibleCount: number;
  retentionDays: number;
  isOpen: boolean;
  onClose: () => void;
  onCompleted: (result: DsrRetentionRunResponse, message: string) => void;
  onAccessChange: (error?: ApiError) => void;
};

/** Destructive AlertDialog to run workspace-wide retention anonymisation on eligible closed requests (Pattern 11). */
export function RunRetentionDialog(props: RunRetentionDialogProps) {
  if (!props.isOpen) return null;
  return <RunRetentionDialogBody {...props} />;
}

function RunRetentionDialogBody({
  access,
  eligibleCount,
  retentionDays,
  onClose,
  onCompleted,
  onAccessChange,
}: RunRetentionDialogProps) {
  const mutation = useDialogMutation(onAccessChange);

  const countText = eligibleCount === 0
    ? `No closed requests are currently past the ${retentionDays}-day retention period.`
    : eligibleCount === 1
      ? `1 closed request is past the ${retentionDays}-day retention period.`
      : `${eligibleCount} closed requests are past the ${retentionDays}-day retention period.`;

  const description = [
    mutation.error,
    `${countText} Identifying requester details will be permanently removed while keeping pseudonymous references, statutory deadlines, and the compliance audit trail.`,
  ].filter(Boolean).join(" ");

  return (
    <AlertDialog
      isOpen
      onOpenChange={(open) => { if (!open && !mutation.busy) onClose(); }}
      title="Apply retention anonymisation?"
      description={description}
      actionLabel={mutation.error ? "Retry retention run" : "Anonymise eligible requests"}
      cancelLabel="Cancel"
      isActionLoading={mutation.busy}
      onAction={() => {
        void mutation.run(
          (signal) => runDataSubjectRequestRetention(access, signal),
          "Retention anonymisation could not run. Try again.",
          (result) => {
            const message = result.anonymisedCount === 0
              ? "No closed requests needed anonymisation."
              : result.anonymisedCount === 1
                ? "1 closed request anonymised."
                : `${result.anonymisedCount} closed requests anonymised.`;
            onCompleted(result, message);
          },
        );
      }}
    />
  );
}
