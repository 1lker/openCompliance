import { Banner } from "@astryxdesign/core/Banner";
import type { ISODateString } from "@astryxdesign/core/Calendar";
import { CheckboxInput } from "@astryxdesign/core/CheckboxInput";
import { FormLayout } from "@astryxdesign/core/FormLayout";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { Selector } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useEffect, useRef, useState } from "react";
import { Trans, useTranslation } from "react-i18next";
import { formatNumber } from "../i18n";
import { formatInlineCount, translate } from "../i18n/privacy";
import type { WorkspaceAccess } from "../api";
import { ApiError, isAuthError } from "../shared/apiError";
import {
  hasSavedChanges, mergeSavedChanges, RecordChangedError, saveOverRead, type SavedChange, type SavedField,
} from "../shared/savedChanges";
import { DateField } from "../ui/DateField";
import { DateText } from "../ui/DateText";
import { ConfirmDialog, FormDialog } from "../ui/overlay/Dialogs";
import { FormSection } from "../ui/forms/FormSection";
import { SavedChangesNotice } from "../ui/forms/SavedChangesNotice";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import {
  anonymiseDataSubjectRequest,
  dsrReasonKey,
  extendDataSubjectRequestDeadline,
  getDataSubjectRequest,
  pauseDataSubjectRequestClock,
  recordDataSubjectRequestResponse,
  resumeDataSubjectRequestClock,
  runDataSubjectRequestRetention,
  updateDataSubjectRequestIdentity,
  updateDataSubjectRequestSettings,
} from "./api";
import {
  formatDate,
  ART19_STATUS_LABELS,
  DSR_ART19_STATUSES,
  DSR_MIN_RETENTION_DAYS,
  DSR_OUTCOMES,
  DSR_TEXT_MAX,
  DSR_VERIFICATION_STATUSES,
  isIdentityVerifiedForAcceptance,
  openSystemTaskCount,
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
import { focusFirstInvalidNextFrame } from "../shared/formFocus";

const ISO_DATE_RE = /^\d{4}-\d{2}-\d{2}$/;
const WHOLE_NUMBER_RE = /^[0-9]+$/;

function isIsoDate(value: string): boolean {
  return ISO_DATE_RE.test(value) && Number.isFinite(Date.parse(`${value}T00:00:00Z`));
}

function asIsoDate(value: string): ISODateString | undefined {
  return isIsoDate(value) ? (value as ISODateString) : undefined;
}

function useDialogMutation(onAccessChange: (error?: ApiError) => void) {
  const { t } = useTranslation("privacy");
  const [busy, setBusy] = useState(false);
  const [errorKey, setErrorKey] = useState("");
  const [reasonCode, setReasonCode] = useState<string | null>(null);
  const controller = useRef<AbortController | null>(null);

  useEffect(() => () => controller.current?.abort(), []);

  async function run<T>(
    execute: (signal: AbortSignal) => Promise<T>,
    fallbackKey: string,
    onSuccess: (result: T) => void,
    fieldReasonCodes: readonly string[] = [],
    onChanged?: (failure: RecordChangedError<DataSubjectRequestDetail>) => void,
  ) {
    setBusy(true);
    setErrorKey("");
    setReasonCode(null);
    const next = new AbortController();
    controller.current = next;
    try {
      const result = await execute(next.signal);
      if (next.signal.aborted) return;
      onSuccess(result);
    } catch (failure) {
      if (next.signal.aborted) return;
      if (isAuthError(failure)) {
        onAccessChange(failure);
        return;
      }
      if (onChanged && failure instanceof RecordChangedError) {
        onChanged(failure);
        return;
      }
      const code = failure instanceof ApiError ? (failure.reason ?? null) : null;
      if (code && fieldReasonCodes.includes(code)) {
        setReasonCode(code);
      } else {
        setErrorKey(dsrReasonKey(code, fallbackKey));
      }
    } finally {
      if (controller.current === next) controller.current = null;
      setBusy(false);
    }
  }

  return {
    busy,
    error: errorKey ? t(errorKey) : undefined,
    reasonCode,
    clearErrors: () => {
      setErrorKey("");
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
  return (
    <OverlayPresence value={props.isOpen}>
      <VerifyIdentityDialogBody {...props} />
    </OverlayPresence>
  );
}

type IdentityFields = { status: DsrVerificationStatus; method: string; verifiedOn: string };

const IDENTITY_FIELDS: readonly (keyof IdentityFields)[] = ["status", "method", "verifiedOn"];

function identityFields(request: DataSubjectRequestDetail): IdentityFields {
  return {
    status: request.identityVerificationStatus,
    method: request.identityVerificationMethod ?? "",
    verifiedOn: request.identityVerifiedOn ?? "",
  };
}

function VerifyIdentityDialogBody({ access, request: current, onClose, onSaved, onAccessChange }: VerifyIdentityDialogProps) {
  const { t } = useTranslation("privacy");
  // The request as the form opened it, not as a background refresh has it: a save must not write over a change unseen.
  const [request, setRequest] = useState(current);
  const [savedChanges, setSavedChanges] = useState<SavedChange[]>([]);
  const opened = identityFields(request);
  const [status, setStatus] = useState<DsrVerificationStatus>(opened.status);
  const [method, setMethod] = useState(opened.method);
  const [verifiedOn, setVerifiedOn] = useState(opened.verifiedOn);
  const [submitted, setSubmitted] = useState(false);
  const formRef = useRef<HTMLFormElement>(null);
  const mutation = useDialogMutation(onAccessChange);

  const isDirty = hasSavedChanges(opened, { status, method, verifiedOn }, IDENTITY_FIELDS);

  const verifiedDateError = status === "verified" && !isIsoDate(verifiedOn)
    ? t("dsr.verificationDateRequired")
    : status === "verified" && verifiedOn < request.receivedOn
      ? t("dsr.verificationBefore", { date: formatDate(request.receivedOn) })
      : "";

  /** Brings the form up to date after a refused save: what the person entered stays, and the changes are named. */
  function showSavedChanges({ saved }: RecordChangedError<DataSubjectRequestDetail>) {
    const shown: SavedField<IdentityFields>[] = [
      { key: "status", label: t("dsr.verificationStatus"), show: (values) => VERIFICATION_STATUS_LABELS[values.status] },
      { key: "method", label: t("dsr.verificationMethod"), show: (values) => values.method || t("dsr.notSet") },
      { key: "verifiedOn", label: t("dsr.verifiedOn"), show: (values) => (values.verifiedOn ? <DateText value={values.verifiedOn} /> : t("dsr.notSet")) },
    ];
    const merged = mergeSavedChanges(opened, identityFields(saved), { status, method, verifiedOn }, shown);
    setRequest(saved);
    setStatus(merged.draft.status);
    setMethod(merged.draft.method);
    setVerifiedOn(merged.draft.verifiedOn);
    setSavedChanges(merged.changes);
  }

  function submit() {
    setSubmitted(true);
    setSavedChanges([]);
    if (verifiedDateError) {
      focusFirstInvalidNextFrame(formRef.current);
      return;
    }
    void mutation.run(
      (signal) => saveOverRead({
        opened: request,
        save: (read) => updateDataSubjectRequestIdentity(
          access,
          read.id,
          {
            expectedUpdatedAt: read.updatedAt,
            status,
            method: method.trim() || null,
            verifiedOn: status === "verified" ? verifiedOn : null,
          },
          signal,
        ),
        reload: async () => (await getDataSubjectRequest(request.id, signal)).request,
        changesForm: (saved) => hasSavedChanges(opened, identityFields(saved), IDENTITY_FIELDS),
      }),
      "dsr.identitySaveFailed",
      (response) => onSaved(response.request, translate("dsr.identitySaved")),
      [],
      showSavedChanges,
    );
  }

  return (
    <FormDrawer
      cancelLabel={t("actions.cancel")}
      title={t("dsr.updateIdentity")}
      subtitle={request.requesterRef}
      isOpen
      onClose={onClose}
      onSubmit={submit}
      submitLabel={t("dsr.saveVerification")}
      isSubmitting={mutation.busy}
      isDirty={isDirty}
      error={mutation.error}
      formRef={formRef}
    >
      {savedChanges.length > 0 && (
        <SavedChangesNotice changes={savedChanges} lastChange={request.updatedBy ? { by: request.updatedBy, at: request.updatedAt } : undefined} />
      )}
      <Selector
        label={t("dsr.verificationStatus")}
        labelTooltip={t("dsr.verifyDescription")}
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
      />
      <TextInput
        label={t("dsr.verificationMethod")}
        isOptional
        labelTooltip={t("dsr.verificationHint")}
        value={method}
        onChange={(value) => { setMethod(value); mutation.clearErrors(); }}
        isDisabled={mutation.busy}
      />
      {status === "verified" && (
        <DateField
          label={t("dsr.verifiedOn")}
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

/** Pauses the statutory clock solely for a recorded identity-verification wait (2 fields -> Dialog width 520). */
export function PauseClockDialog(props: PauseClockDialogProps) {
  return (
    <OverlayPresence value={props.isOpen}>
      <PauseClockDialogBody {...props} />
    </OverlayPresence>
  );
}

function PauseClockDialogBody({ access, request, onClose, onSaved, onAccessChange }: PauseClockDialogProps) {
  const { t } = useTranslation("privacy");
  const [pausedOn, setPausedOn] = useState(todayUtcDate());
  const [note, setNote] = useState("");
  const [submitted, setSubmitted] = useState(false);
  const formRef = useRef<HTMLFormElement>(null);
  const mutation = useDialogMutation(onAccessChange);

  const dateError = !isIsoDate(pausedOn)
    ? t("dsr.pauseDateRequired")
    : pausedOn < request.receivedOn
      ? t("dsr.pauseBefore", { date: formatDate(request.receivedOn) })
      : mutation.reasonCode === "invalid_pause_date" || mutation.reasonCode === "pause_interval_overlaps"
        ? t(dsrReasonKey(mutation.reasonCode, "dsr.invalidPauseDate"))
        : "";

  function submit() {
    setSubmitted(true);
    if (dateError) {
      focusFirstInvalidNextFrame(formRef.current);
      return;
    }
    void mutation.run(
      (signal) => pauseDataSubjectRequestClock(
        access,
        request.id,
        { reason: "identity_verification_wait", pausedOn, note: note.trim() || null },
        signal,
      ),
      "dsr.pauseFailed",
      (response) => onSaved(response.request, translate("dsr.pausedForVerification")),
      ["invalid_pause_date", "pause_interval_overlaps"],
    );
  }

  return (
    <FormDialog
      cancelLabel={t("actions.cancel")}
      title={t("dsr.pauseForIdentity")}
      subtitle={t("dsr.pauseOnly", { ref: request.requesterRef })}
      onClose={onClose}
      onSubmit={submit}
      submitLabel={t("dsr.pause")}
      isSubmitting={mutation.busy}
      error={mutation.error}
      formRef={formRef}
      useFormLayout={false}
    >
      <Text color="secondary">
        {t("dsr.pauseHint")}
      </Text>
      <FormLayout defaultOptionality="required">
        <DateField
          label={t("dsr.pausedOn")}
          presentation="native"
          value={asIsoDate(pausedOn)}
          onChange={(value) => { setPausedOn(value ?? ""); mutation.clearErrors(); }}
          status={(submitted || mutation.reasonCode) && dateError ? { type: "error", message: dateError } : undefined}
          isDisabled={mutation.busy}
        />
        <TextArea
          label={t("dsr.waitNote")}
          isOptional
          labelTooltip={t("dsr.waitNoteHint")}
          value={note}
          onChange={(value) => { setNote(value); mutation.clearErrors(); }}
          rows={3}
          maxLength={DSR_TEXT_MAX}
          isDisabled={mutation.busy}
        />
      </FormLayout>
    </FormDialog>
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

/** Resumes an active identity-verification pause and adds verified wait days to the deadline (1 field -> Dialog width 520). */
export function ResumeClockDialog(props: ResumeClockDialogProps) {
  return (
    <OverlayPresence value={props.isOpen}>
      <ResumeClockDialogBody {...props} />
    </OverlayPresence>
  );
}

function ResumeClockDialogBody({ access, request, onClose, onSaved, onAccessChange }: ResumeClockDialogProps) {
  const { t } = useTranslation("privacy");
  const pausedOn = request.activePause?.pausedOn ?? request.receivedOn;
  const [resumedOn, setResumedOn] = useState(todayUtcDate() >= pausedOn ? todayUtcDate() : pausedOn);
  const [submitted, setSubmitted] = useState(false);
  const formRef = useRef<HTMLFormElement>(null);
  const mutation = useDialogMutation(onAccessChange);

  const dateError = !isIsoDate(resumedOn)
    ? t("dsr.resumeDateRequired")
    : resumedOn < pausedOn
      ? t("dsr.resumeBefore", { date: formatDate(pausedOn) })
      : mutation.reasonCode === "invalid_resume_date"
        ? t(dsrReasonKey(mutation.reasonCode, "dsr.invalidResumeDate"))
        : "";

  function submit() {
    setSubmitted(true);
    if (dateError) {
      focusFirstInvalidNextFrame(formRef.current);
      return;
    }
    void mutation.run(
      (signal) => resumeDataSubjectRequestClock(access, request.id, { resumedOn }, signal),
      "dsr.resumeFailed",
      (response) => onSaved(response.request, translate("dsr.resumedStatutory")),
      ["invalid_resume_date"],
    );
  }

  return (
    <FormDialog
      cancelLabel={t("actions.cancel")}
      title={t("dsr.resumeStatutory")}
      subtitle={request.requesterRef}
      onClose={onClose}
      onSubmit={submit}
      submitLabel={t("dsr.resume")}
      isSubmitting={mutation.busy}
      error={mutation.error}
      formRef={formRef}
      useFormLayout={false}
    >
      <Text color="secondary">
        <Trans ns="privacy" i18nKey="dsr.resumeHint" components={{ date: <DateText value={pausedOn} /> }} />
      </Text>
      <FormLayout defaultOptionality="required">
        <DateField
          label={t("dsr.resumedOn")}
          presentation="native"
          value={asIsoDate(resumedOn)}
          onChange={(value) => { setResumedOn(value ?? ""); mutation.clearErrors(); }}
          status={(submitted || mutation.reasonCode) && dateError ? { type: "error", message: dateError } : undefined}
          isDisabled={mutation.busy}
        />
      </FormLayout>
    </FormDialog>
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
  return (
    <OverlayPresence value={props.isOpen}>
      <ExtendDeadlineDialogBody {...props} />
    </OverlayPresence>
  );
}

function ExtendDeadlineDialogBody({ access, request, onClose, onSaved, onAccessChange }: ExtendDeadlineDialogProps) {
  const { t } = useTranslation("privacy");
  const [additionalMonths, setAdditionalMonths] = useState<"1" | "2" | null>(null);
  const [reason, setReason] = useState("");
  const [notifiedOn, setNotifiedOn] = useState("");
  const [submitted, setSubmitted] = useState(false);
  const [touchedReason, setTouchedReason] = useState(false);
  const [touchedDate, setTouchedDate] = useState(false);
  const formRef = useRef<HTMLFormElement>(null);
  const mutation = useDialogMutation(onAccessChange);

  const noticeDeadline = request.extensionNoticeDueOn;
  const pauseAdjusted = noticeDeadline > request.initialDueOn;
  const isDirty = additionalMonths !== null || reason !== "" || notifiedOn !== "";
  const monthsError = additionalMonths === null ? t("dsr.extensionRequired") : "";

  const trimmedReason = reason.trim();
  const reasonError = !trimmedReason
    ? t("dsr.extensionReasonRequired")
    : mutation.reasonCode === "extension_reason_required"
      ? t(dsrReasonKey(mutation.reasonCode, "dsr.extensionReasonRequired"))
      : "";

  const dateError = !isIsoDate(notifiedOn)
    ? t("dsr.extensionNoticeRequired")
    : notifiedOn < request.receivedOn
      ? t("dsr.noticeBefore", { date: formatDate(request.receivedOn) })
      : notifiedOn > noticeDeadline
        ? pauseAdjusted
          ? t("dsr.notifyAdjusted", { date: formatDate(noticeDeadline) })
          : t("dsr.notifyInitial", { date: formatDate(noticeDeadline) })
        : mutation.reasonCode === "extension_notification_date_required"
          || mutation.reasonCode === "extension_notice_outside_initial_month"
          ? t(dsrReasonKey(mutation.reasonCode, "dsr.invalidNoticeDate"))
          : "";

  function submit() {
    setSubmitted(true);
    if (additionalMonths === null || reasonError || dateError) {
      focusFirstInvalidNextFrame(formRef.current);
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
      "dsr.extensionFailed",
      (response) => onSaved(response.request, translate("dsr.extendedStatutory")),
      EXTENSION_FIELD_REASONS,
    );
  }

  return (
    <FormDrawer
      cancelLabel={t("actions.cancel")}
      title={t("dsr.extendStatutory")}
      subtitle={request.requesterRef}
      isOpen
      onClose={onClose}
      onSubmit={submit}
      submitLabel={t("dsr.extend")}
      isSubmitting={mutation.busy}
      isDirty={isDirty}
      error={mutation.error}
      formRef={formRef}
    >
      <RadioList
        label={t("dsr.additionalMonths")}
        labelTooltip={t("dsr.extensionDescription")}
        value={additionalMonths ?? ""}
        onChange={(value) => {
          if (value === "1" || value === "2") {
            setAdditionalMonths(value);
            mutation.clearErrors();
          }
        }}
        status={submitted && monthsError ? { type: "error", message: monthsError } : undefined}
        isDisabled={mutation.busy}
      >
        <RadioListItem value="1" label={t("dsr.furtherMonths", { count: 1, value: formatInlineCount(1) })} />
        <RadioListItem value="2" label={t("dsr.furtherMonths", { count: 2, value: formatInlineCount(2) })} />
      </RadioList>
      <DateField
        label={t("dsr.notifiedOnUtc")}
        presentation="native"
        labelTooltip={pauseAdjusted
          ? t("dsr.mustBeAdjusted", { date: formatDate(noticeDeadline) })
          : t("dsr.mustBeInitial", { date: formatDate(noticeDeadline) })}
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
        label={t("dsr.extensionReason")}
        labelTooltip={t("dsr.extensionHint")}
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
  return (
    <OverlayPresence value={props.isOpen}>
      <RecordOutcomeDialogBody {...props} />
    </OverlayPresence>
  );
}

function RecordOutcomeDialogBody({ access, request, onClose, onSaved, onAccessChange }: RecordOutcomeDialogProps) {
  const { t } = useTranslation("privacy");
  const initialRespondedOn = todayUtcDate();
  const initialEvidenceRef = request.responseEvidenceRef ?? "";
  const initialArt19Status = request.art19NoticeStatus;
  const initialArt19NotifiedOn = request.art19NotifiedOn ?? "";
  const initialArt19Note = request.art19RecipientsNote ?? "";
  const initialRedacted = request.thirdPartyRightsRedacted;

  const [outcome, setOutcome] = useState<DsrOutcome | null>(null);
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
    outcome !== null
    || respondedOn !== initialRespondedOn
    || refusalReason !== ""
    || refusalLegalBasis !== ""
    || evidenceRef !== initialEvidenceRef
    || art19Status !== initialArt19Status
    || art19NotifiedOn !== initialArt19NotifiedOn
    || art19RecipientsNote !== initialArt19Note
    || thirdPartyRedacted !== initialRedacted;

  const dateError = !isIsoDate(respondedOn)
    ? t("dsr.responseDateRequired")
    : respondedOn < request.receivedOn
      ? t("dsr.responseBefore", { date: formatDate(request.receivedOn) })
      : respondedOn > todayUtcDate()
        ? t("dsr.dateAfterToday")
        : mutation.reasonCode === "invalid_response_date"
          ? t(dsrReasonKey(mutation.reasonCode, "dsr.invalidResponseDate"))
          : "";

  const outcomeError = outcome === null ? t("dsr.outcomeRequired") : "";

  const refusalError = outcome === "refused" && !refusalReason.trim()
    ? t("dsr.refusalReasonRequired")
    : mutation.reasonCode === "refusal_reason_required"
      ? t(dsrReasonKey(mutation.reasonCode, "dsr.refusalReasonRequired"))
      : "";

  const art19DateError = request.art19Applicable && art19Status === "sent" && art19NotifiedOn !== ""
    ? !isIsoDate(art19NotifiedOn)
      ? t("dsr.invalidNoticeDateUtc")
      : art19NotifiedOn < request.receivedOn
        ? t("dsr.noticeBefore", { date: formatDate(request.receivedOn) })
        : art19NotifiedOn > todayUtcDate()
          ? t("dsr.dateAfterToday")
          : ""
    : "";

  const willBeLate = isIsoDate(respondedOn) && respondedOn > request.effectiveDueOn;
  // Fulfilling a request releases personal data, so an unverified identity is said before the response is recorded.
  const warnsIdentityUnverified = !isIdentityVerifiedForAcceptance(request.identityVerificationStatus)
    && (outcome === "fulfilled" || outcome === "partially_fulfilled");
  const openTasks = openSystemTaskCount(request);
  const hasOpenTasks = openTasks > 0;
  const closureBlocked = request.clockPaused || hasOpenTasks;
  const openTasksReason = t("dsr.closeOpenTasks", { count: openTasks, value: formatInlineCount(openTasks) });

  function submit() {
    setSubmitted(true);
    if (closureBlocked || outcome === null || dateError || refusalError || art19DateError) {
      focusFirstInvalidNextFrame(formRef.current);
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
      "dsr.responseFailed",
      (response) => onSaved(response.request, translate("dsr.responseSaved")),
      RESPONSE_FIELD_REASONS,
    );
  }

  return (
    <FormDrawer
      cancelLabel={t("actions.cancel")}
      title={t("dsr.recordAndClose")}
      subtitle={t("dsr.responseDeadline", { ref: request.requesterRef, date: formatDate(request.effectiveDueOn) })}
      size="wide"
      isOpen
      onClose={onClose}
      onSubmit={submit}
      submitLabel={t("dsr.recordResponse")}
      isSubmitting={mutation.busy}
      isSubmitDisabled={closureBlocked}
      disabledReason={request.clockPaused
        ? t("dsr.resumeBeforeResponse")
        : hasOpenTasks
          ? openTasksReason
          : undefined}
      isDirty={isDirty}
      error={mutation.error}
      formRef={formRef}
    >
      {request.clockPaused && (
        <Banner
          status="warning"
          role="status"
          title={t("dsr.clockIsPaused")}
          description={t("dsr.resumeBeforeResponse")}
        />
      )}
      {!request.clockPaused && hasOpenTasks && (
        <Banner
          status="warning"
          role="status"
          title={t("dsr.openTaskCount", { count: openTasks, value: formatInlineCount(openTasks) })}
          description={openTasksReason}
        />
      )}
      <FormSection title={t("dsr.sectionResponse")}>
      <RadioList
        label={t("dsr.outcome")}
        value={outcome ?? ""}
        onChange={(value) => {
          setOutcome(value as DsrOutcome);
          mutation.clearErrors();
        }}
        status={submitted && outcomeError ? { type: "error", message: outcomeError } : undefined}
        isDisabled={mutation.busy || closureBlocked}
      >
        {DSR_OUTCOMES.map((value) => (
          <RadioListItem key={value} value={value} label={OUTCOME_LABELS[value]} />
        ))}
      </RadioList>
      {warnsIdentityUnverified && (
        <Banner
          status="warning"
          role="status"
          title={t("dsr.unverifiedRequester")}
          description={t("dsr.unverifiedResponse")}
        />
      )}
      <DateField
        label={t("dsr.responseDateUtc")}
        presentation="native"
        value={asIsoDate(respondedOn)}
        onChange={(value) => {
          setRespondedOn(value ?? "");
          mutation.clearErrors();
        }}
        status={(submitted || mutation.reasonCode === "invalid_response_date") && dateError
          ? { type: "error", message: dateError }
          : undefined}
        isDisabled={mutation.busy || closureBlocked}
      />
      {willBeLate && (
        <Text color="secondary">
          {t("dsr.lateWarning", { date: formatDate(request.effectiveDueOn) })}
        </Text>
      )}
      {outcome === "refused" && (
        <>
          <TextArea
            label={t("dsr.refusalReason")}
            labelTooltip={t("dsr.refusalHint")}
            value={refusalReason}
            onChange={(value) => { setRefusalReason(value); mutation.clearErrors(); }}
            onBlur={() => setTouchedRefusal(true)}
            rows={3}
            maxLength={DSR_TEXT_MAX}
            status={(submitted || touchedRefusal || mutation.reasonCode === "refusal_reason_required") && refusalError
              ? { type: "error", message: refusalError }
              : undefined}
            isDisabled={mutation.busy || closureBlocked}
          />
          <TextInput
            label={t("dsr.refusalBasis")}
            isOptional
            labelTooltip={t("dsr.refusalBasisHint")}
            value={refusalLegalBasis}
            onChange={(value) => { setRefusalLegalBasis(value); mutation.clearErrors(); }}
            isDisabled={mutation.busy || closureBlocked}
          />
        </>
      )}
      </FormSection>
      <FormSection title={t("dsr.sectionEvidence")}>
      <TextInput
        label={t("dsr.evidenceReference")}
        isOptional
        description={t("dsr.evidenceHint")}
        value={evidenceRef}
        onChange={(value) => { setEvidenceRef(value); mutation.clearErrors(); }}
        isDisabled={mutation.busy || closureBlocked}
      />
      <CheckboxInput
        label={t("dsr.thirdPartyRedacted")}
        description={t("dsr.redactionHint")}
        value={thirdPartyRedacted}
        onChange={(checked) => { setThirdPartyRedacted(checked); mutation.clearErrors(); }}
        isDisabled={mutation.busy || closureBlocked}
      />
      </FormSection>
      {request.art19Applicable && (
        <FormSection title={t("dsr.sectionRecipientNotice")}>
          <Selector
            label={t("dsr.article19Notice")}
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
            isDisabled={mutation.busy || closureBlocked}
          />
          {art19Status === "sent" && (
            <DateField
              label={t("dsr.recipientsNotified")}
              isOptional
              presentation="native"
              value={asIsoDate(art19NotifiedOn)}
              onChange={(value) => { setArt19NotifiedOn(value ?? ""); mutation.clearErrors(); }}
              status={submitted && art19DateError ? { type: "error", message: art19DateError } : undefined}
              isDisabled={mutation.busy || closureBlocked}
            />
          )}
          <TextArea
            label={t("dsr.recipientNote")}
            isOptional
            labelTooltip={t("dsr.recipientNoteHint")}
            value={art19RecipientsNote}
            onChange={(value) => { setArt19RecipientsNote(value); mutation.clearErrors(); }}
            rows={2}
            maxLength={DSR_TEXT_MAX}
            isDisabled={mutation.busy || closureBlocked}
          />
        </FormSection>
      )}
    </FormDrawer>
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

/** Destructive ConfirmDialog opened only from MoreMenu to permanently strip identifying details (Pattern 11). */
export function AnonymiseRequestDialog(props: AnonymiseRequestDialogProps) {
  return (
    <OverlayPresence value={props.isOpen}>
      <AnonymiseRequestDialogBody {...props} />
    </OverlayPresence>
  );
}

function AnonymiseRequestDialogBody({ access, request, onClose, onSaved, onAccessChange }: AnonymiseRequestDialogProps) {
  const { t } = useTranslation("privacy");
  const mutation = useDialogMutation(onAccessChange);

  return (
    <ConfirmDialog
      onClose={onClose}
      title={t("dsr.anonymizeQuestion", { ref: request.requesterRef })}
      description={t("dsr.anonymizationHint")}
      error={mutation.error}
      actionLabel={mutation.error ? t("dsr.retryAnonymization") : t("dsr.anonymize")}
      cancelLabel={t("actions.cancel")}
      isBusy={mutation.busy}
      onConfirm={() => {
        void mutation.run(
          (signal) => anonymiseDataSubjectRequest(access, request.id, signal),
          "dsr.anonymizationFailed",
          (response) => onSaved(response.request, translate("dsr.anonymizedRequest", { ref: request.requesterRef })),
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
 * Single-field workspace retention settings dialog (Dialog width 520).
 * Retention has no default (`null` when unset); the server enforces its upper bound.
 */
export function DsrSettingsDialog(props: DsrSettingsDialogProps) {
  return (
    <OverlayPresence value={props.isOpen}>
      <DsrSettingsDialogBody {...props} />
    </OverlayPresence>
  );
}

function DsrSettingsDialogBody({ access, settings, onClose, onSaved, onAccessChange }: DsrSettingsDialogProps) {
  const { t } = useTranslation("privacy");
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
      || !Number.isSafeInteger(parsedRetention)
      || parsedRetention < DSR_MIN_RETENTION_DAYS
    )
    ? t("dsr.retentionHint")
    : "";

  function submit() {
    setSubmitted(true);
    if (retentionError) {
      focusFirstInvalidNextFrame(formRef.current);
      return;
    }
    void mutation.run(
      (signal) => updateDataSubjectRequestSettings(access, { retentionDays: parsedRetention }, signal),
      "dsr.retentionFailed",
      (response) => onSaved(
        response.settings,
        response.settings.retentionDays === null
          ? translate("dsr.retentionCleared")
          : translate("dsr.retentionSaved"),
      ),
    );
  }

  return (
    <FormDialog
      cancelLabel={t("actions.cancel")}
      title={t("dsr.retentionSettings")}
      subtitle={t("dsr.retentionAfterClosure")}
      onClose={onClose}
      onSubmit={submit}
      submitLabel={t("dsr.saveSettings")}
      isSubmitting={mutation.busy}
      error={mutation.error}
      formRef={formRef}
    >
      <TextInput
        label={t("dsr.retentionDays")}
        isOptional
        type="text"
        inputMode="numeric"
        placeholder={t("dsr.notSet")}
        description={settings.retentionDays === null
          ? t("dsr.retentionUnset")
          : t("dsr.currentRetention", { count: settings.retentionDays, value: formatNumber(settings.retentionDays) })}
        value={retentionText}
        onChange={(value) => { setRetentionText(value); mutation.clearErrors(); }}
        status={submitted && retentionError ? { type: "error", message: retentionError } : undefined}
        isDisabled={mutation.busy}
      />
    </FormDialog>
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

/** Destructive ConfirmDialog to run workspace-wide retention anonymisation on eligible closed requests (Pattern 11). */
export function RunRetentionDialog(props: RunRetentionDialogProps) {
  return (
    <OverlayPresence value={props.isOpen}>
      <RunRetentionDialogBody {...props} />
    </OverlayPresence>
  );
}

function RunRetentionDialogBody({
  access,
  eligibleCount,
  retentionDays,
  onClose,
  onCompleted,
  onAccessChange,
}: RunRetentionDialogProps) {
  const { t } = useTranslation("privacy");
  const mutation = useDialogMutation(onAccessChange);

  const countText = t("dsr.eligible", { count: eligibleCount, value: formatInlineCount(eligibleCount), days: formatInlineCount(retentionDays) });

  return (
    <ConfirmDialog
      onClose={onClose}
      title={t("dsr.confirmRetention")}
      description={t("dsr.retentionWarning", { summary: countText })}
      error={mutation.error}
      actionLabel={mutation.error ? t("dsr.retryRetention") : t("dsr.anonymizeEligible")}
      cancelLabel={t("actions.cancel")}
      isBusy={mutation.busy}
      onConfirm={() => {
        void mutation.run(
          (signal) => runDataSubjectRequestRetention(access, signal),
          "dsr.retentionRunFailed",
          (result) => {
            const message = translate("dsr.anonymizedCount", { count: result.anonymisedCount, value: formatInlineCount(result.anonymisedCount) });
            onCompleted(result, message);
          },
        );
      }}
    />
  );
}
