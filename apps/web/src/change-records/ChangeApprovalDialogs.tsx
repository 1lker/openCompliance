import { useTranslation } from "react-i18next";
import { formatInlineCount, translate } from "../i18n/securityOperations";
import { formatCount } from "../ui/format";
import { Banner } from "@astryxdesign/core/Banner";
import { FormLayout } from "@astryxdesign/core/FormLayout";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { type ApiError, isAuthError } from "../shared/apiError";
import { createRequestId } from "../shared/requestId";
import { DateText } from "../ui/DateText";
import { Facts, TightStack } from "../ui/layout";
import { FormDialog, ReasonDialog } from "../ui/overlay/Dialogs";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { Person } from "../ui/Person";
import { canRejectChange, isOwnRequest } from "./changeActions";
import { EmergencyApprovalStatusText } from "./ChangeStatusText";
import {
  CHANGE_ACTION_NOT_FOUND_KEYS,
  CHANGE_TEXT_MAX,
  CHANGE_TYPE_LABEL_KEYS,
  EMERGENCY_WINDOW_MIN_HOURS,
} from "./constants";
import {
  ChangeApiError,
  ChangeScopeError,
  approveChangeRecord,
  changeErrorKey,
  closeChangeRecord,
  recordChangeNotCarriedOut,
  recordChangesNotCarriedOut,
  type ChangesToEnd,
  rejectChangeRecord,
  returnChangeToDraft,
  submitChangeForApproval,
  updateChangeSettings,
} from "./transport";
import type {
  ChangeActionDialogProps,
  ChangeDecisionDialogProps,
  CloseChangeDialogProps,
  EmergencyWindowSettingDialogProps,
} from "./types";
import { Notice } from "../ui/states";
import { focusFirstInvalid } from "../shared/formFocus";

const WINDOW_RULE = "changes.hoursRule";

function formatHours(hours: number): string {
  return translate("changes.hours", { count: hours, value: formatCount(hours) });
}

function noteValidationError(value: string): string | null {
  return [...value.trim()].length > CHANGE_TEXT_MAX
    ? "changes.maxCharacters"
    : null;
}

function handleActionFailure(
  failure: unknown,
  onAccessChange: (error?: ApiError) => void,
  fallback: string,
  overrides?: Readonly<Record<string, string>>,
): string | null {
  if (isAuthError(failure)) {
    onAccessChange(failure);
    return null;
  }
  if (failure instanceof ChangeScopeError) {
    onAccessChange();
    return null;
  }
  return changeErrorKey(failure, fallback, overrides);
}

type ActiveChangeActionDialogProps = Omit<ChangeActionDialogProps, "isOpen" | "record"> & {
  record: NonNullable<ChangeActionDialogProps["record"]>;
};

type ActiveChangeDecisionDialogProps = Omit<ChangeDecisionDialogProps, "isOpen" | "record"> & {
  record: NonNullable<ChangeDecisionDialogProps["record"]>;
};

type ActiveCloseChangeDialogProps = Omit<CloseChangeDialogProps, "isOpen" | "record"> & {
  record: NonNullable<CloseChangeDialogProps["record"]>;
};

type ActiveEmergencyWindowSettingDialogProps = Omit<EmergencyWindowSettingDialogProps, "isOpen">;

/**
 * Confirmation dialog for submitting a draft change record for independent approval
 * (or marking a pre-approved standard change ready for implementation).
 */
export function SubmitForApprovalDialog({
  isOpen,
  access,
  record,
  onStale,
  onClose,
  onSaved,
  onAccessChange,
}: ChangeDecisionDialogProps) {
  return (
    <OverlayPresence value={isOpen && record ? record : null}>
      {(activeRecord) => (
        <SubmitForApprovalDialogContent
          access={access}
          record={activeRecord}
          onStale={onStale}
          onClose={onClose}
          onSaved={onSaved}
          onAccessChange={onAccessChange}
        />
      )}
    </OverlayPresence>
  );
}

function SubmitForApprovalDialogContent({
  access,
  record: current,
  onStale,
  onClose,
  onSaved,
  onAccessChange,
}: ActiveChangeDecisionDialogProps) {
  const { t } = useTranslation("security-operations");
  // The page reads the record again while the dialog is open; the submission stays on the version it was opened with.
  const [record] = useState(current);
  const [stale, setStale] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const requestIdRef = useRef(createRequestId());
  const controllerRef = useRef<AbortController | null>(null);

  useEffect(() => {
    controllerRef.current?.abort();
    setBusy(false);
    setError("");
    requestIdRef.current = createRequestId();
  }, [record.id]);

  useEffect(() => () => controllerRef.current?.abort(), []);

  const isStandard = record.changeType === "standard";
  const detailText = isStandard
    ? t("changes.submitStandardHelp")
    : record.changeType === "emergency"
      ? t("changes.submitEmergencyHelp")
      : t("changes.submitHelp");

  async function confirm() {
    if (busy || stale) return;
    setBusy(true);
    setError("");
    controllerRef.current?.abort();
    const controller = new AbortController();
    controllerRef.current = controller;
    try {
      const updated = await submitChangeForApproval(access, record, requestIdRef.current, controller.signal);
      if (controller.signal.aborted) return;
      requestIdRef.current = createRequestId();
      onSaved(
        updated,
        updated.changeType === "standard"
          ? t("changes.markedPreApproved", { title: updated.title })
          : t("changes.submittedForApproval", { title: updated.title }),
      );
    } catch (failure) {
      if (controller.signal.aborted) return;
      if (failure instanceof ChangeApiError && failure.code === "revision_changed") {
        setStale(true);
        onStale(record.id);
        return;
      }
      if (failure instanceof ChangeApiError && failure.code === "request_id_reused") {
        requestIdRef.current = createRequestId();
      }
      const message = handleActionFailure(
        failure,
        onAccessChange,
        "changes.submitFailed",
        {
          request_id_reused: "changes.submitReused",
          invalid_state_transition: "changes.submitBlocked",
        },
      );
      if (message !== null) setError(message);
    } finally {
      if (controllerRef.current === controller) {
        controllerRef.current = null;
        setBusy(false);
      }
    }
  }

  return (
    <FormDialog
      title={isStandard ? t("changes.confirmPreApproval") : t("changes.confirmSubmission")}
      subtitle={record.title}
      onClose={onClose}
      onSubmit={() => void confirm()}
      submitLabel={isStandard ? t("changes.preApprove") : t("changes.submit")}
      isSubmitting={busy}
      isSubmitDisabled={stale}
      error={stale ? t("shell-home:savedChanges.decideAgain") : undefined}
      useFormLayout={false}
    >
      {error && (
        <Notice
          status="error"
          title={t("changes.submitError")}
          description={t(error)}
        />
      )}
      <Text>{detailText}</Text>
    </FormDialog>
  );
}

/**
 * Confirmation dialog for returning a submitted change record back to draft while keeping
 * the original submission in history.
 */
export function ReturnToDraftDialog({
  isOpen,
  access,
  record,
  onClose,
  onSaved,
  onAccessChange,
}: ChangeActionDialogProps) {
  return (
    <OverlayPresence value={isOpen && record ? record : null}>
      {(activeRecord) => (
        <ReturnToDraftDialogContent
          access={access}
          record={activeRecord}
          onClose={onClose}
          onSaved={onSaved}
          onAccessChange={onAccessChange}
        />
      )}
    </OverlayPresence>
  );
}

function ReturnToDraftDialogContent({
  access,
  record,
  onClose,
  onSaved,
  onAccessChange,
}: ActiveChangeActionDialogProps) {
  const { t } = useTranslation("security-operations");
  const [note, setNote] = useState("");
  const [noteError, setNoteError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [focusTick, setFocusTick] = useState(0);
  const formRef = useRef<HTMLFormElement>(null);
  const requestIdRef = useRef(createRequestId());
  const controllerRef = useRef<AbortController | null>(null);

  useEffect(() => {
    controllerRef.current?.abort();
    setNote("");
    setNoteError(null);
    setBusy(false);
    setError("");
    setFocusTick(0);
    requestIdRef.current = createRequestId();
  }, [record.id]);

  useEffect(() => () => controllerRef.current?.abort(), []);

  useEffect(() => {
    if (focusTick > 0) focusFirstInvalid(formRef.current);
  }, [focusTick]);

  async function submit() {
    if (busy) return;
    const validation = noteValidationError(note);
    if (validation) {
      setNoteError(validation);
      setFocusTick((count) => count + 1);
      return;
    }
    setNoteError(null);
    setError("");
    setBusy(true);
    controllerRef.current?.abort();
    const controller = new AbortController();
    controllerRef.current = controller;
    try {
      const updated = await returnChangeToDraft(
        access,
        record.id,
        requestIdRef.current,
        note.trim() || null,
        controller.signal,
      );
      if (controller.signal.aborted) return;
      requestIdRef.current = createRequestId();
      onSaved(updated, t("changes.returnedToDraft", { title: updated.title }));
    } catch (failure) {
      if (controller.signal.aborted) return;
      if (failure instanceof ChangeApiError && failure.code === "request_id_reused") {
        requestIdRef.current = createRequestId();
      }
      const message = handleActionFailure(
        failure,
        onAccessChange,
        "changes.returnFailed",
        {
          request_id_reused: "changes.requestReused",
          invalid_state_transition: "changes.returnBlocked",
        },
      );
      if (message !== null) setError(message);
    } finally {
      if (controllerRef.current === controller) {
        controllerRef.current = null;
        setBusy(false);
      }
    }
  }

  return (
    <FormDialog
      title={t("changes.confirmReturn")}
      subtitle={record.title}
      onClose={onClose}
      onSubmit={() => void submit()}
      submitLabel={t("changes.returnToDraft")}
      isSubmitting={busy}
      error={error ? t(error) : undefined}
      formRef={formRef}
      useFormLayout={false}
    >
      <Text>
        {t("changes.returnHelp")}
      </Text>
      <FormLayout defaultOptionality="required">
        <TextArea
          label={t("changes.reason")}
          isOptional
          value={note}
          rows={3}
          isDisabled={busy}
          onChange={(next) => {
            setNote(next);
            setNoteError(null);
            requestIdRef.current = createRequestId();
          }}
          onBlur={() => setNoteError(noteValidationError(note))}
          status={noteError ? { type: "error", message: t(noteError, { limit: formatCount(CHANGE_TEXT_MAX) }) } : undefined}
        />
      </FormLayout>
    </FormDialog>
  );
}

/**
 * Approval dialog supporting both normal pre-implementation approval and emergency post-hoc approval.
 * Prevents self-approval in the UI and surfaces the server's `self_approval_not_allowed` refusal inside
 * the dialog without dropping the active session.
 */
export function ApproveChangeDialog({
  isOpen,
  access,
  record,
  onStale,
  onClose,
  onSaved,
  onAccessChange,
}: ChangeDecisionDialogProps) {
  return (
    <OverlayPresence value={isOpen && record ? record : null}>
      {(activeRecord) => (
        <ApproveChangeDialogContent
          access={access}
          record={activeRecord}
          onStale={onStale}
          onClose={onClose}
          onSaved={onSaved}
          onAccessChange={onAccessChange}
        />
      )}
    </OverlayPresence>
  );
}

function ApproveChangeDialogContent({
  access,
  record: current,
  onStale,
  onClose,
  onSaved,
  onAccessChange,
}: ActiveChangeDecisionDialogProps) {
  const { t } = useTranslation("security-operations");
  // The page reads the record again while the dialog is open; the decision stays on the version it was opened with.
  const [record] = useState(current);
  const [stale, setStale] = useState(false);
  const [note, setNote] = useState("");
  const [noteError, setNoteError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [focusTick, setFocusTick] = useState(0);
  const formRef = useRef<HTMLFormElement>(null);
  const requestIdRef = useRef(createRequestId());
  const controllerRef = useRef<AbortController | null>(null);

  useEffect(() => {
    controllerRef.current?.abort();
    setNote("");
    setNoteError(null);
    setBusy(false);
    setError("");
    setFocusTick(0);
    requestIdRef.current = createRequestId();
  }, [record.id]);

  useEffect(() => () => controllerRef.current?.abort(), []);

  useEffect(() => {
    if (focusTick > 0) focusFirstInvalid(formRef.current);
  }, [focusTick]);

  const isEmergencyPostHoc = record.changeType === "emergency" && record.implementedAt !== null;
  const isSelfApproval = isOwnRequest(access, record);

  async function submit() {
    if (busy || stale || isSelfApproval) return;
    const validation = noteValidationError(note);
    if (validation) {
      setNoteError(validation);
      setFocusTick((count) => count + 1);
      return;
    }
    setNoteError(null);
    setError("");
    setBusy(true);
    controllerRef.current?.abort();
    const controller = new AbortController();
    controllerRef.current = controller;
    try {
      const updated = await approveChangeRecord(
        access,
        record,
        requestIdRef.current,
        note.trim() || null,
        controller.signal,
      );
      if (controller.signal.aborted) return;
      requestIdRef.current = createRequestId();
      onSaved(
        updated,
        isEmergencyPostHoc
          ? t("changes.approvedAfterImplementation", { title: updated.title })
          : t("changes.approvalSaved", { title: updated.title }),
      );
    } catch (failure) {
      if (controller.signal.aborted) return;
      if (failure instanceof ChangeApiError && failure.code === "revision_changed") {
        setStale(true);
        onStale(record.id);
        return;
      }
      if (failure instanceof ChangeApiError && failure.code === "request_id_reused") {
        requestIdRef.current = createRequestId();
      }
      const message = handleActionFailure(
        failure,
        onAccessChange,
        "changes.approveFailed",
        {
          request_id_reused: "changes.approveReused",
          invalid_state_transition: "changes.approveBlocked",
        },
      );
      if (message !== null) setError(message);
    } finally {
      if (controllerRef.current === controller) {
        controllerRef.current = null;
        setBusy(false);
      }
    }
  }

  return (
    <FormDialog
      title={isEmergencyPostHoc ? t("changes.approveEmergency") : t("changes.approve")}
      subtitle={record.title}
      onClose={onClose}
      onSubmit={() => void submit()}
      submitLabel={isEmergencyPostHoc ? t("changes.approveEmergency") : t("changes.approve")}
      isSubmitting={busy}
      isSubmitDisabled={isSelfApproval || stale}
      disabledReason={isSelfApproval ? t("changes.askAnotherOperator") : undefined}
      error={stale ? t("shell-home:savedChanges.decideAgain") : error ? t(error) : undefined}
      formRef={formRef}
      useFormLayout={false}
    >
      {isSelfApproval && (
        <Banner
          status="warning"
          role="alert"
          title={t("changes.requestedByYou")}
          description={t("changes.selfApprovalHelp")}
        />
      )}
      <Facts placement="peek">
        <MetadataListItem label={t("changes.type")}>{t(CHANGE_TYPE_LABEL_KEYS[record.changeType])}</MetadataListItem>
        <MetadataListItem label={t("changes.requester")}>
          <Person person={record.requester} emptyLabel={t("changes.unknownMember")} inline />
        </MetadataListItem>
        {isEmergencyPostHoc && record.implementedAt && (
          <MetadataListItem label={t("changes.implemented")}>
            <DateText value={record.implementedAt} withTime />
          </MetadataListItem>
        )}
        {isEmergencyPostHoc && (
          <MetadataListItem label={t("changes.followUpDue")}>
            {record.emergencyApprovalDueAt ? (
              <DateText value={record.emergencyApprovalDueAt} withTime />
            ) : (
              <Text color="secondary">{t("changes.noDueTimeSet")}</Text>
            )}
          </MetadataListItem>
        )}
      </Facts>
      {isEmergencyPostHoc && (
        <TightStack>
          <EmergencyApprovalStatusText
            status={record.emergencyApprovalStatus}
            dueAt={record.emergencyApprovalDueAt}
          />
          <Text color="secondary">
            {t("changes.followUpHelp")}
          </Text>
        </TightStack>
      )}
      <FormLayout defaultOptionality="required">
        <TextArea
          label={t("changes.approvalNote")}
          isOptional
          value={note}
          rows={3}
          isDisabled={busy || isSelfApproval}
          onChange={(next) => {
            setNote(next);
            setNoteError(null);
            requestIdRef.current = createRequestId();
          }}
          onBlur={() => setNoteError(noteValidationError(note))}
          status={noteError ? { type: "error", message: t(noteError, { limit: formatCount(CHANGE_TEXT_MAX) }) } : undefined}
        />
      </FormLayout>
    </FormDialog>
  );
}

/**
 * Reason dialog requiring an explicit rejection reason before rejecting a change record.
 */
export function RejectChangeDialog({
  isOpen,
  access,
  record,
  onStale,
  onClose,
  onSaved,
  onAccessChange,
}: ChangeDecisionDialogProps) {
  return (
    <OverlayPresence value={isOpen && record ? record : null}>
      {(activeRecord) => (
        <RejectChangeDialogContent
          access={access}
          record={activeRecord}
          onStale={onStale}
          onClose={onClose}
          onSaved={onSaved}
          onAccessChange={onAccessChange}
        />
      )}
    </OverlayPresence>
  );
}

function RejectChangeDialogContent({
  access,
  record: current,
  onStale,
  onClose,
  onSaved,
  onAccessChange,
}: ActiveChangeDecisionDialogProps) {
  const { t } = useTranslation("security-operations");
  // The page reads the record again while the dialog is open; the decision stays on the version it was opened with.
  const [record] = useState(current);
  const [stale, setStale] = useState(false);
  const [reason, setReason] = useState("");
  const [touched, setTouched] = useState(false);
  const [reasonError, setReasonError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [focusTick, setFocusTick] = useState(0);
  const formRef = useRef<HTMLFormElement>(null);
  const requestIdRef = useRef(createRequestId());
  const controllerRef = useRef<AbortController | null>(null);

  useEffect(() => {
    controllerRef.current?.abort();
    setReason("");
    setTouched(false);
    setReasonError(null);
    setBusy(false);
    setError("");
    setFocusTick(0);
    requestIdRef.current = createRequestId();
  }, [record.id]);

  useEffect(() => () => controllerRef.current?.abort(), []);

  useEffect(() => {
    if (focusTick > 0) focusFirstInvalid(formRef.current);
  }, [focusTick]);

  const isEmergencyPostHoc = record.changeType === "emergency" && record.state === "implemented";

  function validateReason(value: string): string | null {
    const trimmed = value.trim();
    if (!trimmed) return "changes.reasonRequired";
    if ([...trimmed].length > CHANGE_TEXT_MAX) {
      return "changes.maxCharacters";
    }
    return null;
  }

  async function submit() {
    if (busy || stale || !canRejectChange(access, record)) return;
    const validation = validateReason(reason);
    if (validation) {
      setReasonError(validation);
      setFocusTick((count) => count + 1);
      return;
    }
    setReasonError(null);
    setError("");
    setBusy(true);
    controllerRef.current?.abort();
    const controller = new AbortController();
    controllerRef.current = controller;
    try {
      const updated = await rejectChangeRecord(
        access,
        record,
        requestIdRef.current,
        reason.trim(),
        controller.signal,
      );
      if (controller.signal.aborted) return;
      requestIdRef.current = createRequestId();
      onSaved(updated, t("changes.rejectionSaved", { title: updated.title }));
    } catch (failure) {
      if (controller.signal.aborted) return;
      if (failure instanceof ChangeApiError && failure.code === "revision_changed") {
        setStale(true);
        onStale(record.id);
        return;
      }
      if (failure instanceof ChangeApiError && failure.code === "reason_required") {
        setReasonError("changes.reasonRequired");
        setFocusTick((count) => count + 1);
        return;
      }
      if (failure instanceof ChangeApiError && failure.code === "request_id_reused") {
        requestIdRef.current = createRequestId();
      }
      const message = handleActionFailure(
        failure,
        onAccessChange,
        "changes.rejectFailed",
        {
          request_id_reused: "changes.rejectReused",
          invalid_state_transition: "changes.rejectBlocked",
        },
      );
      if (message) setError(message);
    } finally {
      if (controllerRef.current === controller) {
        controllerRef.current = null;
        setBusy(false);
      }
    }
  }

  return (
    <FormDialog
      title={t("changes.reject")}
      subtitle={record.title}
      onClose={onClose}
      onSubmit={() => void submit()}
      submitLabel={t("changes.reject")}
      submitVariant="destructive"
      isSubmitting={busy}
      isSubmitDisabled={stale}
      error={stale ? t("shell-home:savedChanges.decideAgain") : error ? t(error) : undefined}
      formRef={formRef}
      useFormLayout={false}
    >
      <Text>
        {isEmergencyPostHoc
          ? t("changes.rejectEmergencyHelp")
          : t("changes.rejectHelp")}
      </Text>
      <FormLayout defaultOptionality="required">
        <TextArea
          label={t("changes.rejectionReason")}
          value={reason}
          rows={3}
          hasAutoFocus
          isDisabled={busy}
          onChange={(next) => {
            setReason(next);
            setTouched(true);
            setReasonError(null);
            requestIdRef.current = createRequestId();
          }}
          onBlur={() => {
            if (touched || reasonError !== null) setReasonError(validateReason(reason));
          }}
          status={reasonError ? { type: "error", message: t(reasonError, { limit: formatCount(CHANGE_TEXT_MAX) }) } : undefined}
        />
      </FormLayout>
    </FormDialog>
  );
}

/** Ends an approved change that will not be carried out, with the reason the record keeps. */
export function NotCarriedOutDialog({ isOpen, record, ...props }: ChangeActionDialogProps) {
  return (
    <OverlayPresence value={isOpen && record ? record : null}>
      {(activeRecord) => <NotCarriedOutDialogContent key={activeRecord.id} record={activeRecord} {...props} />}
    </OverlayPresence>
  );
}

function NotCarriedOutDialogContent({ access, record, onSaved, ...form }: ActiveChangeActionDialogProps) {
  const { t } = useTranslation("security-operations");
  return (
    <NotCarriedOutForm
      {...form}
      subtitle={record.title}
      consequence={t("changes.notCarriedOutHelp")}
      actionLabel={t("changes.recordNotCarriedOut")}
      refusedKey="changes.notCarriedOutBlocked"
      save={async (requestId, reason, signal) => {
        const updated = await recordChangeNotCarriedOut(access, record.id, requestId, reason, signal);
        return () => onSaved(updated, t("changes.notCarriedOutSaved", { title: updated.title }));
      }}
    />
  );
}

/** Ends several approved changes with one reason, all or none. `target` names them; `null` closes the dialog. */
export function SeveralNotCarriedOutDialog({ access, target, onClose, onSaved, onAccessChange }: {
  access: WorkspaceAccess;
  target: ChangesToEnd | null;
  /** `isStale` when the server refused because the list had changed. */
  onClose: (isStale: boolean) => void;
  onSaved: (message: string) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("security-operations");
  return (
    <OverlayPresence value={target}>
      {(active) => {
        const count = "changeIds" in active ? active.changeIds.length : active.matching.count;
        return (
          <NotCarriedOutForm
            subtitle={t("changes.count", { count, value: formatInlineCount(count) })}
            consequence={t("changes.severalNotCarriedOutHelp")}
            actionLabel={t("changes.recordSeveralNotCarriedOut", { count, value: formatInlineCount(count) })}
            refusedKey="changes.severalNotCarriedOutStale"
            save={async (requestId, reason, signal) => {
              const ended = await recordChangesNotCarriedOut(access, active, requestId, reason, signal);
              return () => onSaved(t("changes.severalNotCarriedOutSaved", { count: ended, value: formatInlineCount(ended) }));
            }}
            onClose={onClose}
            onAccessChange={onAccessChange}
          />
        );
      }}
    </OverlayPresence>
  );
}

function NotCarriedOutForm({ subtitle, consequence, actionLabel, refusedKey, save, onClose, onAccessChange }: {
  subtitle: string;
  consequence: string;
  actionLabel: string;
  /** Says that a change is no longer approved, so nothing was recorded. */
  refusedKey: string;
  /** Records the reason and returns what to do once it is saved. */
  save: (requestId: string, reason: string, signal: AbortSignal) => Promise<() => void>;
  onClose: (isStale: boolean) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("security-operations");
  const [reason, setReason] = useState("");
  const [reasonError, setReasonError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const requestIdRef = useRef(createRequestId());
  const controllerRef = useRef<AbortController | null>(null);

  useEffect(() => () => controllerRef.current?.abort(), []);

  async function submit() {
    if (busy) return;
    const validation = noteValidationError(reason);
    if (validation) {
      setReasonError(validation);
      return;
    }
    setError("");
    setBusy(true);
    const controller = new AbortController();
    controllerRef.current = controller;
    try {
      const finish = await save(requestIdRef.current, reason.trim(), controller.signal);
      if (!controller.signal.aborted) finish();
    } catch (failure) {
      if (controller.signal.aborted) return;
      if (failure instanceof ChangeApiError && failure.code === "request_id_reused") {
        requestIdRef.current = createRequestId();
      }
      const message = handleActionFailure(failure, onAccessChange, "changes.notCarriedOutFailed", {
        request_id_reused: "changes.notCarriedOutFailed",
        invalid_state_transition: refusedKey,
      });
      if (message !== null) setError(message);
    } finally {
      if (!controller.signal.aborted) setBusy(false);
    }
  }

  // The reason cannot be saved any more, so closing leads straight back to the list.
  const isRefused = error === refusedKey;
  return (
    <ReasonDialog
      title={t("changes.recordNotCarriedOut")}
      subtitle={subtitle}
      consequence={consequence}
      reasonLabel={t("changes.notCarriedOutReason")}
      reasonValue={reason}
      onReasonChange={(next) => {
        setReason(next);
        setReasonError(null);
        requestIdRef.current = createRequestId();
      }}
      reasonError={reasonError ? t(reasonError, { limit: formatCount(CHANGE_TEXT_MAX) }) : undefined}
      onMissing={reason.trim() ? undefined : () => setReasonError("changes.notCarriedOutReasonRequired")}
      actionLabel={actionLabel}
      actionVariant="primary"
      isSubmitting={busy}
      error={error ? t(error) : undefined}
      onSubmit={() => void submit()}
      isDirty={isRefused ? false : undefined}
      onClose={() => onClose(isRefused)}
    />
  );
}

/**
 * Confirmation dialog for closing an implemented change record, with an optional closure note.
 */
export function CloseChangeDialog({
  isOpen,
  access,
  record,
  allowSoloEmergencyClose = false,
  onApproverChange,
  onClose,
  onSaved,
  onAccessChange,
}: CloseChangeDialogProps) {
  return (
    <OverlayPresence value={isOpen && record ? record : null}>
      {(activeRecord) => (
        <CloseChangeDialogContent
          access={access}
          record={activeRecord}
          allowSoloEmergencyClose={allowSoloEmergencyClose}
          onApproverChange={onApproverChange}
          onClose={onClose}
          onSaved={onSaved}
          onAccessChange={onAccessChange}
        />
      )}
    </OverlayPresence>
  );
}

function CloseChangeDialogContent({
  access,
  record,
  allowSoloEmergencyClose = false,
  onApproverChange,
  onClose,
  onSaved,
  onAccessChange,
}: ActiveCloseChangeDialogProps) {
  const { t } = useTranslation("security-operations");
  const [note, setNote] = useState("");
  const [noteError, setNoteError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [focusTick, setFocusTick] = useState(0);
  const formRef = useRef<HTMLFormElement>(null);
  const requestIdRef = useRef(createRequestId());
  const controllerRef = useRef<AbortController | null>(null);

  useEffect(() => {
    controllerRef.current?.abort();
    setNote("");
    setNoteError(null);
    setBusy(false);
    setError("");
    setFocusTick(0);
    requestIdRef.current = createRequestId();
  }, [record.id]);

  useEffect(() => () => controllerRef.current?.abort(), []);

  useEffect(() => {
    if (focusTick > 0) focusFirstInvalid(formRef.current);
  }, [focusTick]);

  const needsEmergencyApproval = record.changeType === "emergency" && record.approvedAt === null;
  const closingSoloEmergency = needsEmergencyApproval && allowSoloEmergencyClose;
  const blockedByEmergencyApproval = needsEmergencyApproval && !allowSoloEmergencyClose;

  async function submit() {
    if (busy || blockedByEmergencyApproval) return;
    const validation = noteValidationError(note);
    if (validation) {
      setNoteError(validation);
      setFocusTick((count) => count + 1);
      return;
    }
    setNoteError(null);
    setError("");
    setBusy(true);
    controllerRef.current?.abort();
    const controller = new AbortController();
    controllerRef.current = controller;
    try {
      const updated = await closeChangeRecord(
        access,
        record.id,
        requestIdRef.current,
        note.trim() || null,
        controller.signal,
      );
      if (controller.signal.aborted) return;
      requestIdRef.current = createRequestId();
      onSaved(
        updated,
        closingSoloEmergency
          ? t("changes.closedUnapproved", { title: updated.title })
          : t("changes.closureSaved", { title: updated.title }),
      );
    } catch (failure) {
      if (controller.signal.aborted) return;
      if (failure instanceof ChangeApiError && failure.code === "request_id_reused") {
        requestIdRef.current = createRequestId();
      }
      if (failure instanceof ChangeApiError && failure.code === "emergency_approval_required") {
        onApproverChange?.();
      }
      const message = handleActionFailure(
        failure,
        onAccessChange,
        "changes.closeFailed",
        {
          request_id_reused: "changes.closeReused",
          invalid_state_transition: "changes.closeBlocked",
        },
      );
      if (message !== null) setError(message);
    } finally {
      if (controllerRef.current === controller) {
        controllerRef.current = null;
        setBusy(false);
      }
    }
  }

  return (
    <FormDialog
      title={closingSoloEmergency ? t("changes.closeEmergencyWithoutApproval") : t("changes.close")}
      subtitle={record.title}
      onClose={onClose}
      onSubmit={() => void submit()}
      submitLabel={closingSoloEmergency ? t("changes.closeWithoutApproval") : t("changes.close")}
      isSubmitting={busy}
      isSubmitDisabled={blockedByEmergencyApproval}
      disabledReason={blockedByEmergencyApproval ? t("changes.approveBeforeClosing") : undefined}
      error={error ? t(error) : undefined}
      formRef={formRef}
      useFormLayout={false}
    >
      {needsEmergencyApproval && (
        <Banner
          status="warning"
          role="alert"
          title={closingSoloEmergency
            ? t("changes.closingWithoutApproval")
            : t("changes.approvalRequired")}
          description={closingSoloEmergency ? t("changes.noApproverHelp") : undefined}
        />
      )}
      {!blockedByEmergencyApproval && <Text>{t("changes.closeHelp")}</Text>}
      <FormLayout defaultOptionality="required">
        <TextArea
          label={t("changes.closureNote")}
          isOptional
          value={note}
          rows={3}
          isDisabled={busy || blockedByEmergencyApproval}
          onChange={(next) => {
            setNote(next);
            setNoteError(null);
            requestIdRef.current = createRequestId();
          }}
          onBlur={() => setNoteError(noteValidationError(note))}
          status={noteError ? { type: "error", message: t(noteError, { limit: formatCount(CHANGE_TEXT_MAX) }) } : undefined}
        />
      </FormLayout>
    </FormDialog>
  );
}

/**
 * Single-fact dialog (DESIGN.md 1.6) opened from the register's MoreMenu for operators to
 * review and update the workspace's documented emergency post-implementation approval window.
 */
export function EmergencyWindowSettingDialog({
  isOpen,
  access,
  settings,
  onClose,
  onSaved,
  onAccessChange,
}: EmergencyWindowSettingDialogProps) {
  return (
    <OverlayPresence value={isOpen}>
      <EmergencyWindowSettingDialogContent
        access={access}
        settings={settings}
        onClose={onClose}
        onSaved={onSaved}
        onAccessChange={onAccessChange}
      />
    </OverlayPresence>
  );
}

function EmergencyWindowSettingDialogContent({
  access,
  settings,
  onClose,
  onSaved,
  onAccessChange,
}: ActiveEmergencyWindowSettingDialogProps) {
  const { t } = useTranslation("security-operations");
  const configuredHours = settings?.emergencyApprovalWindowHours ?? null;
  const [hoursInput, setHoursInput] = useState(configuredHours !== null ? String(configuredHours) : "");
  const [fieldError, setFieldError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [focusTick, setFocusTick] = useState(0);
  const formRef = useRef<HTMLFormElement>(null);
  const controllerRef = useRef<AbortController | null>(null);

  useEffect(() => {
    setHoursInput(configuredHours !== null ? String(configuredHours) : "");
    setFieldError(null);
    setBusy(false);
    setError("");
    setFocusTick(0);
  }, [configuredHours]);

  useEffect(() => () => controllerRef.current?.abort(), []);

  useEffect(() => {
    if (focusTick > 0) focusFirstInvalid(formRef.current);
  }, [focusTick]);

  function parseHours(text: string): number | null {
    const trimmed = text.trim();
    if (!/^[0-9]+$/.test(trimmed)) return null;
    const value = Number(trimmed);
    if (!Number.isSafeInteger(value)) return null;
    if (value < EMERGENCY_WINDOW_MIN_HOURS) return null;
    return value;
  }

  const parsedHours = parseHours(hoursInput);

  async function submit() {
    if (busy) return;
    if (parsedHours === null) {
      setFieldError(WINDOW_RULE);
      setFocusTick((count) => count + 1);
      return;
    }
    setFieldError(null);
    setError("");
    setBusy(true);
    controllerRef.current?.abort();
    const controller = new AbortController();
    controllerRef.current = controller;
    try {
      const updated = await updateChangeSettings(access, parsedHours, controller.signal);
      if (controller.signal.aborted) return;
      const savedHours = updated.emergencyApprovalWindowHours ?? parsedHours;
      onSaved(
        updated,
        t("changes.windowSaved", { duration: formatHours(savedHours) }),
      );
    } catch (failure) {
      if (controller.signal.aborted) return;
      if (
        failure instanceof ChangeApiError
        && (failure.status === 400 || failure.code === "invalid_request")
      ) {
        setFieldError(WINDOW_RULE);
        setFocusTick((count) => count + 1);
        return;
      }
      const message = handleActionFailure(
        failure,
        onAccessChange,
        "changes.saveWindowFailed",
        {
          not_found: CHANGE_ACTION_NOT_FOUND_KEYS.emergencyWindow,
        },
      );
      if (message) setError(message);
    } finally {
      if (controllerRef.current === controller) {
        controllerRef.current = null;
        setBusy(false);
      }
    }
  }

  return (
    <FormDialog
      title={t("changes.emergencyWindow")}
      subtitle={t("changes.windowHelp")}
      onClose={onClose}
      onSubmit={() => void submit()}
      submitLabel={t("changes.saveWindow")}
      isSubmitting={busy}
      error={error ? t(error) : undefined}
      formRef={formRef}
      useFormLayout={false}
    >
      <Facts placement="peek">
        <MetadataListItem label={t("changes.current")}>
          {configuredHours !== null ? (
            <Text>{formatHours(configuredHours)}</Text>
          ) : (
            <Text color="secondary">{t("changes.notSet")}</Text>
          )}
        </MetadataListItem>
        {configuredHours !== null && (settings?.updatedBy || settings?.updatedAt) && (
          <MetadataListItem label={t("changes.updated")}>
            <Person
              person={settings?.updatedBy ?? null}
              emptyLabel={t("changes.unknownMember")}
              inline
              secondary={settings?.updatedAt ? <DateText value={settings.updatedAt} withTime /> : undefined}
            />
          </MetadataListItem>
        )}
      </Facts>
      <TightStack>
        <FormLayout defaultOptionality="required">
          <TextInput
            label={t("changes.approvalHours")}
            type="text"
            inputMode="numeric"
            placeholder={t("changes.exampleHours")}
            value={hoursInput}
            hasAutoFocus
            isDisabled={busy}
            onChange={(next) => {
              setHoursInput(next);
              setFieldError(null);
              setError("");
            }}
            onBlur={() => {
              if (hoursInput.trim() !== "" && parseHours(hoursInput) === null) {
                setFieldError(WINDOW_RULE);
              }
            }}
            status={fieldError ? { type: "error", message: t(fieldError) } : undefined}
          />
        </FormLayout>
        {!fieldError && (
          <Text type="supporting" color="secondary">{t(WINDOW_RULE)}</Text>
        )}
      </TightStack>
      {configuredHours === null && (
        <Text color="secondary">
          {t("changes.noWindowHelp")}
        </Text>
      )}
    </FormDialog>
  );
}
