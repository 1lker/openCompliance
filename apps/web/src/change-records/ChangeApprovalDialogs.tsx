import { Banner } from "@astryxdesign/core/Banner";
import { FormLayout } from "@astryxdesign/core/FormLayout";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useEffect, useRef, useState } from "react";
import { type ApiError, isAuthError } from "../shared/apiError";
import { createRequestId } from "../shared/requestId";
import { DateText } from "../ui/DateText";
import { Facts, TightStack } from "../ui/layout";
import { FormDialog } from "../ui/overlay/Dialogs";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { Person, UNKNOWN_MEMBER_LABEL } from "../ui/Person";
import { EmergencyApprovalStatusText } from "./ChangeStatusText";
import {
  CHANGE_ACTION_NOT_FOUND_MESSAGES,
  CHANGE_TEXT_MAX,
  CHANGE_TYPE_LABELS,
  EMERGENCY_WINDOW_MIN_HOURS,
} from "./constants";
import {
  ChangeApiError,
  ChangeScopeError,
  approveChangeRecord,
  changeErrorMessage,
  closeChangeRecord,
  rejectChangeRecord,
  returnChangeToDraft,
  submitChangeForApproval,
  updateChangeSettings,
} from "./transport";
import type {
  ChangeActionDialogProps,
  CloseChangeDialogProps,
  EmergencyWindowSettingDialogProps,
} from "./types";

const WINDOW_RULE = "Enter a positive whole number of hours (1 or more).";

function formatHours(hours: number): string {
  return `${hours.toLocaleString("en")} ${hours === 1 ? "hour" : "hours"}`;
}

function focusFirstInvalid(form: HTMLFormElement | null) {
  const target = form?.querySelector<HTMLElement>('[aria-invalid="true"]');
  if (!target) return;
  if (target.matches("input, textarea, select, button, [tabindex]")) {
    target.focus();
  } else {
    (target.querySelector<HTMLElement>("textarea, input, select, button") ?? target).focus();
  }
}

function noteValidationError(value: string): string | null {
  return [...value.trim()].length > CHANGE_TEXT_MAX
    ? `Use ${CHANGE_TEXT_MAX.toLocaleString("en")} characters or fewer.`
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
  return changeErrorMessage(failure, fallback, overrides);
}

type ActiveChangeActionDialogProps = Omit<ChangeActionDialogProps, "isOpen" | "record"> & {
  record: NonNullable<ChangeActionDialogProps["record"]>;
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
  onClose,
  onSaved,
  onAccessChange,
}: ChangeActionDialogProps) {
  return (
    <OverlayPresence value={isOpen && record ? record : null}>
      {(activeRecord) => (
        <SubmitForApprovalDialogContent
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

function SubmitForApprovalDialogContent({
  access,
  record,
  onClose,
  onSaved,
  onAccessChange,
}: ActiveChangeActionDialogProps) {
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
    ? `"${record.title}" is a standard change. Submitting marks it pre-approved and ready for implementation.`
    : record.changeType === "emergency"
      ? `"${record.title}" will move to awaiting approval. Emergency changes remain marked emergency permanently.`
      : `"${record.title}" will move to awaiting approval. Someone other than the requester must approve it before implementation.`;

  async function confirm() {
    if (busy) return;
    setBusy(true);
    setError("");
    controllerRef.current?.abort();
    const controller = new AbortController();
    controllerRef.current = controller;
    try {
      const updated = await submitChangeForApproval(access, record.id, requestIdRef.current, controller.signal);
      if (controller.signal.aborted) return;
      requestIdRef.current = createRequestId();
      onSaved(
        updated,
        updated.changeType === "standard"
          ? `${updated.title} marked pre-approved.`
          : `${updated.title} submitted for approval.`,
      );
    } catch (failure) {
      if (controller.signal.aborted) return;
      if (failure instanceof ChangeApiError && failure.code === "request_id_reused") {
        requestIdRef.current = createRequestId();
      }
      const message = handleActionFailure(
        failure,
        onAccessChange,
        "Could not submit the change for approval. Try again.",
        {
          request_id_reused: "This submission request could not be reused. Try again.",
          invalid_state_transition: "This change can no longer be submitted in its current state.",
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
      title={isStandard ? "Mark standard change pre-approved?" : "Submit change for approval?"}
      subtitle={record.title}
      onClose={onClose}
      onSubmit={() => void confirm()}
      submitLabel={isStandard ? "Mark pre-approved" : "Submit for approval"}
      isSubmitting={busy}
      useFormLayout={false}
    >
      {error && (
        <Banner
          status="error"
          role="alert"
          title="Could not submit change"
          description={error}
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
      onSaved(updated, `${updated.title} returned to draft.`);
    } catch (failure) {
      if (controller.signal.aborted) return;
      if (failure instanceof ChangeApiError && failure.code === "request_id_reused") {
        requestIdRef.current = createRequestId();
      }
      const message = handleActionFailure(
        failure,
        onAccessChange,
        "Could not return the change to draft. Try again.",
        {
          request_id_reused: "This request could not be reused. Try again.",
          invalid_state_transition: "This change can no longer be returned to draft in its current state.",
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
      title="Return change to draft?"
      subtitle={record.title}
      onClose={onClose}
      onSubmit={() => void submit()}
      submitLabel="Return to draft"
      isSubmitting={busy}
      error={error || undefined}
      formRef={formRef}
      useFormLayout={false}
    >
      <Text>
        Returning this change to draft unlocks editing so you can update it and submit it again. The original submission stays in history.
      </Text>
      <FormLayout defaultOptionality="required">
        <TextArea
          label="Reason"
          description="Recorded in the change history."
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
          status={noteError ? { type: "error", message: noteError } : undefined}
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
  onClose,
  onSaved,
  onAccessChange,
}: ChangeActionDialogProps) {
  return (
    <OverlayPresence value={isOpen && record ? record : null}>
      {(activeRecord) => (
        <ApproveChangeDialogContent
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

function ApproveChangeDialogContent({
  access,
  record,
  onClose,
  onSaved,
  onAccessChange,
}: ActiveChangeActionDialogProps) {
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
  const isSelfApproval = record.requesterMemberId === access.memberId;

  async function submit() {
    if (busy || isSelfApproval) return;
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
        record.id,
        requestIdRef.current,
        note.trim() || null,
        controller.signal,
      );
      if (controller.signal.aborted) return;
      requestIdRef.current = createRequestId();
      onSaved(
        updated,
        isEmergencyPostHoc
          ? `${updated.title} approved after implementation.`
          : `${updated.title} approved.`,
      );
    } catch (failure) {
      if (controller.signal.aborted) return;
      if (failure instanceof ChangeApiError && failure.code === "request_id_reused") {
        requestIdRef.current = createRequestId();
      }
      const message = handleActionFailure(
        failure,
        onAccessChange,
        "Could not approve the change. Try again.",
        {
          request_id_reused: "This approval request could not be reused. Try again.",
          invalid_state_transition: "This change cannot be approved in its current state.",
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
      title={isEmergencyPostHoc ? "Approve emergency change" : "Approve change"}
      subtitle={record.title}
      onClose={onClose}
      onSubmit={() => void submit()}
      submitLabel={isEmergencyPostHoc ? "Approve emergency change" : "Approve change"}
      isSubmitting={busy}
      isSubmitDisabled={isSelfApproval}
      disabledReason={isSelfApproval ? "Ask another operator to approve this change." : undefined}
      error={error || undefined}
      formRef={formRef}
      useFormLayout={false}
    >
      {isSelfApproval && (
        <Banner
          status="warning"
          role="alert"
          title="You requested this change"
          description="The requester cannot approve their own change. Ask another operator with approval rights to review and approve it."
        />
      )}
      <Facts placement="peek">
        <MetadataListItem label="Type">{CHANGE_TYPE_LABELS[record.changeType]}</MetadataListItem>
        <MetadataListItem label="Requester">
          <Person person={record.requester} emptyLabel={UNKNOWN_MEMBER_LABEL} inline />
        </MetadataListItem>
        {isEmergencyPostHoc && record.implementedAt && (
          <MetadataListItem label="Implemented">
            <DateText value={record.implementedAt} withTime />
          </MetadataListItem>
        )}
        {isEmergencyPostHoc && (
          <MetadataListItem label="Follow-up approval due">
            {record.emergencyApprovalDueAt ? (
              <DateText value={record.emergencyApprovalDueAt} withTime />
            ) : (
              <Text color="secondary">No due time set</Text>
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
            Recording follow-up approval keeps this change permanently marked emergency with both implementation and approval times preserved.
          </Text>
        </TightStack>
      )}
      <FormLayout defaultOptionality="required">
        <TextArea
          label="Approval note"
          description="Recorded in the change history."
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
          status={noteError ? { type: "error", message: noteError } : undefined}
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
  onClose,
  onSaved,
  onAccessChange,
}: ChangeActionDialogProps) {
  return (
    <OverlayPresence value={isOpen && record ? record : null}>
      {(activeRecord) => (
        <RejectChangeDialogContent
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

function RejectChangeDialogContent({
  access,
  record,
  onClose,
  onSaved,
  onAccessChange,
}: ActiveChangeActionDialogProps) {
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
    if (!trimmed) return "Enter a rejection reason.";
    if ([...trimmed].length > CHANGE_TEXT_MAX) {
      return `Use ${CHANGE_TEXT_MAX.toLocaleString("en")} characters or fewer.`;
    }
    return null;
  }

  async function submit() {
    if (busy) return;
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
        record.id,
        requestIdRef.current,
        reason.trim(),
        controller.signal,
      );
      if (controller.signal.aborted) return;
      requestIdRef.current = createRequestId();
      onSaved(updated, `${updated.title} rejected.`);
    } catch (failure) {
      if (controller.signal.aborted) return;
      if (failure instanceof ChangeApiError && failure.code === "reason_required") {
        setReasonError("Enter a rejection reason.");
        setFocusTick((count) => count + 1);
        return;
      }
      if (failure instanceof ChangeApiError && failure.code === "request_id_reused") {
        requestIdRef.current = createRequestId();
      }
      const message = handleActionFailure(
        failure,
        onAccessChange,
        "Could not reject the change. Try again.",
        {
          request_id_reused: "This rejection request could not be reused. Try again.",
          invalid_state_transition: "This change cannot be rejected in its current state.",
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
      title="Reject change"
      subtitle={record.title}
      onClose={onClose}
      onSubmit={() => void submit()}
      submitLabel="Reject change"
      submitVariant="destructive"
      isSubmitting={busy}
      error={error || undefined}
      formRef={formRef}
      useFormLayout={false}
    >
      <Text>
        {isEmergencyPostHoc
          ? "Rejecting this implemented emergency change records that follow-up review did not approve it and stores your reason in the change history."
          : "Rejecting this change stops approval and records your reason in the change history."}
      </Text>
      <FormLayout defaultOptionality="required">
        <TextArea
          label="Rejection reason"
          description="Explain why the change is not approved. Recorded in the history."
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
          status={reasonError ? { type: "error", message: reasonError } : undefined}
        />
      </FormLayout>
    </FormDialog>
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
          ? `${updated.title} closed without approval.`
          : `${updated.title} closed.`,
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
        "Could not close the change. Try again.",
        {
          request_id_reused: "This close request could not be reused. Try again.",
          invalid_state_transition: "This change cannot be closed in its current state.",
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
      title={closingSoloEmergency ? "Close emergency change without approval" : "Close change"}
      subtitle={record.title}
      onClose={onClose}
      onSubmit={() => void submit()}
      submitLabel={closingSoloEmergency ? "Close without approval" : "Close change"}
      isSubmitting={busy}
      isSubmitDisabled={blockedByEmergencyApproval}
      disabledReason={blockedByEmergencyApproval ? "Approve the emergency change before closing." : undefined}
      error={error || undefined}
      formRef={formRef}
      useFormLayout={false}
    >
      {needsEmergencyApproval && (
        <Banner
          status="warning"
          role="alert"
          title={closingSoloEmergency
            ? "Closing without follow-up approval"
            : "Follow-up approval is required before closing"}
          description={closingSoloEmergency
            ? "No other operator with approval rights is in this workspace. Closing this emergency change now marks it as implemented without approval."
            : "Record independent approval for this emergency change first so both implementation and approval times are preserved."}
        />
      )}
      <Text>
        Closing this change completes its lifecycle in the change log. Recorded approvals, implementation details, linked evidence, and history stay readable.
      </Text>
      <FormLayout defaultOptionality="required">
        <TextArea
          label="Closure note"
          description="Note post-change verification or follow-up details."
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
          status={noteError ? { type: "error", message: noteError } : undefined}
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
  const valid = parsedHours !== null;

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
        `Emergency approval window set to ${formatHours(savedHours)}.`,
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
        "Could not save the emergency approval window. Try again.",
        {
          not_found: CHANGE_ACTION_NOT_FOUND_MESSAGES.emergencyWindow,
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
      title="Emergency approval window"
      subtitle="Hours after implementing an emergency change to record independent follow-up approval."
      onClose={onClose}
      onSubmit={() => void submit()}
      submitLabel="Save window"
      isSubmitting={busy}
      isSubmitDisabled={!valid}
      error={error || undefined}
      formRef={formRef}
      useFormLayout={false}
    >
      <Facts placement="peek">
        <MetadataListItem label="Current">
          {configuredHours !== null ? (
            <Text>{formatHours(configuredHours)}</Text>
          ) : (
            <Text color="secondary">Not configured</Text>
          )}
        </MetadataListItem>
        {configuredHours !== null && (settings?.updatedBy || settings?.updatedAt) && (
          <MetadataListItem label="Updated">
            <Person
              person={settings?.updatedBy ?? null}
              emptyLabel={UNKNOWN_MEMBER_LABEL}
              inline
              secondary={settings?.updatedAt ? <DateText value={settings.updatedAt} withTime /> : undefined}
            />
          </MetadataListItem>
        )}
      </Facts>
      <TightStack>
        <FormLayout defaultOptionality="required">
          <TextInput
            label="Approval window (hours)"
            type="text"
            inputMode="numeric"
            placeholder="e.g. 24"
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
            status={fieldError ? { type: "error", message: fieldError } : undefined}
          />
        </FormLayout>
        {!fieldError && (
          <Text type="supporting" color="secondary">{WINDOW_RULE}</Text>
        )}
      </TightStack>
      {configuredHours === null && (
        <Text color="secondary">
          Emergency changes wait without a due time until a window is set.
        </Text>
      )}
    </FormDialog>
  );
}
