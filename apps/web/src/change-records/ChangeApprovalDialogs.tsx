import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Dialog, DialogHeader } from "@astryxdesign/core/Dialog";
import { FormLayout } from "@astryxdesign/core/FormLayout";
import { HStack } from "@astryxdesign/core/HStack";
import { Layout, LayoutContent, LayoutFooter } from "@astryxdesign/core/Layout";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VStack } from "@astryxdesign/core/VStack";
import { useEffect, useRef, useState, type FormEvent } from "react";
import { ApiError } from "../api";
import { DateText } from "../ui/DateText";
import { Person, UNKNOWN_MEMBER_LABEL } from "../ui/Person";
import { EmergencyApprovalStatusText } from "./ChangeStatusText";
import {
  CHANGE_TEXT_MAX,
  CHANGE_TYPE_LABELS,
  EMERGENCY_WINDOW_MIN_HOURS,
} from "./constants";
import {
  ChangeApiError,
  ChangeScopeError,
  approveChangeRecord,
  closeChangeRecord,
  newChangeRequestId,
  rejectChangeRecord,
  submitChangeForApproval,
  updateChangeSettings,
} from "./transport";
import type { ChangeActionDialogProps, EmergencyWindowSettingDialogProps } from "./types";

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
  mapDomain?: (error: ChangeApiError) => string,
): string | null {
  if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) {
    onAccessChange(failure);
    return null;
  }
  if (failure instanceof ChangeScopeError) {
    onAccessChange();
    return null;
  }
  if (failure instanceof ChangeApiError) {
    return mapDomain ? mapDomain(failure) : (failure.message || fallback);
  }
  return fallback;
}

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
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const requestIdRef = useRef(newChangeRequestId());
  const controllerRef = useRef<AbortController | null>(null);

  useEffect(() => {
    if (!isOpen) {
      controllerRef.current?.abort();
      return;
    }
    setBusy(false);
    setError("");
    requestIdRef.current = newChangeRequestId();
  }, [isOpen, record?.id]);

  useEffect(() => () => controllerRef.current?.abort(), []);

  if (!isOpen || !record) return null;

  const isStandard = record.changeType === "standard";
  const detailText = isStandard
    ? `"${record.title}" is a standard change. Submitting marks it pre-approved and ready for implementation.`
    : record.changeType === "emergency"
      ? `"${record.title}" will move to awaiting approval. Emergency changes remain marked emergency permanently.`
      : `"${record.title}" will move to awaiting approval. Someone other than the requester must approve it before implementation.`;

  async function confirm() {
    if (busy || !record) return;
    setBusy(true);
    setError("");
    controllerRef.current?.abort();
    const controller = new AbortController();
    controllerRef.current = controller;
    try {
      const updated = await submitChangeForApproval(access, record.id, requestIdRef.current, controller.signal);
      if (controller.signal.aborted) return;
      requestIdRef.current = newChangeRequestId();
      onSaved(
        updated,
        updated.changeType === "standard"
          ? `${updated.title} marked pre-approved.`
          : `${updated.title} submitted for approval.`,
      );
    } catch (failure) {
      if (controller.signal.aborted) return;
      const message = handleActionFailure(
        failure,
        onAccessChange,
        "Could not submit the change for approval. Try again.",
        (domain) => {
          if (domain.code === "request_id_reused") {
            requestIdRef.current = newChangeRequestId();
            return "This submission request could not be reused. Try again.";
          }
          if (domain.code === "invalid_state_transition") {
            return "This change can no longer be submitted in its current state.";
          }
          return domain.message || "Could not submit the change for approval. Try again.";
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

  const close = () => {
    if (!busy) onClose();
  };

  return (
    <Dialog isOpen purpose="form" onOpenChange={(open) => { if (!open) close(); }}>
      <Layout
        header={(
          <DialogHeader
            title={isStandard ? "Mark standard change pre-approved?" : "Submit change for approval?"}
            subtitle={record.title}
            onOpenChange={(open) => { if (!open) close(); }}
          />
        )}
        content={(
          <LayoutContent>
            <VStack gap={4}>
              {error && (
                <Banner
                  status="error"
                  role="alert"
                  title="Could not submit change"
                  description={error}
                />
              )}
              <Text>{detailText}</Text>
            </VStack>
          </LayoutContent>
        )}
        footer={(
          <LayoutFooter hasDivider>
            <HStack gap={2} justify="end" vAlign="center" wrap="wrap">
              <Button type="button" label="Cancel" variant="ghost" isDisabled={busy} onClick={close} />
              <Button
                type="button"
                label={isStandard ? "Mark pre-approved" : "Submit for approval"}
                variant="primary"
                isLoading={busy}
                isDisabled={busy}
                onClick={() => void confirm()}
              />
            </HStack>
          </LayoutFooter>
        )}
      />
    </Dialog>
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
  const [note, setNote] = useState("");
  const [noteError, setNoteError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [focusTick, setFocusTick] = useState(0);
  const formRef = useRef<HTMLFormElement>(null);
  const requestIdRef = useRef(newChangeRequestId());
  const controllerRef = useRef<AbortController | null>(null);

  useEffect(() => {
    if (!isOpen) {
      controllerRef.current?.abort();
      return;
    }
    setNote("");
    setNoteError(null);
    setBusy(false);
    setError("");
    setFocusTick(0);
    requestIdRef.current = newChangeRequestId();
  }, [isOpen, record?.id]);

  useEffect(() => () => controllerRef.current?.abort(), []);

  useEffect(() => {
    if (focusTick > 0) focusFirstInvalid(formRef.current);
  }, [focusTick]);

  if (!isOpen || !record) return null;

  const isEmergencyPostHoc = record.changeType === "emergency" && record.implementedAt !== null;
  const isSelfApproval = record.requesterMemberId === access.memberId;
  const close = () => {
    if (!busy) onClose();
  };

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (busy || !record || isSelfApproval) return;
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
      requestIdRef.current = newChangeRequestId();
      onSaved(
        updated,
        isEmergencyPostHoc
          ? `${updated.title} approved after implementation.`
          : `${updated.title} approved.`,
      );
    } catch (failure) {
      if (controller.signal.aborted) return;
      const message = handleActionFailure(
        failure,
        onAccessChange,
        "Could not approve the change. Try again.",
        (domain) => {
          if (domain.code === "self_approval_not_allowed") {
            return "The requester cannot approve their own change. Ask another operator with approval rights to approve it.";
          }
          if (domain.code === "request_id_reused") {
            requestIdRef.current = newChangeRequestId();
            return "This approval request could not be reused. Try again.";
          }
          if (domain.code === "invalid_state_transition") {
            return "This change cannot be approved in its current state.";
          }
          return domain.message || "Could not approve the change. Try again.";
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
    <Dialog isOpen purpose="form" onOpenChange={(open) => { if (!open) close(); }}>
      <form ref={formRef} noValidate onSubmit={(event) => void submit(event)}>
        <Layout
          header={(
            <DialogHeader
              title={isEmergencyPostHoc ? "Approve emergency change" : "Approve change"}
              subtitle={record.title}
              onOpenChange={(open) => { if (!open) close(); }}
            />
          )}
          content={(
            <LayoutContent>
              <VStack gap={4}>
                {error && <Banner status="error" role="alert" title={error} />}
                {isSelfApproval && (
                  <Banner
                    status="warning"
                    role="alert"
                    title="You requested this change"
                    description="The requester cannot approve their own change. Ask another operator with approval rights to review and approve it."
                  />
                )}
                <MetadataList label={{ position: "top" }}>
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
                    <MetadataListItem label="Post-hoc approval due">
                      {record.emergencyApprovalDueAt ? (
                        <DateText value={record.emergencyApprovalDueAt} withTime />
                      ) : (
                        <Text color="secondary">No due time set</Text>
                      )}
                    </MetadataListItem>
                  )}
                </MetadataList>
                {isEmergencyPostHoc && (
                  <VStack gap={2}>
                    <EmergencyApprovalStatusText
                      status={record.emergencyApprovalStatus}
                      dueAt={record.emergencyApprovalDueAt}
                    />
                    <Text type="supporting" color="secondary">
                      Recording retrospective approval keeps this change permanently marked emergency with both implementation and approval times preserved.
                    </Text>
                  </VStack>
                )}
                <FormLayout defaultOptionality="required">
                  <TextArea
                    label="Approval note"
                    description="Optional context recorded in the change history for audit review."
                    isOptional
                    value={note}
                    rows={3}
                    isDisabled={busy || isSelfApproval}
                    onChange={(next) => {
                      setNote(next);
                      setNoteError(null);
                      requestIdRef.current = newChangeRequestId();
                    }}
                    onBlur={() => setNoteError(noteValidationError(note))}
                    status={noteError ? { type: "error", message: noteError } : undefined}
                  />
                </FormLayout>
              </VStack>
            </LayoutContent>
          )}
          footer={(
            <LayoutFooter hasDivider>
              <VStack gap={2}>
                {isSelfApproval && (
                  <Text type="supporting" role="status">
                    Ask another operator to approve this change.
                  </Text>
                )}
                <HStack gap={2} justify="end" vAlign="center" wrap="wrap">
                  <Button type="button" label="Cancel" variant="ghost" isDisabled={busy} onClick={close} />
                  <Button
                    type="submit"
                    label={isEmergencyPostHoc ? "Approve emergency change" : "Approve change"}
                    variant="primary"
                    isLoading={busy}
                    isDisabled={busy || isSelfApproval}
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
  const [reason, setReason] = useState("");
  const [touched, setTouched] = useState(false);
  const [reasonError, setReasonError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [focusTick, setFocusTick] = useState(0);
  const formRef = useRef<HTMLFormElement>(null);
  const requestIdRef = useRef(newChangeRequestId());
  const controllerRef = useRef<AbortController | null>(null);

  useEffect(() => {
    if (!isOpen) {
      controllerRef.current?.abort();
      return;
    }
    setReason("");
    setTouched(false);
    setReasonError(null);
    setBusy(false);
    setError("");
    setFocusTick(0);
    requestIdRef.current = newChangeRequestId();
  }, [isOpen, record?.id]);

  useEffect(() => () => controllerRef.current?.abort(), []);

  useEffect(() => {
    if (focusTick > 0) focusFirstInvalid(formRef.current);
  }, [focusTick]);

  if (!isOpen || !record) return null;

  const isEmergencyPostHoc = record.changeType === "emergency" && record.state === "implemented";
  const close = () => {
    if (!busy) onClose();
  };

  function validateReason(value: string): string | null {
    const trimmed = value.trim();
    if (!trimmed) return "Enter a rejection reason.";
    if ([...trimmed].length > CHANGE_TEXT_MAX) {
      return `Use ${CHANGE_TEXT_MAX.toLocaleString("en")} characters or fewer.`;
    }
    return null;
  }

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (busy || !record) return;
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
      requestIdRef.current = newChangeRequestId();
      onSaved(updated, `${updated.title} rejected.`);
    } catch (failure) {
      if (controller.signal.aborted) return;
      const message = handleActionFailure(
        failure,
        onAccessChange,
        "Could not reject the change. Try again.",
        (domain) => {
          if (domain.code === "self_rejection_not_allowed") {
            return "The requester cannot reject their own emergency change. Ask another operator with approval rights to review it.";
          }
          if (domain.code === "reason_required") {
            setReasonError("Enter a rejection reason.");
            return "";
          }
          if (domain.code === "request_id_reused") {
            requestIdRef.current = newChangeRequestId();
            return "This rejection request could not be reused. Try again.";
          }
          if (domain.code === "invalid_state_transition") {
            return "This change cannot be rejected in its current state.";
          }
          return domain.message || "Could not reject the change. Try again.";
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
    <Dialog isOpen purpose="form" onOpenChange={(open) => { if (!open) close(); }}>
      <form ref={formRef} noValidate onSubmit={(event) => void submit(event)}>
        <Layout
          header={(
            <DialogHeader
              title="Reject change"
              subtitle={record.title}
              onOpenChange={(open) => { if (!open) close(); }}
            />
          )}
          content={(
            <LayoutContent>
              <VStack gap={4}>
                {error && <Banner status="error" role="alert" title={error} />}
                <Text>
                  {isEmergencyPostHoc
                    ? "Rejecting this implemented emergency change records that post-hoc review did not approve it and stores your reason in the change history."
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
                      requestIdRef.current = newChangeRequestId();
                    }}
                    onBlur={() => {
                      if (touched || reasonError !== null) setReasonError(validateReason(reason));
                    }}
                    status={reasonError ? { type: "error", message: reasonError } : undefined}
                  />
                </FormLayout>
              </VStack>
            </LayoutContent>
          )}
          footer={(
            <LayoutFooter hasDivider>
              <HStack gap={2} justify="end" vAlign="center" wrap="wrap">
                <Button type="button" label="Cancel" variant="ghost" isDisabled={busy} onClick={close} />
                <Button
                  type="submit"
                  label="Reject change"
                  variant="destructive"
                  isLoading={busy}
                  isDisabled={busy}
                />
              </HStack>
            </LayoutFooter>
          )}
        />
      </form>
    </Dialog>
  );
}

/**
 * Confirmation dialog for closing an implemented change record, with an optional closure note.
 */
export function CloseChangeDialog({
  isOpen,
  access,
  record,
  onClose,
  onSaved,
  onAccessChange,
}: ChangeActionDialogProps) {
  const [note, setNote] = useState("");
  const [noteError, setNoteError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [focusTick, setFocusTick] = useState(0);
  const formRef = useRef<HTMLFormElement>(null);
  const requestIdRef = useRef(newChangeRequestId());
  const controllerRef = useRef<AbortController | null>(null);

  useEffect(() => {
    if (!isOpen) {
      controllerRef.current?.abort();
      return;
    }
    setNote("");
    setNoteError(null);
    setBusy(false);
    setError("");
    setFocusTick(0);
    requestIdRef.current = newChangeRequestId();
  }, [isOpen, record?.id]);

  useEffect(() => () => controllerRef.current?.abort(), []);

  useEffect(() => {
    if (focusTick > 0) focusFirstInvalid(formRef.current);
  }, [focusTick]);

  if (!isOpen || !record) return null;

  const needsEmergencyApproval = record.changeType === "emergency" && record.approvedAt === null;
  const close = () => {
    if (!busy) onClose();
  };

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (busy || !record || needsEmergencyApproval) return;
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
      requestIdRef.current = newChangeRequestId();
      onSaved(updated, `${updated.title} closed.`);
    } catch (failure) {
      if (controller.signal.aborted) return;
      const message = handleActionFailure(
        failure,
        onAccessChange,
        "Could not close the change. Try again.",
        (domain) => {
          if (domain.code === "emergency_approval_required") {
            return "Approve this emergency change before closing it so both implementation and approval times are recorded.";
          }
          if (domain.code === "request_id_reused") {
            requestIdRef.current = newChangeRequestId();
            return "This close request could not be reused. Try again.";
          }
          if (domain.code === "invalid_state_transition") {
            return "This change cannot be closed in its current state.";
          }
          return domain.message || "Could not close the change. Try again.";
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
    <Dialog isOpen purpose="form" onOpenChange={(open) => { if (!open) close(); }}>
      <form ref={formRef} noValidate onSubmit={(event) => void submit(event)}>
        <Layout
          header={(
            <DialogHeader
              title="Close change"
              subtitle={record.title}
              onOpenChange={(open) => { if (!open) close(); }}
            />
          )}
          content={(
            <LayoutContent>
              <VStack gap={4}>
                {error && <Banner status="error" role="alert" title={error} />}
                {needsEmergencyApproval && (
                  <Banner
                    status="warning"
                    role="alert"
                    title="Post-hoc approval is required before closing"
                    description="Record independent approval for this emergency change first so both implementation and approval times are preserved."
                  />
                )}
                <Text>
                  Closing this change completes its lifecycle for the period register. Recorded approvals, implementation details, linked evidence, and history stay readable.
                </Text>
                <FormLayout defaultOptionality="required">
                  <TextArea
                    label="Closure note"
                    description="Optional note on post-change verification or follow-up reconciliation."
                    isOptional
                    value={note}
                    rows={3}
                    isDisabled={busy || needsEmergencyApproval}
                    onChange={(next) => {
                      setNote(next);
                      setNoteError(null);
                      requestIdRef.current = newChangeRequestId();
                    }}
                    onBlur={() => setNoteError(noteValidationError(note))}
                    status={noteError ? { type: "error", message: noteError } : undefined}
                  />
                </FormLayout>
              </VStack>
            </LayoutContent>
          )}
          footer={(
            <LayoutFooter hasDivider>
              <VStack gap={2}>
                {needsEmergencyApproval && (
                  <Text type="supporting" role="status">
                    Approve the emergency change before closing.
                  </Text>
                )}
                <HStack gap={2} justify="end" vAlign="center" wrap="wrap">
                  <Button type="button" label="Cancel" variant="ghost" isDisabled={busy} onClick={close} />
                  <Button
                    type="submit"
                    label="Close change"
                    variant="primary"
                    isLoading={busy}
                    isDisabled={busy || needsEmergencyApproval}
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
  const configuredHours = settings?.emergencyApprovalWindowHours ?? null;
  const [hoursInput, setHoursInput] = useState(configuredHours !== null ? String(configuredHours) : "");
  const [fieldError, setFieldError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [focusTick, setFocusTick] = useState(0);
  const formRef = useRef<HTMLFormElement>(null);
  const controllerRef = useRef<AbortController | null>(null);

  useEffect(() => {
    if (!isOpen) {
      controllerRef.current?.abort();
      return;
    }
    setHoursInput(configuredHours !== null ? String(configuredHours) : "");
    setFieldError(null);
    setBusy(false);
    setError("");
    setFocusTick(0);
  }, [isOpen, configuredHours]);

  useEffect(() => () => controllerRef.current?.abort(), []);

  useEffect(() => {
    if (focusTick > 0) focusFirstInvalid(formRef.current);
  }, [focusTick]);

  if (!isOpen) return null;

  const close = () => {
    if (!busy) onClose();
  };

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

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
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
      const message = handleActionFailure(
        failure,
        onAccessChange,
        "Could not save the emergency approval window. Try again.",
        (domain) => {
          if (domain.status === 400 || domain.code === "invalid_request") {
            setFieldError(WINDOW_RULE);
            setFocusTick((count) => count + 1);
            return "";
          }
          return domain.message || "Could not save the emergency approval window. Try again.";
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
    <Dialog isOpen purpose="form" onOpenChange={(open) => { if (!open) close(); }}>
      <form ref={formRef} noValidate onSubmit={(event) => void submit(event)}>
        <Layout
          header={(
            <DialogHeader
              title="Emergency approval window"
              subtitle="Hours after implementing an emergency change to record independent post-hoc approval."
              onOpenChange={(open) => { if (!open) close(); }}
            />
          )}
          content={(
            <LayoutContent>
              <VStack gap={4}>
                {error && <Banner status="error" role="alert" title={error} />}
                <MetadataList label={{ position: "top" }}>
                  <MetadataListItem label="Current window">
                    {configuredHours !== null ? (
                      <Text>{formatHours(configuredHours)}</Text>
                    ) : (
                      <Text color="secondary">Not configured</Text>
                    )}
                  </MetadataListItem>
                  {configuredHours !== null && (settings?.updatedBy || settings?.updatedAt) && (
                    <MetadataListItem label="Last updated">
                      <Person
                        person={settings?.updatedBy ?? null}
                        emptyLabel={UNKNOWN_MEMBER_LABEL}
                        inline
                        secondary={settings?.updatedAt ? <DateText value={settings.updatedAt} withTime /> : undefined}
                      />
                    </MetadataListItem>
                  )}
                </MetadataList>
                <FormLayout defaultOptionality="required">
                  <TextInput
                    label="Approval window (hours)"
                    type="text"
                    inputMode="numeric"
                    placeholder="e.g. 24"
                    description={WINDOW_RULE}
                    value={hoursInput}
                    hasAutoFocus
                    isDisabled={busy}
                    width="100%"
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
                <Text type="supporting" color="secondary">
                  {configuredHours === null
                    ? "No emergency approval window is configured yet. Implemented emergency changes wait for post-hoc review with no due time until you set a positive whole number of hours."
                    : "New emergency implementations use this configured window to compute when post-hoc approval is due."}
                </Text>
              </VStack>
            </LayoutContent>
          )}
          footer={(
            <LayoutFooter hasDivider>
              <VStack gap={2}>
                {!valid && <Text type="supporting" role="status">{WINDOW_RULE}</Text>}
                <HStack gap={2} justify="end" vAlign="center" wrap="wrap">
                  <Button type="button" label="Cancel" variant="ghost" isDisabled={busy} onClick={close} />
                  <Button
                    type="submit"
                    label="Save window"
                    variant="primary"
                    isLoading={busy}
                    isDisabled={!valid || busy}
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
