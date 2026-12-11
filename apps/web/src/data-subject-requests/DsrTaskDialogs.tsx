import { TextArea } from "@astryxdesign/core/TextArea";
import { useEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { closeTask } from "../connector-remediation/transport";
import { ApiError, isAuthError } from "../shared/apiError";
import { createRequestId } from "../shared/requestId";
import { formatDate } from "../ui/format";
import { FormDialog } from "../ui/overlay/Dialogs";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { PersonPicker } from "../ui/pickers/PersonPicker";
import {
  acceptDataSubjectRequest,
  dsrErrorMessage,
  reassignDsrSystemTaskOwner,
} from "./api";
import { DSR_TEXT_MAX } from "./format";
import type { DataSubjectRequestDetail, DsrAffectedSystem } from "./types";

function focusFirstInvalid(form: HTMLFormElement | null) {
  if (!form) return;
  requestAnimationFrame(() => {
    const target = form.querySelector<HTMLElement>("[aria-invalid='true'], [data-invalid='true']");
    target?.focus();
  });
}

function initialAssignees(
  access: WorkspaceAccess,
  request: DataSubjectRequestDetail,
): Record<string, string> {
  // Only pre-fill with the DSR owner when the signed-in privacy manager owns the request
  // (guaranteed eligible for remediation tasks); an admin-owned DSR leaves assignees explicit.
  const defaultOwner = request.ownerMemberId === access.memberId ? access.memberId : "";
  return Object.fromEntries(
    request.affectedSystems.map((system) => [system.scopeEntryId, defaultOwner]),
  );
}

export type AcceptRequestDialogProps = {
  access: WorkspaceAccess;
  request: DataSubjectRequestDetail;
  isOpen: boolean;
  onClose: () => void;
  onSaved: (detail: DataSubjectRequestDetail, message: string) => void;
  onAccessChange: (error?: ApiError) => void;
};

/**
 * Accepts an erasure, rectification, or restriction request and opens one remediation task per
 * affected system. Uses `FormDialog` for a single affected system (DESIGN.md §1.1) and a
 * default-width `FormDrawer` when 2 or more systems need assignees.
 */
export function AcceptRequestDialog(props: AcceptRequestDialogProps) {
  return (
    <OverlayPresence value={props.isOpen}>
      <AcceptRequestDialogBody {...props} />
    </OverlayPresence>
  );
}

function AcceptRequestDialogBody({
  access,
  request,
  onClose,
  onSaved,
  onAccessChange,
}: AcceptRequestDialogProps) {
  const [opened] = useState<Record<string, string>>(() => initialAssignees(access, request));
  const [assignees, setAssignees] = useState<Record<string, string>>(opened);
  const [submitted, setSubmitted] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const formRef = useRef<HTMLFormElement>(null);
  const controller = useRef<AbortController | null>(null);
  const requestKey = useRef<{ signature: string; id: string } | null>(null);

  useEffect(() => () => controller.current?.abort(), []);

  const isDirty = request.affectedSystems.some(
    (system) => (assignees[system.scopeEntryId] ?? "") !== (opened[system.scopeEntryId] ?? ""),
  );
  const missingSystem = request.affectedSystems.find(
    (system) => !(assignees[system.scopeEntryId] ?? "").trim(),
  );
  const taskCount = request.affectedSystems.length;
  const knownPeople = request.owner ? [request.owner] : undefined;

  async function submit() {
    setSubmitted(true);
    if (busy) return;
    if (missingSystem) {
      focusFirstInvalid(formRef.current);
      return;
    }
    const systemAssignments = request.affectedSystems.map((system) => ({
      scopeEntryId: system.scopeEntryId,
      ownerMemberId: (assignees[system.scopeEntryId] ?? "").trim(),
    }));
    const signature = JSON.stringify(systemAssignments);
    if (requestKey.current?.signature !== signature) {
      requestKey.current = { signature, id: createRequestId("dsr-accept") };
    }
    setBusy(true);
    setError("");
    const next = new AbortController();
    controller.current = next;
    try {
      const response = await acceptDataSubjectRequest(
        access,
        request.id,
        requestKey.current.id,
        { systemAssignments },
        next.signal,
      );
      if (next.signal.aborted) return;
      const message = taskCount === 1
        ? "Request accepted and 1 system remediation task opened."
        : `Request accepted and ${taskCount} system remediation tasks opened.`;
      onSaved(response.request, message);
    } catch (failure) {
      if (next.signal.aborted) return;
      if (isAuthError(failure)) {
        onAccessChange(failure);
        return;
      }
      setError(
        failure instanceof ApiError && failure.reason === "clock_paused"
          ? "Resume the identity-verification pause before accepting this request."
          : dsrErrorMessage(failure, "The request could not be accepted. Try again."),
      );
    } finally {
      if (controller.current === next) controller.current = null;
      setBusy(false);
    }
  }

  const title = "Accept request and open system tasks";
  const subtitle = `${request.requesterRef} · Due ${formatDate(request.effectiveDueOn)}`;
  const submitLabel = taskCount === 1 ? "Accept and open task" : `Accept and open ${taskCount} tasks`;
  const fields = request.affectedSystems.map((system) => {
    const ownerId = assignees[system.scopeEntryId] ?? "";
    const ownerError = !ownerId ? "Choose an assignee." : "";
    return (
      <PersonPicker
        key={system.scopeEntryId}
        access={access}
        role="operator"
        label={`${system.name} assignee`}
        value={ownerId}
        onChange={(value) => {
          setAssignees((current) => ({ ...current, [system.scopeEntryId]: value }));
          setError("");
        }}
        onAuthFailure={onAccessChange}
        isRequired
        isDisabled={busy}
        knownPeople={knownPeople}
        status={submitted && ownerError ? { type: "error", message: ownerError } : undefined}
      />
    );
  });

  if (taskCount === 1) {
    return (
      <FormDialog
        title={title}
        subtitle={subtitle}
        isOpen
        onClose={onClose}
        onSubmit={() => void submit()}
        submitLabel={submitLabel}
        isSubmitting={busy}
        error={error || undefined}
        formRef={formRef}
      >
        {fields}
      </FormDialog>
    );
  }

  return (
    <FormDrawer
      title={title}
      subtitle={subtitle}
      isOpen
      onClose={onClose}
      onSubmit={() => void submit()}
      submitLabel={submitLabel}
      isSubmitting={busy}
      isDirty={isDirty}
      error={error || undefined}
      formRef={formRef}
    >
      {fields}
    </FormDrawer>
  );
}

export type ReassignSystemTaskOwnerDialogProps = {
  access: WorkspaceAccess;
  request: DataSubjectRequestDetail;
  system: DsrAffectedSystem | null;
  onClose: () => void;
  onSaved: (detail: DataSubjectRequestDetail, message: string) => void;
  onAccessChange: (error?: ApiError) => void;
};

/** Single-field dialog to reassign an open affected-system remediation task. */
export function ReassignSystemTaskOwnerDialog(props: ReassignSystemTaskOwnerDialogProps) {
  return (
    <OverlayPresence value={props.system && props.system.remediationTask ? props.system : null}>
      {(activeSystem) => <ReassignSystemTaskOwnerDialogBody {...props} system={activeSystem} />}
    </OverlayPresence>
  );
}

function ReassignSystemTaskOwnerDialogBody({
  access,
  request,
  system,
  onClose,
  onSaved,
  onAccessChange,
}: Omit<ReassignSystemTaskOwnerDialogProps, "system"> & { system: DsrAffectedSystem }) {
  const currentOwner = system.remediationTask?.owner ?? null;
  const initialOwnerId = currentOwner && !system.remediationTask?.unowned ? currentOwner.id : "";
  const [ownerMemberId, setOwnerMemberId] = useState(initialOwnerId);
  const [submitted, setSubmitted] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const formRef = useRef<HTMLFormElement>(null);
  const controller = useRef<AbortController | null>(null);

  useEffect(() => () => controller.current?.abort(), []);

  const ownerError = !ownerMemberId ? "Choose an assignee." : "";
  const unchanged = initialOwnerId !== "" && ownerMemberId === initialOwnerId;

  async function submit() {
    setSubmitted(true);
    if (busy || unchanged) return;
    if (ownerError) {
      focusFirstInvalid(formRef.current);
      return;
    }
    setBusy(true);
    setError("");
    const next = new AbortController();
    controller.current = next;
    try {
      const response = await reassignDsrSystemTaskOwner(
        access,
        request.id,
        system.scopeEntryId,
        { ownerMemberId },
        next.signal,
      );
      if (next.signal.aborted) return;
      onSaved(response.request, `Assignee updated for ${system.name}.`);
    } catch (failure) {
      if (next.signal.aborted) return;
      if (isAuthError(failure)) {
        onAccessChange(failure);
        return;
      }
      setError(dsrErrorMessage(failure, "The task assignee could not be updated. Try again."));
    } finally {
      if (controller.current === next) controller.current = null;
      setBusy(false);
    }
  }

  return (
    <FormDialog
      title="Change system task assignee"
      subtitle={`${request.requesterRef} · ${system.name}`}
      onClose={onClose}
      onSubmit={() => void submit()}
      submitLabel="Save assignee"
      isSubmitting={busy}
      isSubmitDisabled={unchanged}
      disabledReason={unchanged ? "Choose a different operator to reassign this task." : undefined}
      error={error || undefined}
      formRef={formRef}
    >
      <PersonPicker
        access={access}
        role="operator"
        label="Assignee"
        description="Choose an operator who can own remediation tasks."
        value={ownerMemberId}
        onChange={(value) => {
          setOwnerMemberId(value);
          setError("");
        }}
        onAuthFailure={onAccessChange}
        isRequired
        isDisabled={busy}
        knownPeople={currentOwner ? [currentOwner] : undefined}
        status={submitted && ownerError ? { type: "error", message: ownerError } : undefined}
      />
    </FormDialog>
  );
}

export type CloseSystemTaskDialogProps = {
  access: WorkspaceAccess;
  request: DataSubjectRequestDetail;
  system: DsrAffectedSystem | null;
  onClose: () => void;
  onClosed: (message: string) => void;
  onAccessChange: (error?: ApiError) => void;
};

/** Closes an open affected-system remediation task by operator decision with a required note. */
export function CloseSystemTaskDialog(props: CloseSystemTaskDialogProps) {
  return (
    <OverlayPresence value={props.system && props.system.remediationTask ? props.system : null}>
      {(activeSystem) => <CloseSystemTaskDialogBody {...props} system={activeSystem} />}
    </OverlayPresence>
  );
}

function CloseSystemTaskDialogBody({
  access,
  request,
  system,
  onClose,
  onClosed,
  onAccessChange,
}: Omit<CloseSystemTaskDialogProps, "system"> & { system: DsrAffectedSystem }) {
  const taskId = system.remediationTask!.id;
  const [note, setNote] = useState("");
  const [submitted, setSubmitted] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const formRef = useRef<HTMLFormElement>(null);
  const controller = useRef<AbortController | null>(null);

  useEffect(() => () => controller.current?.abort(), []);

  const trimmedNote = note.trim();
  const noteError = !trimmedNote ? "Record how the system action was completed or why this task can close." : "";

  async function submit() {
    setSubmitted(true);
    if (busy) return;
    if (noteError) {
      focusFirstInvalid(formRef.current);
      return;
    }
    setBusy(true);
    setError("");
    const next = new AbortController();
    controller.current = next;
    try {
      await closeTask(access, taskId, trimmedNote, next.signal);
      if (next.signal.aborted) return;
      onClosed(`${system.name} task closed and system marked completed.`);
    } catch (failure) {
      if (next.signal.aborted) return;
      if (isAuthError(failure)) {
        onAccessChange(failure);
        return;
      }
      setError(
        failure instanceof ApiError && failure.reason === "remediation_fix_recorded"
          ? "A fix document is already waiting for verification on this task. Verify or send it back instead of closing with a note."
          : dsrErrorMessage(failure, "The system task could not be closed. Try again."),
      );
    } finally {
      if (controller.current === next) controller.current = null;
      setBusy(false);
    }
  }

  return (
    <FormDialog
      title={`Close task for ${system.name}`}
      subtitle={`${request.requesterRef} · Closing this task marks ${system.name} as completed on the request.`}
      isOpen
      onClose={onClose}
      onSubmit={() => void submit()}
      submitLabel="Close task"
      isSubmitting={busy}
      error={error || undefined}
      formRef={formRef}
    >
      <TextArea
        label="Closure note"
        description="Record confirmation of erasure, rectification, restriction, or why no data existed in this system. Do not include requester personal details."
        value={note}
        onChange={(value) => {
          setNote(value);
          setError("");
        }}
        rows={4}
        maxLength={DSR_TEXT_MAX}
        status={submitted && noteError ? { type: "error", message: noteError } : undefined}
        isDisabled={busy}
      />
    </FormDialog>
  );
}
