import { TextArea } from "@astryxdesign/core/TextArea";
import { useEffect, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { formatInlineCount, translate } from "../i18n/privacy";
import type { WorkspaceAccess } from "../api";
import { closeTask } from "../connector-remediation/transport";
import { ApiError, isAuthError } from "../shared/apiError";
import { createRequestId } from "../shared/requestId";
import { FormDialog } from "../ui/overlay/Dialogs";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { PersonPicker } from "../ui/pickers/PersonPicker";
import {
  acceptDataSubjectRequest,
  dsrErrorKey,
  reassignDsrSystemTaskOwner,
} from "./api";
import { formatDate, DSR_TEXT_MAX } from "./format";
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
  const { t } = useTranslation("privacy");
  const [opened] = useState<Record<string, string>>(() => initialAssignees(access, request));
  const [assignees, setAssignees] = useState<Record<string, string>>(opened);
  const [submitted, setSubmitted] = useState(false);
  const [busy, setBusy] = useState(false);
  const [errorKey, setErrorKey] = useState("");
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
    setErrorKey("");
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
      const message = translate("dsr.acceptedTasks", { count: taskCount, value: formatInlineCount(taskCount) });
      onSaved(response.request, message);
    } catch (failure) {
      if (next.signal.aborted) return;
      if (isAuthError(failure)) {
        onAccessChange(failure);
        return;
      }
      setErrorKey(
        failure instanceof ApiError && failure.reason === "clock_paused"
          ? "dsr.resumeBeforeAccept"
          : dsrErrorKey(failure, "dsr.acceptFailed"),
      );
    } finally {
      if (controller.current === next) controller.current = null;
      setBusy(false);
    }
  }

  const title = t("dsr.acceptAndOpen");
  const subtitle = t("dsr.dueDate", { ref: request.requesterRef, date: formatDate(request.effectiveDueOn) });
  const submitLabel = t("dsr.acceptTasks", { count: taskCount, value: formatInlineCount(taskCount) });
  const fields = request.affectedSystems.map((system) => {
    const ownerId = assignees[system.scopeEntryId] ?? "";
    const ownerError = !ownerId ? t("dsr.chooseAssignee") : "";
    return (
      <PersonPicker
        placeholder={t("actions.searchByName")}
        key={system.scopeEntryId}
        access={access}
        role="operator"
        label={t("dsr.systemAssignee", { name: system.name })}
        value={ownerId}
        onChange={(value) => {
          setAssignees((current) => ({ ...current, [system.scopeEntryId]: value }));
          setErrorKey("");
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
        cancelLabel={t("actions.cancel")}
        title={title}
        subtitle={subtitle}
        isOpen
        onClose={onClose}
        onSubmit={() => void submit()}
        submitLabel={submitLabel}
        isSubmitting={busy}
        error={errorKey ? t(errorKey) : undefined}
        formRef={formRef}
      >
        {fields}
      </FormDialog>
    );
  }

  return (
    <FormDrawer
      cancelLabel={t("actions.cancel")}
      title={title}
      subtitle={subtitle}
      isOpen
      onClose={onClose}
      onSubmit={() => void submit()}
      submitLabel={submitLabel}
      isSubmitting={busy}
      isDirty={isDirty}
      error={errorKey ? t(errorKey) : undefined}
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
  const { t } = useTranslation("privacy");
  const currentOwner = system.remediationTask?.owner ?? null;
  const initialOwnerId = currentOwner && !system.remediationTask?.unowned ? currentOwner.id : "";
  const [ownerMemberId, setOwnerMemberId] = useState(initialOwnerId);
  const [submitted, setSubmitted] = useState(false);
  const [busy, setBusy] = useState(false);
  const [errorKey, setErrorKey] = useState("");
  const formRef = useRef<HTMLFormElement>(null);
  const controller = useRef<AbortController | null>(null);

  useEffect(() => () => controller.current?.abort(), []);

  const ownerError = !ownerMemberId ? t("dsr.chooseAssignee") : "";
  const unchanged = initialOwnerId !== "" && ownerMemberId === initialOwnerId;

  async function submit() {
    setSubmitted(true);
    if (busy || unchanged) return;
    if (ownerError) {
      focusFirstInvalid(formRef.current);
      return;
    }
    setBusy(true);
    setErrorKey("");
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
      onSaved(response.request, translate("dsr.assigneeUpdated", { name: system.name }));
    } catch (failure) {
      if (next.signal.aborted) return;
      if (isAuthError(failure)) {
        onAccessChange(failure);
        return;
      }
      setErrorKey(dsrErrorKey(failure, "dsr.assigneeFailed"));
    } finally {
      if (controller.current === next) controller.current = null;
      setBusy(false);
    }
  }

  return (
    <FormDialog
      cancelLabel={t("actions.cancel")}
      title={t("dsr.changeSystemAssignee")}
      subtitle={t("dsr.taskSubtitle", { ref: request.requesterRef, name: system.name })}
      onClose={onClose}
      onSubmit={() => void submit()}
      submitLabel={t("dsr.saveAssignee")}
      isSubmitting={busy}
      isSubmitDisabled={unchanged}
      disabledReason={unchanged ? t("dsr.reassignHint") : undefined}
      error={errorKey ? t(errorKey) : undefined}
      formRef={formRef}
    >
      <PersonPicker
        placeholder={t("actions.searchByName")}
        access={access}
        role="operator"
        label={t("dsr.assignee")}
        labelTooltip={t("dsr.chooseOperator")}
        value={ownerMemberId}
        onChange={(value) => {
          setOwnerMemberId(value);
          setErrorKey("");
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
  const { t } = useTranslation("privacy");
  const taskId = system.remediationTask!.id;
  const [note, setNote] = useState("");
  const [submitted, setSubmitted] = useState(false);
  const [busy, setBusy] = useState(false);
  const [errorKey, setErrorKey] = useState("");
  const formRef = useRef<HTMLFormElement>(null);
  const controller = useRef<AbortController | null>(null);

  useEffect(() => () => controller.current?.abort(), []);

  const trimmedNote = note.trim();
  const noteError = !trimmedNote ? t("dsr.closureRequired") : "";

  async function submit() {
    setSubmitted(true);
    if (busy) return;
    if (noteError) {
      focusFirstInvalid(formRef.current);
      return;
    }
    setBusy(true);
    setErrorKey("");
    const next = new AbortController();
    controller.current = next;
    try {
      await closeTask(access, taskId, trimmedNote, next.signal);
      if (next.signal.aborted) return;
      onClosed(translate("dsr.systemCompleted", { name: system.name }));
    } catch (failure) {
      if (next.signal.aborted) return;
      if (isAuthError(failure)) {
        onAccessChange(failure);
        return;
      }
      setErrorKey(
        failure instanceof ApiError && failure.reason === "remediation_fix_recorded"
          ? "dsr.fixWaiting"
          : dsrErrorKey(failure, "dsr.closeTaskFailed"),
      );
    } finally {
      if (controller.current === next) controller.current = null;
      setBusy(false);
    }
  }

  return (
    <FormDialog
      cancelLabel={t("actions.cancel")}
      title={t("dsr.closeNamedTask", { name: system.name })}
      subtitle={t("dsr.closeTaskHint", { ref: request.requesterRef, name: system.name })}
      isOpen
      onClose={onClose}
      onSubmit={() => void submit()}
      submitLabel={t("dsr.closeTask")}
      isSubmitting={busy}
      error={errorKey ? t(errorKey) : undefined}
      formRef={formRef}
    >
      <TextArea
        label={t("dsr.closureNote")}
        labelTooltip={t("dsr.closureHint")}
        value={note}
        onChange={(value) => {
          setNote(value);
          setErrorKey("");
        }}
        rows={4}
        maxLength={DSR_TEXT_MAX}
        status={submitted && noteError ? { type: "error", message: noteError } : undefined}
        isDisabled={busy}
      />
    </FormDialog>
  );
}
