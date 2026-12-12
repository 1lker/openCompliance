import type { ISODateString } from "@astryxdesign/core/Calendar";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { useEffect, useRef, useState, type RefObject } from "react";
import type { WorkspaceAccess } from "../api";
import { useStableRequestId } from "../audit-engagements/useStableRequestId";
import { ApiError, apiErrorCode } from "../shared/apiError";
import { isValidText, trimProgramText } from "../shared/decoders";
import { TEXT_MAX } from "../shared/limits";
import { withRequestTimeout } from "../shared/timeouts";
import { DateField } from "../ui/DateField";
import { clearFieldProblem, fieldStatus, hasFieldProblems, type FieldProblems } from "../ui/feedback";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { PersonPicker } from "../ui/pickers/PersonPicker";
import { ASSIGNABLE_ROLES, type AssignableRole } from "./evidenceRequestRoles";
import { bulkCreateEvidenceRequests, type EvidenceRequest } from "./evidenceRequestTransport";
import { ControlScopeError, isControlDate } from "./transport";

type BulkEvidenceField = "assignee" | "prompt" | "dueOn";

const ROLE_LABELS: Record<AssignableRole, string> = {
  operator: "An operator",
  participant: "A participant",
};

function bulkFailureMessage(failure: unknown): string {
  const code = apiErrorCode(failure);
  if (failure instanceof ApiError && failure.status === 404) {
    return "One of the selected controls or the chosen assignee is no longer available. Reload and try again.";
  }
  if (code === "invalid_due_date") {
    return "Choose today or a later UTC date.";
  }
  if (code === "evidence_request_assignee_role_not_allowed") {
    return "Only an operator or a participant can be asked for evidence.";
  }
  if (code === "request_id_reused") {
    return "This request conflicts with a saved operation. Review the details before retrying.";
  }
  if (failure instanceof ApiError && failure.status === 400) {
    return "Select up to 30 controls and complete every required field.";
  }
  return "Could not send the evidence requests. Nothing was created; try again.";
}

/**
 * Bulk evidence request drawer for the Controls register: sends one evidence request for each
 * selected control (up to 30) in a single atomic transaction.
 */
export default function BulkRequestEvidenceDrawer({
  access,
  selectedIds,
  onClose,
  onSuccess,
  onAccessChange,
  returnFocusFallbackRef,
}: {
  access: WorkspaceAccess;
  selectedIds: readonly string[];
  onClose: () => void;
  onSuccess: (created: EvidenceRequest[]) => void;
  onAccessChange: (error?: ApiError) => void;
  returnFocusFallbackRef?: RefObject<HTMLElement | null>;
}) {
  const [role, setRole] = useState<AssignableRole>("operator");
  const [assigneeMemberId, setAssigneeMemberId] = useState("");
  const [returned, setReturned] = useState<ReadonlySet<string>>(() => new Set());
  const [prompt, setPrompt] = useState("");
  const [dueOn, setDueOn] = useState<ISODateString>();
  const [dueDateRejected, setDueDateRejected] = useState(false);
  const [problems, setProblems] = useState<FieldProblems<BulkEvidenceField>>({});
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const mutation = useRef<AbortController | null>(null);
  const { getRequestId, rotateRequestId } = useStableRequestId(
    JSON.stringify([selectedIds, assigneeMemberId, trimProgramText(prompt), dueOn ?? ""]),
  );

  useEffect(() => () => mutation.current?.abort(), []);

  function clearProblem(field: BulkEvidenceField) {
    setProblems((current) => clearFieldProblem(current, field));
  }

  function validatePrompt(value: string): string | undefined {
    const trimmed = trimProgramText(value);
    if (!trimmed) return "Describe the evidence needed.";
    if (!isValidText(trimmed, TEXT_MAX)) return "Use up to 2,000 characters for the request.";
    return undefined;
  }

  function submit() {
    if (mutation.current || selectedIds.length === 0) return;
    const trimmedPrompt = trimProgramText(prompt);
    const next: FieldProblems<BulkEvidenceField> = {};
    if (!returned.has(assigneeMemberId)) next.assignee = `Select an active ${role}.`;
    const promptIssue = validatePrompt(prompt);
    if (promptIssue) next.prompt = promptIssue;
    if (dueDateRejected || !isControlDate(dueOn)) {
      next.dueOn = dueOn || dueDateRejected ? "Enter a valid UTC due date." : "Choose a due date.";
    }
    if (hasFieldProblems(next) || !dueOn) {
      setProblems(next);
      return;
    }

    setProblems({});
    setError("");
    const controller = new AbortController();
    mutation.current = controller;
    setBusy(true);
    void bulkCreateEvidenceRequests(
      access,
      selectedIds,
      { assigneeMemberId, prompt: trimmedPrompt, dueOn },
      getRequestId("ctrl-ev-req"),
      withRequestTimeout(controller.signal),
    ).then(
      (created) => {
        if (controller.signal.aborted) return;
        rotateRequestId();
        onSuccess(created);
      },
      (failure: unknown) => {
        if (controller.signal.aborted) return;
        if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) {
          onAccessChange(failure);
          onClose();
          return;
        }
        if (failure instanceof ControlScopeError) {
          onAccessChange();
          onClose();
          return;
        }
        if (apiErrorCode(failure) === "request_id_reused") rotateRequestId();
        setError(bulkFailureMessage(failure));
      },
    ).finally(() => {
      if (mutation.current === controller) mutation.current = null;
      if (!controller.signal.aborted) setBusy(false);
    });
  }

  const count = selectedIds.length;
  const countLabel = count === 1 ? "1 selected control" : `${count} selected controls`;

  return (
    <FormDrawer
      title="Request evidence"
      subtitle={countLabel}
      size="wide"
      onClose={() => { if (!mutation.current) onClose(); }}
      onSubmit={submit}
      submitLabel={count === 1 ? "Send 1 request" : `Send ${count} requests`}
      isSubmitting={busy}
      isSubmitDisabled={count === 0}
      isDirty={Boolean(assigneeMemberId || prompt || dueOn)}
      error={error && !hasFieldProblems(problems) ? error : undefined}
      onFormChange={() => setError("")}
      returnFocusFallbackRef={returnFocusFallbackRef}
    >
      <Text color="secondary">
        {count === 1
          ? "Sends one evidence request for the selected control at its current revision."
          : `Sends one evidence request for each of the ${count} selected controls at its current revision.`}
      </Text>
      <RadioList
        label="Ask"
        value={role}
        isDisabled={busy}
        orientation="horizontal"
        onChange={(value) => {
          setRole(value as AssignableRole);
          setAssigneeMemberId("");
          setReturned(new Set());
          clearProblem("assignee");
        }}
      >
        {ASSIGNABLE_ROLES.map((option) => (
          <RadioListItem key={option} value={option} label={ROLE_LABELS[option]} />
        ))}
      </RadioList>
      <PersonPicker
        key={role}
        access={access}
        role={role}
        label="Assignee"
        value={assigneeMemberId}
        onChange={(value) => {
          setAssigneeMemberId(value);
          clearProblem("assignee");
        }}
        onReturnedIdsChange={setReturned}
        onAuthFailure={(failure) => onAccessChange(failure?.status === 404 ? undefined : failure)}
        status={fieldStatus(problems, "assignee")}
        isRequired
        isDisabled={busy}
      />
      <TextArea
        label="Evidence requested"
        value={prompt}
        onChange={(value) => {
          setPrompt(value);
          clearProblem("prompt");
        }}
        onBlur={() => {
          const message = validatePrompt(prompt);
          setProblems((current) => (message ? { ...current, prompt: message } : clearFieldProblem(current, "prompt")));
        }}
        status={fieldStatus(problems, "prompt")}
        rows={3}
        isRequired
        isDisabled={busy}
      />
      <DateField
        label="Due date (UTC)"
        value={dueOn}
        onChange={(value) => {
          setDueOn(value ?? undefined);
          clearProblem("dueOn");
        }}
        onEntryErrorChange={(entry) => {
          setDueDateRejected(entry !== null);
          if (entry === null) clearProblem("dueOn");
        }}
        status={fieldStatus(problems, "dueOn")}
        isRequired
        isDisabled={busy}
      />
    </FormDrawer>
  );
}
