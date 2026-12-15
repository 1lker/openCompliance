import type { ISODateString } from "@astryxdesign/core/Calendar";
import { TextArea } from "@astryxdesign/core/TextArea";
import { useEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import {
  ASSIGNABLE_OPERATOR_CAPABILITY,
  ASSIGNABLE_OPERATOR_REACH,
  ASSIGNABLE_ROLES,
} from "../controls/evidenceRequestRoles";
import { createEvidenceRequest, type EvidenceRequest } from "../controls/evidenceRequestTransport";
import { firstProblem } from "../controls/formProblems";
import { ControlScopeError, isControlDate, type Control } from "../controls/transport";
import { ApiError, apiErrorCode } from "../shared/apiError";
import { isValidText, trimProgramText } from "../shared/decoders";
import { TEXT_MAX } from "../shared/limits";
import { createRequestId } from "../shared/requestId";
import { withRequestTimeout } from "../shared/timeouts";
import { DateField } from "../ui/DateField";
import { useActionToast, useServerError } from "../ui/feedback";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { ControlPicker } from "../ui/pickers/ControlPicker";
import { PersonPicker } from "../ui/pickers/PersonPicker";

/**
 * `Request evidence` form drawer opened directly from `Evidence › Requests`: chooses the control
 * first, then an operator or participant assignee directly without an intermediate role choice.
 */
export default function CreateRegisterRequestDrawer({
  access,
  onClose,
  onCreated,
  onAuthFailure,
}: {
  access: WorkspaceAccess;
  onClose: () => void;
  onCreated: (request: EvidenceRequest) => void;
  onAuthFailure: (error?: ApiError) => void;
}) {
  const [control, setControl] = useState<Control | null>(null);
  const [assigneeMemberId, setAssignee] = useState("");
  const [returned, setReturned] = useState<ReadonlySet<string>>(() => new Set());
  const [prompt, setPrompt] = useState("");
  const [dueOn, setDueOn] = useState<ISODateString>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [problems, setProblems] = useState<Partial<Record<"control" | "assignee" | "prompt" | "dueOn", string>>>({});
  const serverError = useServerError(error, firstProblem(problems));
  const toast = useActionToast();
  const mutation = useRef<AbortController | null>(null);
  const requestKey = useRef<{ key: string; id: string } | undefined>(undefined);

  useEffect(() => () => mutation.current?.abort(), []);

  function handleAccessError(failure: unknown) {
    if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) {
      onAuthFailure(failure);
      onClose();
    } else if (failure instanceof ControlScopeError) {
      onAuthFailure();
      onClose();
    }
  }

  function submit() {
    if (mutation.current) return;
    const text = trimProgramText(prompt);
    const next: typeof problems = {};
    if (!control) next.control = "Select a control.";
    if (!returned.has(assigneeMemberId)) next.assignee = "Select an active operator or participant.";
    if (!isValidText(text, TEXT_MAX)) next.prompt = `Enter a request of up to ${TEXT_MAX.toLocaleString("en")} characters.`;
    if (!isControlDate(dueOn)) next.dueOn = "Enter a valid UTC due date.";
    setProblems(next);
    if (Object.keys(next).length || !control || !dueOn) return;

    const draft = { assigneeMemberId, prompt: text, dueOn };
    const key = JSON.stringify({ controlId: control.id, revision: control.revision, draft });
    if (requestKey.current?.key !== key) requestKey.current = { key, id: createRequestId() };
    const { id } = requestKey.current;
    const controller = new AbortController();
    mutation.current = controller;
    setBusy(true);
    setError("");
    serverError.submitted();

    void createEvidenceRequest(access, control, draft, id, withRequestTimeout(controller.signal)).then(
      (saved) => {
        if (controller.signal.aborted) return;
        requestKey.current = undefined;
        toast.done("Evidence request sent.");
        onCreated(saved);
      },
      (failure: unknown) => {
        if (controller.signal.aborted) return;
        const code = apiErrorCode(failure);
        if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) {
          onAuthFailure(failure);
          onClose();
        } else if (failure instanceof ControlScopeError) {
          onAuthFailure();
          onClose();
        } else if (failure instanceof ApiError && failure.status === 404) {
          setError("The control or assignee is unavailable.");
        } else if (code === "revision_changed") {
          requestKey.current = undefined;
          setError("The control revision changed. Choose the control again before sending.");
        } else if (code === "invalid_due_date") {
          setError("Choose today or a later UTC date.");
        } else if (code === "evidence_request_assignee_role_not_allowed") {
          setError("Only an operator or a participant can be asked for evidence.");
        } else if (code === "request_id_reused") {
          requestKey.current = undefined;
          setError("This request conflicts with a saved operation. Review the details before retrying.");
        } else {
          setError("Could not send the evidence request. Try again.");
        }
      },
    ).finally(() => {
      if (mutation.current === controller) mutation.current = null;
      if (!controller.signal.aborted) setBusy(false);
    });
  }

  const status = (key: keyof typeof problems) => problems[key] ? { type: "error" as const, message: problems[key] } : undefined;
  return (
    <FormDrawer
      title="Request evidence"
      size="wide"
      onClose={() => { if (!mutation.current) onClose(); }}
      onSubmit={submit}
      submitLabel="Send request"
      isSubmitting={busy}
      isDirty={Boolean(control || assigneeMemberId || prompt || dueOn)}
      error={serverError.shown}
      onFormChange={serverError.edited}
    >
      <ControlPicker
        access={access}
        label="Control"
        value={control}
        onChange={setControl}
        status={status("control")}
        isDisabled={busy}
        onAccessError={handleAccessError}
      />
      <PersonPicker
        access={access}
        roles={ASSIGNABLE_ROLES}
        capability={ASSIGNABLE_OPERATOR_CAPABILITY}
        reach={ASSIGNABLE_OPERATOR_REACH}
        label="Assignee"
        value={assigneeMemberId}
        onChange={setAssignee}
        onReturnedIdsChange={setReturned}
        onAuthFailure={(failure) => handleAccessError(failure ?? new ControlScopeError())}
        status={status("assignee")}
        isDisabled={busy}
      />
      <TextArea label="Evidence requested" value={prompt} onChange={setPrompt} status={status("prompt")} isDisabled={busy} />
      <DateField label="Due date (UTC)" value={dueOn} onChange={setDueOn} status={status("dueOn")} isDisabled={busy} />
    </FormDrawer>
  );
}
