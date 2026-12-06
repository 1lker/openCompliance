import type { ISODateString } from "@astryxdesign/core/Calendar";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { TextArea } from "@astryxdesign/core/TextArea";
import { useEffect, useRef, useState } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { PersonPicker } from "../ui/pickers/PersonPicker";
import { trimProgramText } from "../program-scope/transport";
import { bounded } from "../program-scope/useScopeRecords";
import { DateField } from "../ui/DateField";
import { useActionToast, useServerError } from "../ui/feedback";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { firstProblem } from "./formProblems";
import { ASSIGNABLE_ROLES, type AssignableRole } from "./evidenceRequestRoles";
import { createEvidenceRequest, type EvidenceRequest, type RequestDraft } from "./evidenceRequestTransport";
import { ControlApiError, ControlScopeError, isControlDate, type Control } from "./transport";

const ROLE_LABELS: Record<AssignableRole, string> = { operator: "An operator", participant: "A participant" };

/**
 * Self-contained `Request evidence` form drawer usable from a control peek or record page
 * without mounting the full `ControlEvidenceRequests` list.
 */
export function RequestEvidenceDrawer({
  access,
  control,
  onClose,
  onCreated,
  onStaleControl,
  onAccessError,
}: {
  access: WorkspaceAccess;
  control: Control;
  onClose: () => void;
  onCreated?: (request: EvidenceRequest) => void;
  onStaleControl?: () => void;
  onAccessError: (failure: unknown) => boolean;
}) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const toast = useActionToast();
  const mutation = useRef<AbortController | null>(null);
  const requestKey = useRef<{ key: string; id: string } | undefined>(undefined);

  useEffect(() => () => mutation.current?.abort(), []);

  function send(draft: RequestDraft) {
    if (mutation.current) return;
    const key = JSON.stringify({ revision: control.revision, draft });
    if (requestKey.current?.key !== key) requestKey.current = { key, id: crypto.randomUUID() };
    const { id } = requestKey.current;
    const controller = new AbortController();
    mutation.current = controller;
    setBusy(true);
    setError("");
    void createEvidenceRequest(access, control, draft, id, bounded(controller.signal)).then(
      (saved) => {
        if (controller.signal.aborted) return;
        requestKey.current = undefined;
        toast.done("Evidence request sent.");
        onCreated?.(saved);
        onClose();
      },
      (failure: unknown) => {
        if (controller.signal.aborted) return;
        const code = failure instanceof ControlApiError ? failure.code : undefined;
        if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) {
          onAccessError(failure);
          onClose();
        } else if (failure instanceof ControlScopeError) {
          onAccessError(failure);
          onClose();
        } else if (failure instanceof ApiError && failure.status === 404) {
          setError("The control or assignee is unavailable.");
        } else if (code === "revision_changed") {
          onStaleControl?.();
          setError("The control revision changed. Reload the control before requesting evidence.");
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

  return (
    <EvidenceRequestForm
      access={access}
      control={control}
      busy={busy}
      error={error}
      onCancel={() => { if (!mutation.current) onClose(); }}
      onSend={send}
      onAuthFailure={(failure) => { onAccessError(failure ?? new ControlScopeError()); }}
    />
  );
}

export default function EvidenceRequestForm({ access, control, busy, error, onCancel, onSend, onAuthFailure }: {
  access: WorkspaceAccess;
  control: Control;
  busy: boolean;
  error: string;
  onCancel: () => void;
  onSend: (draft: RequestDraft) => void;
  onAuthFailure: (error?: ApiError) => void;
}) {
  const [role, setRole] = useState<AssignableRole>("operator");
  const [assigneeMemberId, setAssignee] = useState("");
  const [returned, setReturned] = useState<ReadonlySet<string>>(() => new Set());
  const [prompt, setPrompt] = useState("");
  const [dueOn, setDueOn] = useState<ISODateString>();
  const [problems, setProblems] = useState<Partial<Record<"assignee" | "prompt" | "dueOn", string>>>({});
  const serverError = useServerError(error, firstProblem(problems));

  function submit() {
    const text = trimProgramText(prompt);
    const next: typeof problems = {};
    if (!returned.has(assigneeMemberId)) next.assignee = `Select an active ${role}.`;
    if (!text || text.includes("\0") || [...text].length > 2000) next.prompt = "Enter a request of up to 2,000 characters.";
    if (!isControlDate(dueOn)) next.dueOn = "Enter a valid UTC due date.";
    setProblems(next);
    if (Object.keys(next).length || !dueOn) return;
    serverError.submitted();
    onSend({ assigneeMemberId, prompt: text, dueOn });
  }

  const status = (key: keyof typeof problems) => problems[key] ? { type: "error" as const, message: problems[key] } : undefined;
  return (
    <FormDrawer title="Request evidence" subtitle={`${control.title} · Revision ${control.revision}`} onClose={onCancel}
      onSubmit={submit} submitLabel="Send request" isSubmitting={busy} isDirty={Boolean(assigneeMemberId || prompt || dueOn)}
      error={serverError.shown} onFormChange={serverError.edited}>
      <RadioList label="Ask" value={role} isDisabled={busy} orientation="horizontal"
        onChange={(value) => { setRole(value as AssignableRole); setAssignee(""); setReturned(new Set()); }}>
        {ASSIGNABLE_ROLES.map((option) => <RadioListItem key={option} value={option} label={ROLE_LABELS[option]} />)}
      </RadioList>
      <PersonPicker key={role} access={access} role={role} label="Assignee" value={assigneeMemberId}
        onChange={setAssignee} onReturnedIdsChange={setReturned} onAuthFailure={onAuthFailure} status={status("assignee")}
        isDisabled={busy} width="100%" />
      <TextArea label="Evidence requested" value={prompt} onChange={setPrompt} status={status("prompt")} isDisabled={busy} />
      <DateField label="Due date (UTC)" value={dueOn} onChange={setDueOn} status={status("dueOn")} isDisabled={busy} />
    </FormDrawer>
  );
}
