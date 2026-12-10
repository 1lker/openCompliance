import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import type { ISODateString } from "@astryxdesign/core/Calendar";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { TextArea } from "@astryxdesign/core/TextArea";
import { useEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { ApiError, apiErrorCode } from "../shared/apiError";
import { isValidText, trimProgramText } from "../shared/decoders";
import { TEXT_MAX } from "../shared/limits";
import { createRequestId } from "../shared/requestId";
import { withRequestTimeout } from "../shared/timeouts";
import { DateField } from "../ui/DateField";
import { useActionToast, useServerError } from "../ui/feedback";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { PersonPicker } from "../ui/pickers/PersonPicker";
import { firstProblem } from "./formProblems";
import { ASSIGNABLE_ROLES, type AssignableRole } from "./evidenceRequestRoles";
import { createEvidenceRequest, type EvidenceRequest, type RequestDraft } from "./evidenceRequestTransport";
import { ControlScopeError, isControlDate, type Control } from "./transport";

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
  onReloadControl,
  onAccessError,
}: {
  access: WorkspaceAccess;
  control: Control;
  onClose: () => void;
  onCreated?: (request: EvidenceRequest) => void;
  onStaleControl?: () => void;
  onReloadControl?: (signal: AbortSignal) => Promise<Control | undefined>;
  onAccessError: (failure: unknown) => boolean;
}) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [stale, setStale] = useState(false);
  const [reloading, setReloading] = useState(false);
  const [reloadError, setReloadError] = useState("");
  const toast = useActionToast();
  const mutation = useRef<AbortController | null>(null);
  const requestKey = useRef<{ key: string; id: string } | undefined>(undefined);

  useEffect(() => () => mutation.current?.abort(), []);

  function reloadControl() {
    if (!onReloadControl || mutation.current) return;
    const controller = new AbortController();
    mutation.current = controller;
    setReloading(true);
    setReloadError("");
    setError("");
    void onReloadControl(withRequestTimeout(controller.signal)).then(
      (latest) => {
        if (controller.signal.aborted) return;
        if (!latest) {
          onClose();
          return;
        }
        requestKey.current = undefined;
        setStale(false);
        setReloadError("");
      },
      () => {
        if (controller.signal.aborted) return;
        setReloadError("Could not reload the control. Try again.");
      },
    ).finally(() => {
      if (mutation.current === controller) mutation.current = null;
      if (!controller.signal.aborted) setReloading(false);
    });
  }

  function send(draft: RequestDraft) {
    if (mutation.current || stale) return;
    const key = JSON.stringify({ revision: control.revision, draft });
    if (requestKey.current?.key !== key) requestKey.current = { key, id: createRequestId() };
    const { id } = requestKey.current;
    const controller = new AbortController();
    mutation.current = controller;
    setBusy(true);
    setError("");
    void createEvidenceRequest(access, control, draft, id, withRequestTimeout(controller.signal)).then(
      (saved) => {
        if (controller.signal.aborted) return;
        requestKey.current = undefined;
        toast.done("Evidence request sent.");
        onCreated?.(saved);
        onClose();
      },
      (failure: unknown) => {
        if (controller.signal.aborted) return;
        const code = apiErrorCode(failure);
        if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) {
          onAccessError(failure);
          onClose();
        } else if (failure instanceof ControlScopeError) {
          onAccessError(failure);
          onClose();
        } else if (failure instanceof ApiError && failure.status === 404) {
          setError("The control or assignee is unavailable.");
        } else if (code === "revision_changed") {
          requestKey.current = undefined;
          onStaleControl?.();
          if (onReloadControl) {
            setStale(true);
            setReloadError("");
          } else {
            setError("The control revision changed. Reload the control before requesting evidence.");
          }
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
      stale={stale}
      reloading={reloading}
      reloadError={reloadError}
      onReloadControl={onReloadControl ? reloadControl : undefined}
      onCancel={() => { if (!mutation.current) onClose(); }}
      onSend={send}
      onAuthFailure={(failure) => { onAccessError(failure ?? new ControlScopeError()); }}
    />
  );
}

export default function EvidenceRequestForm({
  access,
  control,
  busy,
  error,
  stale = false,
  reloading = false,
  reloadError = "",
  onReloadControl,
  onCancel,
  onSend,
  onAuthFailure,
}: {
  access: WorkspaceAccess;
  control: Control;
  busy: boolean;
  error: string;
  stale?: boolean;
  reloading?: boolean;
  reloadError?: string;
  onReloadControl?: () => void;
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
  const showStaleBanner = stale && Boolean(onReloadControl);
  const locked = busy || reloading;

  function submit() {
    if (stale || reloading) return;
    const text = trimProgramText(prompt);
    const next: typeof problems = {};
    if (!returned.has(assigneeMemberId)) next.assignee = `Select an active ${role}.`;
    if (!isValidText(text, TEXT_MAX)) next.prompt = "Enter a request of up to 2,000 characters.";
    if (!isControlDate(dueOn)) next.dueOn = "Enter a valid UTC due date.";
    setProblems(next);
    if (Object.keys(next).length || !dueOn) return;
    serverError.submitted();
    onSend({ assigneeMemberId, prompt: text, dueOn });
  }

  const status = (key: keyof typeof problems) => problems[key] ? { type: "error" as const, message: problems[key] } : undefined;
  return (
    <FormDrawer title="Request evidence" subtitle={`${control.title} · Revision ${control.revision}`} size="wide" onClose={onCancel}
      onSubmit={submit} submitLabel="Send request" isSubmitting={busy} isSubmitDisabled={stale || reloading}
      isDirty={Boolean(assigneeMemberId || prompt || dueOn)}
      error={showStaleBanner ? undefined : serverError.shown} onFormChange={serverError.edited}>
      {showStaleBanner && onReloadControl && (
        <Banner
          status="error"
          role="alert"
          title={reloadError || "The control revision changed."}
          description="Reload the control to update to the latest revision before sending this request."
          endContent={
            <Button
              type="button"
              label="Reload control"
              variant="secondary"
              isLoading={reloading}
              onClick={onReloadControl}
            />
          }
        />
      )}
      <RadioList label="Ask" value={role} isDisabled={locked} orientation="horizontal"
        onChange={(value) => { setRole(value as AssignableRole); setAssignee(""); setReturned(new Set()); }}>
        {ASSIGNABLE_ROLES.map((option) => <RadioListItem key={option} value={option} label={ROLE_LABELS[option]} />)}
      </RadioList>
      <PersonPicker key={role} access={access} role={role} label="Assignee" value={assigneeMemberId}
        onChange={setAssignee} onReturnedIdsChange={setReturned} onAuthFailure={onAuthFailure} status={status("assignee")}
        isDisabled={locked} />
      <TextArea label="Evidence requested" value={prompt} onChange={setPrompt} status={status("prompt")} isDisabled={locked} />
      <DateField label="Due date (UTC)" value={dueOn} onChange={setDueOn} status={status("dueOn")} isDisabled={locked} />
    </FormDrawer>
  );
}
