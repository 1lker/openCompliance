import { useTranslation } from "react-i18next";
import { formatCount } from "../ui/format";
import { Button } from "@astryxdesign/core/Button";
import type { ISODateString } from "@astryxdesign/core/Calendar";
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
import {
  ASSIGNABLE_OPERATOR_CAPABILITY,
  ASSIGNABLE_OPERATOR_REACH,
  ASSIGNABLE_ROLES,
} from "./evidenceRequestRoles";
import { createEvidenceRequest, type EvidenceRequest, type RequestDraft } from "./evidenceRequestTransport";
import { ControlScopeError, isControlDate, type Control } from "./transport";
import { useDefaultAssignee } from "./useDefaultAssignee";
import { Notice } from "../ui/states";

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
  const { t } = useTranslation("controls-frameworks");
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
        setReloadError(t("couldNotReloadTheControlTryAgain"));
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
        toast.done(t("evidenceRequestSent"));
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
          setError(t("theControlOrAssigneeIsUnavailable"));
        } else if (code === "revision_changed") {
          requestKey.current = undefined;
          onStaleControl?.();
          if (onReloadControl) {
            setStale(true);
            setReloadError("");
          } else {
            setError(t("theControlRevisionChangedReloadTheControlBefore"));
          }
        } else if (code === "invalid_due_date") {
          setError(t("chooseTodayOrALaterUTCDate"));
        } else if (code === "evidence_request_assignee_role_not_allowed") {
          setError(t("onlyAnOperatorOrAParticipantCanBe"));
        } else if (code === "request_id_reused") {
          requestKey.current = undefined;
          setError(t("thisRequestConflictsWithASavedOperationReview"));
        } else {
          setError(t("couldNotSendTheEvidenceRequestTryAgain"));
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
  const { t } = useTranslation("controls-frameworks");
  const assignee = useDefaultAssignee(access, control.id);
  const { assigneeMemberId } = assignee;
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
    if (!returned.has(assigneeMemberId) && !assignee.isDefault(assigneeMemberId)) next.assignee = t("selectAnActiveOperatorOrParticipant");
    if (!isValidText(text, TEXT_MAX)) next.prompt = t("enterARequestOfUpTo1Characters", { value: formatCount(TEXT_MAX) });
    if (!isControlDate(dueOn)) next.dueOn = t("enterAValidUTCDueDate");
    setProblems(next);
    if (Object.keys(next).length || !dueOn) return;
    serverError.submitted();
    onSend({ assigneeMemberId, prompt: text, dueOn });
  }

  const status = (key: keyof typeof problems) => problems[key] ? { type: "error" as const, message: problems[key] } : undefined;
  return (
    <FormDrawer title={t("requestEvidence")} subtitle={t("itemWithRevision", { value: control.title, second: control.revision })} size="wide" onClose={onCancel}
      onSubmit={submit} submitLabel={t("sendRequest")} isSubmitting={busy} isSubmitDisabled={stale || reloading}
      isDirty={Boolean(assignee.isChosen || prompt || dueOn)}
      error={showStaleBanner ? undefined : serverError.shown} onFormChange={serverError.edited}>
      {showStaleBanner && onReloadControl && (
        <Notice
          status="error"
          title={reloadError || t("theControlRevisionChanged")}
          description={t("reloadTheControlToUpdateToTheLatest")}
          action={
            <Button
              type="button"
              label={t("reloadControl")}
              variant="secondary"
              isLoading={reloading}
              onClick={onReloadControl}
            />
          }
        />
      )}
      <PersonPicker access={access} roles={ASSIGNABLE_ROLES} capability={ASSIGNABLE_OPERATOR_CAPABILITY}
        reach={ASSIGNABLE_OPERATOR_REACH} label={t("assignee")} value={assigneeMemberId}
        onChange={assignee.choose} onReturnedIdsChange={setReturned} onAuthFailure={onAuthFailure} status={status("assignee")}
        labelTooltip={assignee.reason} knownPeople={assignee.knownPeople} isDisabled={locked} />
      <TextArea label={t("evidenceRequested")} value={prompt} onChange={setPrompt} status={status("prompt")} isDisabled={locked} />
      <DateField label={t("dueDateUTC")} value={dueOn} onChange={setDueOn} status={status("dueOn")} isDisabled={locked} />
    </FormDrawer>
  );
}
