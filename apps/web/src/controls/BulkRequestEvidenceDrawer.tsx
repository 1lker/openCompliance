import { useTranslation } from "react-i18next";
import { translate } from "../i18n/controlsFrameworks";
import { formatCount } from "../ui/format";
import type { ISODateString } from "@astryxdesign/core/Calendar";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { TextArea } from "@astryxdesign/core/TextArea";
import { useEffect, useRef, useState, type RefObject } from "react";
import type { WorkspaceAccess } from "../api";
import { useStableRequestId } from "../audit-engagements/useStableRequestId";
import { notConfirmedMessage, useLostAnswers } from "../data/useLostAnswers";
import { ApiError, apiErrorCode } from "../shared/apiError";
import { isValidText, trimProgramText } from "../shared/decoders";
import { BULK_SELECTION_MAX, TEXT_MAX } from "../shared/limits";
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
  get operator() { return translate("anOperator"); },
  get participant() { return translate("aParticipant"); },
};

function bulkFailureMessage(failure: unknown, unconfirmed: boolean): string {
  const code = apiErrorCode(failure);
  if (failure instanceof ApiError && failure.status === 404) {
    return translate("oneOfTheSelectedControlsOrTheChosen");
  }
  if (code === "invalid_due_date") {
    return translate("chooseTodayOrALaterUTCDate");
  }
  if (code === "evidence_request_assignee_role_not_allowed") {
    return translate("onlyAnOperatorOrAParticipantCanBe");
  }
  if (code === "request_id_reused") {
    return translate("thisRequestConflictsWithASavedOperationReview");
  }
  if (failure instanceof ApiError && failure.status === 400) {
    return translate("selectUpTo1ControlsAndCompleteEvery", { value: formatCount(BULK_SELECTION_MAX) });
  }
  if (unconfirmed) return notConfirmedMessage();
  return translate("couldNotSendTheEvidenceRequestsNothingWas");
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
  onUnconfirmed,
  onAccessChange,
  returnFocusFallbackRef,
}: {
  access: WorkspaceAccess;
  selectedIds: readonly string[];
  onClose: () => void;
  onSuccess: (created: EvidenceRequest[]) => void;
  /** The drawer closes although requests may have been created: the register reads its controls again. */
  onUnconfirmed: () => void;
  onAccessChange: (error?: ApiError) => void;
  returnFocusFallbackRef?: RefObject<HTMLElement | null>;
}) {
  const { t } = useTranslation("controls-frameworks");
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

  const { noteFailure, hasLost } = useLostAnswers();

  useEffect(() => () => mutation.current?.abort(), []);

  function clearProblem(field: BulkEvidenceField) {
    setProblems((current) => clearFieldProblem(current, field));
  }

  function validatePrompt(value: string): string | undefined {
    const trimmed = trimProgramText(value);
    if (!trimmed) return t("describeTheEvidenceNeeded");
    if (!isValidText(trimmed, TEXT_MAX)) return t("useUpTo1CharactersForTheRequest", { value: formatCount(TEXT_MAX) });
    return undefined;
  }

  function submit() {
    if (mutation.current || selectedIds.length === 0) return;
    const trimmedPrompt = trimProgramText(prompt);
    const next: FieldProblems<BulkEvidenceField> = {};
    if (!returned.has(assigneeMemberId)) next.assignee = t("selectAnActive1", { value: t(role === "operator" ? "operatorNoun" : "participantNoun") });
    const promptIssue = validatePrompt(prompt);
    if (promptIssue) next.prompt = promptIssue;
    if (dueDateRejected || !isControlDate(dueOn)) {
      next.dueOn = dueOn || dueDateRejected ? t("enterAValidUTCDueDate") : t("chooseADueDate");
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
    const requestId = getRequestId("ctrl-ev-req");
    void bulkCreateEvidenceRequests(
      access,
      selectedIds,
      { assigneeMemberId, prompt: trimmedPrompt, dueOn },
      requestId,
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
          return;
        }
        if (failure instanceof ControlScopeError) {
          onAccessChange();
          return;
        }
        if (apiErrorCode(failure) === "request_id_reused") rotateRequestId();
        setError(bulkFailureMessage(failure, noteFailure(failure, requestId)));
      },
    ).finally(() => {
      if (mutation.current === controller) mutation.current = null;
      if (!controller.signal.aborted) setBusy(false);
    });
  }

  const count = selectedIds.length;
  const countLabel = t("recordSelectedControls", { count, value: formatCount(count) });

  return (
    <FormDrawer
      title={t("requestEvidence")}
      subtitle={countLabel}
      size="wide"
      onClose={() => {
        if (mutation.current) return;
        if (hasLost()) onUnconfirmed();
        onClose();
      }}
      onSubmit={submit}
      submitLabel={t("send1Requests", { count, value: formatCount(count) })}
      isSubmitting={busy}
      isSubmitDisabled={count === 0}
      isDirty={Boolean(assigneeMemberId || prompt || dueOn)}
      error={error && !hasFieldProblems(problems) ? error : undefined}
      onFormChange={() => setError("")}
      returnFocusFallbackRef={returnFocusFallbackRef}
    >
      <RadioList
        label={t("ask")}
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
        label={t("assignee")}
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
        label={t("evidenceRequested")}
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
        label={t("dueDateUTC")}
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
