import { translate } from "../../i18n/incidents-actions-registers";
import { useEffect, useRef, useState, type RefObject } from "react";
import type { WorkspaceAccess } from "../../api";
import { ApiError } from "../../shared/apiError";
import { codePointLength, isValidText, trimProgramText } from "../../shared/decoders";
import { SELECTION_LIST_MAX, TEXT_MAX, TITLE_MAX } from "../../shared/limits";
import { createRequestId } from "../../shared/requestId";
import { RecordChangedError, saveOverRead } from "../../shared/savedChanges";
import type { FieldProblem, FieldProblems } from "../../ui/feedback";
import { DEFAULT_SEVERITY_TIERS, severityLabel } from "../display";
import { loadIncidentDetail } from "../transport";
import type { CsfFunction, IncidentDetail, IncidentDetailResponse, IncidentSettings, IncidentState, SeverityTierSetting, TimelineEntryKind } from "../types";


/** Maps an active incident status to its default response phase so the two pickers stay aligned. */
export function defaultCsfFunctionForState(state: Exclude<IncidentState, "closed">): CsfFunction {
  switch (state) {
    case "open":
      return "detect";
    case "investigating":
    case "contained":
      return "respond";
    case "resolved":
      return "recover";
  }
}

/** Maps a manual timeline entry kind to its default response phase. */
export function defaultCsfFunctionForTimelineKind(kind: TimelineEntryKind): CsfFunction | null {
  switch (kind) {
    case "detection":
    case "triage":
      return "detect";
    case "investigation":
    case "containment":
    case "breach_assessment":
    case "notification":
    case "eradication":
    case "communication":
      return "respond";
    case "recovery":
      return "recover";
    case "correction":
    case "note":
    case "state_change":
    case "closure":
      return null;
  }
}

export const MAX_TITLE_CHARS = TITLE_MAX;
export const MAX_TEXT_CHARS = TEXT_MAX;
export const MAX_LINKED_SELECTIONS = SELECTION_LIST_MAX;
export const MAX_INT32 = 2_147_483_647;

export const trimText = trimProgramText;

export const charCount = codePointLength;

export function isValidIncidentText(value: string, maxChars: number): boolean {
  return isValidText(trimProgramText(value), maxChars);
}

export function isValidOptionalText(value: string, maxChars: number): boolean {
  const trimmed = trimProgramText(value);
  return trimmed.length === 0 || isValidText(trimmed, maxChars);
}

export function parseTagList(raw: string): string[] {
  const seen = new Set<string>();
  const result: string[] = [];
  for (const part of raw.split(/[\n,]+/)) {
    const cleaned = trimText(part);
    if (!cleaned || cleaned.includes("\0")) continue;
    const key = cleaned.toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);
    result.push(cleaned);
  }
  return result;
}

export function formatTagList(values: readonly string[]): string {
  return values.join(", ");
}

export function severityOptions(settings?: IncidentSettings): Array<{ value: string; label: string; description: string }> {
  const tiers: readonly SeverityTierSetting[] = settings?.severityTiers.length ? settings.severityTiers : DEFAULT_SEVERITY_TIERS;
  return tiers.map((tier) => ({
    value: tier.severity,
    label: translate("severityOption", { label: severityLabel(tier.severity, settings), code: tier.code.toUpperCase() }),
    description: tier.criteria === translate(`criteria_${tier.severity}`, { lng: "en" }) ? translate(`criteria_${tier.severity}`) : tier.criteria,
  }));
}

/** `problems` with every problem `found` added, so a form names all its fields that need input at once. */
export function withProblems<Field extends string>(
  problems: FieldProblems<Field>,
  ...found: (FieldProblem<Field> | null)[]
): FieldProblems<Field> {
  const next = { ...problems };
  for (const problem of found) if (problem) next[problem.field] = problem.message;
  return next;
}

export function focusFirstInvalid(formRef: RefObject<HTMLFormElement | null>): void {
  formRef.current?.querySelector<HTMLElement>('[aria-invalid="true"]')?.focus();
}

const ERROR_MESSAGES: Record<string, string> = {
  get breach_decision_required() { return translate("recordBothSupervisoryAuthorityAndDataSubject"); },
  get delay_reason_required() { return translate("enterAWrittenReasonForDelayBecause"); },
  get decision_reasoning_required() { return translate("enterWrittenReasoningForTheSelectedNotification"); },
  get breach_not_applicable() { return translate("thisRecordIsASecurityOnlyIncident"); },
  get breach_assessment_exists() { return translate("aBreachAssessmentIsAlreadyRecordedOn"); },
  get incident_closed() { return translate("thisIncidentIsClosedAndCannotBe"); },
  get incident_already_closed() { return translate("thisIncidentIsAlreadyClosed"); },
  get invalid_state_transition() { return translate("thatStatusTransitionIsNotAllowedFrom"); },
  get use_close_endpoint() { return translate("closeIncidentInstructions"); },
  get reason_required() { return translate("enterAWrittenReasonForThisChange"); },
  get aware_at_required() { return translate("awarenessRequired"); },
  get invalid_timestamp_order() { return translate("notificationTimeCannotBeEarlierThanAwareness"); },
  get earlier_report_required() { return translate("reporting.earlierReportRequired"); },
  get exercise_flag_immutable() { return translate("whetherARecordIsAnExerciseCannot"); },
  get exercise_results_required() { return translate("enterTheResultOrWhyItWasNotMeasuredBeforeClosing"); },
  get corrective_action_required() { return translate("aMissedTargetNeedsAtLeastOneFollowUpItem"); },
  get exercise_approver_is_owner() { return translate("someoneOtherThanTheOwnerApproves"); },
  get exercise_not_closed() { return translate("approvalOpensOnceTheExerciseIsClosed"); },
  get exercise_already_approved() { return translate("thisExerciseIsAlreadyApproved"); },
  get not_an_exercise() { return translate("thisRecordIsNotAnExercise"); },
  get follow_up_already_completed() { return translate("thisFollowUpItemIsAlreadyCompleted"); },
  get request_id_conflict() { return translate("theRequestConflictedWithAnEarlierSave"); },
  get session_binding_mismatch() { return translate("yourActiveSessionChangedReloadAndTry"); },
  get role_not_allowed() { return translate("youDoNotHavePermissionToModify"); },
};

export function incidentErrorMessage(failure: unknown, fallback = translate("theChangeCouldNotBeSavedTry")): string {
  if (failure instanceof ApiError) {
    if (failure.code && Object.hasOwn(ERROR_MESSAGES, failure.code)) {
      return ERROR_MESSAGES[failure.code] as string;
    }
    if (failure.status === 403) return ERROR_MESSAGES.role_not_allowed as string;
    if (failure.status === 404) return translate("thisIncidentCouldNotBeFoundIn");
    if (failure.status === 409) return translate("thisIncidentChangedSinceYouOpenedIt");
  }
  return fallback;
}

/** Whether the server refused the chosen owner, who may have left after the list was read. */
export function refusesOwner(failure: unknown): boolean {
  return failure instanceof ApiError && failure.code === "owner_not_found";
}

/** Saves an incident form over the incident it was opened on; see `saveOverRead`. */
export function saveOverIncident(
  access: WorkspaceAccess,
  opened: IncidentDetail,
  save: (read: IncidentDetail) => Promise<IncidentDetailResponse>,
  changesForm: (saved: IncidentDetail) => boolean,
  signal: AbortSignal,
): Promise<IncidentDetailResponse> {
  return saveOverRead({
    opened,
    save,
    reload: async () => (await loadIncidentDetail(access, opened.id, signal)).incident,
    changesForm,
  });
}

/**
 * Coordinates one incident write mutation: keeps a stable idempotency `requestId` across retries
 * of identical input, rotates it when input changes after an attempt or on `409 request_id_conflict`,
 * aborts on unmount, routes 401 to `onAccessChange`, and preserves user input on failure.
 */
export function useIncidentWrite(onAccessChange: (error?: ApiError) => void) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const requestIdRef = useRef(createRequestId("inc"));
  const attemptedRef = useRef(false);
  const controllerRef = useRef<AbortController | null>(null);

  useEffect(() => () => controllerRef.current?.abort(), []);

  function rotateRequestId() {
    requestIdRef.current = createRequestId("inc");
    attemptedRef.current = false;
  }

  function clearError() {
    setError("");
    if (attemptedRef.current) rotateRequestId();
  }

  async function run<T>(
    write: (requestId: string, signal: AbortSignal) => Promise<T>,
    onSuccess: (result: T) => void,
    fallback?: string,
    /** Returns true when the refusal names a field the form shows itself, so no banner carries it too. */
    onRefused?: (failure: unknown) => boolean,
  ): Promise<void> {
    if (busy) return;
    setBusy(true);
    setError("");
    attemptedRef.current = true;
    const controller = new AbortController();
    controllerRef.current = controller;
    try {
      const result = await write(requestIdRef.current, controller.signal);
      if (controller.signal.aborted) return;
      rotateRequestId();
      onSuccess(result);
    } catch (failure: unknown) {
      if (controller.signal.aborted) return;
      if (failure instanceof ApiError && failure.status === 401) {
        onAccessChange(failure);
        return;
      }
      if (failure instanceof ApiError && failure.status === 409 && failure.code === "request_id_conflict") {
        rotateRequestId();
      }
      if (failure instanceof RecordChangedError) rotateRequestId();
      if (onRefused?.(failure)) return;
      setError(incidentErrorMessage(failure, fallback));
    } finally {
      if (!controller.signal.aborted) setBusy(false);
    }
  }

  return {
    busy,
    error,
    setError,
    clearError,
    run,
  };
}
