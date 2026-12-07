import { useEffect, useRef, useState, type RefObject } from "react";
import { ApiError } from "../../api";
import { createRequestId } from "../../audit-engagements/helpers";
import { DEFAULT_SEVERITY_TIERS } from "../display";
import { IncidentApiError } from "../transport";
import type { IncidentSettings, SeverityTierSetting } from "../types";

export const MAX_TITLE_CHARS = 160;
export const MAX_TEXT_CHARS = 2000;
export const MAX_LINKED_SELECTIONS = 50;
export const MAX_INT32 = 2_147_483_647;

export function trimText(value: string): string {
  return value.replace(/^\p{White_Space}+|\p{White_Space}+$/gu, "");
}

export function charCount(value: string): number {
  return [...value].length;
}

export function isValidText(value: string, maxChars: number): boolean {
  const trimmed = trimText(value);
  return trimmed.length > 0 && !trimmed.includes("\0") && charCount(trimmed) <= maxChars;
}

export function isValidOptionalText(value: string, maxChars: number): boolean {
  const trimmed = trimText(value);
  return !trimmed.includes("\0") && charCount(trimmed) <= maxChars;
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
    label: `${tier.label} (${tier.code.toUpperCase()})`,
    description: tier.criteria,
  }));
}

export function focusFirstInvalid(formRef: RefObject<HTMLFormElement | null>): void {
  formRef.current?.querySelector<HTMLElement>('[aria-invalid="true"]')?.focus();
}

const ERROR_MESSAGES: Record<string, string> = {
  breach_decision_required:
    "Record both supervisory authority and data subject notification decisions with reasoning before closing this personal data breach.",
  delay_reason_required:
    "Enter a written reason for delay because authority notification occurred after the 72-hour statutory deadline.",
  decision_reasoning_required:
    "Enter written reasoning for the selected notification decision.",
  breach_not_applicable:
    "This record is a security-only incident. Flag it as a personal data breach to record breach details.",
  breach_assessment_exists:
    "A breach assessment is already recorded on this incident, so it cannot be downgraded to a security-only incident.",
  incident_closed:
    "This incident is closed and cannot be edited. Reopen it first if changes are needed.",
  incident_already_closed:
    "This incident is already closed.",
  invalid_state_transition:
    "That status transition is not allowed from the incident's current state.",
  use_close_endpoint:
    "Use Close incident to record root cause, corrective actions, and follow-up items.",
  reason_required:
    "Enter a written reason for this change.",
  aware_at_required:
    "Enter awareness time before recording when the supervisory authority was notified.",
  invalid_timestamp_order:
    "Notification time cannot be earlier than awareness time.",
  exercise_flag_immutable:
    "Whether a record is an exercise cannot be changed after creation.",
  follow_up_already_completed:
    "This follow-up item is already completed.",
  request_id_conflict:
    "The request conflicted with an earlier save. Review your changes and try again.",
  session_binding_mismatch:
    "Your active session changed. Reload and try again.",
  role_not_allowed:
    "You do not have permission to modify incidents in this workspace.",
};

export function incidentErrorMessage(failure: unknown, fallback = "The change could not be saved. Try again."): string {
  if (failure instanceof IncidentApiError) {
    if (failure.code && Object.hasOwn(ERROR_MESSAGES, failure.code)) {
      return ERROR_MESSAGES[failure.code] as string;
    }
    if (failure.status === 403) return ERROR_MESSAGES.role_not_allowed as string;
    if (failure.status === 404) return "This incident could not be found in the current workspace.";
    if (failure.status === 409) return "This incident changed since you opened it. Close and open it again.";
  }
  return fallback;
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
      if (failure instanceof IncidentApiError && failure.status === 409 && failure.code === "request_id_conflict") {
        rotateRequestId();
      }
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
