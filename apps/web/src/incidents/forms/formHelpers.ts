import { useEffect, useRef, useState, type RefObject } from "react";
import { ApiError } from "../../api";
import { createRequestId } from "../../audit-engagements/helpers";
import { IncidentApiError } from "../transport";
import type { IncidentSettings, SeverityTierSetting } from "../types";
import { DEFAULT_SEVERITY_TIERS } from "../display";

export const MAX_TITLE_CHARS = 160;
export const MAX_SUMMARY_CHARS = 240;
export const MAX_TEXT_CHARS = 4000;
export const MAX_REF_CHARS = 200;
export const MAX_APPROX_COUNT = 1_000_000_000;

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
  incident_closed:
    "This incident is closed and cannot be edited. Reopen it first if changes are needed.",
  use_close_endpoint:
    "Use Close incident to record root cause, corrective actions, and follow-up items.",
  reopen_reason_required:
    "Enter a reason to reopen a closed incident.",
  invalid_owner:
    "Choose an active workspace member as the owner.",
  invalid_reporter:
    "Choose an active workspace member as the reporter.",
  invalid_engagement:
    "Choose an audit engagement in this workspace.",
  invalid_notified_at:
    "Authority notification time requires an awareness time and cannot be earlier than awareness.",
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
 * Coordinates one incident write mutation: keeps a stable idempotency `requestId` across retries,
 * aborts on unmount, routes 401 to `onAccessChange`, and preserves user input on failure.
 */
export function useIncidentWrite(onAccessChange: (error?: ApiError) => void) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const requestIdRef = useRef(createRequestId("inc"));
  const controllerRef = useRef<AbortController | null>(null);

  useEffect(() => () => controllerRef.current?.abort(), []);

  async function run<T>(
    write: (requestId: string, signal: AbortSignal) => Promise<T>,
    onSuccess: (result: T) => void,
    fallback?: string,
  ): Promise<void> {
    if (busy) return;
    setBusy(true);
    setError("");
    const controller = new AbortController();
    controllerRef.current = controller;
    try {
      const result = await write(requestIdRef.current, controller.signal);
      if (controller.signal.aborted) return;
      requestIdRef.current = createRequestId("inc");
      onSuccess(result);
    } catch (failure: unknown) {
      if (controller.signal.aborted) return;
      if (failure instanceof ApiError && failure.status === 401) {
        onAccessChange(failure);
        return;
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
    clearError: () => setError(""),
    run,
  };
}
