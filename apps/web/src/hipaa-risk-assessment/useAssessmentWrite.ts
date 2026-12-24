import { useTranslation } from "react-i18next";
import { useCallback, useEffect, useRef, useState } from "react";
import { ControlScopeError } from "../controls/transport";
import { ApiError, isAuthError } from "../shared/apiError";
import { createRequestId } from "../shared/requestId";
import { RecordChangedError } from "../shared/savedChanges";
import { withRequestTimeout } from "../shared/timeouts";

/** The answer that names why a write was refused, when the server said so. */
function refusalKey(failure: unknown, fallback: string): string {
  if (!(failure instanceof ApiError)) return fallback;
  if (failure.code === "assessment_version_completed") return "hipaa.alreadyCompleted";
  if (failure.code === "threat_already_linked") return "hipaa.alreadyLinked";
  if (failure.status === 409) return "hipaa.stale";
  if (failure.status === 404) return "hipaa.gone";
  return fallback;
}

/**
 * One write from a drawer or dialog: it keeps its request ID across retries of the same write, sends a refused session
 * to the session path, reads the assessment again after a conflict, and says what failed in the form.
 */
export function useAssessmentWrite(onAccessChange: (error?: ApiError) => void, onStale: () => void) {
  const { t } = useTranslation("privacy");
  const [busy, setBusy] = useState(false);
  const [errorKey, setError] = useState("");
  const requestId = useRef(createRequestId("hipaa-sra"));
  const controller = useRef<AbortController | null>(null);

  useEffect(() => () => controller.current?.abort(), []);

  const run = useCallback(async <T,>(
    write: (requestId: string, signal: AbortSignal) => Promise<T>,
    onDone: (result: T) => void,
    failureKey: string,
    /** Takes what a save was refused for, when the form shows it itself. */
    onChanged?: (saved: unknown) => void,
  ) => {
    if (controller.current) return;
    const current = new AbortController();
    controller.current = current;
    setBusy(true);
    setError("");
    try {
      const result = await write(requestId.current, withRequestTimeout(current.signal));
      requestId.current = createRequestId("hipaa-sra");
      onDone(result);
    } catch (failure) {
      if (current.signal.aborted) return;
      if (failure instanceof ControlScopeError) {
        onAccessChange();
        return;
      }
      if (isAuthError(failure)) {
        onAccessChange(failure);
        return;
      }
      if (failure instanceof RecordChangedError) {
        requestId.current = createRequestId("hipaa-sra");
        onStale();
        onChanged?.(failure.saved);
        return;
      }
      if (failure instanceof ApiError && failure.status === 409) {
        if (failure.code === "request_id_reused") requestId.current = createRequestId("hipaa-sra");
        else onStale();
      }
      setError(refusalKey(failure, failureKey));
    } finally {
      controller.current = null;
      setBusy(false);
    }
  }, [onAccessChange, onStale]);

  const reset = useCallback(() => {
    controller.current?.abort();
    controller.current = null;
    requestId.current = createRequestId("hipaa-sra");
    setBusy(false);
    setError("");
  }, []);

  const clearError = useCallback(() => setError(""), []);

  return { busy, error: errorKey ? t(errorKey) : "", run, reset, clearError };
}
