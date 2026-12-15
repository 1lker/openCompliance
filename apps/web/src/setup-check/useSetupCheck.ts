import { useCallback, useEffect, useRef, useState } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { loadSetupCheck, SetupCheckScopeError, type SetupCheckResult } from "./transport";

export type SetupCheckState =
  | { kind: "loading"; last?: SetupCheckResult }
  | { kind: "ready"; result: SetupCheckResult }
  | { kind: "error"; last?: SetupCheckResult }
  | { kind: "unavailable" };

export function useSetupCheck(
  access: WorkspaceAccess | undefined,
  sessionKey: string | number | undefined,
  onAccessChange: (error?: ApiError) => void,
) {
  const [state, setState] = useState<SetupCheckState>({ kind: "loading" });
  const [attempt, setAttempt] = useState(0);
  const scope = useRef<string | null>(null);

  useEffect(() => {
    if (!access) {
      scope.current = null;
      return;
    }
    const controller = new AbortController();
    const { signal } = controller;
    // A result is only kept for the same member in the same session: scope changes clear it.
    const scopeKey = `${access.workspaceId}:${access.memberId}:${access.role}:${sessionKey}`;
    const sameScope = scope.current === scopeKey;
    scope.current = scopeKey;
    setState((current) => ({
      kind: "loading",
      last: !sameScope ? undefined
        : current.kind === "ready" ? current.result
          : current.kind === "loading" || current.kind === "error" ? current.last : undefined,
    }));
    void loadSetupCheck(access, signal).then(
      (result) => {
        if (!signal.aborted) setState({ kind: "ready", result });
      },
      (error: unknown) => {
        if (signal.aborted) return;
        if (error instanceof ApiError && (error.status === 401 || error.status === 403)) {
          setState({ kind: "unavailable" });
          onAccessChange(error);
        } else if (error instanceof SetupCheckScopeError || (error instanceof ApiError && error.status === 404)) {
          setState({ kind: "unavailable" });
        } else {
          setState((current) => ({ kind: "error", last: current.kind === "loading" ? current.last : undefined }));
        }
      },
    );
    return () => controller.abort();
  }, [access, sessionKey, attempt, onAccessChange]);

  const rerun = useCallback(() => setAttempt((current) => current + 1), []);
  return { state, rerun };
}
