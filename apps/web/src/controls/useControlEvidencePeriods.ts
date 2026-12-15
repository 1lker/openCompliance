import { useCallback, useEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { withRequestTimeout } from "../shared/timeouts";
import { listEvidencePeriods, type EvidencePeriod } from "./evidencePeriodsTransport";

type State =
  | { kind: "loading" | "error" }
  | { kind: "ready"; periods: EvidencePeriod[]; nextBefore: string | null; revision: number };

export function useControlEvidencePeriods(
  access: WorkspaceAccess,
  controlId: string,
  onAccessError: (failure: unknown) => boolean,
  refreshToken?: number,
) {
  const [state, setState] = useState<State>({ kind: "loading" });
  const [attempt, setAttempt] = useState(0);
  const [paging, setPaging] = useState<"idle" | "loading" | "error">("idle");
  const lifetime = useRef<AbortController | null>(null);
  const pending = useRef(false);
  const initialRefresh = useRef(refreshToken);

  const loadFirstPage = useCallback((quiet: boolean) => {
    lifetime.current?.abort();
    const controller = new AbortController();
    const { signal } = controller;
    lifetime.current = controller;
    if (!quiet) setState({ kind: "loading" });
    pending.current = false;
    setPaging("idle");
    void listEvidencePeriods(access, controlId, null, withRequestTimeout(signal)).then(
      (page) => {
        if (!signal.aborted) {
          setState({ kind: "ready", periods: page.periods, nextBefore: page.nextBefore ?? null, revision: page.revision });
        }
      },
      (failure: unknown) => {
        if (signal.aborted || onAccessError(failure)) return;
        setState({ kind: "error" });
      },
    );
    return controller;
  }, [access, controlId, onAccessError]);

  useEffect(() => {
    loadFirstPage(false);
    return () => lifetime.current?.abort();
  }, [loadFirstPage, attempt]);

  useEffect(() => {
    if (refreshToken !== initialRefresh.current) {
      initialRefresh.current = refreshToken;
      loadFirstPage(true);
    }
  }, [refreshToken, loadFirstPage]);

  async function loadOlder() {
    const signal = lifetime.current?.signal;
    if (!signal || signal.aborted || pending.current || state.kind !== "ready" || state.nextBefore === null) return;
    pending.current = true;
    setPaging("loading");
    try {
      const page = await listEvidencePeriods(access, controlId, state.nextBefore,
        withRequestTimeout(signal));
      if (signal.aborted) return;
      setState((current) => {
        if (current.kind !== "ready") return current;
        const seen = new Set(current.periods.map(({ start }) => start));
        return {
          ...current,
          periods: [...current.periods, ...page.periods.filter(({ start }) => !seen.has(start))],
          nextBefore: page.nextBefore ?? null,
        };
      });
      setPaging("idle");
    } catch (failure) {
      if (!signal.aborted && !onAccessError(failure)) setPaging("error");
    } finally {
      if (!signal.aborted) pending.current = false;
    }
  }

  return { state, paging, loadOlder, retry: () => setAttempt((value) => value + 1) };
}
