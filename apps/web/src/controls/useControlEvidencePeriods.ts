import { useEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { listEvidencePeriods, type EvidencePeriod } from "./evidencePeriodsTransport";
import { CONTROL_REQUEST_TIMEOUT_MS as REQUEST_TIMEOUT_MS } from "./transport";

type State =
  | { kind: "loading" | "error" }
  | { kind: "ready"; periods: EvidencePeriod[]; nextBefore: string | null; revision: number };

export function useControlEvidencePeriods(
  access: WorkspaceAccess,
  controlId: string,
  onAccessError: (failure: unknown) => boolean,
) {
  const [state, setState] = useState<State>({ kind: "loading" });
  const [attempt, setAttempt] = useState(0);
  const [paging, setPaging] = useState<"idle" | "loading" | "error">("idle");
  const lifetime = useRef<AbortController | null>(null);

  useEffect(() => {
    const controller = new AbortController();
    const { signal } = controller;
    lifetime.current = controller;
    setState({ kind: "loading" });
    setPaging("idle");
    void listEvidencePeriods(access, controlId, null, AbortSignal.any([signal, AbortSignal.timeout(REQUEST_TIMEOUT_MS)])).then(
      (page) => {
        if (!signal.aborted) setState({ kind: "ready", periods: page.periods, nextBefore: page.nextBefore ?? null, revision: page.revision });
      },
      (failure: unknown) => {
        if (signal.aborted || onAccessError(failure)) return;
        setState({ kind: "error" });
      },
    );
    return () => controller.abort();
  }, [access, controlId, attempt, onAccessError]);

  async function loadOlder() {
    const signal = lifetime.current?.signal;
    if (!signal || signal.aborted || paging === "loading" || state.kind !== "ready" || state.nextBefore === null) return;
    setPaging("loading");
    try {
      const page = await listEvidencePeriods(access, controlId, state.nextBefore,
        AbortSignal.any([signal, AbortSignal.timeout(REQUEST_TIMEOUT_MS)]));
      if (signal.aborted) return;
      setState((current) => current.kind === "ready"
        ? { ...current, periods: [...current.periods, ...page.periods], nextBefore: page.nextBefore ?? null }
        : current);
      setPaging("idle");
    } catch (failure) {
      if (!signal.aborted && !onAccessError(failure)) setPaging("error");
    }
  }

  return { state, paging, loadOlder, retry: () => setAttempt((value) => value + 1) };
}
