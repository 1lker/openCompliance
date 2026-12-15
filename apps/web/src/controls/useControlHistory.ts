import { useEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { withRequestTimeout } from "../shared/timeouts";
import { listControlRevisions, type ControlRevision } from "./transport";

type State =
  | { kind: "loading" | "error" }
  | { kind: "ready"; revisions: ControlRevision[]; nextBefore: string | null };

export function useControlHistory(
  access: WorkspaceAccess,
  controlId: string,
  onAccessError: (failure: unknown) => boolean,
) {
  const [state, setState] = useState<State>({ kind: "loading" });
  const [attempt, setAttempt] = useState(0);
  const [paging, setPaging] = useState<"idle" | "loading" | "error">("idle");
  const lifetime = useRef<AbortController | null>(null);
  const pending = useRef(false);

  useEffect(() => {
    const controller = new AbortController();
    const { signal } = controller;
    lifetime.current = controller;
    setState({ kind: "loading" });
    pending.current = false;
    setPaging("idle");
    void listControlRevisions(access, controlId, null, withRequestTimeout(signal)).then(
      (page) => {
        if (!signal.aborted) setState({ kind: "ready", revisions: page.revisions, nextBefore: page.nextBefore });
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
    if (!signal || signal.aborted || pending.current || state.kind !== "ready" || state.nextBefore === null) return;
    pending.current = true;
    setPaging("loading");
    try {
      const page = await listControlRevisions(access, controlId, state.nextBefore, withRequestTimeout(signal));
      if (signal.aborted) return;
      setState((current) => {
        if (current.kind !== "ready") return current;
        const seen = new Set(current.revisions.map(({ revision }) => revision));
        return { kind: "ready", revisions: [...current.revisions, ...page.revisions.filter(({ revision }) => !seen.has(revision))], nextBefore: page.nextBefore };
      });
      setPaging("idle");
    } catch (failure) {
      if (!signal.aborted && !onAccessError(failure)) setPaging("error");
    } finally {
      if (!signal.aborted) pending.current = false;
    }
  }

  return {
    state,
    paging,
    loadOlder,
    retry: () => setAttempt((value) => value + 1),
  };
}
