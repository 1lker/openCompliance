import { useCallback, useEffect, useRef, useState } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import {
  ControlScopeError,
  createControl,
  listControls,
  type Control,
  type ControlDefinition,
} from "./transport";

type State =
  | { kind: "loading" | "error" | "unavailable" }
  | { kind: "ready"; controls: Control[]; nextBefore: string | null };

export function useControlRegister(access: WorkspaceAccess, onAccessChange: (error?: ApiError) => void) {
  const [state, setState] = useState<State>({ kind: "loading" });
  const [attempt, setAttempt] = useState(0);
  const [paging, setPaging] = useState<"idle" | "loading" | "error">("idle");
  const lifetime = useRef<AbortController | null>(null);
  const pendingPage = useRef(false);

  const handleAccessError = useCallback((failure: unknown) => {
    if (failure instanceof ControlScopeError) {
      lifetime.current?.abort();
      setState({ kind: "error" });
      return true;
    }
    if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) {
      lifetime.current?.abort();
      setState({ kind: "unavailable" });
      onAccessChange(failure);
      return true;
    }
    return false;
  }, [onAccessChange]);

  useEffect(() => {
    const controller = new AbortController();
    lifetime.current = controller;
    pendingPage.current = false;
    setState({ kind: "loading" });
    setPaging("idle");
    void listControls(access, null, AbortSignal.any([controller.signal, AbortSignal.timeout(10_000)])).then(
      (page) => {
        if (!controller.signal.aborted) setState({ kind: "ready", controls: page.controls, nextBefore: page.nextBefore });
      },
      (failure: unknown) => {
        if (controller.signal.aborted || handleAccessError(failure)) return;
        setState({ kind: failure instanceof ApiError && failure.status === 404 ? "unavailable" : "error" });
      },
    );
    return () => controller.abort();
  }, [access, attempt, handleAccessError]);

  async function loadOlder() {
    const signal = lifetime.current?.signal;
    if (!signal || signal.aborted || pendingPage.current || state.kind !== "ready" || !state.nextBefore) return;
    pendingPage.current = true;
    setPaging("loading");
    try {
      const page = await listControls(access, state.nextBefore, AbortSignal.any([signal, AbortSignal.timeout(10_000)]));
      if (signal.aborted) return;
      setState((current) => {
        if (current.kind !== "ready") return current;
        const ids = new Set(current.controls.map(({ id }) => id));
        return { kind: "ready", controls: [...current.controls, ...page.controls.filter(({ id }) => !ids.has(id))], nextBefore: page.nextBefore };
      });
      setPaging("idle");
    } catch (failure) {
      if (signal.aborted || handleAccessError(failure)) return;
      if (failure instanceof ApiError && failure.status === 404) {
        lifetime.current?.abort();
        setState({ kind: "unavailable" });
      } else {
        setPaging("error");
      }
    } finally {
      if (!signal.aborted) pendingPage.current = false;
    }
  }

  async function save(definition: ControlDefinition, requestId: string) {
    const signal = lifetime.current?.signal;
    if (!signal || signal.aborted) return;
    try {
      const control = await createControl(access, definition, requestId, AbortSignal.any([signal, AbortSignal.timeout(10_000)]));
      if (signal.aborted) return;
      setState((current) => current.kind === "ready" ? {
        ...current,
        controls: [control, ...current.controls.filter(({ id }) => id !== control.id)],
      } : current);
      return control;
    } catch (failure) {
      if (signal.aborted || handleAccessError(failure)) return;
      throw failure;
    }
  }

  return {
    state,
    paging,
    loadOlder,
    save,
    retry: () => setAttempt((value) => value + 1),
  };
}
