import { useCallback, useEffect, useRef, useState } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import {
  ControlScopeError,
  createControl,
  listControlRevisions,
  listControls,
  reviseControl,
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

  function operationSignal(callerSignal: AbortSignal) {
    const scopeSignal = lifetime.current?.signal;
    return scopeSignal && AbortSignal.any([scopeSignal, callerSignal]);
  }

  function rememberControl(control: Control) {
    setState((current) => {
      if (current.kind !== "ready") return current;
      const existing = current.controls.find(({ id }) => id === control.id);
      if (!existing) return { ...current, controls: [control, ...current.controls] };
      if (existing.revision > control.revision) return current;
      return { ...current, controls: current.controls.map((item) => item.id === control.id ? control : item) };
    });
  }

  async function persist(operation: (signal: AbortSignal) => Promise<Control>, callerSignal: AbortSignal) {
    const signal = operationSignal(callerSignal);
    if (!signal || signal.aborted) return;
    try {
      const control = await operation(AbortSignal.any([signal, AbortSignal.timeout(10_000)]));
      if (signal.aborted) return;
      rememberControl(control);
      return control;
    } catch (failure) {
      if (signal.aborted || handleAccessError(failure)) return;
      throw failure;
    }
  }

  const handleHistoryError = useCallback((failure: unknown) => {
    if (handleAccessError(failure)) return true;
    if (failure instanceof ApiError && failure.status === 404) {
      lifetime.current?.abort();
      setState({ kind: "unavailable" });
      onAccessChange();
      return true;
    }
    return false;
  }, [handleAccessError, onAccessChange]);

  async function loadLatest(control: Control, callerSignal: AbortSignal) {
    const signal = operationSignal(callerSignal);
    if (!signal || signal.aborted) return;
    try {
      const page = await listControlRevisions(access, control.id, null, AbortSignal.any([signal, AbortSignal.timeout(10_000)]));
      if (signal.aborted) return;
      const latest = page.revisions[0];
      if (!latest || latest.revision <= control.revision) throw new Error("Latest revision unavailable");
      rememberControl(latest);
      return latest;
    } catch (failure) {
      if (signal.aborted || handleHistoryError(failure)) return;
      throw failure;
    }
  }

  return {
    state,
    paging,
    loadOlder,
    save: (definition: ControlDefinition, requestId: string, signal: AbortSignal) =>
      persist((requestSignal) => createControl(access, definition, requestId, requestSignal), signal),
    revise: (control: Control, definition: ControlDefinition, requestId: string, signal: AbortSignal) =>
      persist((requestSignal) => reviseControl(access, control.id, control.revision, definition, requestId, requestSignal), signal),
    loadLatest,
    handleHistoryError,
    retry: () => setAttempt((value) => value + 1),
  };
}
