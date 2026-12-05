import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { matchesEvidenceTypeFilter, type EvidenceTypeFilter } from "./evidenceType";
import type { ReviewFilter } from "./reviewFilter";
import {
  CONTROL_REQUEST_TIMEOUT_MS,
  ControlScopeError,
  createControl,
  listControlRevisions,
  listControls,
  reviseControl,
  type Control,
  type ControlDefinition,
  type ControlWriteResult,
} from "./transport";

type State =
  | { kind: "loading" | "error" | "unavailable" }
  | {
    kind: "ready";
    controls: Control[];
    nextBefore: string | null;
    /** The revisions the server listed under the current filters, as `listedKey`. */
    listed: ReadonlySet<string>;
    /**
     * The revisions kept since the server last listed the register, as `listedKey`: written or read here,
     * and not yet known to match the filters. A read of the list that succeeds settles every one of them.
     */
    awaiting: ReadonlySet<string>;
  };

/** A control at one revision: a revision written after the list was read has not been listed. */
function listedKey(control: Control) {
  return `${control.id}:${control.revision}`;
}

function listedKeys(controls: readonly Control[]) {
  return new Set(controls.map(listedKey));
}

type ReceiptRefresh = { kind: "loading" | "error"; receipt: Control };

export function useControlRegister(
  access: WorkspaceAccess,
  onAccessChange: (error?: ApiError) => void,
  evidenceType?: EvidenceTypeFilter,
  reviewFilter?: ReviewFilter,
) {
  const reviewOwner = reviewFilter?.owner;
  const reviewState = reviewFilter?.review;
  const [state, setState] = useState<State>({ kind: "loading" });
  const [attempt, setAttempt] = useState(0);
  const [paging, setPaging] = useState<"idle" | "loading" | "error">("idle");
  /** Whether a read of the list after a write is in flight. */
  const [relisting, setRelisting] = useState(false);
  const [filtering, setFiltering] = useState(false);
  /** When the list was last read, once a re-read after a write has failed: the time the list on screen stands for. */
  const [staleSince, setStaleSince] = useState<string>();
  const readAt = useRef(new Date().toISOString());
  const loadedScope = useRef<{ access: WorkspaceAccess; attempt: number }>(undefined);
  const [receiptRefresh, setReceiptRefresh] = useState<ReceiptRefresh>();
  const lifetime = useRef<AbortController | null>(null);
  const pendingPage = useRef(false);
  const pendingReceipt = useRef(false);
  /** The latest read of the list after a write; a newer one ends it, and only the newest sets what the list shows. */
  const pendingRelist = useRef<AbortController | null>(null);

  const handleAccessError = useCallback((failure: unknown) => {
    if (failure instanceof ControlScopeError) {
      lifetime.current?.abort();
      setReceiptRefresh(undefined);
      setState({ kind: "error" });
      return true;
    }
    if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) {
      lifetime.current?.abort();
      setReceiptRefresh(undefined);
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
    pendingReceipt.current = false;
    setReceiptRefresh(undefined);
    // A new filter keeps the register around it; a new scope or a retry starts from nothing.
    const sameScope = loadedScope.current?.access === access && loadedScope.current.attempt === attempt;
    loadedScope.current = { access, attempt };
    setState((current) => (sameScope && current.kind === "ready" ? current : { kind: "loading" }));
    setFiltering(sameScope);
    setPaging("idle");
    setStaleSince(undefined);
    const review = reviewOwner && reviewState ? { owner: reviewOwner, review: reviewState } : undefined;
    void listControls(access, null, AbortSignal.any([controller.signal, AbortSignal.timeout(10_000)]), evidenceType, review).then(
      (page) => {
        if (controller.signal.aborted) return;
        readAt.current = new Date().toISOString();
        setState({ kind: "ready", controls: page.controls, nextBefore: page.nextBefore, listed: listedKeys(page.controls), awaiting: new Set() });
        setFiltering(false);
      },
      (failure: unknown) => {
        if (controller.signal.aborted) return;
        setFiltering(false);
        if (handleAccessError(failure)) return;
        setState({ kind: failure instanceof ApiError && failure.status === 404 ? "unavailable" : "error" });
      },
    );
    return () => controller.abort();
  }, [access, attempt, evidenceType, reviewOwner, reviewState, handleAccessError]);

  async function loadOlder() {
    const signal = lifetime.current?.signal;
    if (!signal || signal.aborted || pendingPage.current || state.kind !== "ready" || !state.nextBefore) return;
    pendingPage.current = true;
    setPaging("loading");
    try {
      const page = await listControls(access, state.nextBefore, AbortSignal.any([signal, AbortSignal.timeout(10_000)]), evidenceType, reviewFilter);
      if (signal.aborted) return;
      readAt.current = new Date().toISOString();
      setState((current) => {
        if (current.kind !== "ready") return current;
        const ids = new Set(current.controls.map(({ id }) => id));
        return {
          kind: "ready",
          controls: [...current.controls, ...page.controls.filter(({ id }) => !ids.has(id))],
          nextBefore: page.nextBefore,
          listed: new Set([...current.listed, ...listedKeys(page.controls)]),
          awaiting: current.awaiting,
        };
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

  /**
   * Keeps the latest revision of a control the register wrote or read, so its detail stays open;
   * the list shows it only while it matches the evidence type filter and, under the review filter,
   * once the server lists that revision, which `relist` asks for after every revision it keeps.
   */
  function rememberControl(control: Control) {
    setState((current) => {
      if (current.kind !== "ready") return current;
      const existing = current.controls.find(({ id }) => id === control.id);
      const awaiting = new Set([...current.awaiting, listedKey(control)]);
      if (!existing) return { ...current, controls: [control, ...current.controls], awaiting };
      if (existing.revision > control.revision) return current;
      return { ...current, controls: current.controls.map((item) => item.id === control.id ? control : item), awaiting };
    });
    void relist();
  }

  /**
   * Under the review filter, reads the first page again after a write: only the server knows
   * whether the written control still has a review in the filtered time state. The controls it
   * lists are shown at the revision it lists; a control it no longer lists stays for its open
   * detail but leaves the list. When the read fails, the list stays as it was shown, with the
   * time it was read, until a retry reads it again; only the revisions kept since that read, which
   * the server has not yet ruled on, join it. A read that a newer one has replaced changes nothing.
   */
  async function relist() {
    const scope = lifetime.current?.signal;
    if (!scope || scope.aborted || !reviewFilter) return;
    pendingRelist.current?.abort();
    const run = new AbortController();
    pendingRelist.current = run;
    setRelisting(true);
    const signal = AbortSignal.any([scope, run.signal]);
    try {
      const page = await listControls(access, null, AbortSignal.any([signal, AbortSignal.timeout(CONTROL_REQUEST_TIMEOUT_MS)]),
        evidenceType, reviewFilter);
      if (signal.aborted) return;
      readAt.current = new Date().toISOString();
      setStaleSince(undefined);
      setState((current) => {
        if (current.kind !== "ready") return current;
        const listed = new Map(page.controls.map((control) => [control.id, control]));
        const controls = current.controls.map((control) => {
          const read = listed.get(control.id);
          return read && read.revision >= control.revision ? read : control;
        });
        const known = new Set(current.controls.map(({ id }) => id));
        return {
          ...current,
          controls: [...controls, ...page.controls.filter(({ id }) => !known.has(id))],
          listed: new Set([...current.listed, ...listedKeys(page.controls)]),
          awaiting: new Set(),
        };
      });
    } catch (failure) {
      if (signal.aborted || handleAccessError(failure)) return;
      if (failure instanceof ApiError && failure.status === 404) {
        lifetime.current?.abort();
        setState({ kind: "unavailable" });
      } else {
        setStaleSince(readAt.current);
      }
    } finally {
      if (pendingRelist.current === run) {
        pendingRelist.current = null;
        setRelisting(false);
      }
    }
  }

  const recheckScope = useCallback(() => {
    lifetime.current?.abort();
    setReceiptRefresh(undefined);
    setState({ kind: "unavailable" });
    onAccessChange();
  }, [onAccessChange]);

  const handleHistoryError = useCallback((failure: unknown) => {
    if (handleAccessError(failure)) return true;
    if (failure instanceof ApiError && failure.status === 404) {
      recheckScope();
      return true;
    }
    return false;
  }, [handleAccessError, recheckScope]);

  async function readLatest(controlId: string, signal: AbortSignal): Promise<Control> {
    const page = await listControlRevisions(access, controlId, null, AbortSignal.any([signal, AbortSignal.timeout(10_000)]));
    const latest = page.revisions[0];
    if (!latest) throw new Error("Latest revision unavailable");
    return latest;
  }

  async function confirmWriteScope(controlId: string | undefined, signal: AbortSignal) {
    try {
      if (controlId) {
        const current = await readLatest(controlId, signal);
        if (!signal.aborted) rememberControl(current);
      } else {
        await listControls(access, null, AbortSignal.any([signal, AbortSignal.timeout(10_000)]));
      }
      return !signal.aborted;
    } catch (failure) {
      if (!signal.aborted && !handleHistoryError(failure)) recheckScope();
      return false;
    }
  }

  async function persist(
    operation: (signal: AbortSignal) => Promise<ControlWriteResult>,
    callerSignal: AbortSignal,
    controlId?: string,
  ) {
    const signal = operationSignal(callerSignal);
    if (!signal || signal.aborted) return;
    try {
      const result = await operation(AbortSignal.any([signal, AbortSignal.timeout(10_000)]));
      if (signal.aborted) return;
      if (result.status === 201) rememberControl(result.control);
      return result;
    } catch (failure) {
      if (signal.aborted || handleAccessError(failure)) return;
      if (failure instanceof ApiError && failure.status === 404 && !(await confirmWriteScope(controlId, signal))) return;
      throw failure;
    }
  }

  async function refreshReplayed(receipt: Control, onCurrent: (control: Control) => void) {
    const signal = lifetime.current?.signal;
    if (!signal || signal.aborted || pendingReceipt.current) return;
    pendingReceipt.current = true;
    setReceiptRefresh({ kind: "loading", receipt });
    try {
      const latest = await readLatest(receipt.id, signal);
      if (signal.aborted) return;
      if (latest.revision < receipt.revision) throw new Error("Latest revision is older than the saved receipt");
      rememberControl(latest);
      onCurrent(latest);
      setReceiptRefresh(undefined);
    } catch (failure) {
      if (!signal.aborted && !handleHistoryError(failure)) setReceiptRefresh({ kind: "error", receipt });
    } finally {
      if (!signal.aborted) pendingReceipt.current = false;
    }
  }

  async function loadLatest(control: Control, callerSignal: AbortSignal) {
    const signal = operationSignal(callerSignal);
    if (!signal || signal.aborted) return;
    try {
      const latest = await readLatest(control.id, signal);
      if (signal.aborted) return;
      if (latest.revision <= control.revision) throw new Error("Latest revision unavailable");
      rememberControl(latest);
      return latest;
    } catch (failure) {
      if (signal.aborted || handleHistoryError(failure)) return;
      throw failure;
    }
  }

  const reviewing = Boolean(reviewOwner && reviewState);
  const shown = useMemo<State>(() => (state.kind === "ready"
    ? {
      ...state,
      controls: state.controls.filter((control) => matchesEvidenceTypeFilter(control, evidenceType)
        && (!reviewing || state.listed.has(listedKey(control)) || (staleSince !== undefined && state.awaiting.has(listedKey(control))))),
    }
    : state), [state, evidenceType, reviewing, staleSince]);
  const findControl = useCallback(
    (id: string | undefined) => (state.kind === "ready" ? state.controls.find((control) => control.id === id) : undefined),
    [state],
  );

  return {
    state: shown,
    findControl,
    paging,
    filtering,
    receiptRefresh,
    refreshReplayed,
    loadOlder,
    save: (definition: ControlDefinition, requestId: string, signal: AbortSignal) =>
      persist((requestSignal) => createControl(access, definition, requestId, requestSignal), signal),
    revise: (control: Control, definition: ControlDefinition, requestId: string, signal: AbortSignal) =>
      persist((requestSignal) => reviseControl(access, control.id, control.revision, definition, requestId, requestSignal), signal, control.id),
    loadLatest,
    handleHistoryError,
    staleSince,
    relisting,
    retryRelist: () => {
      if (!pendingRelist.current) void relist();
    },
    retry: () => setAttempt((value) => value + 1),
  };
}
