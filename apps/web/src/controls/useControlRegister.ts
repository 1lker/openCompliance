import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { sessionScopeKey } from "../data/queryClient";
import { isProgramRecordId } from "../program-scope/transport";
import type { PersonRecord } from "../ui/Person";
import { matchesEvidenceTypeFilter } from "./evidenceType";
import { confirmWriteScope, readAfterReplay } from "./revisionWrites";
import {
  CONTROL_REQUEST_TIMEOUT_MS,
  ControlScopeError,
  createControl,
  listControlRevisions,
  listControlsPage,
  reviseControl,
  type Control,
  type ControlDefinition,
  type ControlListFilters,
  type ControlWriteResult,
} from "./transport";

type ReadyState = {
  kind: "ready";
  controls: Control[];
  nextBefore: string | null;
  hasMore: boolean;
  owners: PersonRecord[];
  /** The revisions the server listed under the current filters, as `listedKey`. */
  listed: ReadonlySet<string>;
  /**
   * The revisions kept since the server last listed the register, as `listedKey`: written or read here,
   * and not yet known to match the filters. A read of the list that succeeds settles every one of them.
   */
  awaiting: ReadonlySet<string>;
};

type State =
  | { kind: "loading" | "error" | "unavailable" }
  | ReadyState;

/** A control at one revision: a revision written after the list was read has not been listed. */
function listedKey(control: Control) {
  return `${control.id}:${control.revision}`;
}

function listedKeys(controls: readonly Control[]) {
  return new Set(controls.map(listedKey));
}

function mergeOwners(pageOwners: PersonRecord[], controls: Control[]): PersonRecord[] {
  if (pageOwners.length > 0) return pageOwners;
  const byId = new Map<string, PersonRecord>();
  for (const control of controls) {
    if (control.owner && !byId.has(control.owner.id)) byId.set(control.owner.id, control.owner);
  }
  return [...byId.values()].sort((left, right) => left.displayName.localeCompare(right.displayName) || left.id.localeCompare(right.id));
}

type ReceiptRefresh = { kind: "loading" | "error"; receipt: Control };

export function useControlRegister(
  access: WorkspaceAccess,
  onAccessChange: (error?: ApiError) => void,
  filters: ControlListFilters,
) {
  const { q, owner, review, applicability, evidenceCadence, sort, page } = filters;
  const [state, setState] = useState<State>({ kind: "loading" });
  const [attempt, setAttempt] = useState(0);
  /** Whether a read of the list after a write or a retry is in flight. */
  const [relisting, setRelisting] = useState(false);
  const [filtering, setFiltering] = useState(false);
  /** When the list was last read, once a refresh/page read failed: keeps the last loaded rows visible with Retry. */
  const [staleSince, setStaleSince] = useState<string>();
  const staleMode = useRef<"relist" | "page">("relist");
  const readAt = useRef(new Date().toISOString());
  const scopeKey = sessionScopeKey(access).join("\0");
  const accessRef = useRef(access);
  accessRef.current = access;
  const loadedScope = useRef<{ scopeKey: string; attempt: number }>(undefined);
  const [receiptRefresh, setReceiptRefresh] = useState<ReceiptRefresh>();
  const lifetime = useRef<AbortController | null>(null);
  const pendingReceipt = useRef(false);
  /** The latest read of the list after a write; a newer one ends it, and only the newest sets what the list shows. */
  const pendingRelist = useRef<AbortController | null>(null);

  const activeFilters = useMemo<ControlListFilters>(() => ({
    ...(q ? { q } : {}),
    ...(owner ? { owner } : {}),
    ...(review ? { review } : {}),
    ...(applicability ? { applicability } : {}),
    ...(evidenceCadence ? { evidenceCadence } : {}),
    ...(sort ? { sort } : {}),
    ...(page && page > 1 ? { page } : {}),
  }), [q, owner, review, applicability, evidenceCadence, sort, page]);

  // Only filters the server must evaluate (review time state, text search, sort order, later pages) need a server relist after writes.
  const needsServerRelist = Boolean(review || q || (sort && sort !== "newest") || (page && page > 1));

  const handleAccessError = useCallback((failure: unknown) => {
    if (failure instanceof ControlScopeError) {
      lifetime.current?.abort();
      setReceiptRefresh(undefined);
      setStaleSince(undefined);
      setState({ kind: "error" });
      return true;
    }
    if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) {
      lifetime.current?.abort();
      setReceiptRefresh(undefined);
      setStaleSince(undefined);
      setState({ kind: "unavailable" });
      onAccessChange(failure);
      return true;
    }
    return false;
  }, [onAccessChange]);

  useEffect(() => {
    const controller = new AbortController();
    lifetime.current = controller;
    pendingReceipt.current = false;
    pendingRelist.current?.abort();
    pendingRelist.current = null;
    setRelisting(false);
    setReceiptRefresh(undefined);
    // A new filter/sort/page keeps the register around it; a new scope or a hard retry starts from nothing.
    const currentAccess = accessRef.current;
    const sameScope = loadedScope.current?.scopeKey === scopeKey && loadedScope.current.attempt === attempt;
    loadedScope.current = { scopeKey, attempt };
    let hadReady = false;
    setState((current) => {
      hadReady = sameScope && current.kind === "ready";
      return hadReady ? current : { kind: "loading" };
    });
    setFiltering(sameScope);
    setStaleSince(undefined);
    void listControlsPage(currentAccess, activeFilters, AbortSignal.any([controller.signal, AbortSignal.timeout(CONTROL_REQUEST_TIMEOUT_MS)])).then(
      (result) => {
        if (controller.signal.aborted) return;
        readAt.current = new Date().toISOString();
        setStaleSince(undefined);
        setState({
          kind: "ready",
          controls: result.controls,
          nextBefore: result.nextBefore,
          hasMore: result.hasMore,
          owners: mergeOwners(result.owners, result.controls),
          listed: listedKeys(result.controls),
          awaiting: new Set(),
        });
        setFiltering(false);
      },
      (failure: unknown) => {
        if (controller.signal.aborted) return;
        setFiltering(false);
        if (handleAccessError(failure)) return;
        if (failure instanceof ApiError && failure.status === 404) {
          setState({ kind: "unavailable" });
          return;
        }
        // When we already had loaded rows (filter/sort/page refresh failed), keep those rows under the warning banner.
        setState((current) => {
          if (sameScope && current.kind === "ready") {
            staleMode.current = "page";
            setStaleSince(readAt.current);
            return current;
          }
          return { kind: "error" };
        });
      },
    );
    return () => controller.abort();
  }, [scopeKey, attempt, activeFilters, handleAccessError]);

  function operationSignal(callerSignal: AbortSignal) {
    const scopeSignal = lifetime.current?.signal;
    return scopeSignal && AbortSignal.any([scopeSignal, callerSignal]);
  }

  /**
   * Keeps the latest revision of a control the register wrote or read, so its peek stays open;
   * the list shows it only while it matches the active filters and, under server-evaluated filters,
   * once the server lists that revision, which `relist` asks for after every revision it keeps.
   */
  function rememberControl(control: Control) {
    setState((current) => {
      if (current.kind !== "ready") return current;
      const existing = current.controls.find(({ id }) => id === control.id);
      const awaiting = new Set([...current.awaiting, listedKey(control)]);
      const nextControls = !existing
        ? [control, ...current.controls]
        : existing.revision > control.revision
          ? current.controls
          : current.controls.map((item) => (item.id === control.id ? control : item));
      return {
        ...current,
        controls: nextControls,
        owners: current.owners.length > 0 ? current.owners : mergeOwners([], nextControls),
        awaiting,
      };
    });
    if (needsServerRelist) void relist("relist", true);
  }

  /**
   * Reads the current register page again from the server.
   * - `mode === "relist"`: merges with remembered controls so a control that left a filtered list stays
   *   in memory for its open peek without reappearing in the list.
   * - `mode === "page"`: replaces the page cleanly after a failed page/filter refresh retry.
   */
  async function relist(mode: "relist" | "page", supersede: boolean) {
    const scope = lifetime.current?.signal;
    if (!scope || scope.aborted) return;
    if (!supersede && pendingRelist.current) return;
    pendingRelist.current?.abort();
    const run = new AbortController();
    pendingRelist.current = run;
    setRelisting(true);
    const signal = AbortSignal.any([scope, run.signal]);
    try {
      const result = await listControlsPage(
        access,
        activeFilters,
        AbortSignal.any([signal, AbortSignal.timeout(CONTROL_REQUEST_TIMEOUT_MS)]),
      );
      if (signal.aborted) return;
      readAt.current = new Date().toISOString();
      setStaleSince(undefined);
      setState((current) => {
        if (current.kind !== "ready") return current;
        if (mode === "page") {
          return {
            kind: "ready",
            controls: result.controls,
            nextBefore: result.nextBefore,
            hasMore: result.hasMore,
            owners: mergeOwners(result.owners, result.controls),
            listed: listedKeys(result.controls),
            awaiting: new Set(),
          };
        }
        const listed = new Map(result.controls.map((control) => [control.id, control]));
        const controls = current.controls.map((control) => {
          const read = listed.get(control.id);
          return read && read.revision >= control.revision ? read : control;
        });
        const known = new Set(current.controls.map(({ id }) => id));
        const merged = [...controls, ...result.controls.filter(({ id }) => !known.has(id))];
        return {
          ...current,
          controls: merged,
          nextBefore: result.nextBefore,
          hasMore: result.hasMore,
          owners: result.owners.length > 0 ? result.owners : mergeOwners(current.owners, merged),
          listed: new Set([...current.listed, ...listedKeys(result.controls)]),
          awaiting: new Set(),
        };
      });
    } catch (failure) {
      if (signal.aborted || handleAccessError(failure)) return;
      if (failure instanceof ApiError && failure.status === 404) {
        lifetime.current?.abort();
        setState({ kind: "unavailable" });
      } else {
        staleMode.current = mode;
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
    setStaleSince(undefined);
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
    const result = await listControlRevisions(access, controlId, null, AbortSignal.any([signal, AbortSignal.timeout(CONTROL_REQUEST_TIMEOUT_MS)]));
    const latest = result.revisions[0];
    if (!latest) throw new Error("Latest revision unavailable");
    return latest;
  }

  function confirmScope(controlId: string | undefined, signal: AbortSignal) {
    const onLost = (failure: unknown) => { if (!handleHistoryError(failure)) recheckScope(); };
    return controlId
      ? confirmWriteScope((readSignal) => readLatest(controlId, readSignal), signal, { onRead: rememberControl, onLost })
      : confirmWriteScope((readSignal) => listControlsPage(access, {}, AbortSignal.any([readSignal, AbortSignal.timeout(CONTROL_REQUEST_TIMEOUT_MS)])), signal, { onLost });
  }

  async function persist(
    operation: (signal: AbortSignal) => Promise<ControlWriteResult>,
    callerSignal: AbortSignal,
    controlId?: string,
  ) {
    const signal = operationSignal(callerSignal);
    if (!signal || signal.aborted) return;
    try {
      const result = await operation(AbortSignal.any([signal, AbortSignal.timeout(CONTROL_REQUEST_TIMEOUT_MS)]));
      if (signal.aborted) return;
      if (result.status === 201) rememberControl(result.control);
      return result;
    } catch (failure) {
      if (signal.aborted || handleAccessError(failure)) return;
      if (failure instanceof ApiError && failure.status === 404 && !(await confirmScope(controlId, signal))) return;
      throw failure;
    }
  }

  async function refreshReplayed(receipt: Control, onCurrent: (control: Control) => void) {
    const signal = lifetime.current?.signal;
    if (!signal || signal.aborted || pendingReceipt.current) return;
    pendingReceipt.current = true;
    setReceiptRefresh({ kind: "loading", receipt });
    try {
      const latest = await readAfterReplay((readSignal) => readLatest(receipt.id, readSignal), receipt, signal);
      if (signal.aborted) return;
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

  const shown = useMemo<State>(() => (state.kind === "ready"
    ? {
      ...state,
      controls: state.controls.filter((control) => matchesEvidenceTypeFilter(control, evidenceCadence)
        && (!applicability || control.applicability === applicability)
        && (!owner || control.ownerMemberId === owner)
        && (!needsServerRelist || state.listed.has(listedKey(control)) || (staleSince !== undefined && state.awaiting.has(listedKey(control))))),
    }
    : state), [state, evidenceCadence, applicability, owner, needsServerRelist, staleSince]);

  const findControl = useCallback(
    (id: string | undefined) => (state.kind === "ready" ? state.controls.find((control) => control.id === id) : undefined),
    [state],
  );

  return {
    state: shown,
    findControl,
    filtering,
    receiptRefresh,
    refreshReplayed,
    save: (definition: ControlDefinition, requestId: string, signal: AbortSignal) =>
      persist((requestSignal) => createControl(access, definition, requestId, requestSignal), signal),
    revise: (control: Control, definition: ControlDefinition, requestId: string, signal: AbortSignal) =>
      persist((requestSignal) => reviseControl(access, control.id, control.revision, definition, requestId, requestSignal), signal, control.id),
    loadLatest,
    rememberControl,
    handleHistoryError,
    staleSince,
    relisting,
    retryRelist: () => void relist(staleMode.current, false),
    retry: () => setAttempt((value) => value + 1),
  };
}

export type PeekedControlState =
  | { kind: "closed" }
  | { kind: "invalid" }
  | { kind: "loading" }
  | { kind: "unavailable" }
  | { kind: "error"; onRetry: () => void }
  | { kind: "ready"; control: Control };

/**
 * Resolves the control named by `peek=control:<id>`: uses the loaded register row immediately when present,
 * and falls back to reading its latest revision when the URL names a control outside the current page.
 */
export function usePeekedControl(
  access: WorkspaceAccess,
  peek: { kind: "valid"; id: string } | { kind: "invalid" } | undefined,
  inList: Control | undefined,
  listReady: boolean,
  onAccessChange: (error?: ApiError) => void,
): PeekedControlState {
  const [fetched, setFetched] = useState<{ id: string; status: "loading" | "ready" | "unavailable" | "error"; control?: Control }>();
  const [attempt, setAttempt] = useState(0);
  const scopeKey = sessionScopeKey(access).join("\0");
  const accessRef = useRef(access);
  accessRef.current = access;
  const peekId = peek?.kind === "valid" ? peek.id : undefined;

  useEffect(() => {
    if (!peekId || inList || !listReady) return;
    if (!isProgramRecordId(peekId)) return;
    const controller = new AbortController();
    setFetched({ id: peekId, status: "loading" });
    void listControlRevisions(
      accessRef.current,
      peekId,
      null,
      AbortSignal.any([controller.signal, AbortSignal.timeout(CONTROL_REQUEST_TIMEOUT_MS)]),
    ).then(
      (result) => {
        if (controller.signal.aborted) return;
        const latest = result.revisions[0];
        if (!latest || latest.id !== peekId) {
          setFetched({ id: peekId, status: "unavailable" });
          return;
        }
        setFetched({ id: peekId, status: "ready", control: latest });
      },
      (failure: unknown) => {
        if (controller.signal.aborted) return;
        if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) {
          setFetched({ id: peekId, status: "unavailable" });
          onAccessChange(failure);
          return;
        }
        const unavailable = failure instanceof ControlScopeError
          || (failure instanceof ApiError && (failure.status === 400 || failure.status === 404));
        setFetched({ id: peekId, status: unavailable ? "unavailable" : "error" });
      },
    );
    return () => controller.abort();
  }, [scopeKey, peekId, inList, listReady, attempt, onAccessChange]);

  if (!peek) return { kind: "closed" };
  if (peek.kind === "invalid") return { kind: "invalid" };
  if (inList) return { kind: "ready", control: inList };
  if (!listReady) return { kind: "loading" };
  if (!fetched || fetched.id !== peek.id || fetched.status === "loading") return { kind: "loading" };
  if (fetched.status === "ready" && fetched.control) return { kind: "ready", control: fetched.control };
  if (fetched.status === "error") return { kind: "error", onRetry: () => setAttempt((value) => value + 1) };
  return { kind: "unavailable" };
}
