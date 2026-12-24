import { useTranslation } from "react-i18next";
import { useQueryClient, type QueryClient, type QueryKey } from "@tanstack/react-query";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { controlReviewKeys } from "../control-reviews/queries";
import { evidenceItemKeys } from "../evidence-items/queryKeys";
import { policyLinkKeys } from "../policies/queries";
import { isProgramRecordId } from "../program-scope/transport";
import { sessionScopeKey } from "../shared/access";
import { ApiError } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import type { PersonRecord } from "../ui/Person";
import { matchesEvidenceTypeFilter } from "./evidenceType";
import { confirmWriteScope, readAfterReplay } from "./revisionWrites";
import {
  ControlScopeError,
  createControl,
  listControlRevisions,
  listControlsPage,
  reviseControl,
  type Control,
  type ControlDefinition,
  type ControlFramework,
  type ControlListFilters,
  type ControlPage,
  type ControlWriteResult,
} from "./transport";
import { closeAfterRefusal, onSessionEndReleased } from "../ui/overlay/formAuthGuard";

/** Query keys for cached Controls register pages and control peeks, scoped to the verified session. */
export const controlRegisterKeys = {
  all: (access: WorkspaceAccess) => ["controls-register", ...sessionScopeKey(access)] as const,
  page: (access: WorkspaceAccess, filters: ControlListFilters) =>
    [...controlRegisterKeys.all(access), filters] as const,
  /** The pages after the first, read to group the whole register by health (`useRemainingControlPages`). */
  remainingPages: (access: WorkspaceAccess) => ["controls-register-remaining", ...sessionScopeKey(access)] as const,
  remaining: (access: WorkspaceAccess, filters: ControlListFilters | null, totalCount: number) =>
    [...controlRegisterKeys.remainingPages(access), filters, totalCount] as const,
  peeks: (access: WorkspaceAccess) => ["control-peek", ...sessionScopeKey(access)] as const,
  peek: (access: WorkspaceAccess, controlId: string) =>
    [...controlRegisterKeys.peeks(access), controlId] as const,
};

/**
 * Clears cached views whose rows a control or control-evidence write can change:
 * register pages (including freshness, owner, and review schedule columns) and the later pages read to group
 * the register, cached control peeks, inactive review/evidence-item caches, and policy link control choices.
 */
export function invalidateControlData(
  queryClient: QueryClient,
  access: WorkspaceAccess,
  options?: { preserveRegisterPageKey?: QueryKey },
) {
  if (options?.preserveRegisterPageKey) {
    const preservedHash = JSON.stringify(options.preserveRegisterPageKey);
    queryClient.removeQueries({
      queryKey: controlRegisterKeys.all(access),
      predicate: (query) => JSON.stringify(query.queryKey) !== preservedHash,
    });
  } else {
    queryClient.removeQueries({ queryKey: controlRegisterKeys.all(access) });
  }
  // Read again in place: the groups keep their rows until the new pages arrive.
  void queryClient.invalidateQueries({ queryKey: controlRegisterKeys.remainingPages(access) });
  queryClient.removeQueries({ queryKey: controlRegisterKeys.peeks(access), type: "inactive" });
  void queryClient.invalidateQueries({ queryKey: controlRegisterKeys.peeks(access), type: "active" });
  queryClient.removeQueries({ queryKey: controlReviewKeys.all(access), type: "inactive" });
  void queryClient.invalidateQueries({ queryKey: controlReviewKeys.all(access), type: "active" });
  queryClient.removeQueries({ queryKey: evidenceItemKeys.all(access), type: "inactive" });
  // An open control's page counts its checks and speaks its state from this read.
  void queryClient.invalidateQueries({ queryKey: evidenceItemKeys.everyTests(access), type: "active" });
  void queryClient.invalidateQueries({ queryKey: policyLinkKeys.controlChoices(access), exact: true });
}

type ReadyState = {
  kind: "ready";
  controls: Control[];
  /** Latest known revisions written or read in this view, so an open peek stays current even when off-page. */
  remembered: ReadonlyMap<string, Control>;
  nextBefore: string | null;
  hasMore: boolean;
  totalCount: number;
  owners: PersonRecord[];
  frameworks: ControlFramework[];
  /** The revisions the server listed under the current filters, as `listedKey`. */
  listed: ReadonlySet<string>;
  /**
   * The revisions kept since the server last listed the register, as `listedKey`: written or read here,
   * and not yet known to match the filters. Kept visible while relisting or on a failed refresh, and cleared
   * once a server read of the list succeeds.
   */
  awaiting: ReadonlySet<string>;
};

type State =
  | { kind: "loading" | "unavailable" }
  | { kind: "error"; reference?: string }
  | ReadyState;

/** A control at one revision: a revision written after the list was read has not been listed. */
function listedKey(control: Control) {
  return `${control.id}:${control.revision}`;
}

function listedKeys(controls: readonly Control[]) {
  return new Set(controls.map(listedKey));
}

function mergeOwners(baseOwners: readonly PersonRecord[], controls: readonly Control[]): PersonRecord[] {
  const byId = new Map<string, PersonRecord>();
  for (const person of baseOwners) byId.set(person.id, person);
  for (const control of controls) {
    if (control.owner) byId.set(control.owner.id, control.owner);
  }
  return [...byId.values()].sort((left, right) => left.displayName.localeCompare(right.displayName) || left.id.localeCompare(right.id));
}

function readyStateFromPage(result: ControlPage): ReadyState {
  return {
    kind: "ready",
    controls: result.controls,
    remembered: new Map(),
    nextBefore: result.nextBefore,
    hasMore: result.hasMore,
    totalCount: result.totalCount,
    owners: mergeOwners(result.owners, result.controls),
    frameworks: result.frameworks,
    listed: listedKeys(result.controls),
    awaiting: new Set(),
  };
}

type ReceiptRefresh = { kind: "loading" | "error"; receipt: Control };

export function useControlRegister(
  access: WorkspaceAccess,
  onAccessChange: (error?: ApiError) => void,
  filters: ControlListFilters | null,
) {
  const { t } = useTranslation("controls-frameworks");
  const { q, framework, owner, review, applicability, includeRetired, evidenceCadence, freshness, sort, page } = filters ?? {};
  const enabled = filters !== null;
  const queryClient = useQueryClient();
  const activeFilters = useMemo<ControlListFilters | null>(() => (enabled ? {
    ...(q ? { q } : {}),
    ...(framework ? { framework } : {}),
    ...(owner ? { owner } : {}),
    ...(review ? { review } : {}),
    ...(applicability ? { applicability } : {}),
    ...(includeRetired ? { includeRetired } : {}),
    ...(evidenceCadence ? { evidenceCadence } : {}),
    ...(freshness ? { freshness } : {}),
    ...(sort ? { sort } : {}),
    ...(page && page > 1 ? { page } : {}),
  } : null), [enabled, q, framework, owner, review, applicability, includeRetired, evidenceCadence, freshness, sort, page]);
  const [state, setState] = useState<State>(() => {
    if (!activeFilters) return { kind: "loading" };
    const cached = queryClient.getQueryData<ControlPage>(controlRegisterKeys.page(access, activeFilters));
    return cached ? readyStateFromPage(cached) : { kind: "loading" };
  });
  const [attempt, setAttempt] = useState(0);
  /** Whether a read of the list after a write or a retry is in flight. */
  const [relisting, setRelisting] = useState(false);
  const [filtering, setFiltering] = useState(false);
  /** When the list was last read, once a refresh/page read failed: keeps the last loaded rows visible with Retry. */
  const [staleSince, setStaleSince] = useState<string>();
  const staleMode = useRef<"relist" | "page">("relist");
  const initialCachedUpdatedAt = activeFilters
    ? queryClient.getQueryState(controlRegisterKeys.page(access, activeFilters))?.dataUpdatedAt
    : undefined;
  const readAt = useRef(
    new Date(initialCachedUpdatedAt && initialCachedUpdatedAt > 0 ? initialCachedUpdatedAt : Date.now()).toISOString(),
  );
  const scopeKey = sessionScopeKey(access).join("\0");
  const accessRef = useRef(access);
  accessRef.current = access;
  const stateKindRef = useRef(state.kind);
  stateKindRef.current = state.kind;
  const loadedScope = useRef<{ scopeKey: string; attempt: number }>(undefined);
  /** The filters last asked for. A new set counts as filtering from its first render, before the effect starts the read. */
  const requestedFilters = useRef<ControlListFilters>(undefined);
  const isChanging = requestedFilters.current !== undefined && activeFilters !== null && requestedFilters.current !== activeFilters;
  const [receiptRefresh, setReceiptRefresh] = useState<ReceiptRefresh>();
  const lifetime = useRef<AbortController | null>(null);
  const pendingReceipt = useRef(false);
  /** The latest read of the list after a write; a newer one ends it, and only the newest sets what the list shows. */
  const pendingRelist = useRef<AbortController | null>(null);
  /** Control IDs updated out-of-band (bulk owner reassignment) whose remembered snapshots must refresh on relist. */
  const pendingEvictIds = useRef<Set<string>>(new Set());

  // Only filters the server must evaluate (review time state, evidence state, framework mapping, text search, sort order, later pages) need a server relist after writes.
  const needsServerRelist = Boolean(framework || review || freshness || q || (sort && sort !== "newest") || (page && page > 1));

  /** A read was refused while an open form is kept for the sign-in, so the list still waits for its rows. */
  const isReadHeld = useRef(false);
  useEffect(() => onSessionEndReleased(() => {
    if (!isReadHeld.current) return;
    isReadHeld.current = false;
    if (stateKindRef.current === "loading") setAttempt((current) => current + 1);
  }), []);

  const handleAccessError = useCallback((failure: unknown) => {
    if (failure instanceof ControlScopeError) {
      lifetime.current?.abort();
      queryClient.removeQueries({ queryKey: controlRegisterKeys.all(accessRef.current) });
      setReceiptRefresh(undefined);
      setStaleSince(undefined);
      setState({ kind: "error" });
      return true;
    }
    if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) {
      onAccessChange(failure);
      isReadHeld.current = !closeAfterRefusal(failure, () => {
        lifetime.current?.abort();
        queryClient.removeQueries({ queryKey: controlRegisterKeys.all(accessRef.current) });
        setReceiptRefresh(undefined);
        setStaleSince(undefined);
        setState({ kind: "unavailable" });
      });
      return true;
    }
    return false;
  }, [onAccessChange, queryClient]);

  useEffect(() => {
    if (!activeFilters) {
      lifetime.current = null;
      pendingReceipt.current = false;
      pendingRelist.current?.abort();
      pendingRelist.current = null;
      pendingEvictIds.current.clear();
      setRelisting(false);
      setFiltering(false);
      setReceiptRefresh(undefined);
      setStaleSince(undefined);
      setState({ kind: "loading" });
      return;
    }
    const controller = new AbortController();
    lifetime.current = controller;
    pendingReceipt.current = false;
    pendingRelist.current?.abort();
    pendingRelist.current = null;
    pendingEvictIds.current.clear();
    setRelisting(false);
    setReceiptRefresh(undefined);
    // A new filter/sort/page keeps the register around it; returning to a cached page shows it at once and refreshes in the background.
    const currentAccess = accessRef.current;
    const pageKey = controlRegisterKeys.page(currentAccess, activeFilters);
    const cachedPage = queryClient.getQueryData<ControlPage>(pageKey);
    const cachedUpdatedAt = cachedPage !== undefined ? queryClient.getQueryState(pageKey)?.dataUpdatedAt : undefined;
    const sameScope = loadedScope.current?.scopeKey === scopeKey && loadedScope.current.attempt === attempt;
    loadedScope.current = { scopeKey, attempt };
    requestedFilters.current = activeFilters;
    if (!sameScope && cachedUpdatedAt && cachedUpdatedAt > 0) {
      readAt.current = new Date(cachedUpdatedAt).toISOString();
    }
    setState((current) => (
      sameScope && current.kind === "ready"
        ? current
        : cachedPage
          ? readyStateFromPage(cachedPage)
          : { kind: "loading" }
    ));
    setFiltering(sameScope);
    setStaleSince(undefined);
    void listControlsPage(currentAccess, activeFilters, withRequestTimeout(controller.signal)).then(
      (result) => {
        if (controller.signal.aborted) return;
        readAt.current = new Date().toISOString();
        queryClient.setQueryData<ControlPage>(pageKey, result);
        setStaleSince(undefined);
        setState(readyStateFromPage(result));
        setFiltering(false);
      },
      (failure: unknown) => {
        if (controller.signal.aborted) return;
        setFiltering(false);
        if (handleAccessError(failure)) return;
        if (failure instanceof ApiError && failure.status === 404) {
          queryClient.removeQueries({ queryKey: pageKey, exact: true });
          setState({ kind: "unavailable" });
          return;
        }
        // When we already had loaded rows (filter/sort/page or cached revisit refresh failed), keep those rows under the warning banner.
        if ((sameScope || cachedPage !== undefined) && stateKindRef.current === "ready") {
          staleMode.current = "page";
          setStaleSince(readAt.current);
          return;
        }
        setState({ kind: "error", reference: failure instanceof ApiError ? failure.requestId : undefined });
      },
    );
    return () => controller.abort();
  }, [scopeKey, attempt, activeFilters, handleAccessError, queryClient]);

  function operationSignal(callerSignal: AbortSignal) {
    const scopeSignal = lifetime.current?.signal;
    return scopeSignal && AbortSignal.any([scopeSignal, callerSignal]);
  }

  /**
   * Keeps the latest revision of a control the register wrote or read, so its peek stays open;
   * the list shows it only while it matches the active filters and, under server-evaluated filters,
   * once the server lists that revision, which `relist` asks for after every revision it keeps.
   */
  function rememberControl(control: Control, { insert = false }: { insert?: boolean } = {}) {
    setState((current) => {
      if (current.kind !== "ready") return current;
      const priorRemembered = current.remembered.get(control.id);
      const nextRemembered = new Map(current.remembered);
      if (!priorRemembered || control.revision >= priorRemembered.revision) {
        nextRemembered.set(control.id, control);
      }
      const existing = current.controls.find(({ id }) => id === control.id);
      const awaiting = new Set([...current.awaiting, listedKey(control)]);
      const nextControls = existing
        ? (existing.revision > control.revision
          ? current.controls
          : current.controls.map((item) => (item.id === control.id ? control : item)))
        : (insert ? [control, ...current.controls] : current.controls);
      const nextTotalCount = !existing && insert ? current.totalCount + 1 : current.totalCount;
      return {
        ...current,
        controls: nextControls,
        totalCount: nextTotalCount,
        remembered: nextRemembered,
        owners: control.owner ? mergeOwners(current.owners, [control]) : current.owners,
        awaiting,
      };
    });
    if (activeFilters && !needsServerRelist) {
      const activePageKey = controlRegisterKeys.page(access, activeFilters);
      queryClient.setQueryData<ControlPage>(activePageKey, (current) => {
        if (!current) return current;
        const existing = current.controls.find(({ id }) => id === control.id);
        const nextControls = existing
          ? (existing.revision > control.revision
            ? current.controls
            : current.controls.map((item) => (item.id === control.id ? control : item)))
          : (insert ? [control, ...current.controls] : current.controls);
        return {
          ...current,
          controls: nextControls,
          totalCount: !existing && insert ? current.totalCount + 1 : current.totalCount,
          owners: control.owner ? mergeOwners(current.owners, [control]) : current.owners,
        };
      });
      invalidateControlData(queryClient, access, { preserveRegisterPageKey: activePageKey });
    } else {
      invalidateControlData(queryClient, access);
    }
    if (needsServerRelist) void relist("relist", true);
  }

  /**
   * Reads the current register page again from the server.
   * - `mode === "relist"`: adopts the server's sorted order and page membership while retaining remembered
   *   off-page controls separately so an open peek stays current without corrupting row order or page length.
   * - `mode === "page"`: replaces the page cleanly after a failed page/filter refresh retry.
   */
  async function relist(mode: "relist" | "page", supersede: boolean) {
    const scope = lifetime.current?.signal;
    if (!scope || scope.aborted || !activeFilters) return;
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
        withRequestTimeout(signal),
      );
      if (signal.aborted) return;
      readAt.current = new Date().toISOString();
      queryClient.setQueryData<ControlPage>(controlRegisterKeys.page(access, activeFilters), result);
      setStaleSince(undefined);
      const evict = pendingEvictIds.current.size > 0 ? new Set(pendingEvictIds.current) : undefined;
      pendingEvictIds.current.clear();
      setState((current) => {
        if (current.kind !== "ready") return current;
        if (mode === "page") {
          return {
            kind: "ready",
            controls: result.controls,
            remembered: new Map(),
            nextBefore: result.nextBefore,
            hasMore: result.hasMore,
            totalCount: result.totalCount,
            owners: mergeOwners(result.owners, result.controls),
            frameworks: result.frameworks,
            listed: listedKeys(result.controls),
            awaiting: new Set(),
          };
        }
        const nextRemembered = new Map(current.remembered);
        if (evict) {
          for (const id of evict) nextRemembered.delete(id);
        }
        for (const control of result.controls) {
          const prior = nextRemembered.get(control.id);
          if (!prior || control.revision >= prior.revision) {
            nextRemembered.set(control.id, control);
          }
        }
        const controls = result.controls.map((control) => {
          const prior = nextRemembered.get(control.id);
          return prior && prior.revision > control.revision ? prior : control;
        });
        return {
          kind: "ready",
          controls,
          remembered: nextRemembered,
          nextBefore: result.nextBefore,
          hasMore: result.hasMore,
          totalCount: result.totalCount,
          owners: mergeOwners(
            result.owners.length > 0 ? result.owners : current.owners,
            [...controls, ...nextRemembered.values()],
          ),
          frameworks: result.frameworks.length > 0 ? result.frameworks : current.frameworks,
          listed: listedKeys(controls),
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
    const result = await listControlRevisions(access, controlId, null, withRequestTimeout(signal));
    const latest = result.revisions[0];
    if (!latest) throw new Error(t("latestRevisionUnavailable"));
    return latest;
  }

  function confirmScope(controlId: string | undefined, signal: AbortSignal) {
    const onLost = (failure: unknown) => { if (!handleHistoryError(failure)) recheckScope(); };
    return controlId
      ? confirmWriteScope((readSignal) => readLatest(controlId, readSignal), signal, { onRead: rememberControl, onLost })
      : confirmWriteScope((readSignal) => listControlsPage(access, {}, withRequestTimeout(readSignal)), signal, { onLost });
  }

  async function persist(
    operation: (signal: AbortSignal) => Promise<ControlWriteResult>,
    callerSignal: AbortSignal,
    controlId?: string,
  ) {
    const signal = operationSignal(callerSignal);
    if (!signal || signal.aborted) return;
    try {
      const result = await operation(withRequestTimeout(signal));
      if (signal.aborted) return;
      if (result.status === 201) rememberControl(result.control, { insert: controlId === undefined });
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
      rememberControl(latest, { insert: receipt.revision === 1 });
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
      if (latest.revision <= control.revision) throw new Error(t("latestRevisionUnavailable"));
      rememberControl(latest);
      return latest;
    } catch (failure) {
      if (signal.aborted || handleHistoryError(failure)) return;
      throw failure;
    }
  }

  const shown = useMemo<State>(() => {
    if (state.kind !== "ready") return state;
    const filteredControls = state.controls.filter((control) => matchesEvidenceTypeFilter(control, evidenceCadence)
      && (!applicability || control.applicability === applicability)
      && (!owner || control.ownerMemberId === owner)
      && (!needsServerRelist || state.listed.has(listedKey(control)) || state.awaiting.has(listedKey(control))));
    const removed = state.controls.length - filteredControls.length;
    return {
      ...state,
      controls: filteredControls,
      totalCount: Math.max(filteredControls.length, state.totalCount - removed),
    };
  }, [state, evidenceCadence, applicability, owner, needsServerRelist]);

  const findControl = useCallback(
    (id: string | undefined) => {
      if (!id || state.kind !== "ready") return undefined;
      return state.controls.find((control) => control.id === id) ?? state.remembered.get(id);
    },
    [state],
  );

  return {
    state: shown,
    findControl,
    filtering: filtering || isChanging,
    receiptRefresh,
    refreshReplayed,
    save: (definition: ControlDefinition, requestId: string, signal: AbortSignal, reviewIntervalMonths?: number | null) =>
      persist((requestSignal) => createControl(access, definition, requestId, requestSignal, reviewIntervalMonths), signal),
    revise: (control: Control, definition: ControlDefinition, requestId: string, signal: AbortSignal) =>
      persist((requestSignal) => reviseControl(access, control.id, control.revision, definition, requestId, requestSignal), signal, control.id),
    loadLatest,
    rememberControl,
    handleHistoryError,
    staleSince,
    relisting,
    refreshAfterBulk: (controlIds: readonly string[]) => {
      for (const id of controlIds) pendingEvictIds.current.add(id);
      invalidateControlData(queryClient, access);
      void relist("relist", true);
    },
    retryRelist: () => void relist(staleMode.current, false),
    retry: () => setAttempt((value) => value + 1),
  };
}

export type PeekedControlRefreshFailure = {
  loadedAt?: number;
  onRetry: () => void;
  isRetrying?: boolean;
};

export type PeekedControlState =
  | { kind: "closed" }
  | { kind: "invalid" }
  | { kind: "loading" }
  | { kind: "unavailable" }
  | { kind: "error"; onRetry: () => void }
  | { kind: "ready"; control: Control; refreshFailure?: PeekedControlRefreshFailure };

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
      withRequestTimeout(controller.signal),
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
