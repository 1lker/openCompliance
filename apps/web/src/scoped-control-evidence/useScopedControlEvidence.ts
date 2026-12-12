import { useCallback, useEffect, useLayoutEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import { listScopeEntries, type ScopeEntry, type ScopePage } from "../program-scope/transport";
import { ApiError, isAuthError } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import {
  clearScopedDrillDownState,
  peekScopedDrillDown,
  recordScopedDrillDown,
  type ScopedDrillDownSnapshot,
} from "./navigationState";
import {
  checkOutcomesMatchScope,
  countEvidenceStatuses,
  scopedControlHref,
  scopedTotal,
  listScopedControlEvidence,
  type ControlEvidenceReadiness,
} from "./transport";

export const SCOPED_EVIDENCE_HEADING_ID = "scoped-control-evidence-heading";

export type LoadStatus = "loading" | "ready" | "error" | "unavailable";
export type PagingStatus = "idle" | "loading" | "error";
type ReadinessErrorKind = "load" | "more";
type PendingBackFocus =
  | { kind: "row"; scopeId: string; controlId: string; skipIfMoved: boolean }
  | { kind: "heading"; skipIfMoved: boolean };

function mergeScopeEntries(existing: ScopeEntry[], incoming: ScopeEntry[]): ScopeEntry[] {
  const records = new Map<string, ScopeEntry>();
  for (const item of existing) records.set(item.id, item);
  for (const item of incoming) records.set(item.id, item);
  return [...records.values()].sort((left, right) => {
    const leftId = BigInt(left.id);
    const rightId = BigInt(right.id);
    if (rightId > leftId) return 1;
    if (rightId < leftId) return -1;
    return 0;
  });
}

function isUnavailableError(failure: unknown, extraStatuses: readonly number[]): boolean {
  return failure instanceof ControlScopeError
    || (failure instanceof ApiError && extraStatuses.includes(failure.status));
}

function countsChanged(left: ControlEvidenceReadiness["counts"], right: ControlEvidenceReadiness["counts"]): boolean {
  return left.currentEvidence !== right.currentEvidence
    || left.staleEvidence !== right.staleEvidence
    || left.earlierEvidenceOnly !== right.earlierEvidenceOnly
    || left.noEvidence !== right.noEvidence
    || left.earlierScopeOnly !== right.earlierScopeOnly
    || left.currentCheckOutcomes?.passed !== right.currentCheckOutcomes?.passed
    || left.currentCheckOutcomes?.failed !== right.currentCheckOutcomes?.failed
    || left.currentCheckOutcomes?.insufficientEvidence !== right.currentCheckOutcomes?.insufficientEvidence
    || left.currentCheckOutcomes?.notApplicable !== right.currentCheckOutcomes?.notApplicable
    || left.currentCheckOutcomes?.notReported !== right.currentCheckOutcomes?.notReported;
}

function hasConsistentMergedSnapshot(
  previous: ControlEvidenceReadiness,
  next: ControlEvidenceReadiness,
  merged: ControlEvidenceReadiness["controls"],
): boolean {
  if (countsChanged(previous.counts, next.counts)) return false;

  const totalScoped = scopedTotal(next.counts);
  if (next.nextBefore ? merged.length >= totalScoped : merged.length !== totalScoped) {
    return false;
  }

  const mergedCounts = countEvidenceStatuses(merged);
  if (
    mergedCounts.current > next.counts.currentEvidence
    || mergedCounts.stale > (next.counts.staleEvidence ?? 0)
    || mergedCounts.earlierOnly > next.counts.earlierEvidenceOnly
    || mergedCounts.none > next.counts.noEvidence
  ) {
    return false;
  }

  if (
    next.nextBefore === null
    && (
      mergedCounts.current !== next.counts.currentEvidence
      || mergedCounts.stale !== (next.counts.staleEvidence ?? 0)
      || mergedCounts.earlierOnly !== next.counts.earlierEvidenceOnly
      || mergedCounts.none !== next.counts.noEvidence
    )
  ) {
    return false;
  }

  return checkOutcomesMatchScope(merged, next.counts.currentCheckOutcomes, next.nextBefore === null);
}

/** Manages the program scope catalogue, per-scope readiness lifecycle, and Back navigation restoration. */
export function useScopedControlEvidence(
  access: WorkspaceAccess,
  onAccessChange: (error?: ApiError) => void,
) {
  const [scopeStatus, setScopeStatus] = useState<LoadStatus>("loading");
  const [scopePaging, setScopePaging] = useState<PagingStatus>("idle");
  const [scopePage, setScopePage] = useState<ScopePage<ScopeEntry>>();
  const [selectedScopeId, setSelectedScopeId] = useState<string>();

  const [readinessStatus, setReadinessStatus] = useState<LoadStatus>("loading");
  const [readinessErrorKind, setReadinessErrorKind] = useState<ReadinessErrorKind>("load");
  const [readinessPage, setReadinessPage] = useState<ControlEvidenceReadiness>();
  const [loadedAt, setLoadedAt] = useState<string>();

  const scopeController = useRef<AbortController | null>(null);
  const scopeInitialPending = useRef(false);
  const scopePagingPending = useRef(false);
  const readinessController = useRef<AbortController | null>(null);
  const restoreGenRef = useRef(0);
  const scopePagesLoadedRef = useRef(0);
  const controlPagesLoadedRef = useRef(0);

  const selectorRef = useRef<HTMLButtonElement>(null);
  const loadOlderScopesRef = useRef<HTMLButtonElement>(null);
  const loadMoreRef = useRef<HTMLButtonElement>(null);

  const pendingScopeFocus = useRef<{ trigger: HTMLButtonElement } | undefined>(undefined);
  const pendingReadinessFocus = useRef<
    { scopeId: string; trigger: HTMLButtonElement; nextControlId?: string } | undefined
  >(undefined);
  const pendingBackFocus = useRef<PendingBackFocus | undefined>(undefined);

  const shown = readinessPage?.scopeEntry.id === selectedScopeId ? readinessPage : undefined;

  /** The link of a listed control's row, found by the address the row links to; nothing when the control is not listed. */
  const controlLink = useCallback((controlId: string): HTMLElement | undefined => {
    const control = shown?.controls.find((candidate) => candidate.id === controlId);
    if (!control) return undefined;
    const href = scopedControlHref(control.id, control.revision);
    return document.getElementById(SCOPED_EVIDENCE_HEADING_ID)?.closest("section")
      ?.querySelector<HTMLElement>(`a[href="${CSS.escape(href)}"]`) ?? undefined;
  }, [shown]);

  const markScopeUnavailable = useCallback((failure: unknown) => {
    restoreGenRef.current += 1;
    scopeController.current?.abort();
    readinessController.current?.abort();
    scopeInitialPending.current = false;
    scopePagingPending.current = false;
    scopePagesLoadedRef.current = 0;
    controlPagesLoadedRef.current = 0;
    setScopePage(undefined);
    setSelectedScopeId(undefined);
    setReadinessPage(undefined);
    setLoadedAt(undefined);
    setScopeStatus("unavailable");
    setScopePaging("idle");
    if (isAuthError(failure)) {
      onAccessChange(failure);
    }
  }, [onAccessChange]);

  const loadReadinessFirstPage = useCallback((scopeId: string, keepShown: boolean) => {
    readinessController.current?.abort();
    const controller = new AbortController();
    readinessController.current = controller;
    const signal = controller.signal;

    setReadinessStatus("loading");
    setReadinessErrorKind("load");
    if (!keepShown) {
      controlPagesLoadedRef.current = 0;
      setReadinessPage(undefined);
      setLoadedAt(undefined);
    }

    void listScopedControlEvidence(access, scopeId, null, withRequestTimeout(signal)).then((next) => {
      if (signal.aborted) return;
      controlPagesLoadedRef.current = 1;
      setReadinessPage(next);
      setLoadedAt(new Date().toISOString());
      setReadinessStatus("ready");
    }, (failure: unknown) => {
      if (signal.aborted) return;
      if (isUnavailableError(failure, [401, 403, 404, 400])) {
        controlPagesLoadedRef.current = 0;
        setReadinessPage(undefined);
        setLoadedAt(undefined);
        setReadinessStatus("unavailable");
        if (isAuthError(failure)) {
          onAccessChange(failure);
        }
      } else {
        setReadinessErrorKind("load");
        setReadinessStatus("error");
      }
    }).finally(() => {
      if (readinessController.current === controller) {
        readinessController.current = null;
      }
    });
  }, [access, onAccessChange]);

  const loadInitialScopes = useCallback(() => {
    restoreGenRef.current += 1;
    scopeController.current?.abort();
    readinessController.current?.abort();
    const controller = new AbortController();
    scopeController.current = controller;
    scopeInitialPending.current = true;
    scopePagingPending.current = false;
    scopePagesLoadedRef.current = 0;
    controlPagesLoadedRef.current = 0;
    const signal = controller.signal;

    setScopeStatus("loading");
    setScopePaging("idle");
    setScopePage(undefined);
    setSelectedScopeId(undefined);
    setReadinessPage(undefined);
    setLoadedAt(undefined);

    void listScopeEntries(access, null, withRequestTimeout(signal)).then((next) => {
      if (signal.aborted) return;
      scopePagesLoadedRef.current = 1;
      setScopePage(next);
      setScopeStatus("ready");
      if (next.items.length === 0) {
        setSelectedScopeId(undefined);
        return;
      }
      const initialScopeId = next.items[0]!.id;
      setSelectedScopeId(initialScopeId);
      loadReadinessFirstPage(initialScopeId, false);
    }, (failure: unknown) => {
      if (signal.aborted) return;
      if (isUnavailableError(failure, [401, 403, 404])) {
        markScopeUnavailable(failure);
      } else {
        setScopeStatus("error");
      }
    }).finally(() => {
      if (scopeController.current === controller) {
        scopeInitialPending.current = false;
      }
    });
  }, [access, loadReadinessFirstPage, markScopeUnavailable]);

  const restoreFromDrillDown = useCallback((restoreTarget: ScopedDrillDownSnapshot) => {
    const gen = ++restoreGenRef.current;
    scopeController.current?.abort();
    readinessController.current?.abort();
    const controller = new AbortController();
    scopeController.current = controller;
    scopeInitialPending.current = true;
    scopePagingPending.current = false;
    scopePagesLoadedRef.current = 0;
    controlPagesLoadedRef.current = 0;
    const signal = controller.signal;

    setScopeStatus("loading");
    setScopePaging("idle");
    setScopePage(undefined);
    setSelectedScopeId(undefined);
    setReadinessPage(undefined);
    setLoadedAt(undefined);
    setReadinessStatus("loading");
    setReadinessErrorKind("load");

    let userMovedFocus = false;
    const onFocusIn = () => {
      userMovedFocus = true;
    };
    document.addEventListener("focusin", onFocusIn, true);
    const cleanupFocusListener = () => document.removeEventListener("focusin", onFocusIn, true);
    signal.addEventListener("abort", cleanupFocusListener, { once: true });

    const stale = () => signal.aborted || restoreGenRef.current !== gen;

    async function runRestore() {
      let catalog: ScopePage<ScopeEntry>;
      let catalogPages = 1;
      try {
        catalog = await listScopeEntries(access, null, withRequestTimeout(signal));
        while (
          !stale()
          && !catalog.items.some((entry) => entry.id === restoreTarget.scopeEntryId)
          && catalog.nextBefore !== null
          && catalogPages < restoreTarget.scopePageDepth + 1
        ) {
          const older = await listScopeEntries(access, catalog.nextBefore, withRequestTimeout(signal));
          if (stale()) return;
          catalog = { ...older, items: mergeScopeEntries(catalog.items, older.items) };
          catalogPages += 1;
        }
      } catch (failure) {
        if (stale()) return;
        clearScopedDrillDownState();
        if (isUnavailableError(failure, [401, 403, 404])) {
          const authFailure = isAuthError(failure);
          if (!authFailure) {
            pendingBackFocus.current = { kind: "heading", skipIfMoved: userMovedFocus };
          }
          markScopeUnavailable(failure);
        } else {
          pendingBackFocus.current = { kind: "heading", skipIfMoved: userMovedFocus };
          setSelectedScopeId(undefined);
          setScopeStatus("error");
        }
        return;
      }

      if (stale()) return;
      scopePagesLoadedRef.current = catalogPages;
      scopeInitialPending.current = false;
      setScopePage(catalog);
      setScopeStatus("ready");

      if (!catalog.items.some((entry) => entry.id === restoreTarget.scopeEntryId)) {
        clearScopedDrillDownState();
        pendingBackFocus.current = { kind: "heading", skipIfMoved: userMovedFocus };
        if (catalog.items.length > 0) {
          const fallbackId = catalog.items[0]!.id;
          setSelectedScopeId(fallbackId);
          loadReadinessFirstPage(fallbackId, false);
        } else {
          setSelectedScopeId(undefined);
        }
        return;
      }

      setSelectedScopeId(restoreTarget.scopeEntryId);
      const readinessAbort = new AbortController();
      readinessController.current = readinessAbort;
      const readinessSignal = AbortSignal.any([signal, readinessAbort.signal]);
      const isReadinessStale = () => readinessSignal.aborted || restoreGenRef.current !== gen;

      try {
        let current = await listScopedControlEvidence(
          access,
          restoreTarget.scopeEntryId,
          null,
          withRequestTimeout(readinessSignal),
        );
        if (isReadinessStale()) return;
        let pages = 1;
        let retriedDrift = false;
        while (pages < restoreTarget.controlPageDepth && current.nextBefore !== null) {
          const next = await listScopedControlEvidence(
            access,
            restoreTarget.scopeEntryId,
            current.nextBefore,
            withRequestTimeout(readinessSignal),
          );
          if (isReadinessStale()) return;
          const merged = [...current.controls, ...next.controls];
          if (!hasConsistentMergedSnapshot(current, next, merged)) {
            if (retriedDrift) break;
            retriedDrift = true;
            current = await listScopedControlEvidence(
              access,
              restoreTarget.scopeEntryId,
              null,
              withRequestTimeout(readinessSignal),
            );
            if (isReadinessStale()) return;
            pages = 1;
            continue;
          }
          current = { ...next, controls: merged };
          pages += 1;
        }

        if (isReadinessStale()) return;
        clearScopedDrillDownState();
        controlPagesLoadedRef.current = pages;
        pendingBackFocus.current = current.controls.some((c) => c.id === restoreTarget.controlId)
          ? {
              kind: "row",
              scopeId: restoreTarget.scopeEntryId,
              controlId: restoreTarget.controlId,
              skipIfMoved: userMovedFocus,
            }
          : { kind: "heading", skipIfMoved: userMovedFocus };
        setReadinessPage(current);
        setLoadedAt(new Date().toISOString());
        setReadinessStatus("ready");
      } catch (failure) {
        if (isReadinessStale()) return;
        clearScopedDrillDownState();
        controlPagesLoadedRef.current = 0;
        setReadinessPage(undefined);
        setLoadedAt(undefined);
        if (isUnavailableError(failure, [401, 403, 404, 400])) {
          setReadinessStatus("unavailable");
          if (isAuthError(failure)) {
            onAccessChange(failure);
          } else {
            pendingBackFocus.current = { kind: "heading", skipIfMoved: userMovedFocus };
          }
        } else {
          pendingBackFocus.current = { kind: "heading", skipIfMoved: userMovedFocus };
          setReadinessErrorKind("load");
          setReadinessStatus("error");
        }
      } finally {
        if (readinessController.current === readinessAbort) {
          readinessController.current = null;
        }
      }
    }

    void runRestore().finally(() => {
      cleanupFocusListener();
      if (scopeController.current === controller) {
        scopeInitialPending.current = false;
      }
    });
  }, [access, loadReadinessFirstPage, markScopeUnavailable, onAccessChange]);

  useLayoutEffect(() => {
    const restoreTarget = peekScopedDrillDown(access);
    if (restoreTarget) {
      restoreFromDrillDown(restoreTarget);
    } else {
      loadInitialScopes();
    }
    return () => {
      scopeController.current?.abort();
      readinessController.current?.abort();
    };
  }, [access, loadInitialScopes, restoreFromDrillDown]);

  const loadOlderScopes = useCallback((trigger?: HTMLButtonElement | null) => {
    const controller = scopeController.current;
    if (
      !controller
      || controller.signal.aborted
      || scopeInitialPending.current
      || scopePagingPending.current
      || scopeStatus !== "ready"
      || !scopePage?.nextBefore
    ) {
      return;
    }

    const signal = controller.signal;
    const before = scopePage.nextBefore;
    scopePagingPending.current = true;
    setScopePaging("loading");

    void listScopeEntries(access, before, withRequestTimeout(signal)).then((next) => {
      if (signal.aborted) return;
      scopePagesLoadedRef.current = Math.max(scopePagesLoadedRef.current, 1) + 1;
      if (next.nextBefore === null && trigger && document.activeElement === trigger) {
        pendingScopeFocus.current = { trigger };
      }
      setScopePage((current) => (current
        ? { ...next, items: mergeScopeEntries(current.items, next.items) }
        : next));
      setScopePaging("idle");
    }, (failure: unknown) => {
      if (signal.aborted) return;
      if (isUnavailableError(failure, [401, 403, 404])) {
        markScopeUnavailable(failure);
      } else {
        setScopePaging("error");
      }
    }).finally(() => {
      if (scopeController.current === controller) {
        scopePagingPending.current = false;
      }
    });
  }, [access, markScopeUnavailable, scopePage, scopeStatus]);

  const selectScope = useCallback((scopeId: string) => {
    if (scopeId === selectedScopeId && readinessStatus !== "unavailable") return;
    restoreGenRef.current += 1;
    clearScopedDrillDownState();
    pendingBackFocus.current = undefined;
    controlPagesLoadedRef.current = 0;
    setSelectedScopeId(scopeId);
    loadReadinessFirstPage(scopeId, false);
  }, [loadReadinessFirstPage, readinessStatus, selectedScopeId]);

  const retryScopes = useCallback(() => {
    clearScopedDrillDownState();
    pendingBackFocus.current = undefined;
    loadInitialScopes();
  }, [loadInitialScopes]);

  const refreshReadiness = useCallback(() => {
    if (!selectedScopeId || scopeStatus !== "ready") return;
    pendingBackFocus.current = undefined;
    loadReadinessFirstPage(selectedScopeId, true);
  }, [loadReadinessFirstPage, scopeStatus, selectedScopeId]);

  const loadMoreControls = useCallback((trigger?: HTMLButtonElement | null) => {
    if (!selectedScopeId || !shown || !shown.nextBefore || readinessStatus === "loading") {
      return;
    }

    const previous = shown;
    const scopeId = selectedScopeId;
    const before = previous.nextBefore;
    if (!before) return;

    readinessController.current?.abort();
    const controller = new AbortController();
    readinessController.current = controller;
    const signal = controller.signal;
    const pageSignal = withRequestTimeout(signal);

    setReadinessStatus("loading");
    setReadinessErrorKind("more");

    async function readNextPage(): Promise<{ resolved: ControlEvidenceReadiness; reset: boolean }> {
      const next = await listScopedControlEvidence(access, scopeId, before, pageSignal);
      const merged = [...previous.controls, ...next.controls];
      if (!hasConsistentMergedSnapshot(previous, next, merged)) {
        return {
          resolved: await listScopedControlEvidence(access, scopeId, null, pageSignal),
          reset: true,
        };
      }
      return { resolved: { ...next, controls: merged }, reset: false };
    }

    void readNextPage().then(({ resolved, reset }) => {
      if (signal.aborted) return;
      controlPagesLoadedRef.current = reset ? 1 : Math.max(controlPagesLoadedRef.current, 1) + 1;
      if (trigger && document.activeElement === trigger && resolved.nextBefore === null) {
        const known = new Set(previous.controls.map((control) => control.id));
        const firstNew = resolved.controls.find((control) => !known.has(control.id));
        pendingReadinessFocus.current = {
          scopeId,
          trigger,
          nextControlId: firstNew?.id,
        };
      }
      setReadinessPage(resolved);
      setLoadedAt(new Date().toISOString());
      setReadinessStatus("ready");
    }, (failure: unknown) => {
      if (signal.aborted) return;
      if (isUnavailableError(failure, [401, 403, 404, 400])) {
        controlPagesLoadedRef.current = 0;
        setReadinessPage(undefined);
        setLoadedAt(undefined);
        setReadinessStatus("unavailable");
        if (isAuthError(failure)) {
          onAccessChange(failure);
        }
      } else {
        setReadinessErrorKind("more");
        setReadinessStatus("error");
      }
    }).finally(() => {
      if (readinessController.current === controller) {
        readinessController.current = null;
      }
    });
  }, [access, onAccessChange, readinessStatus, selectedScopeId, shown]);

  const retryReadiness = useCallback(() => {
    if (!selectedScopeId) return;
    if (readinessErrorKind === "more" && shown?.nextBefore) {
      loadMoreControls();
    } else {
      loadReadinessFirstPage(selectedScopeId, Boolean(shown));
    }
  }, [loadMoreControls, loadReadinessFirstPage, readinessErrorKind, selectedScopeId, shown]);

  const recordControlDrillDown = useCallback((event: Pick<globalThis.MouseEvent, "defaultPrevented" | "button" | "metaKey" | "ctrlKey" | "shiftKey" | "altKey">, controlId: string) => {
    const scopeId = shown?.scopeEntry.id;
    if (!scopeId) return;
    recordScopedDrillDown(event, access, {
      scopeEntryId: scopeId,
      scopePageDepth: Math.max(scopePagesLoadedRef.current, 1),
      controlPageDepth: Math.max(controlPagesLoadedRef.current, 1),
      controlId,
    });
  }, [access, shown]);

  // A click on a control's link, or anywhere on its row (which clicks the link), remembers where Home was before it leaves.
  const controlRowsRef = useRef<HTMLDivElement>(null);
  useEffect(() => {
    const container = controlRowsRef.current;
    if (!container || !shown) return;
    const onClick = (event: globalThis.MouseEvent) => {
      const href = event.target instanceof Element ? event.target.closest("a[href]")?.getAttribute("href") : null;
      const control = href
        ? shown.controls.find((candidate) => scopedControlHref(candidate.id, candidate.revision) === href)
        : undefined;
      if (control) recordControlDrillDown(event, control.id);
    };
    container.addEventListener("click", onClick, true);
    return () => container.removeEventListener("click", onClick, true);
  }, [recordControlDrillDown, shown]);

  useLayoutEffect(() => {
    const move = pendingScopeFocus.current;
    pendingScopeFocus.current = undefined;
    if (!move || scopePage?.nextBefore !== null) return;
    if (document.activeElement !== document.body && document.activeElement !== move.trigger) return;
    (selectorRef.current ?? document.getElementById(SCOPED_EVIDENCE_HEADING_ID))?.focus();
  }, [scopePage]);

  useLayoutEffect(() => {
    const move = pendingReadinessFocus.current;
    pendingReadinessFocus.current = undefined;
    if (!move || move.scopeId !== selectedScopeId || shown?.nextBefore !== null) return;
    if (document.activeElement !== document.body && document.activeElement !== move.trigger) return;
    (move.nextControlId
      ? controlLink(move.nextControlId) ?? document.getElementById(SCOPED_EVIDENCE_HEADING_ID)
      : document.getElementById(SCOPED_EVIDENCE_HEADING_ID))?.focus();
  }, [controlLink, selectedScopeId, shown]);

  useLayoutEffect(() => {
    const restore = pendingBackFocus.current;
    if (!restore) return;
    pendingBackFocus.current = undefined;
    if (restore.skipIfMoved) return;
    if (restore.kind === "row") {
      if (restore.scopeId !== selectedScopeId) return;
      (controlLink(restore.controlId) ?? document.getElementById(SCOPED_EVIDENCE_HEADING_ID))?.focus();
    } else {
      document.getElementById(SCOPED_EVIDENCE_HEADING_ID)?.focus();
    }
  }, [controlLink, scopeStatus, readinessStatus, selectedScopeId, shown]);

  return {
    scopeStatus,
    scopePaging,
    scopePage,
    selectedScopeId,
    selectScope,
    loadOlderScopes,
    retryScopes,
    readinessStatus,
    readinessErrorKind,
    shown,
    loadedAt: shown ? loadedAt : undefined,
    refreshReadiness,
    retryReadiness,
    loadMoreControls,
    controlRowsRef,
    selectorRef,
    loadOlderScopesRef,
    loadMoreRef,
    controlLink,
  };
}
