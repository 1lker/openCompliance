import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { isProgramRecordId } from "../program-scope/transport";
import { ApiError } from "../shared/apiError";
import { SEARCH_DEBOUNCE_MS, TITLE_MAX } from "../shared/limits";
import type { NavigateSearchOptions } from "../workspace-session/useWorkspaceNavigation";
import {
  listDocuments,
  loadDocument,
  type Classification,
  type DocumentDetail,
  type DocumentFilters,
  type DocumentPage,
} from "./transport";

type Loaded<T> = { kind: "ready"; value: T; loadedAt: string; stale: boolean };
export type ListState = { kind: "loading" } | { kind: "denied" } | { kind: "error" } | Loaded<DocumentPage>;
export type DetailState =
  | { kind: "none" }
  | { kind: "loading" }
  | { kind: "denied" }
  | { kind: "missing" }
  | { kind: "error" }
  | (Loaded<DocumentDetail> & { staleAction?: "reload" | "more" });
type DetailEntry = { id: string | null; state: DetailState };

function sanitizeSearch(value: string): string {
  return value.replace(/\0/g, "").slice(0, TITLE_MAX);
}

function parseDocumentsSearch(search: string): { q: string; requestedId: string | null } {
  const params = new URLSearchParams(search);
  return { q: sanitizeSearch(params.get("q") ?? "").trim(), requestedId: params.get("document") };
}

/** Builds the Evidence Documents view search preserving active search query and optional open peek. */
export function documentsListSearch(q: string, documentId: string | null = null): string {
  const params = new URLSearchParams({ view: "evidence", section: "documents" });
  const trimmed = sanitizeSearch(q).trim();
  if (trimmed) params.set("q", trimmed);
  if (documentId !== null) params.set("document", documentId);
  return `?${params.toString()}`;
}

/** Documents list, URL-synced search, URL-selected document detail and their refresh lifecycle. */
export function useEvidenceDocuments({ search, onNavigateSearch, onAccessChange }: {
  access: WorkspaceAccess;
  search: string;
  onNavigateSearch: (nextSearch: string, options?: NavigateSearchOptions) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const parsed = useMemo(() => parseDocumentsSearch(search), [search]);
  const [searchDraft, setSearchDraft] = useState(parsed.q);
  const [classification, setClassificationFilter] = useState<Classification | null>(null);
  const [list, setList] = useState<ListState>({ kind: "loading" });
  const [detailEntry, setDetailEntry] = useState<DetailEntry>({ id: null, state: { kind: "none" } });
  const [listRevision, setListRevision] = useState(0);
  const [detailRevision, setDetailRevision] = useState(0);
  const [reloadingDetail, setReloadingDetail] = useState(false);
  const [loadingMoreVersions, setLoadingMoreVersions] = useState(false);
  const moreVersionsController = useRef<AbortController | null>(null);
  const [loadingMore, setLoadingMore] = useState(false);
  const loadMoreController = useRef<AbortController | null>(null);
  const firstPageRead = useRef<AbortController | null>(null);
  const debounceTimerRef = useRef<number | null>(null);
  const lastCommittedQRef = useRef(parsed.q);
  const pendingSelfSearchRef = useRef<string | null>(null);
  const prevSearchRef = useRef(search);
  const parsedRef = useRef(parsed);
  parsedRef.current = parsed;
  const searchDraftRef = useRef(searchDraft);
  searchDraftRef.current = searchDraft;
  const navigateRef = useRef(onNavigateSearch);
  navigateRef.current = onNavigateSearch;
  const reportAccess = useRef(onAccessChange);
  reportAccess.current = onAccessChange;

  const requestedId = parsed.requestedId;
  const selectedId = isProgramRecordId(requestedId) ? requestedId : null;
  const filters = useMemo<DocumentFilters>(
    () => ({ search: parsed.q, classification }),
    [parsed.q, classification],
  );

  const cancelPendingSearch = useCallback(() => {
    if (debounceTimerRef.current !== null) {
      window.clearTimeout(debounceTimerRef.current);
      debounceTimerRef.current = null;
    }
  }, []);

  useEffect(() => () => {
    cancelPendingSearch();
    loadMoreController.current?.abort();
  }, [cancelPendingSearch]);

  useEffect(() => {
    if (search === prevSearchRef.current) return;
    prevSearchRef.current = search;
    if (pendingSelfSearchRef.current === search) {
      pendingSelfSearchRef.current = null;
      lastCommittedQRef.current = parsed.q;
      return;
    }
    pendingSelfSearchRef.current = null;
    if (parsed.q !== lastCommittedQRef.current) {
      cancelPendingSearch();
      lastCommittedQRef.current = parsed.q;
      setSearchDraft(parsed.q);
    }
  }, [cancelPendingSearch, parsed.q, search]);

  const commitSearch = useCallback((draft: string) => {
    const trimmed = sanitizeSearch(draft).trim();
    const prevCommitted = lastCommittedQRef.current;
    const current = parsedRef.current;
    lastCommittedQRef.current = trimmed;
    if (trimmed === current.q && trimmed === prevCommitted) return;
    const nextSearch = documentsListSearch(trimmed, current.requestedId);
    pendingSelfSearchRef.current = nextSearch;
    navigateRef.current(nextSearch, { replace: true, settled: true });
  }, []);

  const setSearchInput = useCallback((value: string) => {
    const next = sanitizeSearch(value);
    setSearchDraft(next);
    cancelPendingSearch();
    const trimmed = next.trim();
    if (trimmed === "") {
      commitSearch(next);
      return;
    }
    if (trimmed === parsedRef.current.q && trimmed === lastCommittedQRef.current) return;
    debounceTimerRef.current = window.setTimeout(() => {
      debounceTimerRef.current = null;
      commitSearch(next);
    }, SEARCH_DEBOUNCE_MS);
  }, [cancelPendingSearch, commitSearch]);

  const setClassification = useCallback((next: Classification | null) => {
    cancelPendingSearch();
    setClassificationFilter(next);
    const trimmedDraft = sanitizeSearch(searchDraftRef.current).trim();
    if (trimmedDraft !== parsedRef.current.q) {
      commitSearch(trimmedDraft);
    }
  }, [cancelPendingSearch, commitSearch]);

  const clearFilters = useCallback(() => {
    cancelPendingSearch();
    lastCommittedQRef.current = "";
    setSearchDraft("");
    setClassificationFilter(null);
    const current = parsedRef.current;
    if (current.q !== "") {
      const nextSearch = documentsListSearch("", current.requestedId);
      pendingSelfSearchRef.current = nextSearch;
      navigateRef.current(nextSearch, { replace: true, settled: true });
    }
  }, [cancelPendingSearch]);

  useEffect(() => {
    // A first page for new filters, or a reload, replaces the list: an older page still loading for the
    // list it replaces is dropped, and Load more waits until the new first page is in.
    loadMoreController.current?.abort();
    loadMoreController.current = null;
    setLoadingMore(false);
    const controller = new AbortController();
    firstPageRead.current = controller;
    listDocuments(filters, null, controller.signal).then((value) => {
      setList({ kind: "ready", value, loadedAt: new Date().toISOString(), stale: false });
    }, (error: unknown) => {
      if (controller.signal.aborted) return;
      if (error instanceof ApiError && error.status === 401) {
        reportAccess.current(error);
        return;
      }
      if (error instanceof ApiError && error.status === 403) {
        setList({ kind: "denied" });
        return;
      }
      setList((current) => current.kind === "ready" ? { ...current, stale: true } : { kind: "error" });
    }).finally(() => {
      if (firstPageRead.current === controller) firstPageRead.current = null;
    });
    return () => controller.abort();
  }, [filters, listRevision]);

  useEffect(() => {
    moreVersionsController.current?.abort();
    moreVersionsController.current = null;
    setLoadingMoreVersions(false);
    if (requestedId === null) {
      setReloadingDetail(false);
      setDetailEntry({ id: null, state: { kind: "none" } });
      return;
    }
    // A link whose document ID cannot name a document reads as not found, never as the list alone.
    if (selectedId === null) {
      setReloadingDetail(false);
      setDetailEntry({ id: null, state: { kind: "missing" } });
      return;
    }
    const controller = new AbortController();
    let active = true;
    setReloadingDetail(true);
    setDetailEntry((current) => current.id === selectedId && current.state.kind === "ready"
      ? current
      : { id: selectedId, state: { kind: "loading" } });
    loadDocument(selectedId, null, controller.signal).then((value) => {
      setDetailEntry({ id: selectedId, state: { kind: "ready", value, loadedAt: new Date().toISOString(), stale: false } });
    }, (error: unknown) => {
      if (controller.signal.aborted) return;
      if (error instanceof ApiError && error.status === 401) {
        reportAccess.current(error);
        return;
      }
      if (error instanceof ApiError && error.status === 403) {
        setDetailEntry({ id: selectedId, state: { kind: "denied" } });
        return;
      }
      // A 400 refuses the ID as one that names no document: not found, never a failure to retry.
      if (error instanceof ApiError && (error.status === 404 || error.status === 400)) {
        setDetailEntry({ id: selectedId, state: { kind: "missing" } });
        return;
      }
      setDetailEntry((current) => current.id === selectedId && current.state.kind === "ready"
        ? { id: selectedId, state: { ...current.state, stale: true, staleAction: "reload" } }
        : { id: selectedId, state: { kind: "error" } });
    }).finally(() => {
      if (active) setReloadingDetail(false);
    });
    return () => {
      active = false;
      controller.abort();
      moreVersionsController.current?.abort();
      moreVersionsController.current = null;
    };
  }, [requestedId, selectedId, detailRevision]);

  const detail: DetailState = requestedId === null
    ? { kind: "none" }
    : selectedId === null
      ? { kind: "missing" }
      : detailEntry.id === selectedId
        ? detailEntry.state
        : { kind: "loading" };

  const select = useCallback((id: string | null, options?: { replace?: boolean }) => {
    const activeQ = parsedRef.current.q;
    if (id === null) {
      onNavigateSearch(documentsListSearch(activeQ, null), { unwindPeek: true, settled: true });
      return;
    }
    onNavigateSearch(documentsListSearch(activeQ, id), { replace: options?.replace ?? requestedId !== null, settled: true });
  }, [onNavigateSearch, requestedId]);

  const loadMore = useCallback(async () => {
    if (list.kind !== "ready" || list.value.nextBefore === null
      || firstPageRead.current !== null || loadMoreController.current !== null) return;
    const controller = new AbortController();
    loadMoreController.current = controller;
    setLoadingMore(true);
    try {
      const next = await listDocuments(filters, list.value.nextBefore, controller.signal);
      if (controller.signal.aborted) return;
      setList((current) => current.kind === "ready" ? {
        ...current,
        value: { ...next, documents: [...current.value.documents, ...next.documents] },
      } : current);
    } catch (error) {
      if (controller.signal.aborted) return;
      if (error instanceof ApiError && error.status === 401) reportAccess.current(error);
      else if (error instanceof ApiError && error.status === 403) setList({ kind: "denied" });
      else setList((current) => current.kind === "ready" ? { ...current, stale: true } : current);
    } finally {
      if (loadMoreController.current === controller) {
        loadMoreController.current = null;
        setLoadingMore(false);
      }
    }
  }, [filters, list]);

  const loadMoreVersions = useCallback(async () => {
    if (moreVersionsController.current !== null || detail.kind !== "ready" || detail.value.nextBefore === null) return;
    const { nextBefore } = detail.value;
    const documentId = detail.value.document.id;
    const controller = new AbortController();
    moreVersionsController.current = controller;
    setLoadingMoreVersions(true);
    try {
      const next = await loadDocument(documentId, nextBefore, controller.signal);
      if (controller.signal.aborted) return;
      setDetailEntry((current) => current.id === documentId
        && current.state.kind === "ready"
        && current.state.value.document.id === documentId
        && current.state.value.nextBefore === nextBefore
        ? {
          id: documentId,
          state: {
            ...current.state,
            value: { ...current.state.value, versions: [...current.state.value.versions, ...next.versions], nextBefore: next.nextBefore },
            loadedAt: current.state.staleAction === "reload" ? current.state.loadedAt : new Date().toISOString(),
            stale: current.state.staleAction === "reload" ? current.state.stale : false,
            staleAction: current.state.staleAction === "reload" ? "reload" : undefined,
          },
        }
        : current);
    } catch (error) {
      if (controller.signal.aborted) return;
      if (error instanceof ApiError && error.status === 401) reportAccess.current(error);
      else if (error instanceof ApiError && error.status === 403) {
        setDetailEntry({ id: documentId, state: { kind: "denied" } });
      } else {
        setDetailEntry((current) => current.id === documentId && current.state.kind === "ready"
          ? { id: documentId, state: { ...current.state, stale: true, staleAction: "more" } }
          : current);
      }
    } finally {
      if (moreVersionsController.current === controller) {
        moreVersionsController.current = null;
        setLoadingMoreVersions(false);
      }
    }
  }, [detail]);

  const reloadDetail = useCallback(() => setDetailRevision((value) => value + 1), []);

  const retryDetail = useCallback(() => {
    if (detail.kind === "ready" && detail.staleAction === "more" && detail.value.nextBefore !== null) {
      void loadMoreVersions();
      return;
    }
    reloadDetail();
  }, [detail, loadMoreVersions, reloadDetail]);

  const reload = useCallback(() => {
    setListRevision((value) => value + 1);
    setDetailRevision((value) => value + 1);
  }, []);

  return {
    filters,
    searchDraft,
    setSearchInput,
    setClassification,
    clearFilters,
    list,
    detail,
    selectedId: requestedId,
    select,
    reload,
    reloadDetail,
    retryDetail,
    retryingDetail: reloadingDetail || loadingMoreVersions,
    loadMore,
    loadingMore,
    loadMoreVersions,
    loadingMoreVersions,
  };
}
