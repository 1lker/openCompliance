import { useQueryClient, type InfiniteData } from "@tanstack/react-query";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import { usePagedRecordsQuery } from "../data/usePagedRecordsQuery";
import { isProgramRecordId } from "../program-scope/transport";
import { ApiError } from "../shared/apiError";
import { SEARCH_DEBOUNCE_MS, TITLE_MAX } from "../shared/limits";
import { parsePageParam } from "../shared/pageParam";
import type { NavigateSearchOptions } from "../workspace-session/useWorkspaceNavigation";
import { evidenceDocumentKeys } from "./queries";
import {
  classificationLabels,
  listDocuments,
  loadDocument,
  type Classification,
  type DocumentDetail,
  type DocumentFilters,
  type DocumentPage,
  type EvidenceDocument,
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
/** A page of the register as the paged query holds it: its documents as `items`, with the facts every page carries. */
type DocumentRecords = Omit<DocumentPage, "documents"> & { items: EvidenceDocument[] };

/**
 * Documents refused to this member. The refusal stays on the Documents tab, with Checks and Requests in reach, so it is
 * not an `ApiError` 403, which the query client sends through the session's refusal of the whole view.
 */
class DocumentsRefused extends ControlScopeError {}

function sanitizeSearch(value: string): string {
  return value.replace(/\0/g, "").slice(0, TITLE_MAX);
}

function parseClassification(value: string | null): Classification | null {
  return value !== null && Object.hasOwn(classificationLabels, value) ? value as Classification : null;
}

function parseDocumentsSearch(search: string): {
  q: string;
  classification: Classification | null;
  requestedId: string | null;
  page: number;
} {
  const params = new URLSearchParams(search);
  return {
    q: sanitizeSearch(params.get("q") ?? "").trim(),
    classification: parseClassification(params.get("classification")),
    requestedId: params.get("document"),
    page: parsePageParam(params.get("page")),
  };
}

/**
 * Builds the Evidence Documents view search preserving the active search query, classification, page and optional open
 * peek.
 */
export function documentsListSearch(
  q: string,
  documentId: string | null = null,
  page = 1,
  classification: Classification | null = null,
): string {
  const params = new URLSearchParams({ view: "evidence", section: "documents" });
  const trimmed = sanitizeSearch(q).trim();
  if (trimmed) params.set("q", trimmed);
  if (classification) params.set("classification", classification);
  if (page > 1) params.set("page", String(page));
  if (documentId !== null) params.set("document", documentId);
  return `?${params.toString()}`;
}

/** Documents list, URL-synced search, URL-selected document detail and their refresh lifecycle. */
export function useEvidenceDocuments({ access, search, onNavigateSearch, onAccessChange }: {
  access: WorkspaceAccess;
  search: string;
  onNavigateSearch: (nextSearch: string, options?: NavigateSearchOptions) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const parsed = useMemo(() => parseDocumentsSearch(search), [search]);
  const [searchDraft, setSearchDraft] = useState(parsed.q);
  // The classification lives in the URL beside the page, so a reload, Back or a copied link shows the same list.
  const classification = parsed.classification;
  const [detailEntry, setDetailEntry] = useState<DetailEntry>({ id: null, state: { kind: "none" } });
  const [detailRevision, setDetailRevision] = useState(0);
  const [reloadingDetail, setReloadingDetail] = useState(false);
  const [loadingMoreVersions, setLoadingMoreVersions] = useState(false);
  const moreVersionsController = useRef<AbortController | null>(null);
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

  useEffect(() => () => cancelPendingSearch(), [cancelPendingSearch]);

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
    const nextSearch = documentsListSearch(trimmed, current.requestedId, 1, current.classification);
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
    const trimmedDraft = sanitizeSearch(searchDraftRef.current).trim();
    const current = parsedRef.current;
    if (next === current.classification && trimmedDraft === current.q) return;
    // Another classification is another list: it starts on its first page, with the search typed so far.
    lastCommittedQRef.current = trimmedDraft;
    const nextSearch = documentsListSearch(trimmedDraft, current.requestedId, 1, next);
    pendingSelfSearchRef.current = nextSearch;
    navigateRef.current(nextSearch, { replace: true, settled: true });
  }, [cancelPendingSearch]);

  const clearFilters = useCallback(() => {
    cancelPendingSearch();
    lastCommittedQRef.current = "";
    setSearchDraft("");
    const current = parsedRef.current;
    if (current.q !== "" || current.classification !== null || current.page > 1) {
      const nextSearch = documentsListSearch("", current.requestedId);
      pendingSelfSearchRef.current = nextSearch;
      navigateRef.current(nextSearch, { replace: true, settled: true });
    }
  }, [cancelPendingSearch]);

  // The register pages by number, one page at a time, and keeps its page in the URL: a reload or Back reads the pages
  // before it again, and a search or classification starts on the first page.
  const queryClient = useQueryClient();
  const listKey = useMemo(() => evidenceDocumentKeys.list(access, filters), [access, filters]);
  const [refusal, setRefusal] = useState<"denied" | "error" | null>(null);
  const toPage = useCallback((page: number) => {
    const current = parsedRef.current;
    navigateRef.current(documentsListSearch(current.q, current.requestedId, page, current.classification), { replace: true, settled: true });
  }, []);
  const records = usePagedRecordsQuery<EvidenceDocument>(
    listKey,
    async (before, signal): Promise<DocumentRecords> => {
      try {
        const { documents, ...facts } = await listDocuments(filters, before, signal);
        return { ...facts, items: documents };
      } catch (failure) {
        if (failure instanceof ApiError && failure.status === 403) throw new DocumentsRefused();
        throw failure;
      }
    },
    (failure) => {
      if (failure instanceof ApiError && failure.status === 401) {
        reportAccess.current(failure);
        return;
      }
      setRefusal(failure instanceof DocumentsRefused ? "denied" : "error");
    },
    { numbered: true, page: parsed.page, onPageChange: toPage },
  );
  // The page on screen with the facts its answer carried (the total and the storage limits).
  const facts = records.page
    ? queryClient.getQueryData<InfiniteData<DocumentRecords, string | null>>(listKey)?.pages[records.pageNumber - 1]
    : undefined;
  // A new search or classification keeps the list read last on screen until its own first page is in, as a refresh does.
  const lastReady = useRef<Loaded<DocumentPage> | null>(null);
  let list: ListState;
  if (records.status === "unavailable") {
    list = { kind: refusal ?? "error" };
  } else if (records.page && facts) {
    list = {
      kind: "ready",
      value: {
        access: facts.access,
        limits: facts.limits,
        total: facts.total,
        nextBefore: records.page.nextBefore,
        documents: records.page.items,
      },
      loadedAt: records.loadedAt ? new Date(records.loadedAt).toISOString() : "",
      stale: records.status === "error",
    };
    lastReady.current = list;
  } else if (lastReady.current) {
    list = { ...lastReady.current, stale: records.status === "error" };
  } else {
    list = records.status === "error" ? { kind: "error" } : { kind: "loading" };
  }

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

  /** Opens or closes a document's peek on the page on screen; `page` names another page, as the first after an upload. */
  const select = useCallback((id: string | null, options?: { replace?: boolean; page?: number }) => {
    const { q: activeQ, page: activePage, classification: activeClassification } = parsedRef.current;
    const page = options?.page ?? activePage;
    if (id === null) {
      onNavigateSearch(documentsListSearch(activeQ, null, page, activeClassification), { unwindPeek: true, settled: true });
      return;
    }
    onNavigateSearch(
      documentsListSearch(activeQ, id, page, activeClassification),
      { replace: options?.replace ?? requestedId !== null, settled: true },
    );
  }, [onNavigateSearch, requestedId]);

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

  const { reinstate } = records;
  const reload = useCallback(() => {
    if (records.status === "unavailable") {
      setRefusal(null);
      reinstate();
    } else {
      // Every list read so far may hold the change; the one on screen is read again now, the others when shown.
      void queryClient.invalidateQueries({ queryKey: evidenceDocumentKeys.lists(access) });
    }
    setDetailRevision((value) => value + 1);
  }, [access, queryClient, records.status, reinstate]);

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
    pageNumber: records.pageNumber,
    hasNextPage: records.hasNext,
    goToPage: records.goTo,
    pageFailed: records.pageFailed,
    retryPage: records.retryPage,
    pagingBusy: records.busy,
    loadMoreVersions,
    loadingMoreVersions,
  };
}
