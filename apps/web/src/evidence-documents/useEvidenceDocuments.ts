import { useCallback, useEffect, useRef, useState } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { isProgramRecordId } from "../program-scope/transport";
import type { NavigateSearchOptions } from "../workspace-session/useWorkspaceNavigation";
import { documentSearch } from "./route";
import {
  listDocuments,
  loadDocument,
  type DocumentDetail,
  type DocumentFilters,
  type DocumentPage,
} from "./transport";

type Loaded<T> = { kind: "ready"; value: T; loadedAt: string; stale: boolean };
export type ListState = { kind: "loading" } | { kind: "error" } | Loaded<DocumentPage>;
export type DetailState =
  | { kind: "none" }
  | { kind: "loading" }
  | { kind: "missing" }
  | { kind: "error" }
  | (Loaded<DocumentDetail> & { staleAction?: "reload" | "more" });
type DetailEntry = { id: string | null; state: DetailState };

function isAccessFailure(error: unknown): error is ApiError {
  return error instanceof ApiError && (error.status === 401 || error.status === 403);
}

/** Documents list, URL-selected document detail and their refresh lifecycle. */
export function useEvidenceDocuments({ search, onNavigateSearch, onAccessChange }: {
  access: WorkspaceAccess;
  search: string;
  onNavigateSearch: (nextSearch: string, options?: NavigateSearchOptions) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const [filters, setFilters] = useState<DocumentFilters>({ search: "", classification: null });
  const [list, setList] = useState<ListState>({ kind: "loading" });
  const [detailEntry, setDetailEntry] = useState<DetailEntry>({ id: null, state: { kind: "none" } });
  const [listRevision, setListRevision] = useState(0);
  const [detailRevision, setDetailRevision] = useState(0);
  const [reloadingDetail, setReloadingDetail] = useState(false);
  const [loadingMoreVersions, setLoadingMoreVersions] = useState(false);
  const moreVersionsController = useRef<AbortController | null>(null);
  const requestedId = new URLSearchParams(search).get("document");
  const selectedId = isProgramRecordId(requestedId) ? requestedId : null;
  const reportAccess = useRef(onAccessChange);
  reportAccess.current = onAccessChange;

  useEffect(() => {
    const controller = new AbortController();
    listDocuments(filters, null, controller.signal).then((value) => {
      setList({ kind: "ready", value, loadedAt: new Date().toISOString(), stale: false });
    }, (error: unknown) => {
      if (controller.signal.aborted) return;
      if (isAccessFailure(error)) {
        reportAccess.current(error);
        return;
      }
      setList((current) => current.kind === "ready" ? { ...current, stale: true } : { kind: "error" });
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
      if (isAccessFailure(error)) {
        reportAccess.current(error);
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
    if (id === null) {
      onNavigateSearch(documentSearch(null), { unwindPeek: true, settled: true });
      return;
    }
    onNavigateSearch(documentSearch(id), { replace: options?.replace ?? requestedId !== null, settled: true });
  }, [onNavigateSearch, requestedId]);

  const [loadingMore, setLoadingMore] = useState(false);
  const loadMore = useCallback(async () => {
    if (list.kind !== "ready" || list.value.nextBefore === null) return;
    setLoadingMore(true);
    try {
      const next = await listDocuments(filters, list.value.nextBefore, new AbortController().signal);
      setList((current) => current.kind === "ready" ? {
        ...current,
        value: { ...next, documents: [...current.value.documents, ...next.documents] },
      } : current);
    } catch (error) {
      if (isAccessFailure(error)) reportAccess.current(error);
      else setList((current) => current.kind === "ready" ? { ...current, stale: true } : current);
    } finally {
      setLoadingMore(false);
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
      if (isAccessFailure(error)) reportAccess.current(error);
      else setDetailEntry((current) => current.id === documentId && current.state.kind === "ready"
        ? { id: documentId, state: { ...current.state, stale: true, staleAction: "more" } }
        : current);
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
    filters, setFilters, list, detail, selectedId: requestedId, select, reload, reloadDetail, retryDetail,
    retryingDetail: reloadingDetail || loadingMoreVersions,
    loadMore, loadingMore, loadMoreVersions, loadingMoreVersions,
  };
}
