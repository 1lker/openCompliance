import { useCallback, useEffect, useRef, useState } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { isProgramRecordId } from "../program-scope/transport";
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
export type DetailState = { kind: "none" } | { kind: "loading" } | { kind: "missing" } | { kind: "error" } | Loaded<DocumentDetail>;

function isAccessFailure(error: unknown): error is ApiError {
  return error instanceof ApiError && (error.status === 401 || error.status === 403);
}

/** Documents list, URL-selected document detail and their refresh lifecycle. */
export function useEvidenceDocuments({ search, onNavigateSearch, onAccessChange }: {
  access: WorkspaceAccess;
  search: string;
  onNavigateSearch: (nextSearch: string, options?: { replace?: boolean }) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const [filters, setFilters] = useState<DocumentFilters>({ search: "", classification: null });
  const [list, setList] = useState<ListState>({ kind: "loading" });
  const [detail, setDetail] = useState<DetailState>({ kind: "none" });
  const [listRevision, setListRevision] = useState(0);
  const [detailRevision, setDetailRevision] = useState(0);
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
    if (requestedId === null) {
      setDetail({ kind: "none" });
      return;
    }
    // A link whose document ID cannot name a document reads as not found, never as the list alone.
    if (selectedId === null) {
      setDetail({ kind: "missing" });
      return;
    }
    const controller = new AbortController();
    setDetail((current) => current.kind === "ready" && current.value.document.id === selectedId ? current : { kind: "loading" });
    loadDocument(selectedId, null, controller.signal).then((value) => {
      setDetail({ kind: "ready", value, loadedAt: new Date().toISOString(), stale: false });
    }, (error: unknown) => {
      if (controller.signal.aborted) return;
      if (isAccessFailure(error)) {
        reportAccess.current(error);
        return;
      }
      // A 400 refuses the ID as one that names no document: not found, never a failure to retry.
      if (error instanceof ApiError && (error.status === 404 || error.status === 400)) {
        setDetail({ kind: "missing" });
        return;
      }
      setDetail((current) => current.kind === "ready" ? { ...current, stale: true } : { kind: "error" });
    });
    return () => controller.abort();
  }, [requestedId, selectedId, detailRevision]);

  const select = useCallback((id: string | null) => {
    onNavigateSearch(documentSearch(id));
  }, [onNavigateSearch]);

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

  const [loadingMoreVersions, setLoadingMoreVersions] = useState(false);
  const loadMoreVersions = useCallback(async () => {
    if (detail.kind !== "ready" || detail.value.nextBefore === null) return;
    const { nextBefore } = detail.value;
    const documentId = detail.value.document.id;
    setLoadingMoreVersions(true);
    try {
      const next = await loadDocument(documentId, nextBefore, new AbortController().signal);
      setDetail((current) => current.kind === "ready"
        && current.value.document.id === documentId
        && current.value.nextBefore === nextBefore
        ? {
          ...current,
          value: { ...current.value, versions: [...current.value.versions, ...next.versions], nextBefore: next.nextBefore },
        }
        : current);
    } catch (error) {
      if (isAccessFailure(error)) reportAccess.current(error);
      else setDetail((current) => current.kind === "ready" ? { ...current, stale: true } : current);
    } finally {
      setLoadingMoreVersions(false);
    }
  }, [detail]);

  const reloadDetail = useCallback(() => setDetailRevision((value) => value + 1), []);

  const reload = useCallback(() => {
    setListRevision((value) => value + 1);
    setDetailRevision((value) => value + 1);
  }, []);

  return {
    filters, setFilters, list, detail, selectedId: requestedId, select, reload, reloadDetail,
    loadMore, loadingMore, loadMoreVersions, loadingMoreVersions,
  };
}
