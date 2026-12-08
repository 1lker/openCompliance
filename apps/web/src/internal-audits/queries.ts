import { queryOptions, type QueryKey } from "@tanstack/react-query";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { usePagedRecordsQuery } from "../data/usePagedRecordsQuery";
import type { ScopePage } from "../program-scope/transport";
import { sessionScopeKey } from "../shared/access";
import { ApiError } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import {
  readGovernanceCadence,
  readInternalAudit,
  readManagementReview,
  readNonconformity,
} from "./transport";
import type { PinnedGovernanceRead } from "./types";

/** Query keys of internal audits, management reviews and corrective actions, all scoped to the signed-in session. */
export const governanceKeys = {
  all: (access: WorkspaceAccess) => ["governance", ...sessionScopeKey(access)] as const,
  cadence: (access: WorkspaceAccess) => [...governanceKeys.all(access), "cadence"] as const,
  audits: (access: WorkspaceAccess) => [...governanceKeys.all(access), "audits"] as const,
  auditLists: (access: WorkspaceAccess) => [...governanceKeys.audits(access), "list"] as const,
  auditList: (access: WorkspaceAccess, status: string) =>
    [...governanceKeys.auditLists(access), status] as const,
  auditDetail: (access: WorkspaceAccess, id: string, pinned?: PinnedGovernanceRead) =>
    pinned?.revision !== undefined || pinned?.engagementId
      ? [...governanceKeys.audits(access), "detail", id, pinned.revision ?? null, pinned.engagementId ?? null] as const
      : [...governanceKeys.audits(access), "detail", id] as const,
  auditRevisions: (access: WorkspaceAccess, id: string, pinned?: PinnedGovernanceRead) =>
    pinned?.revision !== undefined || pinned?.engagementId
      ? [...governanceKeys.audits(access), "revisions", id, pinned.revision ?? null, pinned.engagementId ?? null] as const
      : [...governanceKeys.audits(access), "revisions", id] as const,
  reviews: (access: WorkspaceAccess) => [...governanceKeys.all(access), "reviews"] as const,
  reviewLists: (access: WorkspaceAccess) => [...governanceKeys.reviews(access), "list"] as const,
  reviewList: (access: WorkspaceAccess, status: string) =>
    [...governanceKeys.reviewLists(access), status] as const,
  reviewDetail: (access: WorkspaceAccess, id: string, pinned?: PinnedGovernanceRead) =>
    pinned?.revision !== undefined || pinned?.engagementId
      ? [...governanceKeys.reviews(access), "detail", id, pinned.revision ?? null, pinned.engagementId ?? null] as const
      : [...governanceKeys.reviews(access), "detail", id] as const,
  reviewRevisions: (access: WorkspaceAccess, id: string, pinned?: PinnedGovernanceRead) =>
    pinned?.revision !== undefined || pinned?.engagementId
      ? [...governanceKeys.reviews(access), "revisions", id, pinned.revision ?? null, pinned.engagementId ?? null] as const
      : [...governanceKeys.reviews(access), "revisions", id] as const,
  nonconformities: (access: WorkspaceAccess) => [...governanceKeys.all(access), "nonconformities"] as const,
  nonconformityLists: (access: WorkspaceAccess) => [...governanceKeys.nonconformities(access), "list"] as const,
  nonconformityList: (access: WorkspaceAccess, status: string, sourceKind: string) =>
    [...governanceKeys.nonconformityLists(access), status, sourceKind] as const,
  engagementNonconformities: (access: WorkspaceAccess, engagementId: string) =>
    [...governanceKeys.nonconformities(access), "engagement", engagementId] as const,
  nonconformityDetail: (access: WorkspaceAccess, id: string, pinned?: PinnedGovernanceRead) =>
    pinned?.revision !== undefined || pinned?.engagementId
      ? [...governanceKeys.nonconformities(access), "detail", id, pinned.revision ?? null, pinned.engagementId ?? null] as const
      : [...governanceKeys.nonconformities(access), "detail", id] as const,
  nonconformityRevisions: (access: WorkspaceAccess, id: string, pinned?: PinnedGovernanceRead) =>
    pinned?.revision !== undefined || pinned?.engagementId
      ? [...governanceKeys.nonconformities(access), "revisions", id, pinned.revision ?? null, pinned.engagementId ?? null] as const
      : [...governanceKeys.nonconformities(access), "revisions", id] as const,
  selectorControls: (access: WorkspaceAccess) => [...governanceKeys.all(access), "selector", "controls"] as const,
  selectorScopeEntries: (access: WorkspaceAccess) => [...governanceKeys.all(access), "selector", "scope"] as const,
  selectorAudits: (access: WorkspaceAccess) => [...governanceKeys.all(access), "selector", "audits"] as const,
  selectorNonconformities: (access: WorkspaceAccess) => [...governanceKeys.all(access), "selector", "nonconformities"] as const,
};

export function cadenceQuery(access: WorkspaceAccess, enabled: boolean) {
  return queryOptions({
    queryKey: governanceKeys.cadence(access),
    queryFn: ({ signal }) => readGovernanceCadence(access, withRequestTimeout(signal)),
    enabled,
  });
}

export function internalAuditDetailQuery(access: WorkspaceAccess, id: string, pinned?: PinnedGovernanceRead) {
  return queryOptions({
    queryKey: governanceKeys.auditDetail(access, id, pinned),
    queryFn: ({ signal }) => readInternalAudit(access, id, withRequestTimeout(signal), pinned),
  });
}

export function managementReviewDetailQuery(access: WorkspaceAccess, id: string, pinned?: PinnedGovernanceRead) {
  return queryOptions({
    queryKey: governanceKeys.reviewDetail(access, id, pinned),
    queryFn: ({ signal }) => readManagementReview(access, id, withRequestTimeout(signal), pinned),
  });
}

export function nonconformityDetailQuery(access: WorkspaceAccess, id: string, pinned?: PinnedGovernanceRead) {
  return queryOptions({
    queryKey: governanceKeys.nonconformityDetail(access, id, pinned),
    queryFn: ({ signal }) => readNonconformity(access, id, withRequestTimeout(signal), pinned),
  });
}

export type GovernancePageResult<T> = {
  items: T[];
  nextBefore: string | null;
  total?: number | null;
};

type ListMeta = {
  total: number | null;
  pageSize: number | null;
};

const listMetaByKey = new Map<string, ListMeta>();

function readCachedMeta(keyHash: string): ListMeta {
  return listMetaByKey.get(keyHash) ?? { total: null, pageSize: null };
}

/**
 * Cursor-paged governance register built on `usePagedRecordsQuery`.
 * Infers page size from the server's non-terminal pages (no hardcoded page size), drains older cursor
 * pages as needed to satisfy the requested page number or full-register search, and preserves real page
 * numbers and exact totals for Astryx `Pagination`.
 */
export function useGovernancePagedList<T extends { id: string }>({
  queryKey,
  readPage,
  pageNumber,
  searchTerm,
  matches,
  onAccessChange,
}: {
  queryKey: QueryKey;
  readPage: (before: string | null, signal: AbortSignal) => Promise<GovernancePageResult<T>>;
  pageNumber: number;
  searchTerm: string;
  matches: (item: T, normalizedQuery: string) => boolean;
  onAccessChange: (error?: ApiError) => void;
}) {
  const keyHash = JSON.stringify(queryKey);
  const onAccessChangeRef = useRef(onAccessChange);
  onAccessChangeRef.current = onAccessChange;
  const [, setMetaVersion] = useState(0);

  const handleAccessError = useCallback((failure: unknown) => {
    if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) {
      onAccessChangeRef.current(failure);
    }
  }, []);

  const read = useCallback(
    async (before: string | null, signal: AbortSignal): Promise<ScopePage<T>> => {
      const page = await readPage(before, signal);
      const effectiveNextBefore = page.items.length > 0 ? page.nextBefore : null;
      const current = readCachedMeta(keyHash);
      const nextPageSize = effectiveNextBefore !== null
        ? (before === null ? page.items.length : (current.pageSize ?? page.items.length))
        : (before === null ? null : current.pageSize);
      const pageTotal = typeof page.total === "number" && Number.isSafeInteger(page.total) && page.total >= 0
        ? page.total
        : null;
      listMetaByKey.set(keyHash, {
        total: before === null ? pageTotal : (current.total ?? pageTotal),
        pageSize: nextPageSize,
      });
      setMetaVersion((version) => version + 1);
      return { items: page.items, nextBefore: effectiveNextBefore };
    },
    [keyHash, readPage],
  );

  const records = usePagedRecordsQuery<T>(queryKey, read, handleAccessError);
  const loadedItems = records.page?.items ?? [];
  const nextBefore = records.page?.nextBefore ?? null;
  const meta = readCachedMeta(keyHash);
  const pageSize = meta.pageSize ?? Math.max(loadedItems.length, 1);

  const normalizedQuery = searchTerm.trim().toLowerCase();
  const isSearching = normalizedQuery.length > 0;
  const neededCount = pageNumber * pageSize;

  const loadRef = useRef(records.load);
  loadRef.current = records.load;

  const needsMoreForSearch = isSearching && nextBefore !== null;
  const needsMoreForPage = !isSearching && nextBefore !== null && loadedItems.length < neededCount;

  useEffect(() => {
    if (records.status !== "ready" || records.busy || nextBefore === null) return;
    if (needsMoreForSearch || needsMoreForPage) {
      loadRef.current(nextBefore);
    }
  }, [records.status, records.busy, nextBefore, needsMoreForSearch, needsMoreForPage]);

  const matchingItems = useMemo(() => {
    if (!isSearching) return loadedItems;
    return loadedItems.filter((item) => matches(item, normalizedQuery));
  }, [isSearching, loadedItems, matches, normalizedQuery]);

  const startIndex = (pageNumber - 1) * pageSize;
  const pageItems = matchingItems.slice(startIndex, startIndex + pageSize);
  const hasMore = matchingItems.length > startIndex + pageSize || nextBefore !== null;
  const isDraining = records.status !== "error" && records.status !== "unavailable"
    && (needsMoreForSearch || needsMoreForPage);
  const totalCount = isSearching
    ? matchingItems.length
    : records.page === undefined
      ? (meta.total ?? 0)
      : nextBefore !== null
        ? Math.max(meta.total ?? 0, loadedItems.length + 1)
        : loadedItems.length;
  const totalPages = Math.max(1, Math.ceil(totalCount / pageSize));

  return {
    loaded: records.page !== undefined,
    items: pageItems,
    totalCount,
    totalPages,
    rangeStart: pageItems.length > 0 ? startIndex + 1 : 0,
    rangeEnd: pageItems.length > 0 ? startIndex + pageItems.length : 0,
    hasMore,
    status: records.status,
    busy: records.busy || isDraining,
    isSearching,
    isDraining,
    retry: () => loadRef.current(records.page ? nextBefore : null),
  };
}

type RevisionRow<T extends { revision: number }> = {
  id: string;
  record: T;
};

const matchAllRevisions = () => true;

/**
 * Cursor-paged revision history built on `useGovernancePagedList`.
 * Keys each revision row by its revision number so `usePagedRecordsQuery`'s descending BigInt
 * merge preserves and orders every revision of the same record across pages.
 */
export function useGovernanceRevisionHistory<T extends { revision: number }>({
  queryKey,
  readRevisions,
  totalCount,
  pageNumber,
  onAccessChange,
}: {
  queryKey: QueryKey;
  readRevisions: (before: string | null, signal: AbortSignal) => Promise<{ revisions: T[]; nextBefore: string | null }>;
  totalCount?: number;
  pageNumber: number;
  onAccessChange: (error?: ApiError) => void;
}) {
  const totalCountRef = useRef(totalCount);
  totalCountRef.current = totalCount;
  const readPage = useCallback(
    (before: string | null, signal: AbortSignal): Promise<GovernancePageResult<RevisionRow<T>>> =>
      readRevisions(before, signal).then((page) => ({
        items: page.revisions.map((record) => ({ id: String(record.revision), record })),
        nextBefore: page.nextBefore,
        total: totalCountRef.current ?? null,
      })),
    [readRevisions],
  );
  const list = useGovernancePagedList<RevisionRow<T>>({
    queryKey,
    readPage,
    pageNumber,
    searchTerm: "",
    matches: matchAllRevisions,
    onAccessChange,
  });
  return {
    ...list,
    revisions: list.items.map((row) => row.record),
  };
}

const DISABLED_SELECTOR_KEY = ["governance", "selector", "disabled"] as const;
const emptySelectorPage = (): Promise<ScopePage<never>> => Promise.resolve({ items: [], nextBefore: null });

/**
 * Drains every cursor page of a register through `usePagedRecordsQuery` so selectors and lookups
 * never silently truncate past the server's first page. Pass `enabled = false` to skip fetching.
 */
export function useEveryGovernanceRecord<T extends { id: string }>(
  queryKey: QueryKey,
  list: (before: string | null, signal: AbortSignal) => Promise<ScopePage<T>>,
  onAccessChange: (error?: ApiError) => void,
  enabled = true,
) {
  const onAccessChangeRef = useRef(onAccessChange);
  onAccessChangeRef.current = onAccessChange;
  const handleAccessError = useCallback((failure: unknown) => {
    if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) {
      onAccessChangeRef.current(failure);
    }
  }, []);
  const read = useCallback(
    (before: string | null, signal: AbortSignal) => (enabled ? list(before, signal) : emptySelectorPage()),
    [enabled, list],
  );
  const records = usePagedRecordsQuery<T>(enabled ? queryKey : DISABLED_SELECTOR_KEY, read, handleAccessError);
  const cursor = enabled ? (records.page?.nextBefore ?? null) : null;
  const { status, busy } = records;
  const loadRef = useRef(records.load);
  loadRef.current = records.load;

  useEffect(() => {
    if (enabled && cursor !== null && status === "ready" && !busy) {
      loadRef.current(cursor);
    }
  }, [enabled, cursor, status, busy]);

  if (!enabled) {
    return {
      status: "ready" as const,
      items: [] as T[],
      canRetry: false,
      retry: () => undefined,
    };
  }

  const failed = status === "error" || status === "unavailable";
  return {
    status: failed
      ? "error" as const
      : records.page && cursor === null && status === "ready"
        ? "ready" as const
        : "loading" as const,
    items: records.page?.items ?? [],
    canRetry: status !== "unavailable",
    retry: () => loadRef.current(cursor),
  };
}
