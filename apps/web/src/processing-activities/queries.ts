import { assessmentKeys } from "../assessments/keys";
import {
  useInfiniteQuery,
  useMutation,
  useQuery,
  useQueryClient,
  type InfiniteData,
} from "@tanstack/react-query";
import { useCallback, useLayoutEffect, useMemo } from "react";
import type { WorkspaceAccess } from "../api";
import { useCursorPagedQuery } from "../data/useCursorPagedQuery";
import { usePagedRecordsQuery } from "../data/usePagedRecordsQuery";
import type { ScopePage } from "../program-scope/transport";
import { isScopeFailure } from "../program-scope/useScopeRecords";
import { sessionScopeKey } from "../shared/access";
import { ApiError, apiErrorCode, isAuthError } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import {
  changeActivityOwner,
  changeActivityReviewInterval,
  changeActivityStatus,
  createDpiaRecord,
  createDpiaScreening,
  createProcessingActivity,
  createProcessingActivityExport,
  getProcessingActivity,
  listDpiaRecords,
  listDpiaScreenings,
  listProcessingActivities,
  listEngagementProcessingExports,
  listProcessingActivityExports,
  listProcessingActivityRevisions,
  recordActivityReview,
  reviseProcessingActivity,
  removeProcessingExportFromEngagement,
  selectProcessingExportForEngagement,
} from "./transport";
import {
  type ChangeActivityOwnerInput,
  type ChangeActivityReviewIntervalInput,
  type ChangeActivityStatusInput,
  type CreateDpiaRecordInput,
  type CreateDpiaScreeningInput,
  type CreateProcessingActivityInput,
  type CreateProcessingExportInput,
  type DpiaRecord,
  type DpiaScreening,
  type ProcessingActivitiesListFilters,
  type ProcessingActivity,
  type ProcessingActivityDetail,
  type ProcessingActivityRevisionsPage,
  type ProcessingActivitySummary,
  type RecordActivityReviewInput,
  type ReviseProcessingActivityInput,
} from "./types";

function filterKey(filters: ProcessingActivitiesListFilters): string {
  return JSON.stringify({
    q: filters.q?.trim() || "",
    role: filters.role ?? "",
    status: filters.status ?? "active",
    reviewState: filters.reviewState ?? "",
    dpiaStatus: filters.dpiaStatus ?? "",
    missingLegalBasis: Boolean(filters.missingLegalBasis),
    missingRetention: Boolean(filters.missingRetention),
  });
}

/** Query keys of processing activities, all scoped to the signed-in session. */
export const processingActivityKeys = {
  all: (access: WorkspaceAccess) => ["processing-activities", ...sessionScopeKey(access)] as const,
  lists: (access: WorkspaceAccess) => [...processingActivityKeys.all(access), "list"] as const,
  list: (access: WorkspaceAccess, filters: ProcessingActivitiesListFilters, page = 1) =>
    [...processingActivityKeys.lists(access), filterKey(filters), page] as const,
  retiredPresence: (access: WorkspaceAccess) =>
    [...processingActivityKeys.all(access), "retired-presence"] as const,
  summary: (access: WorkspaceAccess, filters: ProcessingActivitiesListFilters) =>
    [...processingActivityKeys.all(access), "summary", filterKey(filters)] as const,
  lastGood: (access: WorkspaceAccess) =>
    [...processingActivityKeys.all(access), "last-good"] as const,
  details: (access: WorkspaceAccess) => [...processingActivityKeys.all(access), "detail"] as const,
  detail: (access: WorkspaceAccess, activityId: string) =>
    [...processingActivityKeys.details(access), activityId] as const,
  revisions: (access: WorkspaceAccess, activityId: string) =>
    [...processingActivityKeys.detail(access, activityId), "revisions"] as const,
  revisionsStream: (access: WorkspaceAccess, activityId: string) =>
    [...processingActivityKeys.revisions(access, activityId), "stream"] as const,
  revisionsPage: (access: WorkspaceAccess, activityId: string, before: string | null) =>
    [...processingActivityKeys.revisions(access, activityId), "page", before ?? ""] as const,
  dpiaScreenings: (access: WorkspaceAccess, activityId: string) =>
    [...processingActivityKeys.detail(access, activityId), "dpia-screenings"] as const,
  dpiaRecords: (access: WorkspaceAccess, activityId: string) =>
    [...processingActivityKeys.detail(access, activityId), "dpia-records"] as const,
  exports: (access: WorkspaceAccess) => [...processingActivityKeys.all(access), "exports"] as const,
  engagementExports: (access: WorkspaceAccess, engagementId: string) =>
    [...processingActivityKeys.all(access), "engagement-exports", engagementId] as const,
};

function nextUniqueCursor<T extends { nextBefore: string | null }>(last: T, allPages: readonly T[]): string | undefined {
  if (!last.nextBefore) return undefined;
  return allPages.slice(0, -1).some((page) => page.nextBefore === last.nextBefore)
    ? undefined
    : last.nextBefore;
}

type LastGoodRegisterSnapshot = {
  items: ProcessingActivity[];
  nextBefore: string | null;
  summary: ProcessingActivitySummary | null;
};

/**
 * Loads one server page of processing activities through `usePagedRecordsQuery`.
 * A failed refresh or page transition keeps the last loaded rows under the error Banner
 * (even across route session revalidation remounts); any scope failure (401/403/404)
 * withdraws loaded rows immediately.
 */
export function useProcessingActivitiesQuery(
  access: WorkspaceAccess,
  filters: ProcessingActivitiesListFilters,
  page: number,
  onAccessError: (error?: ApiError) => void,
) {
  const queryClient = useQueryClient();

  const handleScopeFailure = useCallback((failure: unknown) => {
    queryClient.removeQueries({ queryKey: processingActivityKeys.lastGood(access), exact: true });
    if (!isAuthError(failure)) onAccessError(failure instanceof ApiError ? failure : undefined);
  }, [access, onAccessError, queryClient]);

  const queryKey = useMemo(
    () => processingActivityKeys.list(access, filters, page),
    [access, filters, page],
  );

  const read = useCallback(async (_before: string | null, signal: AbortSignal): Promise<ScopePage<ProcessingActivity>> => {
    const result = await listProcessingActivities(access, filters, page, signal);
    queryClient.setQueryData(processingActivityKeys.summary(access, filters), result.summary);
    if (
      page === 1
      && filters.status === "retired"
      && !filters.q?.trim()
      && !filters.role
      && !filters.reviewState
      && !filters.dpiaStatus
      && !filters.missingLegalBasis
      && !filters.missingRetention
    ) {
      queryClient.setQueryData(processingActivityKeys.retiredPresence(access), result.activities.length > 0);
    }
    queryClient.setQueryData<LastGoodRegisterSnapshot>(processingActivityKeys.lastGood(access), {
      items: result.activities,
      nextBefore: result.nextBefore,
      summary: result.summary,
    });
    return { items: result.activities, nextBefore: result.nextBefore };
  }, [access, filters, page, queryClient]);

  const paged = usePagedRecordsQuery<ProcessingActivity>(queryKey, read, handleScopeFailure, {
    // Past the first page a new record has no place on the page on screen.
    serverOrder: page > 1,
  });

  useLayoutEffect(() => {
    if (paged.status === "unavailable") {
      queryClient.removeQueries({ queryKey: processingActivityKeys.lastGood(access), exact: true });
    }
  }, [access, paged.status, queryClient]);

  const cachedFallback = paged.status === "unavailable"
    ? undefined
    : queryClient.getQueryData<LastGoodRegisterSnapshot>(processingActivityKeys.lastGood(access));

  const activities = paged.status === "unavailable"
    ? undefined
    : paged.page?.items ?? (paged.status === "error" ? cachedFallback?.items : undefined);
  const nextBefore = paged.status === "unavailable"
    ? null
    : paged.page ? paged.page.nextBefore : (paged.status === "error" ? (cachedFallback?.nextBefore ?? null) : null);
  const summary = paged.status === "unavailable"
    ? null
    : queryClient.getQueryData<ProcessingActivitySummary>(processingActivityKeys.summary(access, filters))
      ?? cachedFallback?.summary
      ?? null;

  return {
    activities,
    summary,
    nextBefore,
    status: paged.status,
    busy: paged.busy,
    reload: () => paged.load(null),
    remember: paged.remember,
    rejectScope: paged.rejectScope,
  };
}

/**
 * Checks once whether the workspace has any retired processing activity when the
 * unfiltered active list comes back empty, so retired records stay reachable.
 */
export function useHasRetiredProcessingActivitiesQuery(
  access: WorkspaceAccess,
  enabled: boolean,
  onAccessError: (error?: ApiError) => void,
) {
  const queryClient = useQueryClient();
  const queryKey = useMemo(() => processingActivityKeys.retiredPresence(access), [access]);

  const query = useQuery({
    queryKey,
    queryFn: async ({ signal }) => {
      const page = await listProcessingActivities(
        access,
        { status: "retired" },
        1,
        withRequestTimeout(signal),
      );
      return page.activities.length > 0;
    },
    enabled,
  });

  const failure = query.error;
  const scopeFailed = failure !== null && isScopeFailure(failure);
  useLayoutEffect(() => {
    if (!scopeFailed || !failure) return;
    queryClient.removeQueries({ queryKey: processingActivityKeys.lastGood(access), exact: true });
    if (!isAuthError(failure)) onAccessError(failure instanceof ApiError ? failure : undefined);
  }, [access, failure, onAccessError, queryClient, scopeFailed]);

  return {
    hasRetired: scopeFailed || query.isError ? undefined : query.data,
    isLoading: enabled && !scopeFailed && query.data === undefined && !query.isError,
    isError: enabled && !scopeFailed && query.isError,
    isFetching: enabled && !scopeFailed && query.isFetching,
    refetch: () => void query.refetch(),
  };
}

/** Loads a single processing activity along with its latest DPIA screening and DPIA record. */
export function useProcessingActivityDetailQuery(
  access: WorkspaceAccess,
  activityId: string | null,
) {
  const query = useQuery({
    queryKey: processingActivityKeys.detail(access, activityId ?? ""),
    queryFn: ({ signal }) => getProcessingActivity(access, activityId!, withRequestTimeout(signal)),
    enabled: activityId !== null && activityId.length > 0,
  });

  const notFound = query.error instanceof ApiError && query.error.status === 404;

  return {
    detail: query.data,
    notFound,
    isLoading: query.isLoading,
    isFetching: query.isFetching,
    isError: query.isError && !notFound,
    error: query.error,
    refetch: () => void query.refetch(),
  };
}

/** Loads one cursor-addressed page of append-only revision history for Pagination. */
export function useProcessingActivityRevisionsPageQuery(
  access: WorkspaceAccess,
  activityId: string,
) {
  const family = useMemo(
    () => processingActivityKeys.revisions(access, activityId),
    [access, activityId],
  );

  const paged = useCursorPagedQuery<ProcessingActivityRevisionsPage>({
    family,
    pageKey: (before) => processingActivityKeys.revisionsPage(access, activityId, before),
    read: (before, signal) => listProcessingActivityRevisions(access, activityId, before, signal),
    getNextCursor: (page) => page.nextBefore,
  });

  const revisions = useMemo(
    () => [...(paged.data?.revisions ?? [])].sort((left, right) => right.revision - left.revision),
    [paged.data],
  );

  return {
    revisions,
    hasLoaded: paged.data !== undefined,
    status: paged.status,
    isFetching: paged.isFetching,
    page: paged.page,
    hasMore: paged.hasMore,
    settled: paged.settled,
    goTo: paged.goTo,
    retry: paged.retry,
  };
}

/** Loads cursor-paged append-only revision history stream for merged activity timeline paging. */
export function useProcessingActivityRevisionsQuery(
  access: WorkspaceAccess,
  activityId: string | null,
) {
  const query = useInfiniteQuery({
    queryKey: processingActivityKeys.revisionsStream(access, activityId ?? ""),
    queryFn: ({ pageParam, signal }) => listProcessingActivityRevisions(access, activityId!, pageParam, withRequestTimeout(signal)),
    initialPageParam: null as string | null,
    getNextPageParam: nextUniqueCursor,
    enabled: activityId !== null && activityId.length > 0,
  });

  const revisions = useMemo(() => {
    const all = (query.data?.pages ?? []).flatMap((page) => page.revisions);
    const byRev = new Map<number, ProcessingActivity>();
    for (const rev of all) byRev.set(rev.revision, rev);
    return [...byRev.values()].sort((left, right) => right.revision - left.revision);
  }, [query.data]);

  return {
    revisions,
    hasMore: Boolean(query.hasNextPage),
    isLoading: query.isLoading,
    isFetchingNextPage: query.isFetchingNextPage,
    isError: query.isError,
    refetch: () => void (query.isFetchNextPageError ? query.fetchNextPage() : query.refetch()),
    loadMore: () => void query.fetchNextPage(),
  };
}

/** Loads cursor-paged DPIA screening history for a processing activity. */
export function useDpiaScreeningsQuery(
  access: WorkspaceAccess,
  activityId: string | null,
) {
  const query = useInfiniteQuery({
    queryKey: processingActivityKeys.dpiaScreenings(access, activityId ?? ""),
    queryFn: ({ pageParam, signal }) => listDpiaScreenings(access, activityId!, pageParam, withRequestTimeout(signal)),
    initialPageParam: null as string | null,
    getNextPageParam: nextUniqueCursor,
    enabled: activityId !== null && activityId.length > 0,
  });

  const screenings = useMemo(() => {
    const seen = new Set<string>();
    const items: DpiaScreening[] = [];
    for (const page of query.data?.pages ?? []) {
      for (const screening of page.screenings) {
        if (!seen.has(screening.id)) {
          seen.add(screening.id);
          items.push(screening);
        }
      }
    }
    return items;
  }, [query.data]);

  return {
    screenings,
    hasMore: Boolean(query.hasNextPage),
    isLoading: query.isLoading,
    isFetchingNextPage: query.isFetchingNextPage,
    isError: query.isError,
    refetch: () => void (query.isFetchNextPageError ? query.fetchNextPage() : query.refetch()),
    loadMore: () => void query.fetchNextPage(),
  };
}

/** Loads cursor-paged DPIA records for a processing activity. */
export function useDpiaRecordsQuery(
  access: WorkspaceAccess,
  activityId: string | null,
) {
  const query = useInfiniteQuery({
    queryKey: processingActivityKeys.dpiaRecords(access, activityId ?? ""),
    queryFn: ({ pageParam, signal }) => listDpiaRecords(access, activityId!, pageParam, withRequestTimeout(signal)),
    initialPageParam: null as string | null,
    getNextPageParam: nextUniqueCursor,
    enabled: activityId !== null && activityId.length > 0,
  });

  const records = useMemo(() => {
    const seen = new Set<string>();
    const items: DpiaRecord[] = [];
    for (const page of query.data?.pages ?? []) {
      for (const record of page.records) {
        if (!seen.has(record.id)) {
          seen.add(record.id);
          items.push(record);
        }
      }
    }
    return items;
  }, [query.data]);

  return {
    records,
    hasMore: Boolean(query.hasNextPage),
    isLoading: query.isLoading,
    isFetchingNextPage: query.isFetchingNextPage,
    isError: query.isError,
    refetch: () => void (query.isFetchNextPageError ? query.fetchNextPage() : query.refetch()),
    loadMore: () => void query.fetchNextPage(),
  };
}

/** Loads cursor-paged saved processing activity register exports. */
export function useProcessingActivityExportsQuery(
  access: WorkspaceAccess,
  enabled = true,
) {
  const query = useInfiniteQuery({
    queryKey: processingActivityKeys.exports(access),
    queryFn: ({ pageParam, signal }) => listProcessingActivityExports(access, pageParam, withRequestTimeout(signal)),
    initialPageParam: null as string | null,
    getNextPageParam: (last) => last.nextBefore,
    enabled,
  });

  const exports = useMemo(
    () => (query.data?.pages ?? []).flatMap((page) => page.exports),
    [query.data],
  );

  return {
    exports,
    hasMore: Boolean(query.hasNextPage),
    isLoading: query.isLoading,
    isFetchingNextPage: query.isFetchingNextPage,
    isError: query.isError,
    refetch: () => void query.refetch(),
    loadMore: () => void query.fetchNextPage(),
  };
}

function updateActivityInCachedLists(
  queryClient: ReturnType<typeof useQueryClient>,
  access: WorkspaceAccess,
  saved: ProcessingActivity,
  insertIfMissing: boolean,
) {
  queryClient.setQueriesData<InfiniteData<ScopePage<ProcessingActivity>, string | null>>(
    { queryKey: processingActivityKeys.lists(access) },
    (current) => {
      if (!current) return current;
      let matched = false;
      const pages = current.pages.map((entry) => {
        const exists = entry.items.some((item) => item.id === saved.id);
        if (!exists) return entry;
        matched = true;
        return {
          ...entry,
          items: entry.items.map((item) => (item.id === saved.id ? saved : item)),
        };
      });
      if (!matched && insertIfMissing && pages.length > 0) {
        pages[0] = { ...pages[0]!, items: [saved, ...pages[0]!.items] };
      }
      return { ...current, pages };
    },
  );
}

function syncActivityCaches(
  queryClient: ReturnType<typeof useQueryClient>,
  access: WorkspaceAccess,
  saved: ProcessingActivity,
  options?: {
    insertIfMissing?: boolean;
    latestScreening?: DpiaScreening | null;
    latestDpia?: DpiaRecord | null;
    waitingScreening?: DpiaScreening | null;
    waitingDpia?: DpiaRecord | null;
    invalidateRevisions?: boolean;
    invalidateScreenings?: boolean;
    invalidateDpias?: boolean;
  },
) {
  updateActivityInCachedLists(queryClient, access, saved, options?.insertIfMissing === true);
  const detailKey = processingActivityKeys.detail(access, saved.id);
  const existingDetail = queryClient.getQueryData<ProcessingActivityDetail>(detailKey);
  if (existingDetail) {
    queryClient.setQueryData<ProcessingActivityDetail>(detailKey, {
      activity: saved,
      latestScreening: options?.latestScreening !== undefined ? options.latestScreening : existingDetail.latestScreening,
      latestDpia: options?.latestDpia !== undefined ? options.latestDpia : existingDetail.latestDpia,
      waitingScreening: options?.waitingScreening !== undefined ? options.waitingScreening : existingDetail.waitingScreening,
      waitingDpia: options?.waitingDpia !== undefined ? options.waitingDpia : existingDetail.waitingDpia,
    });
  } else if (options?.insertIfMissing || options?.latestScreening !== undefined) {
    queryClient.setQueryData<ProcessingActivityDetail>(detailKey, {
      activity: saved,
      latestScreening: options?.latestScreening ?? null,
      latestDpia: options?.latestDpia ?? null,
      waitingScreening: null,
      waitingDpia: null,
    });
  } else if (options?.latestDpia !== undefined || options?.waitingDpia !== undefined || options?.waitingScreening !== undefined) {
    void queryClient.invalidateQueries({ queryKey: detailKey, exact: true });
  }
  // Refresh server-derived list counts and filters without discarding cached data.
  void queryClient.invalidateQueries({ queryKey: processingActivityKeys.lists(access) });
  if (options?.invalidateRevisions) {
    void queryClient.invalidateQueries({ queryKey: processingActivityKeys.revisions(access, saved.id) });
  }
  if (options?.invalidateScreenings) {
    void queryClient.invalidateQueries({ queryKey: processingActivityKeys.dpiaScreenings(access, saved.id) });
  }
  if (options?.invalidateDpias) {
    void queryClient.invalidateQueries({ queryKey: processingActivityKeys.dpiaRecords(access, saved.id) });
  }
}

export function useCreateProcessingActivityMutation(access: WorkspaceAccess) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: ({
      input,
      requestId,
      signal,
    }: {
      input: CreateProcessingActivityInput;
      requestId: string;
      signal?: AbortSignal;
    }) => createProcessingActivity(access, input, requestId, signal ?? new AbortController().signal),
    onSuccess: (saved) => {
      syncActivityCaches(queryClient, access, saved, { insertIfMissing: true, invalidateRevisions: true });
    },
  });
}

export function useReviseProcessingActivityMutation(access: WorkspaceAccess) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: ({
      activityId,
      input,
      requestId,
      signal,
    }: {
      activityId: string;
      input: ReviseProcessingActivityInput;
      requestId: string;
      signal?: AbortSignal;
    }) => reviseProcessingActivity(access, activityId, input, requestId, signal ?? new AbortController().signal),
    onSuccess: (saved) => {
      syncActivityCaches(queryClient, access, saved, { invalidateRevisions: true });
      // The server decides again whether a waiting screening can still be approved.
      void queryClient.invalidateQueries({ queryKey: processingActivityKeys.detail(access, saved.id), exact: true });
    },
  });
}

export function useRecordActivityReviewMutation(access: WorkspaceAccess) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: ({
      activityId,
      input,
      requestId,
      signal,
    }: {
      activityId: string;
      input: RecordActivityReviewInput;
      requestId: string;
      signal?: AbortSignal;
    }) => recordActivityReview(access, activityId, input, requestId, signal ?? new AbortController().signal),
    onSuccess: (saved) => {
      syncActivityCaches(queryClient, access, saved, { invalidateRevisions: true });
    },
    onError: (failure, { activityId }) => {
      if (apiErrorCode(failure) !== "revision_changed") return;
      void queryClient.invalidateQueries({ queryKey: processingActivityKeys.detail(access, activityId), exact: true });
      void queryClient.invalidateQueries({ queryKey: processingActivityKeys.lists(access) });
    },
  });
}

export function useChangeActivityOwnerMutation(access: WorkspaceAccess) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: ({
      activityId,
      input,
      requestId,
      signal,
    }: {
      activityId: string;
      input: ChangeActivityOwnerInput;
      requestId: string;
      signal?: AbortSignal;
    }) => changeActivityOwner(access, activityId, input, requestId, signal ?? new AbortController().signal),
    onSuccess: (saved) => {
      syncActivityCaches(queryClient, access, saved, { invalidateRevisions: true });
    },
  });
}

export function useChangeActivityReviewIntervalMutation(access: WorkspaceAccess) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: ({
      activityId,
      input,
      requestId,
      signal,
    }: {
      activityId: string;
      input: ChangeActivityReviewIntervalInput;
      requestId: string;
      signal?: AbortSignal;
    }) => changeActivityReviewInterval(access, activityId, input, requestId, signal ?? new AbortController().signal),
    onSuccess: (saved) => {
      syncActivityCaches(queryClient, access, saved, { invalidateRevisions: true });
    },
  });
}

export function useChangeActivityStatusMutation(access: WorkspaceAccess) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: ({
      activityId,
      input,
      requestId,
      signal,
    }: {
      activityId: string;
      input: ChangeActivityStatusInput;
      requestId: string;
      signal?: AbortSignal;
    }) => changeActivityStatus(access, activityId, input, requestId, signal ?? new AbortController().signal),
    onSuccess: (saved) => {
      if (saved.status === "retired") {
        queryClient.setQueryData(processingActivityKeys.retiredPresence(access), true);
      } else {
        void queryClient.invalidateQueries({ queryKey: processingActivityKeys.retiredPresence(access) });
      }
      syncActivityCaches(queryClient, access, saved, { invalidateRevisions: true });
    },
  });
}

export function useCreateDpiaScreeningMutation(access: WorkspaceAccess) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: ({
      activityId,
      input,
      requestId,
      signal,
    }: {
      activityId: string;
      input: CreateDpiaScreeningInput;
      requestId: string;
      signal?: AbortSignal;
    }) => createDpiaScreening(access, activityId, input, requestId, signal ?? new AbortController().signal),
    onSuccess: ({ activity, screening }) => {
      syncActivityCaches(queryClient, access, activity, {
        ...(screening.awaitingApproval
          ? { waitingScreening: screening }
          : { latestScreening: screening, latestDpia: null, waitingScreening: null, waitingDpia: null }),
        invalidateScreenings: true,
        invalidateDpias: true,
      });
    },
  });
}

export function useCreateDpiaRecordMutation(access: WorkspaceAccess) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: ({
      activityId,
      expectedVersion,
      input,
      requestId,
      signal,
    }: {
      activityId: string;
      expectedVersion: number;
      input: CreateDpiaRecordInput;
      requestId: string;
      signal?: AbortSignal;
    }) => createDpiaRecord(access, activityId, expectedVersion, input, requestId, signal ?? new AbortController().signal),
    onSuccess: ({ activity, record }) => {
      void queryClient.invalidateQueries({ queryKey: assessmentKeys.options(access), exact: true });
      void queryClient.invalidateQueries({ queryKey: assessmentKeys.pages(access, "dpia") });
      syncActivityCaches(queryClient, access, activity, {
        ...(record.awaitingApproval ? { waitingDpia: record } : { latestDpia: record, waitingDpia: null }),
        invalidateDpias: true,
      });
    },
  });
}

export function useCreateProcessingExportMutation(access: WorkspaceAccess) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: ({
      input,
      requestId,
      signal,
    }: {
      input: CreateProcessingExportInput;
      requestId: string;
      signal?: AbortSignal;
    }) => createProcessingActivityExport(access, input, requestId, signal ?? new AbortController().signal),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: processingActivityKeys.exports(access) });
    },
  });
}

/** Loads the saved register exports attached to an audit engagement, newest first. */
export function useEngagementProcessingExportsQuery(
  access: WorkspaceAccess,
  engagementId: string,
  enabled = true,
) {
  const query = useInfiniteQuery({
    queryKey: processingActivityKeys.engagementExports(access, engagementId),
    queryFn: ({ pageParam, signal }) =>
      listEngagementProcessingExports(access, engagementId, pageParam, withRequestTimeout(signal)),
    initialPageParam: null as string | null,
    getNextPageParam: (last) => last.nextBefore,
    enabled,
  });

  const exports = useMemo(
    () => (query.data?.pages ?? []).flatMap((page) => page.exports),
    [query.data],
  );

  return {
    exports,
    hasMore: Boolean(query.hasNextPage),
    isLoading: query.isLoading,
    isFetchingNextPage: query.isFetchingNextPage,
    isError: query.isError,
    error: query.error,
    refetch: () => void query.refetch(),
    loadMore: () => void query.fetchNextPage(),
  };
}

export function useRemoveEngagementExportMutation(access: WorkspaceAccess, engagementId: string) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: ({ exportId, signal }: { exportId: string; signal?: AbortSignal }) =>
      removeProcessingExportFromEngagement(engagementId, exportId, signal ?? new AbortController().signal),
    onSuccess: () => queryClient.invalidateQueries({
      queryKey: processingActivityKeys.engagementExports(access, engagementId),
    }),
  });
}

export function useSelectEngagementExportMutation(access: WorkspaceAccess) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: ({
      engagementId,
      exportId,
      signal,
    }: {
      engagementId: string;
      exportId: string;
      signal?: AbortSignal;
    }) => selectProcessingExportForEngagement(access, engagementId, exportId, signal ?? new AbortController().signal),
    onSuccess: (_selection, { engagementId }) => {
      void queryClient.invalidateQueries({ queryKey: processingActivityKeys.engagementExports(access, engagementId) });
    },
  });
}
