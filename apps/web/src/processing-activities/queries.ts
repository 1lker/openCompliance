import {
  useInfiniteQuery,
  useMutation,
  useQuery,
  useQueryClient,
  type InfiniteData,
} from "@tanstack/react-query";
import { useCallback, useLayoutEffect, useMemo, useRef, useState } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { sessionScopeKey } from "../data/queryClient";
import { usePagedRecordsQuery } from "../data/usePagedRecordsQuery";
import type { ScopePage } from "../program-scope/transport";
import { bounded, isScopeFailure } from "../program-scope/useScopeRecords";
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
  listProcessingActivityExports,
  listProcessingActivityRevisions,
  recordActivityReview,
  reviseProcessingActivity,
  selectProcessingExportForEngagement,
} from "./transport";
import type {
  ChangeActivityOwnerInput,
  ChangeActivityReviewIntervalInput,
  ChangeActivityStatusInput,
  CreateDpiaRecordInput,
  CreateDpiaScreeningInput,
  CreateProcessingActivityInput,
  CreateProcessingExportInput,
  DpiaRecord,
  DpiaScreening,
  ProcessingActivitiesListFilters,
  ProcessingActivity,
  ProcessingActivityDetail,
  ProcessingActivitySummary,
  RecordActivityReviewInput,
  ReviseProcessingActivityInput,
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
  list: (access: WorkspaceAccess, filters: ProcessingActivitiesListFilters, before: string | null = null) =>
    [...processingActivityKeys.lists(access), filterKey(filters), before ?? ""] as const,
  summary: (access: WorkspaceAccess, filters: ProcessingActivitiesListFilters) =>
    [...processingActivityKeys.all(access), "summary", filterKey(filters)] as const,
  details: (access: WorkspaceAccess) => [...processingActivityKeys.all(access), "detail"] as const,
  detail: (access: WorkspaceAccess, activityId: string) =>
    [...processingActivityKeys.details(access), activityId] as const,
  revisions: (access: WorkspaceAccess, activityId: string) =>
    [...processingActivityKeys.detail(access, activityId), "revisions"] as const,
  dpiaScreenings: (access: WorkspaceAccess, activityId: string) =>
    [...processingActivityKeys.detail(access, activityId), "dpia-screenings"] as const,
  dpiaRecords: (access: WorkspaceAccess, activityId: string) =>
    [...processingActivityKeys.detail(access, activityId), "dpia-records"] as const,
  exports: (access: WorkspaceAccess) => [...processingActivityKeys.all(access), "exports"] as const,
};

function notifySessionAuthError(failure: unknown, onAccessError: (error?: ApiError) => void): void {
  if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) {
    onAccessError(failure);
  }
}

/**
 * Loads one server page of processing activities through `usePagedRecordsQuery`.
 * A failed refresh or page transition keeps the last loaded rows under the error Banner;
 * any scope failure (401/403/404) withdraws loaded rows immediately.
 */
export function useProcessingActivitiesQuery(
  access: WorkspaceAccess,
  filters: ProcessingActivitiesListFilters,
  before: string | null,
  onAccessError: (error?: ApiError) => void,
) {
  const queryClient = useQueryClient();
  const scopeHash = JSON.stringify(sessionScopeKey(access));
  const [lastGood, setLastGood] = useState<{
    scopeHash: string;
    items: ProcessingActivity[];
    nextBefore: string | null;
    summary: ProcessingActivitySummary | null;
  } | null>(null);
  const lastSummaryRef = useRef<ProcessingActivitySummary | null>(null);

  const handleScopeFailure = useCallback((failure: unknown) => {
    setLastGood(null);
    lastSummaryRef.current = null;
    onAccessError(failure instanceof ApiError ? failure : undefined);
  }, [onAccessError]);

  const queryKey = useMemo(
    () => processingActivityKeys.list(access, filters, before),
    [access, filters, before],
  );

  const read = useCallback(async (pageBefore: string | null, signal: AbortSignal): Promise<ScopePage<ProcessingActivity>> => {
    const result = await listProcessingActivities(access, filters, pageBefore ?? before, signal);
    lastSummaryRef.current = result.summary;
    queryClient.setQueryData(processingActivityKeys.summary(access, filters), result.summary);
    return { items: result.activities, nextBefore: result.nextBefore };
  }, [access, before, filters, queryClient]);

  const paged = usePagedRecordsQuery<ProcessingActivity>(queryKey, read, handleScopeFailure);

  useLayoutEffect(() => {
    if (paged.status === "unavailable") {
      setLastGood(null);
      return;
    }
    if (paged.page) {
      const summary = queryClient.getQueryData<ProcessingActivitySummary>(
        processingActivityKeys.summary(access, filters),
      ) ?? lastSummaryRef.current;
      setLastGood({
        scopeHash,
        items: paged.page.items,
        nextBefore: paged.page.nextBefore,
        summary,
      });
    }
  }, [access, filters, paged.page, paged.status, queryClient, scopeHash]);

  const fallback = lastGood && lastGood.scopeHash === scopeHash && paged.status !== "unavailable" ? lastGood : null;
  const activities = paged.status === "unavailable"
    ? undefined
    : paged.page?.items ?? (paged.status === "error" ? fallback?.items : undefined);
  const nextBefore = paged.status === "unavailable"
    ? null
    : paged.page ? paged.page.nextBefore : (paged.status === "error" ? (fallback?.nextBefore ?? null) : null);
  const summary = paged.status === "unavailable"
    ? null
    : queryClient.getQueryData<ProcessingActivitySummary>(processingActivityKeys.summary(access, filters))
      ?? fallback?.summary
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

/** Loads a single processing activity along with its latest DPIA screening and DPIA record. */
export function useProcessingActivityDetailQuery(
  access: WorkspaceAccess,
  activityId: string | null,
  onAccessError: (error?: ApiError) => void,
) {
  const query = useQuery({
    queryKey: processingActivityKeys.detail(access, activityId ?? ""),
    queryFn: ({ signal }) => getProcessingActivity(access, activityId!, bounded(signal)),
    enabled: activityId !== null && activityId.length > 0,
  });

  useLayoutEffect(() => {
    const failure = query.error;
    if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) {
      onAccessError(failure);
    }
  }, [query.error, onAccessError]);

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

/** Loads cursor-paged append-only revision history for a processing activity. */
export function useProcessingActivityRevisionsQuery(
  access: WorkspaceAccess,
  activityId: string | null,
  onAccessError: (error?: ApiError) => void,
) {
  const query = useInfiniteQuery({
    queryKey: processingActivityKeys.revisions(access, activityId ?? ""),
    queryFn: ({ pageParam, signal }) => listProcessingActivityRevisions(access, activityId!, pageParam, bounded(signal)),
    initialPageParam: null as string | null,
    getNextPageParam: (last) => last.nextBefore,
    enabled: activityId !== null && activityId.length > 0,
  });

  useLayoutEffect(() => {
    const failure = query.error;
    if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) {
      onAccessError(failure);
    }
  }, [query.error, onAccessError]);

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
    refetch: () => void query.refetch(),
    loadMore: () => void query.fetchNextPage(),
  };
}

/** Loads cursor-paged DPIA screening history for a processing activity. */
export function useDpiaScreeningsQuery(
  access: WorkspaceAccess,
  activityId: string | null,
  onAccessError: (error?: ApiError) => void,
) {
  const query = useInfiniteQuery({
    queryKey: processingActivityKeys.dpiaScreenings(access, activityId ?? ""),
    queryFn: ({ pageParam, signal }) => listDpiaScreenings(access, activityId!, pageParam, bounded(signal)),
    initialPageParam: null as string | null,
    getNextPageParam: (last) => last.nextBefore,
    enabled: activityId !== null && activityId.length > 0,
  });

  useLayoutEffect(() => {
    const failure = query.error;
    if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) {
      onAccessError(failure);
    }
  }, [query.error, onAccessError]);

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
    refetch: () => void query.refetch(),
    loadMore: () => void query.fetchNextPage(),
  };
}

/** Loads cursor-paged DPIA records for a processing activity. */
export function useDpiaRecordsQuery(
  access: WorkspaceAccess,
  activityId: string | null,
  onAccessError: (error?: ApiError) => void,
) {
  const query = useInfiniteQuery({
    queryKey: processingActivityKeys.dpiaRecords(access, activityId ?? ""),
    queryFn: ({ pageParam, signal }) => listDpiaRecords(access, activityId!, pageParam, bounded(signal)),
    initialPageParam: null as string | null,
    getNextPageParam: (last) => last.nextBefore,
    enabled: activityId !== null && activityId.length > 0,
  });

  useLayoutEffect(() => {
    const failure = query.error;
    if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) {
      onAccessError(failure);
    }
  }, [query.error, onAccessError]);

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
    refetch: () => void query.refetch(),
    loadMore: () => void query.fetchNextPage(),
  };
}

/** Loads cursor-paged saved processing activity register exports. */
export function useProcessingActivityExportsQuery(
  access: WorkspaceAccess,
  onAccessError: (error?: ApiError) => void,
  enabled = true,
) {
  const query = useInfiniteQuery({
    queryKey: processingActivityKeys.exports(access),
    queryFn: ({ pageParam, signal }) => listProcessingActivityExports(access, pageParam, bounded(signal)),
    initialPageParam: null as string | null,
    getNextPageParam: (last) => last.nextBefore,
    enabled,
  });

  useLayoutEffect(() => {
    const failure = query.error;
    if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) {
      onAccessError(failure);
    }
  }, [query.error, onAccessError]);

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
    invalidateRevisions?: boolean;
    invalidateScreenings?: boolean;
    invalidateDpias?: boolean;
  },
) {
  updateActivityInCachedLists(queryClient, access, saved, options?.insertIfMissing === true);
  queryClient.setQueryData<ProcessingActivityDetail>(
    processingActivityKeys.detail(access, saved.id),
    (current) => ({
      activity: saved,
      latestScreening: options?.latestScreening !== undefined ? options.latestScreening : (current?.latestScreening ?? null),
      latestDpia: options?.latestDpia !== undefined ? options.latestDpia : (current?.latestDpia ?? null),
    }),
  );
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

export function useCreateProcessingActivityMutation(
  access: WorkspaceAccess,
  onAccessError: (error?: ApiError) => void,
) {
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
    onError: (failure) => {
      notifySessionAuthError(failure, onAccessError);
    },
  });
}

export function useReviseProcessingActivityMutation(
  access: WorkspaceAccess,
  onAccessError: (error?: ApiError) => void,
) {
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
    },
    onError: (failure) => {
      if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) {
        onAccessError(failure);
      }
    },
  });
}

export function useRecordActivityReviewMutation(
  access: WorkspaceAccess,
  onAccessError: (error?: ApiError) => void,
) {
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
    onError: (failure) => {
      if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) {
        onAccessError(failure);
      }
    },
  });
}

export function useChangeActivityOwnerMutation(
  access: WorkspaceAccess,
  onAccessError: (error?: ApiError) => void,
) {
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
    onError: (failure) => {
      if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) {
        onAccessError(failure);
      }
    },
  });
}

export function useChangeActivityReviewIntervalMutation(
  access: WorkspaceAccess,
  onAccessError: (error?: ApiError) => void,
) {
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
    onError: (failure) => {
      if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) {
        onAccessError(failure);
      }
    },
  });
}

export function useChangeActivityStatusMutation(
  access: WorkspaceAccess,
  onAccessError: (error?: ApiError) => void,
) {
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
      syncActivityCaches(queryClient, access, saved, { invalidateRevisions: true });
    },
    onError: (failure) => {
      if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) {
        onAccessError(failure);
      }
    },
  });
}

export function useCreateDpiaScreeningMutation(
  access: WorkspaceAccess,
  onAccessError: (error?: ApiError) => void,
) {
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
        latestScreening: screening,
        invalidateScreenings: true,
      });
    },
    onError: (failure) => {
      if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) {
        onAccessError(failure);
      }
    },
  });
}

export function useCreateDpiaRecordMutation(
  access: WorkspaceAccess,
  onAccessError: (error?: ApiError) => void,
) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: ({
      activityId,
      input,
      requestId,
      signal,
    }: {
      activityId: string;
      input: CreateDpiaRecordInput;
      requestId: string;
      signal?: AbortSignal;
    }) => createDpiaRecord(access, activityId, input, requestId, signal ?? new AbortController().signal),
    onSuccess: ({ activity, record }) => {
      syncActivityCaches(queryClient, access, activity, {
        latestDpia: record,
        invalidateDpias: true,
      });
    },
    onError: (failure) => {
      if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) {
        onAccessError(failure);
      }
    },
  });
}

export function useCreateProcessingExportMutation(
  access: WorkspaceAccess,
  onAccessError: (error?: ApiError) => void,
) {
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
    onError: (failure) => {
      if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) {
        onAccessError(failure);
      }
    },
  });
}

export function useSelectEngagementExportMutation(
  access: WorkspaceAccess,
  onAccessError: (error?: ApiError) => void,
) {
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
    onError: (failure) => {
      if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) {
        onAccessError(failure);
      }
    },
  });
}
