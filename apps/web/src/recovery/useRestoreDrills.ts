import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import type { WorkspaceAccess } from "../api";
import { useCursorPagedQuery } from "../data/useCursorPagedQuery";
import { withRequestTimeout } from "../shared/timeouts";
import { restoreDrillKeys } from "./queries";
import {
  isRecoveryScopeFailure,
  listRestoreDrills,
  readRestoreDrill,
  recordRestoreDrill,
  type RecordRestoreDrillInput,
  type RestoreDrill,
  type RestoreDrillPage,
} from "./transport";

/** Cursor-paged restore drills for the current workspace session. */
export function useRestoreDrills(access: WorkspaceAccess) {
  const paged = useCursorPagedQuery<RestoreDrillPage>({
    family: restoreDrillKeys.all(access),
    pageKey: (before) => restoreDrillKeys.page(access, before),
    read: (before, signal) => listRestoreDrills(access, before, signal),
    getNextCursor: (page) => page.nextBefore,
    isOutOfScope: isRecoveryScopeFailure,
  });

  return {
    pageData: paged.data,
    loadedAt: paged.loadedAt,
    loading: paged.status === "loading",
    failure: paged.failure,
    unavailable: paged.unavailable,
    isFetching: paged.isFetching,
    page: paged.page,
    hasMore: paged.hasMore,
    settled: paged.settled,
    retry: paged.retry,
    goTo: paged.goTo,
  };
}

/**
 * Fetches one restore drill directly when a deep link opens a peek for an ID not present on the
 * currently loaded page.
 */
export function useRestoreDrillDetail(
  access: WorkspaceAccess,
  drillId: string | null,
  enabled: boolean,
) {
  const query = useQuery<RestoreDrill>({
    queryKey: restoreDrillKeys.detail(access, drillId ?? ""),
    queryFn: ({ signal }) => readRestoreDrill(access, drillId!, withRequestTimeout(signal)),
    enabled: enabled && drillId !== null,
  });
  return {
    drill: query.isError ? null : (query.data ?? null),
    loading: enabled && drillId !== null && query.isPending,
    notFound: enabled && drillId !== null && query.isError && isRecoveryScopeFailure(query.error),
    failed: enabled && drillId !== null && query.isError && !isRecoveryScopeFailure(query.error),
    retry: () => { void query.refetch(); },
  };
}

/** Records a restore drill and invalidates cached restore drill pages for the active workspace. */
export function useRecordRestoreDrillMutation(access: WorkspaceAccess) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: ({ input, requestId }: { input: RecordRestoreDrillInput; requestId: string }) =>
      recordRestoreDrill(access, input, requestId),
    onSuccess: async (drill) => {
      queryClient.setQueryData(restoreDrillKeys.detail(access, drill.id), drill);
      await queryClient.invalidateQueries({ queryKey: restoreDrillKeys.all(access) });
    },
  });
}
