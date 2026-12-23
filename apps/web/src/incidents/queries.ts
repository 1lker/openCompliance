import { keepPreviousData, useQuery, useQueryClient, type QueryKey } from "@tanstack/react-query";
import { useCallback, useRef } from "react";
import type { WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import { useScopeWithdrawal } from "../data/useScopeWithdrawal";
import { listAssignmentMembers, type AssignmentMember } from "../assignment-members/transport";
import { sameMemberScope, sessionScopeKey } from "../shared/access";
import { withRequestTimeout } from "../shared/timeouts";
import { ApiError, isAuthError } from "../shared/apiError";
import {
  buildIncidentListParams,
  listIncidents,
  loadIncidentActivity,
  loadIncidentDetail,
  loadIncidentFollowUps,
  loadIncidentSettings,
  loadIncidentTimeline,
} from "./transport";
import type {
  IncidentActivityPage,
  IncidentDetail,
  IncidentDetailResponse,
  IncidentFollowUpPage,
  IncidentListQuery,
  IncidentPage,
  IncidentSettings,
  IncidentSettingsResponse,
  IncidentSummary,
  IncidentTimelinePage,
} from "./types";
import { STALE_TIME } from "../shared/queryTiming";

/** Query keys for the incidents feature, all scoped to the verified session. */
export const incidentKeys = {
  all: (access: WorkspaceAccess) => ["incidents", ...sessionScopeKey(access)] as const,
  settings: (access: WorkspaceAccess) => [...incidentKeys.all(access), "settings"] as const,
  lists: (access: WorkspaceAccess) => [...incidentKeys.all(access), "list"] as const,
  list: (access: WorkspaceAccess, queryKeyString: string) => [...incidentKeys.lists(access), queryKeyString] as const,
  followUpLists: (access: WorkspaceAccess) => [...incidentKeys.all(access), "follow-ups"] as const,
  followUpList: (access: WorkspaceAccess, queryKeyString: string) =>
    [...incidentKeys.followUpLists(access), queryKeyString] as const,
  followUpOwners: (access: WorkspaceAccess) => [...incidentKeys.all(access), "follow-up-owners"] as const,
  details: (access: WorkspaceAccess) => [...incidentKeys.all(access), "detail"] as const,
  detail: (access: WorkspaceAccess, incidentId: string) => [...incidentKeys.details(access), incidentId] as const,
  timeline: (access: WorkspaceAccess, incidentId: string, before: string | null) =>
    [...incidentKeys.detail(access, incidentId), "timeline", before] as const,
  activity: (access: WorkspaceAccess, incidentId: string, before: string | null) =>
    [...incidentKeys.detail(access, incidentId), "activity", before] as const,
};

function isAuthOrScopeFailure(failure: unknown): boolean {
  return failure instanceof ControlScopeError || isAuthError(failure);
}

/**
 * Keeps the last good data visible under a refresh/paging error banner so Retry never hides loaded rows.
 * Withdraws the data at once on a scope/auth failure (401, 403, or workspace mismatch).
 */
function useScopedQuery<T>(
  family: QueryKey,
  queryKey: QueryKey,
  read: (signal: AbortSignal) => Promise<T>,
  onAccessChange: (error?: ApiError) => void,
  options?: { enabled?: boolean; keepPrevious?: boolean; allowNotFound?: boolean },
) {
  const allowNotFound = options?.allowNotFound === true;
  const { withdrawn: outOfScope, readByHand } = useScopeWithdrawal({
    queryKey,
    family,
    isOutOfScope: allowNotFound ? isAuthOrScopeFailure : undefined,
    onWithdraw: (failure) => {
      if (failure instanceof ControlScopeError) onAccessChange();
    },
  });
  const enabled = (options?.enabled ?? true) && !outOfScope;
  const query = useQuery({
    queryKey,
    queryFn: ({ signal }) => read(signal),
    placeholderData: options?.keepPrevious ? keepPreviousData : undefined,
    enabled,
  });
  const kept = useRef<{ data: T; at: number } | undefined>(undefined);
  if (outOfScope) {
    kept.current = undefined;
  } else if (query.data !== undefined && !query.isPlaceholderData) {
    kept.current = { data: query.data, at: query.dataUpdatedAt };
  }
  const failure = query.error;
  const notFound = !outOfScope && allowNotFound && failure instanceof ApiError && failure.status === 404;
  const shown = outOfScope
    ? undefined
    : query.data !== undefined
      ? { data: query.data, at: query.dataUpdatedAt }
      : query.isError && !notFound
        ? kept.current
        : undefined;

  return {
    data: shown?.data,
    loadedAt: shown?.at,
    isLoading: enabled && !shown && query.isPending,
    isFetching: query.isFetching,
    isError: !outOfScope && !notFound && query.isError,
    notFound,
    unavailable: outOfScope,
    error: outOfScope ? null : failure,
    retry: () => readByHand(query.refetch),
  };
}

export function useIncidentsPage(
  access: WorkspaceAccess,
  query: IncidentListQuery,
  onAccessChange: (error?: ApiError) => void,
) {
  const serialized = buildIncidentListParams(query).toString();
  return useScopedQuery<IncidentPage>(
    incidentKeys.all(access),
    incidentKeys.list(access, serialized),
    (signal) => listIncidents(access, query, signal),
    onAccessChange,
    { keepPrevious: true },
  );
}

export type FollowUpListQuery = {
  before: string | null;
  owner: string | null;
  status: "open" | "completed" | null;
};

/** One page of the follow-up items of every incident, newest first. */
export function useIncidentFollowUps(
  access: WorkspaceAccess,
  query: FollowUpListQuery,
  onAccessChange: (error?: ApiError) => void,
) {
  return useScopedQuery<IncidentFollowUpPage>(
    incidentKeys.all(access),
    incidentKeys.followUpList(access, JSON.stringify([query.status, query.owner, query.before])),
    (signal) => loadIncidentFollowUps(
      access,
      { before: query.before, owner: query.owner ?? undefined, status: query.status ?? undefined },
      signal,
    ),
    onAccessChange,
    { keepPrevious: true },
  );
}

/**
 * The members the Owner filter of the Follow-ups list offers: the first page of internal members by name. A
 * failure other than an expired session leaves the filter with the owners the loaded rows name.
 */
export function useFollowUpOwnerChoices(access: WorkspaceAccess) {
  return useQuery({
    queryKey: incidentKeys.followUpOwners(access),
    staleTime: STALE_TIME.standard,
    queryFn: async ({ signal }): Promise<AssignmentMember[]> => {
      try {
        const page = await listAssignmentMembers(
          { workspaceId: access.workspaceId, memberId: access.memberId, role: "operator" },
          withRequestTimeout(signal),
        );
        return sameMemberScope(page.access, access) ? (page.members ?? []) : [];
      } catch (failure) {
        if (failure instanceof ApiError && failure.status === 401) throw failure;
        return [];
      }
    },
  });
}

export function useIncidentDetail(
  access: WorkspaceAccess,
  incidentId: string | null,
  onAccessChange: (error?: ApiError) => void,
) {
  return useScopedQuery<IncidentDetailResponse>(
    incidentKeys.all(access),
    incidentKeys.detail(access, incidentId ?? ""),
    (signal) => loadIncidentDetail(access, incidentId ?? "", signal),
    onAccessChange,
    { enabled: Boolean(incidentId), allowNotFound: true },
  );
}

export function useIncidentSettings(
  access: WorkspaceAccess,
  enabled: boolean,
  onAccessChange: (error?: ApiError) => void,
) {
  return useScopedQuery<IncidentSettingsResponse>(
    incidentKeys.all(access),
    incidentKeys.settings(access),
    (signal) => loadIncidentSettings(access, signal),
    onAccessChange,
    { enabled },
  );
}

export function useIncidentTimelinePage(
  access: WorkspaceAccess,
  incidentId: string,
  before: string | null,
  enabled: boolean,
  onAccessChange: (error?: ApiError) => void,
) {
  return useScopedQuery<IncidentTimelinePage>(
    incidentKeys.detail(access, incidentId),
    incidentKeys.timeline(access, incidentId, before),
    (signal) => loadIncidentTimeline(access, incidentId, before, signal),
    onAccessChange,
    { enabled, keepPrevious: true },
  );
}

export function useIncidentActivityPage(
  access: WorkspaceAccess,
  incidentId: string,
  before: string | null,
  enabled: boolean,
  onAccessChange: (error?: ApiError) => void,
) {
  return useScopedQuery<IncidentActivityPage>(
    incidentKeys.detail(access, incidentId),
    incidentKeys.activity(access, incidentId, before),
    (signal) => loadIncidentActivity(access, incidentId, before, signal),
    onAccessChange,
    { enabled, keepPrevious: true },
  );
}

function toSummary(detail: IncidentDetail): IncidentSummary {
  return {
    id: detail.id,
    reference: detail.reference,
    kind: detail.kind,
    isExercise: detail.isExercise,
    title: detail.title,
    description: detail.description,
    severity: detail.severity,
    state: detail.state,
    csfFunction: detail.csfFunction,
    detectedAt: detail.detectedAt,
    reportedAt: detail.reportedAt,
    containedAt: detail.containedAt,
    resolvedAt: detail.resolvedAt,
    closedAt: detail.closedAt,
    ownerMemberId: detail.ownerMemberId,
    owner: detail.owner,
    ownerActive: detail.ownerActive,
    reporterMemberId: detail.reporterMemberId,
    reporter: detail.reporter,
    affectedSystemsCount: detail.affectedSystemsCount,
    timelineCount: detail.timelineCount,
    openFollowUpCount: detail.openFollowUpCount,
    engagementCount: detail.engagementCount,
    breach: detail.breach,
    nextReport: detail.nextReport,
    exerciseType: detail.exercise?.exerciseType ?? null,
    exerciseApproved: Boolean(detail.exercise?.approval),
    createdAt: detail.createdAt,
    updatedAt: detail.updatedAt,
  };
}

/**
 * Targeted cache synchronization after incident mutations (AGENTS.md: write returned records
 * into the exact detail/list entries they belong to and invalidate only derived list/activity queries).
 */
export function useIncidentCacheSync(access: WorkspaceAccess) {
  const queryClient = useQueryClient();

  const syncSavedIncident = useCallback((incident: IncidentDetail) => {
    const detailKey = incidentKeys.detail(access, incident.id);
    queryClient.setQueryData<IncidentDetailResponse>(detailKey, (current) => (
      current ? { ...current, incident } : current
    ));
    const summary = toSummary(incident);
    queryClient.setQueriesData<IncidentPage>({ queryKey: incidentKeys.lists(access) }, (current) => {
      if (!current) return current;
      const exists = current.incidents.some((item) => item.id === incident.id);
      if (!exists) return current;
      return {
        ...current,
        incidents: current.incidents.map((item) => (item.id === incident.id ? summary : item)),
      };
    });
    // Server computes register summary totals, filter membership, and activity events; a closing review adds
    // follow-up items to the list of every incident's follow-ups.
    void queryClient.invalidateQueries({ queryKey: incidentKeys.lists(access) });
    void queryClient.invalidateQueries({ queryKey: incidentKeys.followUpLists(access) });
    void queryClient.invalidateQueries({ queryKey: [...detailKey, "activity"] });
  }, [access, queryClient]);

  const syncSavedSettings = useCallback((settings: IncidentSettings) => {
    queryClient.setQueryData<IncidentSettingsResponse>(incidentKeys.settings(access), { access, settings });
    queryClient.setQueriesData<IncidentPage>({ queryKey: incidentKeys.lists(access) }, (current) => (
      current ? { ...current, settings } : current
    ));
    queryClient.setQueriesData<IncidentDetailResponse>({ queryKey: incidentKeys.details(access) }, (current) => (
      current ? { ...current, settings } : current
    ));
    // Server recomputes breach clockState and breachesDueSoon when breachDueSoonHours changes.
    void queryClient.invalidateQueries({ queryKey: incidentKeys.lists(access) });
    void queryClient.invalidateQueries({ queryKey: incidentKeys.details(access) });
  }, [access, queryClient]);

  const syncAfterTimelineAppend = useCallback((incidentId: string) => {
    const detailKey = incidentKeys.detail(access, incidentId);
    void queryClient.invalidateQueries({ queryKey: detailKey });
    void queryClient.invalidateQueries({ queryKey: incidentKeys.lists(access) });
  }, [access, queryClient]);

  const syncAfterFollowUpChange = useCallback((incidentId: string) => {
    const detailKey = incidentKeys.detail(access, incidentId);
    void queryClient.invalidateQueries({ queryKey: detailKey });
    void queryClient.invalidateQueries({ queryKey: incidentKeys.lists(access) });
    void queryClient.invalidateQueries({ queryKey: incidentKeys.followUpLists(access) });
  }, [access, queryClient]);

  return { syncSavedIncident, syncSavedSettings, syncAfterTimelineAppend, syncAfterFollowUpChange };
}
