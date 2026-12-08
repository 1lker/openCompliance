import { useQuery } from "@tanstack/react-query";
import { useMemo } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { sessionScopeKey } from "../data/queryClient";
import { useCursorPagedQuery } from "../data/useCursorPagedQuery";
import { listMembers } from "../members/transport";
import {
  activityFilterScopeKey,
  DEFAULT_ACTIVITY_FILTERS,
  type ActivityFilters,
  type ActivityRecordType,
} from "./filters";
import { eventActor, isSystemActor } from "./eventLabels";
import { ActivityScopeError, listActivity, type ActivityEvent } from "./transport";

export type ActivityPageData = {
  events: ActivityEvent[];
  nextBefore: string | null;
};

export type FilterChoice = {
  value: string;
  label: string;
};

/** Query keys of the workspace activity log, scoped to the signed-in session and active filters. */
export const activityKeys = {
  all: (access: WorkspaceAccess, filters: Omit<ActivityFilters, "peekId"> = DEFAULT_ACTIVITY_FILTERS) =>
    ["workspace-activity", ...sessionScopeKey(access), activityFilterScopeKey(filters)] as const,
  page: (
    access: WorkspaceAccess,
    before: string | null,
    filters: Omit<ActivityFilters, "peekId"> = DEFAULT_ACTIVITY_FILTERS,
  ) => [...activityKeys.all(access, filters), before] as const,
  actors: (access: WorkspaceAccess) => ["workspace-activity-actors", ...sessionScopeKey(access)] as const,
  recordChoices: (access: WorkspaceAccess, recordType: ActivityRecordType) =>
    ["workspace-activity-records", ...sessionScopeKey(access), recordType] as const,
};

function isActivityScopeFailure(error: unknown): boolean {
  return error instanceof ActivityScopeError
    || (error instanceof ApiError && [401, 403, 404].includes(error.status));
}

/**
 * Workspace activity, one server page at a time (newest first). Changing any filter changes the
 * query family so pagination resets cleanly to page 1. While another page loads, and after a page
 * fails, the last read page stays shown under the error Banner so Retry and Pagination stay in reach.
 */
export function useWorkspaceActivity(
  access: WorkspaceAccess,
  filters: Omit<ActivityFilters, "peekId"> = DEFAULT_ACTIVITY_FILTERS,
  _onAccessChange?: (error?: ApiError) => void,
) {
  const family = useMemo(() => activityKeys.all(access, filters), [access, filters]);
  const paged = useCursorPagedQuery<ActivityPageData>({
    family,
    pageKey: (before) => activityKeys.page(access, before, filters),
    read: (before, signal) => listActivity(access, before, signal, filters),
    getNextCursor: (page) => page.nextBefore,
    isOutOfScope: isActivityScopeFailure,
  });

  return {
    data: paged.data,
    loadedAt: paged.loadedAt,
    page: paged.page,
    hasMore: paged.hasMore,
    settled: paged.settled,
    isFetching: paged.isFetching,
    failure: paged.failure,
    unavailable: paged.unavailable,
    goTo: paged.goTo,
    retry: paged.retry,
  };
}

/**
 * Loads member choices for the Actor filter without blocking Activity rendering when member
 * directory reads are unavailable (such as isolated mocked specs). Merges active workspace members,
 * actors seen on the current page, any actor IDs currently in the URL, and the System account.
 */
export function useActivityActors(
  access: WorkspaceAccess,
  events: readonly ActivityEvent[],
  selectedActors: readonly string[],
  enabled: boolean,
): FilterChoice[] {
  const membersQuery = useQuery({
    queryKey: activityKeys.actors(access),
    enabled,
    retry: false,
    staleTime: 60_000,
    queryFn: async ({ signal }) => {
      try {
        const page = await listMembers(access, null, signal);
        return page.members.map((member) => ({
          value: member.memberId,
          label: member.displayName?.trim() || member.memberId,
        }));
      } catch {
        return [] as FilterChoice[];
      }
    },
  });

  return useMemo(() => {
    const byId = new Map<string, string>();
    for (const member of membersQuery.data ?? []) {
      byId.set(member.value, member.label);
    }
    for (const event of events) {
      const actor = eventActor(event);
      if (isSystemActor(actor)) {
        byId.set("system", "System");
      } else if (typeof actor === "string") {
        if (!byId.has(actor)) byId.set(actor, actor);
      } else {
        const name = actor.displayName.trim();
        if (name) byId.set(actor.id, name);
        else if (!byId.has(actor.id)) byId.set(actor.id, actor.id);
      }
    }
    byId.set("system", "System");
    for (const id of selectedActors) {
      if (!byId.has(id)) byId.set(id, id === "system" ? "System" : id);
    }
    return [...byId.entries()]
      .map(([value, label]) => ({ value, label }))
      .sort((a, b) => a.label.localeCompare(b.label));
  }, [events, membersQuery.data, selectedActors]);
}

type RecordEndpointSpec = {
  path: string;
  key: string;
};

const RECORD_ENDPOINTS: Partial<Record<ActivityRecordType, RecordEndpointSpec>> = {
  control: { path: "/api/controls", key: "controls" },
  policy: { path: "/api/program/policies", key: "policies" },
  document: { path: "/api/documents", key: "documents" },
  check: { path: "/api/check-summaries", key: "checks" },
  engagement: { path: "/api/audit-engagements", key: "engagements" },
  finding: { path: "/api/external-findings", key: "findings" },
  statement: { path: "/api/program/applicability-statements", key: "statements" },
  risk: { path: "/api/program/risks", key: "risks" },
  incident: { path: "/api/incidents", key: "incidents" },
  vulnerability: { path: "/api/vulnerabilities", key: "vulnerabilities" },
  vendor: { path: "/api/vendors", key: "vendors" },
  dsr: { path: "/api/data-subject-requests", key: "requests" },
  api_token: { path: "/api/api-tokens", key: "tokens" },
  custom_rule: { path: "/api/custom-rules", key: "rules" },
};

function recordItemLabel(item: Record<string, unknown>, id: string): string {
  const candidates = [
    item.title,
    item.name,
    item.requesterRef,
    typeof item.currentRevision === "object" && item.currentRevision !== null
      ? (item.currentRevision as Record<string, unknown>).title
      : undefined,
    typeof item.definition === "object" && item.definition !== null
      ? (item.definition as Record<string, unknown>).title
      : undefined,
  ];
  for (const candidate of candidates) {
    if (typeof candidate === "string" && candidate.trim() !== "") return candidate.trim();
  }
  return id;
}

/**
 * Lazily loads selectable records only when the user picks a specific `recordType`, so default
 * Activity page loads make no extra requests. Merges loaded items with records seen on the page and
 * any `recordId` already present in the URL.
 */
export function useActivityRecordChoices(
  access: WorkspaceAccess,
  recordType: ActivityRecordType | null,
  selectedRecordId: string | null,
  events: readonly ActivityEvent[],
): { choices: FilterChoice[]; isLoading: boolean } {
  const spec = recordType ? RECORD_ENDPOINTS[recordType] : undefined;
  const query = useQuery({
    queryKey: recordType ? activityKeys.recordChoices(access, recordType) : ["workspace-activity-records-none"],
    enabled: Boolean(recordType && spec),
    retry: false,
    staleTime: 60_000,
    queryFn: async ({ signal }) => {
      if (!spec) return [] as FilterChoice[];
      try {
        const response = await fetch(spec.path, {
          cache: "no-store",
          signal: AbortSignal.any([signal, AbortSignal.timeout(10_000)]),
        });
        if (!response.ok) return [] as FilterChoice[];
        const payload = await response.json() as Record<string, unknown>;
        const list = payload[spec.key];
        if (!Array.isArray(list)) return [] as FilterChoice[];
        const out: FilterChoice[] = [];
        for (const raw of list) {
          if (typeof raw !== "object" || raw === null) continue;
          const record = raw as Record<string, unknown>;
          const id = typeof record.id === "string" ? record.id : null;
          if (!id) continue;
          out.push({ value: id, label: recordItemLabel(record, id) });
        }
        return out;
      } catch {
        return [] as FilterChoice[];
      }
    },
  });

  const choices = useMemo(() => {
    if (!recordType) return [];
    const byId = new Map<string, string>();
    for (const item of query.data ?? []) {
      byId.set(item.value, item.label);
    }
    for (const event of events) {
      if (recordType === "control" && event.controlId) {
        byId.set(event.controlId, event.controlTitle ?? byId.get(event.controlId) ?? event.controlId);
      } else if (recordType === "policy" && event.policyId) {
        byId.set(event.policyId, event.policyTitle ?? byId.get(event.policyId) ?? event.policyId);
      } else if (recordType === "document" && event.documentId) {
        byId.set(event.documentId, event.documentTitle ?? byId.get(event.documentId) ?? event.documentId);
      } else if (recordType === "check" && event.checkId) {
        byId.set(event.checkId, event.checkTitle ?? byId.get(event.checkId) ?? event.checkId);
      } else if (recordType === "engagement" && event.auditEngagementId) {
        byId.set(event.auditEngagementId, event.auditEngagementTitle ?? byId.get(event.auditEngagementId) ?? event.auditEngagementId);
      } else if (recordType === "finding" && event.externalFindingId) {
        byId.set(event.externalFindingId, event.externalFindingTitle ?? byId.get(event.externalFindingId) ?? event.externalFindingId);
      } else if (recordType === "statement" && event.applicabilityStatementId) {
        byId.set(event.applicabilityStatementId, event.statementTitle ?? byId.get(event.applicabilityStatementId) ?? event.applicabilityStatementId);
      } else if (recordType === "risk" && event.riskId) {
        byId.set(event.riskId, event.riskTitle ?? byId.get(event.riskId) ?? event.riskId);
      } else if (recordType === "incident" && event.incidentId) {
        byId.set(event.incidentId, event.incidentTitle ?? byId.get(event.incidentId) ?? event.incidentId);
      } else if (recordType === "vulnerability" && event.vulnerabilityId) {
        byId.set(event.vulnerabilityId, event.vulnerabilityTitle ?? byId.get(event.vulnerabilityId) ?? event.vulnerabilityId);
      } else if (recordType === "vendor" && event.vendorName && event.auditItemId) {
        byId.set(event.auditItemId, event.vendorName);
      } else if (recordType === "dsr" && event.dsrRef && event.auditItemId) {
        byId.set(event.auditItemId, event.dsrRef);
      } else if (recordType === "test" && event.testRuleId) {
        byId.set(event.testRuleId, event.testTitle ?? event.testRuleId);
      }
    }
    if (selectedRecordId && !byId.has(selectedRecordId)) {
      byId.set(selectedRecordId, selectedRecordId);
    }
    return [...byId.entries()]
      .map(([value, label]) => ({ value, label }))
      .sort((a, b) => a.label.localeCompare(b.label));
  }, [events, query.data, recordType, selectedRecordId]);

  return { choices, isLoading: query.isLoading };
}
