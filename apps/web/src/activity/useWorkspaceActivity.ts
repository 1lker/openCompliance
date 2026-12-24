import { useTranslation } from "react-i18next";
import { keepPreviousData, useQuery, useQueryClient } from "@tanstack/react-query";
import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import { listMembers } from "../members/transport";
import { sessionScopeKey } from "../shared/access";
import { isAuthError, isNotFoundError } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import { meets, sectionRequirements, viewRequirements } from "../workspace-session/capabilities";
import {
  eventActor,
  isSystemActor,
  SYSTEM_RETENTION_ACTOR,
  systemActorLabel,
} from "./eventLabels";
import {
  activityFilterScopeKey,
  DEFAULT_ACTIVITY_FILTERS,
  recordTypeSupportsRecordPicker,
  type ActivityQueryFilters,
  type ActivityRecordType,
} from "./filters";
import { ActivityScopeError, listActivity, readActivityEvent, type ActivityEvent } from "./transport";
import { STALE_TIME } from "../shared/queryTiming";

export type ActivityPageData = {
  events: ActivityEvent[];
  nextBefore: string | null;
  /** The cursor and filters this page was read with: while another page loads, the rows shown are still these. */
  before: string | null;
  filterScope: string;
};

export type FilterChoice = {
  value: string;
  label: string;
};

/** Query keys of the workspace activity log, scoped to the signed-in session. */
export const activityKeys = {
  all: (access: WorkspaceAccess) => ["workspace-activity", ...sessionScopeKey(access)] as const,
  page: (
    access: WorkspaceAccess,
    before: string | null,
    filters: ActivityQueryFilters = DEFAULT_ACTIVITY_FILTERS,
  ) => [...activityKeys.all(access), activityFilterScopeKey(filters), before] as const,
  event: (access: WorkspaceAccess, id: string | null) => [...activityKeys.all(access), "event", id] as const,
  actors: (access: WorkspaceAccess) => ["workspace-activity-actors", ...sessionScopeKey(access)] as const,
  record: (access: WorkspaceAccess, recordType: ActivityRecordType | null, recordId: string | null) =>
    ["workspace-activity-record", ...sessionScopeKey(access), recordType, recordId] as const,
};

/** Whether a read failed because the session may no longer read activity here, which the session boundary settles. */
export function isActivityScopeFailure(error: unknown): boolean {
  return error instanceof ActivityScopeError || isAuthError(error) || isNotFoundError(error);
}

type KeptActivityPage = {
  scope: string;
  data: ActivityPageData;
  at: number;
};

/**
 * Workspace activity, one server page at a time (newest first), keyed by session scope only so
 * changing filters, search, or page keeps the last loaded page visible while refetching and across
 * non-scope errors (400/500/network/decode). Scope failures (401/403/404 or mismatched session)
 * withdraw every cached activity page immediately until the user confirms access again.
 */
export function useWorkspaceActivity(
  access: WorkspaceAccess,
  filters: ActivityQueryFilters = DEFAULT_ACTIVITY_FILTERS,
  before: string | null = null,
) {
  const queryClient = useQueryClient();
  const family = useMemo(() => activityKeys.all(access), [access]);
  const scopeId = useMemo(() => JSON.stringify(sessionScopeKey(access)), [access]);
  const [unavailableScope, setUnavailableScope] = useState<string | null>(null);
  const activeUnavailable = unavailableScope === scopeId;

  const familyRef = useRef(family);
  familyRef.current = family;
  const scopeIdRef = useRef(scopeId);
  scopeIdRef.current = scopeId;
  const withdrawnScopeRef = useRef<string | undefined>(undefined);

  const query = useQuery<ActivityPageData>({
    queryKey: activityKeys.page(access, before, filters),
    queryFn: async ({ signal }) => ({
      ...await listActivity(access, before, withRequestTimeout(signal), filters),
      before,
      filterScope: activityFilterScopeKey(filters),
    }),
    placeholderData: keepPreviousData,
    enabled: !activeUnavailable,
  });

  const keptRef = useRef<KeptActivityPage | undefined>(undefined);
  if (!activeUnavailable && query.data !== undefined && !query.isPlaceholderData && !query.isError) {
    keptRef.current = { scope: scopeId, data: query.data, at: query.dataUpdatedAt };
  }

  const failure = query.error;
  const failureOutOfScope = failure !== null && isActivityScopeFailure(failure);

  useLayoutEffect(() => {
    if (activeUnavailable || !failureOutOfScope) return;
    withdrawnScopeRef.current = scopeIdRef.current;
    keptRef.current = undefined;
    setUnavailableScope(scopeIdRef.current);
    void queryClient.cancelQueries({ queryKey: familyRef.current });
    // Remove inactive pages immediately; the active page is purged below once `enabled: false` applies.
    queryClient.removeQueries({ queryKey: familyRef.current, type: "inactive" });
  }, [activeUnavailable, failureOutOfScope, queryClient]);

  useEffect(() => {
    if (!activeUnavailable) return;
    void queryClient.cancelQueries({ queryKey: familyRef.current });
    queryClient.removeQueries({ queryKey: familyRef.current });
  }, [activeUnavailable, queryClient]);

  useEffect(() => () => {
    if (withdrawnScopeRef.current === scopeIdRef.current) {
      queryClient.removeQueries({ queryKey: familyRef.current });
    }
  }, [queryClient]);

  const outOfScope = activeUnavailable || failureOutOfScope;
  const keptForScope = keptRef.current?.scope === scopeId ? keptRef.current : undefined;
  const shown = outOfScope
    ? undefined
    : query.data !== undefined && !query.isPlaceholderData
      ? { data: query.data, at: query.dataUpdatedAt }
      : keptForScope;

  const current = !outOfScope && !query.isPlaceholderData && !query.isFetching && !query.isError
    ? query.data
    : undefined;
  const nextBefore = current?.nextBefore ?? null;
  const settled = !query.isPlaceholderData && !query.isFetching;
  const { isFetching, refetch } = query;

  const retry = useCallback(() => {
    if (!outOfScope && !isFetching) void refetch();
  }, [isFetching, outOfScope, refetch]);

  return {
    data: shown?.data,
    loadedAt: shown?.at,
    current,
    nextBefore,
    hasMore: nextBefore !== null,
    settled,
    isFetching,
    failure: outOfScope ? null : failure,
    unavailable: outOfScope,
    retry,
  };
}

/**
 * The event a link opens when the page of the list on screen does not hold it, so that the link keeps working once
 * newer events have pushed it to a later page. `listed` is the event as the list holds it: it is kept here, so an open
 * event stays open when the next read of the list no longer has it.
 */
export function useLinkedActivityEvent(
  access: WorkspaceAccess,
  id: string | null,
  listed: ActivityEvent | undefined,
  listRead: boolean,
) {
  const queryClient = useQueryClient();
  useEffect(() => {
    if (listed !== undefined) queryClient.setQueryData(activityKeys.event(access, listed.id), listed);
  }, [access, listed, queryClient]);
  return useQuery({
    queryKey: activityKeys.event(access, id),
    queryFn: ({ signal }) => readActivityEvent(access, id!, withRequestTimeout(signal)),
    enabled: id !== null && listed === undefined && listRead,
    staleTime: STALE_TIME.standard,
  });
}

/**
 * Loads member choices for the Actor filter without blocking Activity rendering when member
 * directory reads are unavailable (such as isolated mocked specs). Rethrows authentication and
 * scope failures so 401/403 refusals are never swallowed. Merges active workspace members, actors
 * seen on the current page, any actor IDs currently in the URL, and the System account without
 * ever printing raw member IDs as person labels.
 */
export function useActivityActors(
  access: WorkspaceAccess,
  events: readonly ActivityEvent[],
  selectedActors: readonly string[],
  enabled: boolean,
): FilterChoice[] {
  const { t, i18n } = useTranslation("activity-tokens");
  const membersRequires = viewRequirements.members?.requires;
  const canReadMembers = membersRequires !== undefined && meets(access, membersRequires);
  const membersQuery = useQuery({
    queryKey: activityKeys.actors(access),
    enabled: enabled && canReadMembers,
    retry: false,
    staleTime: STALE_TIME.standard,
    queryFn: async ({ signal }) => {
      try {
        // Every page: the list is ordered by standing, so the first page alone would leave out
        // deactivated members, who still act in older events.
        const members: Awaited<ReturnType<typeof listMembers>>["members"] = [];
        let after: string | null = null;
        do {
          const page = await listMembers(access, after, withRequestTimeout(signal));
          members.push(...page.members);
          after = page.nextAfter ?? null;
        } while (after !== null);
        return members.map((member) => ({
          value: member.memberId,
          label: member.displayName?.trim() ?? "",
        }));
      } catch (error) {
        if (error instanceof ControlScopeError || isAuthError(error)) {
          throw error;
        }
        return [] as FilterChoice[];
      }
    },
  });

  return useMemo(() => {
    const byId = new Map<string, string>();
    for (const member of membersQuery.data ?? []) {
      byId.set(member.value, member.label || t("unnamed"));
    }
    for (const event of events) {
      const actor = eventActor(event);
      if (isSystemActor(actor)) {
        byId.set("system", t("system"));
      } else if (typeof actor === "string") {
        if (!byId.has(actor)) byId.set(actor, t("unknownMember"));
      } else {
        const name = actor.displayName.trim();
        if (name) byId.set(actor.id, name);
        else if (!byId.has(actor.id)) byId.set(actor.id, t("unnamed"));
      }
    }
    byId.set("system", t("system"));
    byId.set(SYSTEM_RETENTION_ACTOR, systemActorLabel(SYSTEM_RETENTION_ACTOR)!);
    for (const id of selectedActors) {
      if (!byId.has(id)) byId.set(id, systemActorLabel(id) ?? t("unknownMember"));
    }
    return [...byId.entries()]
      .map(([value, label]) => ({ value, label }))
      .sort((a, b) => a.label.localeCompare(b.label, i18n.language));
  }, [events, membersQuery.data, selectedActors, t, i18n.language]);
}

const RECORD_TYPE_CAPABILITY: Partial<Record<ActivityRecordType, string>> = {
  control: viewRequirements.controls?.requires,
  policy: viewRequirements.policies?.requires,
  document: sectionRequirements.evidenceDocuments.requires,
  check: viewRequirements.evidence?.requires,
  engagement: viewRequirements.engagements?.requires,
  finding: viewRequirements.findings?.requires,
  statement: viewRequirements["applicability-statements"]?.requires,
  scope_entry: viewRequirements["program-scope"]?.requires,
  risk: viewRequirements["risk-register"]?.requires,
  incident: viewRequirements.incidents?.requires,
  vulnerability: viewRequirements.vulnerabilities?.requires,
  vendor: viewRequirements.vendors?.requires,
  dsr: viewRequirements["data-subject-requests"]?.requires,
  internal_audit: sectionRequirements.internalAuditsRegister.requires,
  management_review: sectionRequirements.managementReviewsRegister.requires,
  nonconformity: viewRequirements["internal-audits"]?.requires,
  api_token: viewRequirements["api-tokens"]?.requires,
  custom_rule: sectionRequirements.customRulesList.requires,
  member: viewRequirements.members?.requires,
  test: viewRequirements.tests?.requires,
};

/**
 * Whether the signed-in member's served capabilities reach the register of `recordType`, which the
 * Activity Record filter's search requires too, pinned against `openapi.json` via `capabilities.ts`.
 */
export function canReadRecordChoices(access: WorkspaceAccess, recordType: ActivityRecordType): boolean {
  if (!recordTypeSupportsRecordPicker(recordType)) return false;
  const required = RECORD_TYPE_CAPABILITY[recordType];
  return required !== undefined && meets(access, required);
}
