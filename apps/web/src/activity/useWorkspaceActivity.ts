import { keepPreviousData, useQuery, useQueryClient } from "@tanstack/react-query";
import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { decodeWorkspaceAccess, type WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import { listMembers } from "../members/transport";
import { isProgramRecordId } from "../program-scope/transport";
import { sameAccess, sessionScopeKey } from "../shared/access";
import { ApiError, isAuthError, isNotFoundError } from "../shared/apiError";
import { isNonBlankString, isRecord } from "../shared/decoders";
import { REGISTER_PAGE_SIZE } from "../shared/limits";
import { withRequestTimeout } from "../shared/timeouts";
import { UNKNOWN_MEMBER_LABEL } from "../ui/Person";
import { UNNAMED_PERSON_LABEL } from "../ui/personName";
import { meets, sectionRequirements, viewRequirements } from "../workspace-session/capabilities";
import {
  eventActor,
  isSystemActor,
  SYSTEM_RETENTION_ACTOR,
  SYSTEM_RETENTION_ACTOR_LABEL,
  systemActorLabel,
} from "./eventLabels";
import {
  activityFilterScopeKey,
  DEFAULT_ACTIVITY_FILTERS,
  isValidActivityRecordId,
  recordTypeSupportsRecordPicker,
  type ActivityQueryFilters,
  type ActivityRecordType,
} from "./filters";
import { ActivityScopeError, listActivity, type ActivityEvent } from "./transport";

export type ActivityPageData = {
  events: ActivityEvent[];
  nextBefore: string | null;
};

export type FilterChoice = {
  value: string;
  label: string;
  description?: string;
};

function makeFilterChoice(value: string, label: string, description?: string): FilterChoice {
  return description === undefined ? { value, label } : { value, label, description };
}

/** Query keys of the workspace activity log, scoped to the signed-in session. */
export const activityKeys = {
  all: (access: WorkspaceAccess) => ["workspace-activity", ...sessionScopeKey(access)] as const,
  page: (
    access: WorkspaceAccess,
    before: string | null,
    filters: ActivityQueryFilters = DEFAULT_ACTIVITY_FILTERS,
  ) => [...activityKeys.all(access), activityFilterScopeKey(filters), before] as const,
  actors: (access: WorkspaceAccess) => ["workspace-activity-actors", ...sessionScopeKey(access)] as const,
  recordChoices: (access: WorkspaceAccess, recordType: ActivityRecordType) =>
    ["workspace-activity-records", ...sessionScopeKey(access), recordType] as const,
};

function isActivityScopeFailure(error: unknown): boolean {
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
    queryFn: ({ signal }) => listActivity(access, before, withRequestTimeout(signal), filters),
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
  const membersRequires = viewRequirements.members?.requires;
  const canReadMembers = membersRequires !== undefined && meets(access, membersRequires);
  const membersQuery = useQuery({
    queryKey: activityKeys.actors(access),
    enabled: enabled && canReadMembers,
    retry: false,
    staleTime: 60_000,
    queryFn: async ({ signal }) => {
      try {
        const page = await listMembers(access, null, withRequestTimeout(signal));
        return page.members.map((member) => ({
          value: member.memberId,
          label: member.displayName?.trim() || UNNAMED_PERSON_LABEL,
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
      byId.set(member.value, member.label);
    }
    for (const event of events) {
      const actor = eventActor(event);
      if (isSystemActor(actor)) {
        byId.set("system", "System");
      } else if (typeof actor === "string") {
        if (!byId.has(actor)) byId.set(actor, UNKNOWN_MEMBER_LABEL);
      } else {
        const name = actor.displayName.trim();
        if (name) byId.set(actor.id, name);
        else if (!byId.has(actor.id)) byId.set(actor.id, UNNAMED_PERSON_LABEL);
      }
    }
    byId.set("system", "System");
    byId.set(SYSTEM_RETENTION_ACTOR, SYSTEM_RETENTION_ACTOR_LABEL);
    for (const id of selectedActors) {
      if (!byId.has(id)) byId.set(id, systemActorLabel(id) ?? UNKNOWN_MEMBER_LABEL);
    }
    return [...byId.entries()]
      .map(([value, label]) => ({ value, label }))
      .sort((a, b) => a.label.localeCompare(b.label));
  }, [events, membersQuery.data, selectedActors]);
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
 * Whether the signed-in member's served capabilities reach the register endpoint backing the
 * Activity Record picker for `recordType`, pinned against `openapi.json` via `capabilities.ts`.
 */
export function canReadRecordChoices(access: WorkspaceAccess, recordType: ActivityRecordType): boolean {
  if (!recordTypeSupportsRecordPicker(recordType)) return false;
  const required = RECORD_TYPE_CAPABILITY[recordType];
  return required !== undefined && meets(access, required);
}

type RecordEndpointSpec = {
  path: string;
  key: string;
  idField?: string;
  scopeCheck?: "access" | "itemWorkspaceId";
  cursorParam?: "before";
  itemDescription?: (item: Record<string, unknown>) => string | undefined;
};

const RECORD_ENDPOINTS: Partial<Record<ActivityRecordType, RecordEndpointSpec>> = {
  control: { path: "/api/controls", key: "controls" },
  policy: { path: "/api/program/policies", key: "policies" },
  document: { path: "/api/documents", key: "documents" },
  check: { path: "/api/check-summaries", key: "checks" },
  engagement: { path: "/api/audit-engagements", key: "engagements" },
  finding: { path: "/api/external-findings", key: "findings", scopeCheck: "itemWorkspaceId" },
  statement: { path: "/api/program/applicability-statements", key: "statements" },
  scope_entry: {
    path: "/api/program/scope?status=all",
    key: "entries",
    cursorParam: "before",
    itemDescription: (item) => (item.status === "retired" ? "Retired" : undefined),
  },
  risk: { path: "/api/program/risks", key: "risks" },
  incident: { path: "/api/incidents", key: "incidents" },
  vulnerability: { path: "/api/vulnerabilities", key: "vulnerabilities" },
  vendor: { path: "/api/vendors", key: "vendors" },
  dsr: { path: "/api/data-subject-requests", key: "requests" },
  internal_audit: { path: "/api/internal-audits", key: "audits" },
  management_review: { path: "/api/management-reviews", key: "reviews" },
  nonconformity: { path: "/api/nonconformities", key: "nonconformities" },
  api_token: { path: "/api/api-tokens", key: "tokens" },
  custom_rule: { path: "/api/custom-rules", key: "rules" },
  test: { path: "/api/test-catalog", key: "entries", idField: "ruleId" },
};

function recordItemLabel(item: Record<string, unknown>, id: string): string {
  const candidates = [
    item.title,
    item.name,
    item.requesterRef,
    isRecord(item.currentRevision) ? item.currentRevision.title : undefined,
    isRecord(item.definition) ? item.definition.title : undefined,
  ];
  for (const candidate of candidates) {
    if (isNonBlankString(candidate)) return candidate.trim();
  }
  return id;
}

async function fetchRecordListPage(
  url: string,
  access: WorkspaceAccess,
  spec: RecordEndpointSpec,
  signal: AbortSignal,
): Promise<{ body: Record<string, unknown>; list: unknown[] }> {
  signal.throwIfAborted();
  const response = await fetch(url, {
    cache: "no-store",
    signal: withRequestTimeout(signal),
  });
  signal.throwIfAborted();
  if (!response.ok) throw new ApiError(response.status);
  let payload: unknown;
  try {
    payload = await response.json();
  } catch {
    signal.throwIfAborted();
    throw new Error("Invalid activity record list");
  }
  signal.throwIfAborted();
  if (!isRecord(payload)) {
    throw new Error("Invalid activity record list");
  }
  const scopeCheck = spec.scopeCheck ?? "access";
  if (scopeCheck === "access") {
    let responseAccess: WorkspaceAccess;
    try {
      responseAccess = decodeWorkspaceAccess(payload.access);
    } catch {
      throw new ActivityScopeError();
    }
    if (!sameAccess(access, responseAccess)) {
      throw new ActivityScopeError();
    }
  }
  const list = payload[spec.key];
  if (!Array.isArray(list)) {
    throw new Error("Invalid activity record list");
  }
  return { body: payload, list };
}

/**
 * Lazily loads selectable records only when the user picks a supported `recordType` that their
 * served capabilities permit reading. Throws `ApiError` on HTTP failures so `401`/`403` reach the
 * session boundary and non-auth failures surface explicitly instead of appearing empty.
 */
export function useActivityRecordChoices(
  access: WorkspaceAccess,
  recordType: ActivityRecordType | null,
  selectedRecordId: string | null,
  events: readonly ActivityEvent[],
  actorChoices: readonly FilterChoice[] = [],
  enabled = true,
): {
  choices: FilterChoice[];
  isLoading: boolean;
  isFetching: boolean;
  isError: boolean;
  isScopeError: boolean;
  error: unknown;
  retry: () => void;
} {
  const queryClient = useQueryClient();
  const canRead = recordType !== null && canReadRecordChoices(access, recordType);
  const spec = recordType && recordType !== "member" ? RECORD_ENDPOINTS[recordType] : undefined;
  const activeKey = useMemo(
    () => (recordType ? JSON.stringify(activityKeys.recordChoices(access, recordType)) : null),
    [access, recordType],
  );
  const [unavailableKey, setUnavailableKey] = useState<string | null>(null);
  const activeUnavailable = activeKey !== null && unavailableKey === activeKey;
  const query = useQuery({
    queryKey: recordType ? activityKeys.recordChoices(access, recordType) : ["workspace-activity-records-none"],
    enabled: enabled && Boolean(recordType && spec && canRead) && !activeUnavailable,
    retry: false,
    staleTime: 60_000,
    queryFn: async ({ signal }) => {
      if (!recordType || !spec) return [] as FilterChoice[];
      const scopeCheck = spec.scopeCheck ?? "access";
      const idField = spec.idField ?? "id";

      if (spec.cursorParam === "before") {
        let cursor: string | null = null;
        const seenCursors = new Set<string>();
        const byId = new Map<string, FilterChoice>();
        do {
          const url = cursor === null
            ? spec.path
            : `${spec.path}${spec.path.includes("?") ? "&" : "?"}before=${encodeURIComponent(cursor)}`;
          const { body, list } = await fetchRecordListPage(url, access, spec, signal);
          if (list.length > REGISTER_PAGE_SIZE) {
            throw new Error("Invalid activity record list");
          }
          let pageBound: bigint | null = cursor === null ? null : BigInt(cursor);
          let lastId: string | null = null;
          for (const raw of list) {
            if (!isRecord(raw)) {
              if (scopeCheck === "itemWorkspaceId") throw new ActivityScopeError();
              throw new Error("Invalid activity record list");
            }
            if (scopeCheck === "itemWorkspaceId") {
              if (typeof raw.workspaceId !== "string" || raw.workspaceId !== access.workspaceId) {
                throw new ActivityScopeError();
              }
            }
            const rawId = raw[idField];
            if (!isProgramRecordId(rawId) || !isValidActivityRecordId(recordType, rawId)) {
              throw new Error("Invalid activity record list");
            }
            const numericId = BigInt(rawId);
            if (pageBound !== null && numericId >= pageBound) {
              throw new Error("Invalid activity record list");
            }
            pageBound = numericId;
            lastId = rawId;
            if (!byId.has(rawId)) {
              byId.set(rawId, makeFilterChoice(rawId, recordItemLabel(raw, rawId), spec.itemDescription?.(raw)));
            }
          }
          const { nextBefore } = body;
          if (nextBefore === null) {
            cursor = null;
          } else {
            if (
              !isProgramRecordId(nextBefore)
              || !isValidActivityRecordId(recordType, nextBefore)
              || lastId === null
              || nextBefore !== lastId
              || seenCursors.has(nextBefore)
            ) {
              throw new Error("Invalid activity record list");
            }
            seenCursors.add(nextBefore);
            cursor = nextBefore;
          }
        } while (cursor !== null);
        return [...byId.values()];
      }

      const { list } = await fetchRecordListPage(spec.path, access, spec, signal);
      const out: FilterChoice[] = [];
      for (const raw of list) {
        if (!isRecord(raw)) {
          if (scopeCheck === "itemWorkspaceId") throw new ActivityScopeError();
          continue;
        }
        const record = raw;
        if (scopeCheck === "itemWorkspaceId") {
          if (typeof record.workspaceId !== "string" || record.workspaceId !== access.workspaceId) {
            throw new ActivityScopeError();
          }
        }
        const id = typeof record[idField] === "string" ? record[idField] : null;
        if (!id) continue;
        out.push(makeFilterChoice(id, recordItemLabel(record, id), spec.itemDescription?.(record)));
      }
      return out;
    },
  });

  const isScopeError = activeUnavailable || query.error instanceof ActivityScopeError;

  useLayoutEffect(() => {
    if (activeUnavailable || !(query.error instanceof ActivityScopeError) || !recordType) return;
    setUnavailableKey(activeKey);
    const key = activityKeys.recordChoices(access, recordType);
    void queryClient.cancelQueries({ queryKey: key, exact: true });
    queryClient.removeQueries({ queryKey: key, exact: true });
  }, [access, activeKey, activeUnavailable, query.error, queryClient, recordType]);

  const choices = useMemo(() => {
    if (!recordType) return [];
    const byId = new Map<string, FilterChoice>();
    const setChoice = (value: string, label: string) => {
      const existing = byId.get(value);
      byId.set(value, makeFilterChoice(value, label, existing?.description));
    };
    if (recordType === "member") {
      for (const choice of actorChoices) {
        if (choice.value === SYSTEM_RETENTION_ACTOR) continue;
        byId.set(choice.value, makeFilterChoice(choice.value, choice.label, choice.description));
      }
    } else if (!isScopeError) {
      for (const item of query.data ?? []) {
        byId.set(item.value, makeFilterChoice(item.value, item.label, item.description));
      }
    }
    for (const event of events) {
      if (recordType === "control" && event.controlId) {
        setChoice(event.controlId, event.controlTitle ?? byId.get(event.controlId)?.label ?? event.controlId);
      } else if (recordType === "policy" && event.policyId) {
        setChoice(event.policyId, event.policyTitle ?? byId.get(event.policyId)?.label ?? event.policyId);
      } else if (recordType === "document" && event.documentId) {
        setChoice(event.documentId, event.documentTitle ?? byId.get(event.documentId)?.label ?? event.documentId);
      } else if (recordType === "check" && event.checkId) {
        setChoice(event.checkId, event.checkTitle ?? byId.get(event.checkId)?.label ?? event.checkId);
      } else if (recordType === "engagement" && event.auditEngagementId) {
        setChoice(event.auditEngagementId, event.auditEngagementTitle ?? byId.get(event.auditEngagementId)?.label ?? event.auditEngagementId);
      } else if (recordType === "finding" && event.externalFindingId) {
        setChoice(event.externalFindingId, event.externalFindingTitle ?? byId.get(event.externalFindingId)?.label ?? event.externalFindingId);
      } else if (recordType === "statement" && event.applicabilityStatementId) {
        setChoice(event.applicabilityStatementId, event.statementTitle ?? byId.get(event.applicabilityStatementId)?.label ?? event.applicabilityStatementId);
      } else if (recordType === "scope_entry" && event.scopeEntryId) {
        setChoice(event.scopeEntryId, event.scopeEntryName ?? byId.get(event.scopeEntryId)?.label ?? event.scopeEntryId);
      } else if (recordType === "risk" && event.riskId) {
        setChoice(event.riskId, event.riskTitle ?? byId.get(event.riskId)?.label ?? event.riskId);
      } else if (recordType === "incident" && event.incidentId) {
        setChoice(event.incidentId, event.incidentTitle ?? byId.get(event.incidentId)?.label ?? event.incidentId);
      } else if (recordType === "vulnerability" && event.vulnerabilityId) {
        setChoice(event.vulnerabilityId, event.vulnerabilityTitle ?? byId.get(event.vulnerabilityId)?.label ?? event.vulnerabilityId);
      } else if (recordType === "vendor" && event.vendorName && event.auditItemId) {
        setChoice(event.auditItemId, event.vendorName);
      } else if (recordType === "dsr" && event.dsrRef && event.auditItemId) {
        setChoice(event.auditItemId, event.dsrRef);
      } else if (recordType === "internal_audit" && event.internalAuditTitle && event.auditItemId) {
        setChoice(event.auditItemId, event.internalAuditTitle);
      } else if (recordType === "management_review" && event.managementReviewTitle && event.auditItemId) {
        setChoice(event.auditItemId, event.managementReviewTitle);
      } else if (recordType === "nonconformity" && event.nonconformityTitle && event.auditItemId) {
        setChoice(event.auditItemId, event.nonconformityTitle);
      } else if (recordType === "custom_rule" && event.customRuleId) {
        setChoice(event.customRuleId, event.customRuleTitle ?? byId.get(event.customRuleId)?.label ?? event.customRuleId);
      } else if (recordType === "test" && event.testRuleId) {
        setChoice(event.testRuleId, event.testTitle ?? byId.get(event.testRuleId)?.label ?? event.testRuleId);
      }
    }
    if (selectedRecordId && !byId.has(selectedRecordId)) {
      byId.set(
        selectedRecordId,
        makeFilterChoice(
          selectedRecordId,
          recordType === "member"
            ? (selectedRecordId === "system" ? "System" : UNKNOWN_MEMBER_LABEL)
            : selectedRecordId,
        ),
      );
    }
    return [...byId.values()].sort(
      (a, b) =>
        a.label.localeCompare(b.label)
        || (a.description ?? "").localeCompare(b.description ?? "")
        || a.value.localeCompare(b.value),
    );
  }, [actorChoices, events, isScopeError, query.data, recordType, selectedRecordId]);

  const { refetch } = query;
  const retry = useCallback(() => {
    if (!isScopeError) void refetch();
  }, [isScopeError, refetch]);

  return {
    choices,
    isLoading: query.isLoading,
    isFetching: query.isFetching,
    isError: query.isError,
    isScopeError,
    error: query.error,
    retry,
  };
}
