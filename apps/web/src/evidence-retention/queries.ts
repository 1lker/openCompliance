import { useMutation, useQuery, useQueryClient, type QueryClient } from "@tanstack/react-query";
import { useCallback, useEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { invalidateControlData } from "../controls/useControlRegister";
import { checkRedactionKeys } from "../evidence/redactionTransport";
import { documentRedactionKeys } from "../evidence-documents/transport";
import { sessionScopeKey } from "../shared/access";
import { ApiError } from "../shared/apiError";
import { reachesSection } from "../workspace-session/capabilities";
import {
  isRetentionScopeFailure,
  placeLegalHold,
  readRecordRetentionStatus,
  readRetentionOverview,
  readRetentionPreview,
  releaseLegalHold,
  RetentionScopeError,
  runRetention,
  updateKeptRecords,
  updateRetentionRule,
} from "./transport";
import { isKeptRecordsKind, type EvidenceRetentionClass, type RecordRetentionStatusResponse, type RetentionSubject } from "./types";
import { STALE_TIME } from "../shared/queryTiming";

/** Stable scope string derived from `sessionScopeKey(access)` so cached queries never cross roles or capabilities. */
export function retentionScope(access: WorkspaceAccess): string {
  return sessionScopeKey(access).join(":");
}

export type RetentionKeyScope = string | WorkspaceAccess;

function normalizeScope(scope: RetentionKeyScope): string {
  return typeof scope === "string" ? scope : retentionScope(scope);
}

export const retentionKeys = {
  all: (scope: RetentionKeyScope) => ["retention", normalizeScope(scope)] as const,
  overview: (scope: RetentionKeyScope) => ["retention", normalizeScope(scope), "overview"] as const,
  preview: (scope: RetentionKeyScope, evidenceClass?: EvidenceRetentionClass | "all") =>
    ["retention", normalizeScope(scope), "preview", evidenceClass ?? "all"] as const,
  holds: (scope: RetentionKeyScope, status: string, evidenceClass?: EvidenceRetentionClass | "all") =>
    ["retention", normalizeScope(scope), "holds", status, evidenceClass ?? "all"] as const,
  tombstones: (scope: RetentionKeyScope, evidenceClass?: EvidenceRetentionClass | "all") =>
    ["retention", normalizeScope(scope), "tombstones", evidenceClass ?? "all"] as const,
  recordStatus: (scope: RetentionKeyScope, evidenceClass: EvidenceRetentionClass, recordId: string) =>
    ["retention", normalizeScope(scope), "record-status", evidenceClass, recordId] as const,
};

export function invalidateRetentionRuleQueries(queryClient: QueryClient, access: WorkspaceAccess) {
  const scope = retentionScope(access);
  void queryClient.invalidateQueries({ queryKey: retentionKeys.overview(scope) });
  void queryClient.invalidateQueries({ queryKey: ["retention", scope, "preview"] });
  void queryClient.invalidateQueries({ queryKey: ["retention", scope, "record-status"] });
  void queryClient.invalidateQueries({ queryKey: ["workspace-activity", ...sessionScopeKey(access)] });
  void queryClient.invalidateQueries({ queryKey: ["members", ...sessionScopeKey(access)] });
}

export function invalidateRetentionRunQueries(queryClient: QueryClient, access: WorkspaceAccess) {
  const scope = retentionScope(access);
  void queryClient.invalidateQueries({ queryKey: retentionKeys.overview(scope) });
  void queryClient.invalidateQueries({ queryKey: ["retention", scope, "preview"] });
  void queryClient.invalidateQueries({ queryKey: ["retention", scope, "tombstones"] });
  void queryClient.invalidateQueries({ queryKey: ["retention", scope, "record-status"] });
  void queryClient.invalidateQueries({ queryKey: documentRedactionKeys.all(access) });
  void queryClient.invalidateQueries({ queryKey: checkRedactionKeys.all(access) });
  void queryClient.invalidateQueries({ queryKey: ["workspace-activity", ...sessionScopeKey(access)] });
  void queryClient.invalidateQueries({ queryKey: ["members", ...sessionScopeKey(access)] });
  invalidateControlData(queryClient, access);
}

export function invalidateLegalHoldQueries(queryClient: QueryClient, access: WorkspaceAccess) {
  const scope = retentionScope(access);
  void queryClient.invalidateQueries({ queryKey: retentionKeys.overview(scope) });
  void queryClient.invalidateQueries({ queryKey: ["retention", scope, "preview"] });
  void queryClient.invalidateQueries({ queryKey: ["retention", scope, "holds"] });
  void queryClient.invalidateQueries({ queryKey: ["retention", scope, "record-status"] });
  void queryClient.invalidateQueries({ queryKey: ["workspace-activity", ...sessionScopeKey(access)] });
}

/**
 * Tracks session-scope failures (`RetentionScopeError` or 401/403) for the active retention scope:
 * cancels and removes cached retention queries so stale rows are never kept after session drift,
 * and forwards scope failures to `onAccessChange` so the workspace session revalidates.
 */
export function useRetentionScopeGuard(
  access: WorkspaceAccess,
  onAccessChange?: (error?: ApiError) => void,
) {
  const queryClient = useQueryClient();
  const scope = retentionScope(access);
  const [unavailableScope, setUnavailableScope] = useState<string | null>(null);
  const unavailable = unavailableScope === scope;
  const notifiedScopeRef = useRef<string | null>(null);
  const onAccessChangeRef = useRef(onAccessChange);
  onAccessChangeRef.current = onAccessChange;

  const withdraw = useCallback(() => {
    setUnavailableScope(scope);
    void queryClient.cancelQueries({ queryKey: retentionKeys.all(scope) });
    queryClient.removeQueries({ queryKey: retentionKeys.all(scope), type: "inactive" });
  }, [queryClient, scope]);

  const rejectScope = useCallback(
    (failure: unknown): boolean => {
      if (!isRetentionScopeFailure(failure)) return false;
      withdraw();
      if (notifiedScopeRef.current !== scope) {
        notifiedScopeRef.current = scope;
        if (failure instanceof RetentionScopeError) {
          onAccessChangeRef.current?.();
        } else if (failure instanceof ApiError) {
          onAccessChangeRef.current?.(failure);
        }
      }
      return true;
    },
    [scope, withdraw],
  );

  useEffect(() => {
    if (!unavailable) return;
    void queryClient.cancelQueries({ queryKey: retentionKeys.all(scope) });
    queryClient.removeQueries({ queryKey: retentionKeys.all(scope) });
  }, [queryClient, scope, unavailable]);

  return { unavailable, rejectScope, withdraw } as const;
}

/**
 * Reads scheduled retention date, tombstone marker and active holders for one evidence record.
 * `known` is that status as another read already returned it: it fills the query without a request of its
 * own, and the query reads again only when a retention change invalidates it.
 */
export function useRecordRetentionStatus(
  access: WorkspaceAccess | null,
  evidenceClass: EvidenceRetentionClass,
  recordId: string | null | undefined,
  onAccessChange?: (error?: ApiError) => void,
  known?: RecordRetentionStatusResponse,
) {
  const queryClient = useQueryClient();
  const scope = access ? retentionScope(access) : "";
  const canRead = Boolean(
    access
    && access.role === "operator"
    && access.workspaceId !== "demo"
    && reachesSection(access, "recordRetentionStatus")
    && recordId,
  );
  const queryKey = retentionKeys.recordStatus(scope, evidenceClass, recordId ?? "");
  const query = useQuery({
    queryKey,
    queryFn: ({ signal }) => readRecordRetentionStatus(evidenceClass, recordId!, signal, access),
    enabled: canRead,
    ...(known ? { initialData: known, staleTime: STALE_TIME.never } : {}),
  });

  const appliedKnown = useRef<RecordRetentionStatusResponse | undefined>(undefined);
  useEffect(() => {
    if (!known || appliedKnown.current === known) return;
    appliedKnown.current = known;
    queryClient.setQueryData(retentionKeys.recordStatus(scope, evidenceClass, known.recordId), known);
  }, [queryClient, scope, evidenceClass, known]);

  useEffect(() => {
    if (query.error instanceof RetentionScopeError) {
      onAccessChange?.();
    }
  }, [query.error, onAccessChange]);

  return query;
}

export function useRetentionOverview(access: WorkspaceAccess, enabled = true) {
  const scope = retentionScope(access);
  return useQuery({
    queryKey: retentionKeys.overview(scope),
    queryFn: ({ signal }) => readRetentionOverview(access, signal),
    enabled,
  });
}

export function useRetentionPreview(
  access: WorkspaceAccess,
  evidenceClass: EvidenceRetentionClass | "all",
  enabled: boolean,
) {
  const scope = retentionScope(access);
  return useQuery({
    queryKey: retentionKeys.preview(scope, evidenceClass),
    queryFn: ({ signal }) => readRetentionPreview(access, { evidenceClass }, signal),
    enabled,
  });
}

export function useUpdateRetentionRuleMutation(access: WorkspaceAccess) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (variables: {
      evidenceClass: RetentionSubject["evidenceClass"];
      retentionDays: number | null;
      reason?: string | null;
    }): Promise<RetentionSubject> => {
      const input = { retentionDays: variables.retentionDays, reason: variables.reason };
      return isKeptRecordsKind(variables.evidenceClass)
        ? updateKeptRecords(access, variables.evidenceClass, input)
        : updateRetentionRule(access, variables.evidenceClass, input).then((response) => response.rule);
    },
    onSuccess: () => {
      invalidateRetentionRuleQueries(queryClient, access);
    },
  });
}

export function useRunRetentionMutation(access: WorkspaceAccess) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (variables: {
      requestId: string;
      evidenceClass?: EvidenceRetentionClass | "all";
      reason?: string | null;
    }) => runRetention(access, variables),
    onSuccess: () => {
      invalidateRetentionRunQueries(queryClient, access);
    },
  });
}

export function usePlaceLegalHoldMutation(access: WorkspaceAccess) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (variables: {
      requestId: string;
      evidenceClass: EvidenceRetentionClass;
      recordId?: string | null;
      title: string;
      reason: string;
    }) => placeLegalHold(access, variables),
    onSuccess: () => {
      invalidateLegalHoldQueries(queryClient, access);
    },
  });
}

export function useReleaseLegalHoldMutation(access: WorkspaceAccess) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (variables: { holdId: string; reason: string; requestId: string }) =>
      releaseLegalHold(access, variables.holdId, variables.reason, variables.requestId),
    onSuccess: () => {
      invalidateLegalHoldQueries(queryClient, access);
    },
  });
}
