import { useMutation, useQueryClient, type InfiniteData, type QueryClient } from "@tanstack/react-query";
import type { WorkspaceAccess } from "../api";
import { sessionScopeKey } from "../shared/access";
import {
  cancelRiskTreatmentItem,
  createRiskTreatmentItem,
  updateRiskTreatmentItem,
  type Risk,
  type RiskListFilters,
  type RiskListPage,
  type RiskTreatmentItemInput,
} from "./transport";

/** Query keys of the risk register, all scoped to the signed-in session. */
export const riskRegisterKeys = {
  all: (access: WorkspaceAccess) => ["risk-register", ...sessionScopeKey(access)] as const,
  risksAll: (access: WorkspaceAccess) => [...riskRegisterKeys.all(access), "risks"] as const,
  riskLists: (access: WorkspaceAccess) => [...riskRegisterKeys.risksAll(access), "list"] as const,
  risks: (access: WorkspaceAccess, filters: RiskListFilters = {}) => [
    ...riskRegisterKeys.riskLists(access),
    filters.q?.trim() ?? "",
    filters.owner ?? "",
    filters.treatment ?? "",
    filters.status ?? "",
    filters.rating ?? "",
    filters.sort ?? "newest",
  ] as const,
  detail: (access: WorkspaceAccess, riskId: string) => [...riskRegisterKeys.risksAll(access), riskId, "detail"] as const,
  revisions: (access: WorkspaceAccess, riskId: string) => [...riskRegisterKeys.risksAll(access), riskId, "revisions"] as const,
  treatmentControls: (access: WorkspaceAccess, riskId: string) =>
    [...riskRegisterKeys.risksAll(access), riskId, "treatment-controls"] as const,
  vendorFindings: (access: WorkspaceAccess, riskId: string) =>
    [...riskRegisterKeys.risksAll(access), riskId, "vendor-findings"] as const,
  treatmentItems: (access: WorkspaceAccess, riskId: string) =>
    [...riskRegisterKeys.all(access), "treatment-items", riskId] as const,
};

/** Invalidates only the ISO 27001 ISMS readiness queries for the active session. */
export function invalidateIso27001Readiness(queryClient: QueryClient, access: WorkspaceAccess) {
  return queryClient.invalidateQueries({ queryKey: ["iso27001-isms", ...sessionScopeKey(access), "readiness"] });
}

export function invalidateRiskAndReadiness(queryClient: QueryClient, access: WorkspaceAccess, riskId: string) {
  void queryClient.invalidateQueries({ queryKey: riskRegisterKeys.treatmentItems(access, riskId) });
  void queryClient.invalidateQueries({ queryKey: riskRegisterKeys.riskLists(access) });
  void queryClient.invalidateQueries({ queryKey: riskRegisterKeys.detail(access, riskId), exact: true });
  void invalidateIso27001Readiness(queryClient, access);
}

/** Updates a risk's cached treatment-control count in place without clobbering newer loaded revisions. */
export function adjustRiskTreatmentControlCount(
  queryClient: QueryClient,
  access: WorkspaceAccess,
  riskId: string,
  delta: number,
) {
  if (delta !== 0) {
    const updateRisk = (risk: Risk): Risk => {
      if (risk.id !== riskId) return risk;
      const next = Math.max(0, (risk.treatmentControlCount ?? 0) + delta);
      return { ...risk, treatmentControlCount: next };
    };
    queryClient.setQueriesData<InfiniteData<RiskListPage>>(
      { queryKey: riskRegisterKeys.riskLists(access) },
      (current) => current && {
        ...current,
        pages: current.pages.map((entry) => ({
          ...entry,
          items: entry.items.map(updateRisk),
        })),
      },
    );
    queryClient.setQueryData<Risk>(
      riskRegisterKeys.detail(access, riskId),
      (current) => (current ? updateRisk(current) : current),
    );
  }
  void invalidateIso27001Readiness(queryClient, access);
}

export function useCreateRiskTreatmentItem(access: WorkspaceAccess, riskId: string) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: ({ input, requestId, signal }: {
      input: RiskTreatmentItemInput;
      requestId: string;
      signal: AbortSignal;
    }) => createRiskTreatmentItem(access, riskId, input, requestId, signal),
    onSuccess: () => invalidateRiskAndReadiness(queryClient, access, riskId),
  });
}

export function useUpdateRiskTreatmentItem(access: WorkspaceAccess, riskId: string) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: ({ itemId, expectedRevision, input, signal }: {
      itemId: string;
      expectedRevision: number;
      input: RiskTreatmentItemInput;
      signal: AbortSignal;
    }) => updateRiskTreatmentItem(access, riskId, itemId, expectedRevision, input, signal),
    onSuccess: () => invalidateRiskAndReadiness(queryClient, access, riskId),
  });
}

export function useCancelRiskTreatmentItem(access: WorkspaceAccess, riskId: string) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: ({ itemId, expectedRevision, requestId, signal }: {
      itemId: string;
      expectedRevision: number;
      requestId: string;
      signal: AbortSignal;
    }) => cancelRiskTreatmentItem(access, riskId, itemId, expectedRevision, requestId, signal),
    onSuccess: () => invalidateRiskAndReadiness(queryClient, access, riskId),
  });
}
