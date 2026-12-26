import { useMutation, useQuery, useQueryClient, type InfiniteData, type QueryClient } from "@tanstack/react-query";
import type { WorkspaceAccess } from "../api";
import { sessionScopeKey } from "../shared/access";
import { WHOLE_LIST_PAGE_SIZE } from "../shared/limits";
import { withRequestTimeout } from "../shared/timeouts";
import {
  cancelRiskTreatmentItem,
  createRiskTreatmentItem,
  listRisks,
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
  /** Every risk of one list, for the matrix; under `riskLists` and in its shape, so a saved risk reaches it too. */
  wholeList: (access: WorkspaceAccess, filters: RiskListFilters) => [...riskRegisterKeys.risks(access, filters), "whole"] as const,
  detail: (access: WorkspaceAccess, riskId: string) => [...riskRegisterKeys.risksAll(access), riskId, "detail"] as const,
  revisions: (access: WorkspaceAccess, riskId: string) => [...riskRegisterKeys.risksAll(access), riskId, "revisions"] as const,
  treatmentControls: (access: WorkspaceAccess, riskId: string) =>
    [...riskRegisterKeys.risksAll(access), riskId, "treatment-controls"] as const,
  vendorFindings: (access: WorkspaceAccess, riskId: string) =>
    [...riskRegisterKeys.risksAll(access), riskId, "vendor-findings"] as const,
  assets: (access: WorkspaceAccess, riskId: string) => [...riskRegisterKeys.risksAll(access), riskId, "assets"] as const,
  treatmentItems: (access: WorkspaceAccess, riskId: string) =>
    [...riskRegisterKeys.all(access), "treatment-items", riskId] as const,
};

/** Every risk of one list, read in large pages. `isWanted` is false while the register's own pages already hold them all. */
export function useWholeRiskList(access: WorkspaceAccess, filters: RiskListFilters, isWanted: boolean) {
  return useQuery({
    queryKey: riskRegisterKeys.wholeList(access, filters),
    enabled: isWanted,
    queryFn: async ({ signal }): Promise<InfiniteData<RiskListPage>> => {
      const isSorted = filters.sort !== undefined && filters.sort !== "newest";
      const pages: RiskListPage[] = [];
      const pageParams: Array<string | number | null> = [];
      let next: string | number | null = null;
      do {
        const page: RiskListPage = await listRisks(access, next, withRequestTimeout(signal), filters, WHOLE_LIST_PAGE_SIZE);
        pages.push(page);
        pageParams.push(next);
        next = isSorted ? (page.hasMore ? pages.length + 1 : null) : page.nextBefore;
      } while (next !== null);
      return { pages, pageParams };
    },
  });
}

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
