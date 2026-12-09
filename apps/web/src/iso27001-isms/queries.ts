import { queryOptions, type QueryClient } from "@tanstack/react-query";
import type { WorkspaceAccess } from "../api";
import { drainWorkspaceControls } from "../controls/controlChoices";
import { sessionScopeKey } from "../shared/access";
import {
  Iso27001ScopeError,
  listIsmsObjectives,
  listIso27001SoaVersions,
  listRiskAssessmentSnapshots,
  readIso27001Readiness,
  readIso27001SoaVersion,
  readRiskAssessmentMethod,
  readRiskAssessmentSnapshot,
  type IsmsObjective,
  type Iso27001IsmsReadinessResponse,
  type Iso27001SoaHeader,
  type RiskAssessmentSnapshotHeader,
} from "./transport";

/** Query keys for the ISO 27001 ISMS workspace, strictly scoped to the signed-in session. */
export const iso27001IsmsKeys = {
  all: (access: WorkspaceAccess) => ["iso27001-isms", ...sessionScopeKey(access)] as const,
  readinessRoot: (access: WorkspaceAccess) => [...iso27001IsmsKeys.all(access), "readiness"] as const,
  readiness: (access: WorkspaceAccess, engagementId: string | null = null) =>
    [...iso27001IsmsKeys.readinessRoot(access), engagementId] as const,
  soaList: (access: WorkspaceAccess) => [...iso27001IsmsKeys.all(access), "soa-versions"] as const,
  soaDetail: (access: WorkspaceAccess, id: string) =>
    [...iso27001IsmsKeys.soaList(access), id] as const,
  objectives: (access: WorkspaceAccess) => [...iso27001IsmsKeys.all(access), "objectives"] as const,
  controlsCatalog: (access: WorkspaceAccess) =>
    [...iso27001IsmsKeys.all(access), "controls-catalog"] as const,
};

/** Risk assessment method & frozen snapshot keys aligned with `risk-register` session scope. */
export const riskAssessmentKeys = {
  root: (access: WorkspaceAccess) => ["risk-register", ...sessionScopeKey(access)] as const,
  method: (access: WorkspaceAccess) => [...riskAssessmentKeys.root(access), "method"] as const,
  snapshots: (access: WorkspaceAccess) => [...riskAssessmentKeys.root(access), "snapshots"] as const,
  snapshotDetail: (access: WorkspaceAccess, id: string) =>
    [...riskAssessmentKeys.snapshots(access), id] as const,
};

async function drainCursorPages<T>(
  fetchPage: (cursor: string | null) => Promise<{ items: T[]; nextBefore: string | null }>,
): Promise<T[]> {
  const all: T[] = [];
  const seenCursors = new Set<string>();
  let cursor: string | null = null;
  for (;;) {
    const { items, nextBefore } = await fetchPage(cursor);
    all.push(...items);
    if (!nextBefore || items.length === 0) break;
    if (seenCursors.has(nextBefore)) throw new Iso27001ScopeError("Duplicate pagination cursor");
    seenCursors.add(nextBefore);
    cursor = nextBefore;
  }
  return all;
}

function drainSoaVersions(access: WorkspaceAccess, signal: AbortSignal): Promise<Iso27001SoaHeader[]> {
  return drainCursorPages(async (cursor) => {
    const result = await listIso27001SoaVersions(access, cursor, signal);
    return { items: result.versions, nextBefore: result.nextBefore };
  });
}

function drainRiskSnapshots(
  access: WorkspaceAccess,
  signal: AbortSignal,
): Promise<RiskAssessmentSnapshotHeader[]> {
  return drainCursorPages(async (cursor) => {
    const result = await listRiskAssessmentSnapshots(access, cursor, signal);
    return { items: result.snapshots, nextBefore: result.nextBefore };
  });
}

function drainObjectives(access: WorkspaceAccess, signal: AbortSignal): Promise<IsmsObjective[]> {
  return drainCursorPages(async (cursor) => {
    const result = await listIsmsObjectives(access, cursor, signal);
    return { items: result.objectives, nextBefore: result.nextBefore };
  });
}

export function iso27001ReadinessQuery(access: WorkspaceAccess, engagementId: string | null) {
  return queryOptions({
    queryKey: iso27001IsmsKeys.readiness(access, engagementId),
    queryFn: ({ signal }) => readIso27001Readiness(access, engagementId, signal),
  });
}

export function iso27001SoaListQuery(access: WorkspaceAccess, enabled = true) {
  return queryOptions({
    queryKey: iso27001IsmsKeys.soaList(access),
    queryFn: ({ signal }) => drainSoaVersions(access, signal),
    enabled,
  });
}

export function iso27001SoaDetailQuery(access: WorkspaceAccess, id: string | null) {
  return queryOptions({
    queryKey: iso27001IsmsKeys.soaDetail(access, id ?? ""),
    queryFn: ({ signal }) => readIso27001SoaVersion(access, id!, signal),
    enabled: Boolean(id),
  });
}

export function riskAssessmentMethodQuery(access: WorkspaceAccess, enabled = true) {
  return queryOptions({
    queryKey: riskAssessmentKeys.method(access),
    queryFn: ({ signal }) => readRiskAssessmentMethod(access, signal),
    enabled,
  });
}

export function riskAssessmentSnapshotsQuery(access: WorkspaceAccess, enabled = true) {
  return queryOptions({
    queryKey: riskAssessmentKeys.snapshots(access),
    queryFn: ({ signal }) => drainRiskSnapshots(access, signal),
    enabled,
  });
}

export function riskAssessmentSnapshotDetailQuery(access: WorkspaceAccess, id: string | null) {
  return queryOptions({
    queryKey: riskAssessmentKeys.snapshotDetail(access, id ?? ""),
    queryFn: ({ signal }) => readRiskAssessmentSnapshot(access, id!, signal),
    enabled: Boolean(id),
  });
}

export function ismsObjectivesQuery(access: WorkspaceAccess, enabled = true) {
  return queryOptions({
    queryKey: iso27001IsmsKeys.objectives(access),
    queryFn: ({ signal }) => drainObjectives(access, signal),
    enabled,
  });
}

export function workspaceControlsCatalogQuery(access: WorkspaceAccess, enabled = true) {
  return queryOptions({
    queryKey: iso27001IsmsKeys.controlsCatalog(access),
    queryFn: ({ signal }) => drainWorkspaceControls(access, signal),
    enabled,
  });
}

export function upsertSoaHeaderInCache(
  queryClient: QueryClient,
  access: WorkspaceAccess,
  header: Iso27001SoaHeader,
) {
  queryClient.setQueryData<Iso27001SoaHeader[]>(iso27001IsmsKeys.soaList(access), (existing) => {
    if (!existing) return [header];
    return existing.some((item) => item.id === header.id)
      ? existing.map((item) => (item.id === header.id ? header : item))
      : [header, ...existing];
  });
  queryClient.setQueriesData<Iso27001IsmsReadinessResponse>(
    { queryKey: iso27001IsmsKeys.readinessRoot(access) },
    (existing) => {
      if (!existing) return existing;
      if (header.status === "draft") {
        return {
          ...existing,
          soaSummary: {
            ...existing.soaSummary,
            activeDraft: header,
            canSeedFromAdopted: false,
          },
        };
      }
      const wasActiveDraft = existing.soaSummary.activeDraft?.id === header.id;
      const alreadyLatest = existing.soaSummary.latestApproved?.id === header.id;
      return {
        ...existing,
        soaSummary: {
          ...existing.soaSummary,
          activeDraft: wasActiveDraft ? null : existing.soaSummary.activeDraft,
          latestApproved: header,
          approvedCount: alreadyLatest ? existing.soaSummary.approvedCount : existing.soaSummary.approvedCount + 1,
        },
      };
    },
  );
}

export function invalidateSoaQueries(queryClient: QueryClient, access: WorkspaceAccess, versionId?: string) {
  void queryClient.invalidateQueries({ queryKey: iso27001IsmsKeys.soaList(access), exact: true });
  if (versionId) {
    void queryClient.invalidateQueries({ queryKey: iso27001IsmsKeys.soaDetail(access, versionId), exact: true });
  }
  void queryClient.invalidateQueries({ queryKey: iso27001IsmsKeys.readinessRoot(access) });
}

export function invalidateRiskAssessmentQueries(queryClient: QueryClient, access: WorkspaceAccess) {
  void queryClient.invalidateQueries({ queryKey: riskAssessmentKeys.method(access), exact: true });
  void queryClient.invalidateQueries({ queryKey: riskAssessmentKeys.snapshots(access), exact: true });
  void queryClient.invalidateQueries({ queryKey: iso27001IsmsKeys.readinessRoot(access) });
}

export function invalidateObjectiveQueries(queryClient: QueryClient, access: WorkspaceAccess) {
  void queryClient.invalidateQueries({ queryKey: iso27001IsmsKeys.objectives(access), exact: true });
  void queryClient.invalidateQueries({ queryKey: iso27001IsmsKeys.readinessRoot(access) });
}
