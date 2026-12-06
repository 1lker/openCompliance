import { queryOptions } from "@tanstack/react-query";
import type { WorkspaceAccess } from "../api";
import { sessionScopeKey } from "../data/queryClient";
import { bounded } from "../program-scope/useScopeRecords";
import {
  listInternalAuditRevisions,
  listInternalAudits,
  listManagementReviewRevisions,
  listManagementReviews,
  listNonconformities,
  listNonconformityRevisions,
  readGovernanceCadence,
  readInternalAudit,
  readManagementReview,
  readNonconformity,
} from "./transport";

/** Query keys of internal audits, management reviews and corrective actions, all scoped to the signed-in session. */
export const governanceKeys = {
  all: (access: WorkspaceAccess) => ["governance", ...sessionScopeKey(access)] as const,
  cadence: (access: WorkspaceAccess) => [...governanceKeys.all(access), "cadence"] as const,
  audits: (access: WorkspaceAccess) => [...governanceKeys.all(access), "audits"] as const,
  auditList: (access: WorkspaceAccess, status: string, before: string | null) =>
    [...governanceKeys.audits(access), "list", status, before] as const,
  auditDetail: (access: WorkspaceAccess, id: string) =>
    [...governanceKeys.audits(access), id] as const,
  auditRevisions: (access: WorkspaceAccess, id: string) =>
    [...governanceKeys.audits(access), id, "revisions"] as const,
  reviews: (access: WorkspaceAccess) => [...governanceKeys.all(access), "reviews"] as const,
  reviewList: (access: WorkspaceAccess, status: string, before: string | null) =>
    [...governanceKeys.reviews(access), "list", status, before] as const,
  reviewDetail: (access: WorkspaceAccess, id: string) =>
    [...governanceKeys.reviews(access), id] as const,
  reviewRevisions: (access: WorkspaceAccess, id: string) =>
    [...governanceKeys.reviews(access), id, "revisions"] as const,
  nonconformities: (access: WorkspaceAccess) => [...governanceKeys.all(access), "nonconformities"] as const,
  nonconformityList: (access: WorkspaceAccess, status: string, sourceKind: string, before: string | null) =>
    [...governanceKeys.nonconformities(access), "list", status, sourceKind, before] as const,
  engagementNonconformities: (access: WorkspaceAccess, engagementId: string) =>
    [...governanceKeys.nonconformities(access), "engagement", engagementId] as const,
  nonconformityDetail: (access: WorkspaceAccess, id: string) =>
    [...governanceKeys.nonconformities(access), id] as const,
  nonconformityRevisions: (access: WorkspaceAccess, id: string) =>
    [...governanceKeys.nonconformities(access), id, "revisions"] as const,
};

export function cadenceQuery(access: WorkspaceAccess, enabled: boolean) {
  return queryOptions({
    queryKey: governanceKeys.cadence(access),
    queryFn: ({ signal }) => readGovernanceCadence(access, bounded(signal)),
    enabled,
  });
}

export function internalAuditsQuery(access: WorkspaceAccess, status: string, before: string | null) {
  return queryOptions({
    queryKey: governanceKeys.auditList(access, status, before),
    queryFn: ({ signal }) => listInternalAudits(access, { status, before }, bounded(signal)),
  });
}

export function internalAuditDetailQuery(access: WorkspaceAccess, id: string) {
  return queryOptions({
    queryKey: governanceKeys.auditDetail(access, id),
    queryFn: ({ signal }) => readInternalAudit(access, id, bounded(signal)),
  });
}

export function internalAuditRevisionsQuery(access: WorkspaceAccess, id: string, enabled: boolean) {
  return queryOptions({
    queryKey: governanceKeys.auditRevisions(access, id),
    queryFn: ({ signal }) => listInternalAuditRevisions(access, id, bounded(signal)),
    enabled,
  });
}

export function managementReviewsQuery(access: WorkspaceAccess, status: string, before: string | null) {
  return queryOptions({
    queryKey: governanceKeys.reviewList(access, status, before),
    queryFn: ({ signal }) => listManagementReviews(access, { status, before }, bounded(signal)),
  });
}

export function managementReviewDetailQuery(access: WorkspaceAccess, id: string) {
  return queryOptions({
    queryKey: governanceKeys.reviewDetail(access, id),
    queryFn: ({ signal }) => readManagementReview(access, id, bounded(signal)),
  });
}

export function managementReviewRevisionsQuery(access: WorkspaceAccess, id: string, enabled: boolean) {
  return queryOptions({
    queryKey: governanceKeys.reviewRevisions(access, id),
    queryFn: ({ signal }) => listManagementReviewRevisions(access, id, bounded(signal)),
    enabled,
  });
}

export function nonconformitiesQuery(
  access: WorkspaceAccess,
  status: string,
  sourceKind: string,
  before: string | null,
) {
  return queryOptions({
    queryKey: governanceKeys.nonconformityList(access, status, sourceKind, before),
    queryFn: ({ signal }) => listNonconformities(access, { status, sourceKind, before }, bounded(signal)),
  });
}

export function engagementNonconformitiesQuery(access: WorkspaceAccess, engagementId: string, enabled: boolean) {
  return queryOptions({
    queryKey: governanceKeys.engagementNonconformities(access, engagementId),
    queryFn: ({ signal }) => listNonconformities(access, { auditEngagementId: engagementId }, bounded(signal)),
    enabled,
  });
}

export function nonconformityDetailQuery(access: WorkspaceAccess, id: string) {
  return queryOptions({
    queryKey: governanceKeys.nonconformityDetail(access, id),
    queryFn: ({ signal }) => readNonconformity(access, id, bounded(signal)),
  });
}

export function nonconformityRevisionsQuery(access: WorkspaceAccess, id: string, enabled: boolean) {
  return queryOptions({
    queryKey: governanceKeys.nonconformityRevisions(access, id),
    queryFn: ({ signal }) => listNonconformityRevisions(access, id, bounded(signal)),
    enabled,
  });
}
