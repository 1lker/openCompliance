import { useQuery, useQueryClient, type QueryKey } from "@tanstack/react-query";
import { useCallback, useRef } from "react";
import type { WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import { useScopeWithdrawal } from "../data/useScopeWithdrawal";
import { myWorkKeys } from "../my-work/queries";
import { invalidateIso27001Readiness, riskRegisterKeys } from "../risk-register/queries";
import { sessionScopeKey } from "../shared/access";
import { ApiError, isAuthError } from "../shared/apiError";
import {
  listAssessments,
  readAssessment,
  readCatalogue,
  type Assessment,
  type AssessmentSummary,
  type Catalogue,
  type SafeguardAnswer,
  type ThreatRating,
} from "./transport";
import { STALE_TIME } from "../shared/queryTiming";

/** Query keys of the HIPAA risk assessments, every one scoped to the verified session. */
export const hipaaRiskAssessmentKeys = {
  all: (access: WorkspaceAccess) => ["hipaa-risk-assessment", ...sessionScopeKey(access)] as const,
  catalogue: (access: WorkspaceAccess) => [...hipaaRiskAssessmentKeys.all(access), "catalogue"] as const,
  list: (access: WorkspaceAccess) => [...hipaaRiskAssessmentKeys.all(access), "list"] as const,
  /** Every read of one assessment: its newest version and each version opened by number. */
  record: (access: WorkspaceAccess, id: string) => [...hipaaRiskAssessmentKeys.all(access), "record", id] as const,
  /** One assessment at `version`, or at its newest version when `version` is null. */
  detail: (access: WorkspaceAccess, id: string, version: number | null) =>
    [...hipaaRiskAssessmentKeys.record(access, id), version === null ? "newest" : version] as const,
};

function isAuthOrScopeFailure(failure: unknown): boolean {
  return failure instanceof ControlScopeError || isAuthError(failure);
}

/**
 * Keeps the last good data on screen under a refresh failure, so Retry never hides loaded rows, and withdraws it at
 * once on a scope or session failure.
 */
function useScopedQuery<T>(
  family: QueryKey,
  queryKey: QueryKey,
  read: (signal: AbortSignal) => Promise<T>,
  onAccessChange: (error?: ApiError) => void,
  options: { allowNotFound?: boolean; staleTime?: number } = {},
) {
  const allowNotFound = options.allowNotFound === true;
  const { withdrawn: outOfScope, readByHand } = useScopeWithdrawal({
    queryKey,
    family,
    isOutOfScope: allowNotFound ? isAuthOrScopeFailure : undefined,
    onWithdraw: (failure) => {
      if (failure instanceof ControlScopeError) onAccessChange();
    },
  });
  const query = useQuery({
    queryKey,
    queryFn: ({ signal }) => read(signal),
    enabled: !outOfScope,
    staleTime: options.staleTime,
  });
  const kept = useRef<T | undefined>(undefined);
  if (outOfScope) kept.current = undefined;
  else if (query.data !== undefined) kept.current = query.data;
  const notFound = !outOfScope && allowNotFound && query.error instanceof ApiError && query.error.status === 404;
  const data = outOfScope ? undefined : query.data ?? (query.isError && !notFound ? kept.current : undefined);
  return {
    data,
    isLoading: !outOfScope && data === undefined && query.isPending,
    isFetching: query.isFetching,
    isError: !outOfScope && !notFound && query.isError,
    notFound,
    retry: () => readByHand(query.refetch),
  };
}

/** The safeguards and threats are compiled into the server, so one read lasts the session. */
export function useCatalogue(access: WorkspaceAccess, onAccessChange: (error?: ApiError) => void) {
  return useScopedQuery<Catalogue>(
    hipaaRiskAssessmentKeys.all(access),
    hipaaRiskAssessmentKeys.catalogue(access),
    (signal) => readCatalogue(access, signal),
    onAccessChange,
    { staleTime: STALE_TIME.never },
  );
}

export function useAssessmentList(access: WorkspaceAccess, onAccessChange: (error?: ApiError) => void) {
  return useScopedQuery<AssessmentSummary[]>(
    hipaaRiskAssessmentKeys.all(access),
    hipaaRiskAssessmentKeys.list(access),
    (signal) => listAssessments(access, signal),
    onAccessChange,
  );
}

export function useAssessment(
  access: WorkspaceAccess,
  id: string,
  version: number | null,
  onAccessChange: (error?: ApiError) => void,
) {
  return useScopedQuery<Assessment>(
    hipaaRiskAssessmentKeys.all(access),
    hipaaRiskAssessmentKeys.detail(access, id, version),
    (signal) => readAssessment(access, id, version, signal),
    onAccessChange,
    { allowNotFound: true },
  );
}

function withAnswer(assessment: Assessment, answer: SafeguardAnswer): Assessment {
  const others = assessment.safeguards.filter(({ safeguardId }) => safeguardId !== answer.safeguardId);
  return { ...assessment, safeguards: [...others, answer] };
}

function withRating(assessment: Assessment, rating: ThreatRating): Assessment {
  const others = assessment.threats.filter(({ threatKey }) => threatKey !== rating.threatKey);
  return { ...assessment, threats: [...others, rating] };
}

/**
 * After a write. An answer or a rating goes into the assessment on screen at once; the version's counts and the
 * register's row are the server's sums, so the keys that hold them are read again. A whole assessment the server
 * returned (created, completed, a new version) becomes the newest version's record.
 */
export function useAssessmentCacheSync(access: WorkspaceAccess) {
  const queryClient = useQueryClient();

  const refreshDerived = useCallback((id: string, version: number) => {
    void queryClient.invalidateQueries({ queryKey: hipaaRiskAssessmentKeys.list(access), exact: true });
    void queryClient.invalidateQueries({ queryKey: hipaaRiskAssessmentKeys.detail(access, id, null), exact: true });
    void queryClient.invalidateQueries({ queryKey: hipaaRiskAssessmentKeys.detail(access, id, version), exact: true });
  }, [access, queryClient]);

  const patch = useCallback((id: string, version: number, change: (assessment: Assessment) => Assessment) => {
    for (const key of [hipaaRiskAssessmentKeys.detail(access, id, null), hipaaRiskAssessmentKeys.detail(access, id, version)]) {
      queryClient.setQueryData<Assessment>(key, (current) => (
        current && current.version.version === version ? change(current) : current
      ));
    }
    refreshDerived(id, version);
  }, [access, queryClient, refreshDerived]);

  const answerSaved = useCallback((assessment: Assessment, answer: SafeguardAnswer) => {
    patch(assessment.id, assessment.version.version, (current) => withAnswer(current, answer));
  }, [patch]);

  const ratingSaved = useCallback((assessment: Assessment, rating: ThreatRating) => {
    patch(assessment.id, assessment.version.version, (current) => withRating(current, rating));
  }, [patch]);

  /** A risk was recorded for a threat: the register's lists, the owner's work and the ISO 27001 summary count risks. */
  const riskAdded = useCallback(() => {
    void queryClient.invalidateQueries({ queryKey: riskRegisterKeys.riskLists(access) });
    void queryClient.invalidateQueries({ queryKey: myWorkKeys.all(access) });
    void invalidateIso27001Readiness(queryClient, access);
  }, [access, queryClient]);

  const assessmentSaved = useCallback((assessment: Assessment) => {
    const newest = hipaaRiskAssessmentKeys.detail(access, assessment.id, null);
    queryClient.setQueryData<Assessment>(newest, assessment);
    queryClient.setQueryData<Assessment>(
      hipaaRiskAssessmentKeys.detail(access, assessment.id, assessment.version.version),
      assessment,
    );
    void queryClient.invalidateQueries({ queryKey: hipaaRiskAssessmentKeys.list(access), exact: true });
    // An earlier version read by number lists the versions, which this write changed.
    void queryClient.invalidateQueries({
      queryKey: hipaaRiskAssessmentKeys.record(access, assessment.id),
      predicate: ({ queryKey }) => {
        const version = queryKey[queryKey.length - 1];
        return version !== "newest" && version !== assessment.version.version;
      },
    });
  }, [access, queryClient]);

  return { answerSaved, ratingSaved, riskAdded, assessmentSaved };
}
