import { useQuery } from "@tanstack/react-query";
import { useCallback, useEffect, useRef } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { shouldRetry } from "../data/queryClient";
import { usePagedRecordsQuery } from "../data/usePagedRecordsQuery";
import { listPacks, type PackSummary } from "../framework-packs/transport";
import { listPolicies, type Policy } from "../policies/transport";
import { listScopeInPeriod, listScopeRegister, type ScopeRegisterEntry } from "../program-scope/transport";
import { bounded, isScopeFailure } from "../program-scope/useScopeRecords";
import { isAuthError } from "./helpers";
import { assuranceChoiceKeys, type EngagementPeriod } from "./queries";

/** One register's choices: loaded on their own, so a slow or failed register leaves the others usable. */
export type RegisterChoices<T> = {
  status: "loading" | "ready" | "error";
  items: T[];
  /** Reads the next older page; absent when every page is loaded. */
  loadMore?: () => void;
};

export type ScopeChoice = Pick<ScopeRegisterEntry, "id" | "kind" | "name" | "inScopeFrom" | "retiredOn">;

type Choices = {
  packs: RegisterChoices<PackSummary>;
  scopeEntries: RegisterChoices<ScopeChoice>;
  policies: RegisterChoices<Policy>;
};

const retry = (failureCount: number, failure: unknown) => !isScopeFailure(failure) && shouldRetry(failureCount, failure);
const recordedPacks = (items: PackSummary[]) => items.filter((pack) => pack.recorded !== null);

function paged<T extends { id: string }>(records: ReturnType<typeof usePagedRecordsQuery<T>>, keep: (item: T) => boolean = () => true) {
  const cursor = records.page?.nextBefore ?? null;
  const failed = records.status === "error" || records.status === "unavailable";
  return {
    // Loaded records stay usable while an older page loads or fails; "Load more" then tries again.
    status: records.page ? "ready" : failed ? "error" : "loading",
    items: (records.page?.items ?? []).filter(keep),
    loadMore: cursor !== null && records.status !== "loading" ? () => records.load(cursor) : undefined,
  } satisfies RegisterChoices<T>;
}

/**
 * Framework packs recorded in the workspace, program scope entries and published policies the
 * operator can name on a new engagement. Each register is read through its own query, a page at a
 * time for the paged ones. Once the engagement's dates are known, the scope entries are those in
 * scope on at least one of its days, retired ones included; until then, those in scope today or later.
 */
export function useAssuranceChoices(
  access: WorkspaceAccess,
  onAuthFailure: (error?: ApiError) => void,
  period: EngagementPeriod | undefined,
): Choices {
  const onAuthFailureRef = useRef(onAuthFailure);
  onAuthFailureRef.current = onAuthFailure;
  const onAccessError = useCallback((failure: unknown) => {
    if (isAuthError(failure)) onAuthFailureRef.current(failure);
  }, []);
  const packs = useQuery({
    queryKey: assuranceChoiceKeys.frameworkPacks(access),
    queryFn: ({ signal }) => listPacks(access, bounded(signal)),
    select: recordedPacks,
    retry,
  });
  const periodFrom = period?.from;
  const periodUntil = period?.until;
  const readScope = useCallback(
    (before: string | null, signal: AbortSignal) => periodFrom !== undefined && periodUntil !== undefined
      ? listScopeInPeriod(access, before, signal, { from: periodFrom, until: periodUntil })
      : listScopeRegister(access, before, signal, "active"),
    [access, periodFrom, periodUntil],
  );
  const readPolicies = useCallback(
    (before: string | null, signal: AbortSignal) => listPolicies(access, before, signal),
    [access],
  );
  const scopeEntries = usePagedRecordsQuery(assuranceChoiceKeys.scopeEntries(access, period), readScope, onAccessError);
  const policies = usePagedRecordsQuery(assuranceChoiceKeys.policies(access), readPolicies, onAccessError);
  const packFailure = packs.error;
  useEffect(() => {
    if (isAuthError(packFailure)) onAuthFailureRef.current(packFailure);
  }, [packFailure]);

  return {
    packs: {
      status: packs.data ? "ready" : packs.isError ? "error" : "loading",
      items: packs.data ?? [],
    },
    scopeEntries: paged(scopeEntries),
    policies: paged(policies, (policy) => policy.latestPublishedRevision !== null),
  };
}
