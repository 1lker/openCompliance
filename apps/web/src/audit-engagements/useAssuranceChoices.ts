import { useQuery } from "@tanstack/react-query";
import { useEffect, useRef } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { shouldRetry } from "../data/queryClient";
import { listPacks, type PackSummary } from "../framework-packs/transport";
import { listPolicies, type Policy } from "../policies/transport";
import { listScopeEntries, type ScopeEntry } from "../program-scope/transport";
import { bounded, isScopeFailure } from "../program-scope/useScopeRecords";
import { isAuthError } from "./helpers";
import { assuranceChoiceKeys } from "./queries";

type Choices = {
  status: "loading" | "ready" | "error";
  packs: PackSummary[];
  scopeEntries: Pick<ScopeEntry, "id" | "kind" | "name">[];
  policies: Policy[];
};

/** Every page of a register list, oldest page last. */
async function allPages<T>(page: (before: string | null) => Promise<{ items: T[]; nextBefore: string | null }>) {
  const items: T[] = [];
  let before: string | null = null;
  do {
    const next = await page(before);
    items.push(...next.items);
    before = next.nextBefore;
  } while (before !== null);
  return items;
}

const retry = (failureCount: number, failure: unknown) => !isScopeFailure(failure) && shouldRetry(failureCount, failure);
const recordedPacks = (items: PackSummary[]) => items.filter((pack) => pack.recorded !== null);
const publishedPolicies = (items: Policy[]) => items.filter((policy) => policy.latestPublishedRevision !== null);

/**
 * Framework packs recorded in the workspace, program scope entries and policies the operator can
 * name on a new engagement, each read through its register's own query.
 */
export function useAssuranceChoices(access: WorkspaceAccess, onAuthFailure: (error?: ApiError) => void): Choices {
  const packs = useQuery({
    queryKey: assuranceChoiceKeys.frameworkPacks(access),
    queryFn: ({ signal }) => listPacks(access, bounded(signal)),
    select: recordedPacks,
    retry,
  });
  const scopeEntries = useQuery({
    queryKey: assuranceChoiceKeys.scopeEntries(access),
    queryFn: ({ signal }) => allPages((before) => listScopeEntries(access, before, bounded(signal))),
    retry,
  });
  const policies = useQuery({
    queryKey: assuranceChoiceKeys.policies(access),
    queryFn: ({ signal }) => allPages((before) => listPolicies(access, before, bounded(signal))),
    select: publishedPolicies,
    retry,
  });
  const onAuthFailureRef = useRef(onAuthFailure);
  onAuthFailureRef.current = onAuthFailure;
  const authFailure = [packs.error, scopeEntries.error, policies.error].find(isAuthError);
  useEffect(() => {
    if (authFailure) onAuthFailureRef.current(authFailure);
  }, [authFailure]);

  if (packs.data && scopeEntries.data && policies.data) {
    return { status: "ready", packs: packs.data, scopeEntries: scopeEntries.data, policies: policies.data };
  }
  return {
    status: packs.isError || scopeEntries.isError || policies.isError ? "error" : "loading",
    packs: packs.data ?? [],
    scopeEntries: scopeEntries.data ?? [],
    policies: policies.data ?? [],
  };
}
