import { useTranslation } from "react-i18next";
import { useQueryClient, type InfiniteData } from "@tanstack/react-query";
import { useCallback, useLayoutEffect, useMemo, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { usePagedRecordsQuery } from "../data/usePagedRecordsQuery";
import { myWorkKeys } from "../my-work/queries";
import { apiErrorCode, isAuthError, type ApiError } from "../shared/apiError";
import { createRequestId } from "../shared/requestId";
import { withRequestTimeout } from "../shared/timeouts";
import type { PersonRecord } from "../ui/Person";
import { refuseUnlessDeferred } from "../ui/overlay/formAuthGuard";
import { invalidatePolicyData, policyKeys } from "./queries";
import { hasRevisionInForce, useRemainingPolicyPages } from "./policySections";
import {
  listPolicies,
  writePolicy,
  type PolicyDraft,
  type PolicyListFilters,
  type PolicyListPage,
  type PolicyRevision,
} from "./transport";

export type { PolicyAction } from "./usePolicyRecord";

const EMPTY_OWNERS: PersonRecord[] = [];

function pinCreate(draft: PolicyDraft) {
  return JSON.stringify(["create", draft]);
}

export function usePolicyLibrary(
  access: WorkspaceAccess,
  onAccessChange: (error?: ApiError) => void,
  filters: PolicyListFilters = {},
  /** The register's page, from 1, as the URL names it, and how to move the URL (`usePageInUrl`). */
  paging?: { page: number; onPageChange: (page: number) => void },
  readLibrary = true,
) {
  const { t } = useTranslation("policies-risks-checks");
  const queryClient = useQueryClient();
  const [creating, setCreating] = useState(false);
  const [writing, setWriting] = useState(false);
  const [errorKey, setErrorKey] = useState("");
  const error = errorKey && t(errorKey);
  const active = useRef<AbortController | null>(null);
  const writePending = useRef(false);
  const pendingRequest = useRef<{ key: string; id: string } | undefined>(undefined);

  const onScopeError = useCallback((failure: unknown) => {
    active.current?.abort();
    active.current = null;
    writePending.current = false;
    pendingRequest.current = undefined;
    setWriting(false);
    setCreating(false);
    setErrorKey("");
    onAccessChange(isAuthError(failure) ? failure : undefined);
  }, [onAccessChange]);

  const trimmedQuery = (filters.q ?? "").trim();
  const stateKey = filters.state?.length ? [...filters.state].sort().join(",") : "";
  const ownerKey = filters.owner?.length ? [...filters.owner].sort().join(",") : "";
  const reviewKey = filters.review?.length ? [...filters.review].sort().join(",") : "";
  const queryKey = useMemo(
    () => policyKeys.list(access, trimmedQuery, {
      state: filters.state,
      owner: filters.owner,
      review: filters.review,
    }),
    [access, ownerKey, reviewKey, stateKey, trimmedQuery],
  );
  const read = useCallback(
    (before: string | null, signal: AbortSignal) => listPolicies(access, before, signal, {
      q: trimmedQuery,
      state: filters.state,
      owner: filters.owner,
      review: filters.review,
    }),
    [access, ownerKey, reviewKey, stateKey, trimmedQuery],
  );
  const records = usePagedRecordsQuery(queryKey, read, onScopeError, {
    enabled: readLibrary,
    numbered: true,
    page: paging?.page ?? 1,
    onPageChange: paging?.onPageChange,
  });
  // Whether the workspace has any policy is a fact about the workspace, not about the search: a search that matches
  // nothing, typed or already in the URL, is answered by the unsearched list (the same read while no search is set).
  const readEvery = useCallback((before: string | null, signal: AbortSignal) => listPolicies(access, before, signal), [access]);
  const every = usePagedRecordsQuery(policyKeys.list(access), readEvery, undefined, { enabled: readLibrary });
  const hasPolicies = every.page
    ? every.page.items.length > 0
    : (records.page?.items.length ?? 0) > 0 ? true : undefined;
  // Whether a policy has a revision in force is a fact about the workspace too: the first page of the unsearched list
  // says so, or the pages after it when the first holds none. It is unknown until they are read.
  const firstPage = every.page;
  const inForceOnFirstPage = firstPage?.items.some(hasRevisionInForce) ?? false;
  const laterPages = useRemainingPolicyPages(access, {}, readLibrary && firstPage && !inForceOnFirstPage ? firstPage.nextBefore : null);
  const hasInForce = !firstPage ? undefined
    : inForceOnFirstPage ? true
      : firstPage.nextBefore === null ? false
        : laterPages.data && !laterPages.isPlaceholderData ? laterPages.data.some(hasRevisionInForce) : undefined;
  const owners = useMemo(() => {
    void records.loadedAt;
    void every.loadedAt;
    const filteredData = queryClient.getQueryData<InfiniteData<PolicyListPage, string | null>>(queryKey);
    const unfilteredData = queryClient.getQueryData<InfiniteData<PolicyListPage, string | null>>(policyKeys.list(access));
    return filteredData?.pages[0]?.owners ?? unfilteredData?.pages[0]?.owners ?? EMPTY_OWNERS;
  }, [access, every.loadedAt, queryClient, queryKey, records.loadedAt]);
  const canChoose = !writing && (!readLibrary || (Boolean(records.page) && records.status !== "loading" && !records.readingPage));

  useLayoutEffect(() => () => active.current?.abort(), []);

  function createDraft(draft: PolicyDraft, onCreated: (revision: PolicyRevision) => void) {
    if (!canChoose || writePending.current || !creating) return;
    const key = pinCreate(draft);
    if (pendingRequest.current?.key !== key) pendingRequest.current = { key, id: createRequestId() };
    const { id: requestId } = pendingRequest.current;
    active.current?.abort();
    const controller = new AbortController();
    active.current = controller;
    writePending.current = true;
    setWriting(true);
    setErrorKey("");
    void writePolicy(access, { kind: "create", draft }, requestId, withRequestTimeout(controller.signal)).then(
      (revision) => {
        if (controller.signal.aborted) return;
        pendingRequest.current = undefined;
        setCreating(false);
        invalidatePolicyData(queryClient, access);
        onCreated(revision);
      },
      (failure: unknown) => {
        if (controller.signal.aborted) return;
        // A refused save in the open New policy drawer: it holds the refusal with what was typed, and the list stays.
        if (isAuthError(failure)) {
          refuseUnlessDeferred(onAccessChange, failure, () => records.rejectScope(failure));
          return;
        }
        if (records.rejectScope(failure)) return;
        if (apiErrorCode(failure) === "request_id_reused") {
          pendingRequest.current = undefined;
          setErrorKey("policies.requestConflict");
        } else {
          setErrorKey("policies.couldNotSaveTheDraftTryAgain");
        }
      },
    ).finally(() => {
      if (active.current === controller) {
        active.current = null;
        writePending.current = false;
        setWriting(false);
      }
    });
  }

  const refreshAfterBulk = useCallback(() => {
    invalidatePolicyData(queryClient, access, { keepMountedList: true });
    void queryClient.invalidateQueries({ queryKey: myWorkKeys.all(access) });
  }, [access, queryClient]);

  return {
    records,
    owners,
    /** Whether the workspace has any policy, whatever the search; undefined until that read is back. */
    hasPolicies,
    /** Whether any policy has a revision in force, whatever the search; undefined until that read is back. */
    hasInForce,
    creating,
    writing,
    canChoose,
    error,
    createDraft,
    refreshAfterBulk,
    create: () => {
      if (!canChoose) return;
      active.current?.abort();
      active.current = null;
      setErrorKey("");
      setCreating(true);
    },
    cancel: () => {
      if (writePending.current) return;
      setErrorKey("");
      setCreating(false);
    },
  };
}
