import { keepPreviousData, useQuery, useQueryClient, type QueryKey } from "@tanstack/react-query";
import { useCallback, useRef } from "react";
import type { WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import { useScopeWithdrawal } from "../data/useScopeWithdrawal";
import { sessionScopeKey } from "../shared/access";
import { ApiError, isAuthError } from "../shared/apiError";
import {
  assetListParams,
  listAssets,
  readAsset,
  type AssetDetail,
  type AssetList,
  type AssetListQuery,
} from "./transport";

/** Query keys of the asset inventory, every one scoped to the verified session. */
export const assetKeys = {
  all: (access: WorkspaceAccess) => ["assets", ...sessionScopeKey(access)] as const,
  lists: (access: WorkspaceAccess) => [...assetKeys.all(access), "list"] as const,
  list: (access: WorkspaceAccess, query: AssetListQuery) =>
    [...assetKeys.lists(access), assetListParams(query).toString()] as const,
  detail: (access: WorkspaceAccess, id: string) => [...assetKeys.all(access), "detail", id] as const,
  risks: (access: WorkspaceAccess, id: string) => [...assetKeys.all(access), "risks", id] as const,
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
  options: { keepPrevious?: boolean; allowNotFound?: boolean } = {},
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
    placeholderData: options.keepPrevious ? keepPreviousData : undefined,
    enabled: !outOfScope,
  });
  const kept = useRef<T | undefined>(undefined);
  if (outOfScope) kept.current = undefined;
  else if (query.data !== undefined && !query.isPlaceholderData) kept.current = query.data;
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

export function useAssetList(access: WorkspaceAccess, query: AssetListQuery, onAccessChange: (error?: ApiError) => void) {
  return useScopedQuery<AssetList>(
    assetKeys.all(access),
    assetKeys.list(access, query),
    (signal) => listAssets(access, query, signal),
    onAccessChange,
    { keepPrevious: true },
  );
}

export function useAssetDetail(access: WorkspaceAccess, id: string, onAccessChange: (error?: ApiError) => void) {
  return useScopedQuery<AssetDetail>(
    assetKeys.all(access),
    assetKeys.detail(access, id),
    (signal) => readAsset(access, id, signal),
    onAccessChange,
    { allowNotFound: true },
  );
}

/**
 * After a write: the returned record goes into its detail key and replaces its row on every loaded page; the lists
 * are read again, because the server derives their counts and filter membership from the change.
 */
export function useAssetCacheSync(access: WorkspaceAccess) {
  const queryClient = useQueryClient();
  return useCallback((detail: AssetDetail) => {
    queryClient.setQueryData<AssetDetail>(assetKeys.detail(access, detail.asset.id), detail);
    queryClient.setQueriesData<AssetList>({ queryKey: assetKeys.lists(access) }, (current) => current && ({
      ...current,
      assets: current.assets.map((asset) => (asset.id === detail.asset.id ? detail.asset : asset)),
    }));
    void queryClient.invalidateQueries({ queryKey: assetKeys.lists(access) });
  }, [access, queryClient]);
}
