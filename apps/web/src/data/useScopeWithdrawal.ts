import { notifyManager, useQueryClient, type QueryFilters, type QueryKey } from "@tanstack/react-query";
import { useCallback, useEffect, useLayoutEffect, useRef, useState, useSyncExternalStore } from "react";
import { isScopeFailure } from "../program-scope/useScopeRecords";

export type ScopeWithdrawalOptions = {
  /** The exact key the query reads now. */
  queryKey: QueryKey;
  /** Prefix of the cached reads that go with it, such as a list's other pages. One that is still on screen stays. */
  family?: QueryKey;
  /** What is withdrawn: a new value starts over. Left out, it stays withdrawn until it unmounts. */
  scope?: string;
  /** The failures that withdraw. */
  isOutOfScope?: (failure: unknown) => boolean;
  /** Called once when it is withdrawn, with the failure that did it. */
  onWithdraw?: (failure: unknown) => void;
};

/**
 * Withdraws what a query read once it is out of the caller's scope, without reading it again. Call it before
 * `useQuery` or `useInfiniteQuery`, pass `enabled: … && !withdrawn` to it, and show nothing it read while `withdrawn`.
 *
 * The failure is taken from the query cache, so `withdrawn` is true in the very render the query fails in, and in the
 * first render when an earlier reader left the failure behind. That order matters: TanStack Query reads page 1 again
 * when the entry of a query that is still enabled is removed. So the query turns itself off first, and its entries are
 * removed after that, or on unmount.
 */
export function useScopeWithdrawal({
  queryKey,
  family,
  scope = "",
  isOutOfScope = isScopeFailure,
  onWithdraw,
}: ScopeWithdrawalOptions) {
  const queryClient = useQueryClient();
  const [withdrawal, setWithdrawal] = useState<{ scope: string; failure: unknown } | null>(null);
  if (withdrawal !== null && withdrawal.scope !== scope) setWithdrawal(null);
  const active = withdrawal?.scope === scope ? withdrawal : null;

  const latest = useRef({ queryKey, family, scope, onWithdraw });
  latest.current = { queryKey, family, scope, onWithdraw };
  const withdrawnScope = useRef<string | null>(null);
  if (withdrawnScope.current !== scope) withdrawnScope.current = null;
  const toRemove = useRef<QueryFilters[]>([]);

  const failure = useSyncExternalStore(
    useCallback(
      (onChange) => queryClient.getQueryCache().subscribe(notifyManager.batchCalls(onChange)),
      [queryClient],
    ),
    () => {
      const error = queryClient.getQueryState(queryKey)?.error ?? null;
      return error !== null && isOutOfScope(error) ? error : null;
    },
  );

  const withdraw = useCallback((reason?: unknown) => {
    const current = latest.current;
    if (withdrawnScope.current === current.scope) return;
    withdrawnScope.current = current.scope;
    toRemove.current = [{ queryKey: current.queryKey, exact: true }];
    if (current.family) toRemove.current.push({ queryKey: current.family, type: "inactive" });
    for (const filters of toRemove.current) void queryClient.cancelQueries(filters);
    setWithdrawal({ scope: current.scope, failure: reason });
    current.onWithdraw?.(reason);
  }, [queryClient]);

  useLayoutEffect(() => {
    if (failure !== null) withdraw(failure);
  }, [failure, scope, withdraw]);

  const remove = useCallback(() => {
    for (const filters of toRemove.current) queryClient.removeQueries(filters);
    toRemove.current = [];
  }, [queryClient]);
  useEffect(() => {
    if (active !== null) remove();
  }, [active, remove]);
  useEffect(() => remove, [remove, scope]);

  const readByHand = useCallback((read: () => unknown) => {
    if (withdrawnScope.current === null) void read();
  }, []);

  return {
    withdrawn: active !== null || failure !== null,
    /** What withdrew it; undefined when `withdraw` was called without a failure. */
    failure: active !== null ? active.failure : failure ?? undefined,
    /** Withdraws it for a failure the query did not see, such as a refused write. */
    withdraw,
    /** Starts a read the person asked for (Retry, Load more), unless it is withdrawn: `enabled` does not stop those. */
    readByHand,
  };
}
