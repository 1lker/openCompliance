import { keepPreviousData, useQuery, useQueryClient } from "@tanstack/react-query";
import { useCallback, useLayoutEffect, useRef, useState } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { createRequestId } from "../audit-engagements/helpers";
import { ControlApiError, ControlScopeError } from "../controls/transport";
import { sessionScopeKey } from "../data/queryClient";
import { isScopeFailure } from "../program-scope/useScopeRecords";
import { withRequestTimeout } from "../requestTimeout";
import { loadSigningKeys, rotateSigningKey, type SigningKeys } from "./transport";

const refusals: Record<string, string> = {
  handoff_signing_not_configured: "Signing is not set up on this server, so no key can be created.",
};
const GENERIC = "The key was not rotated. Try again.";

/** Query keys of the workspace's handoff signing keys, scoped to the signed-in session. */
export const signingKeysKeys = {
  all: (access: WorkspaceAccess) => ["handoff-signing-keys", ...sessionScopeKey(access)] as const,
  page: (access: WorkspaceAccess, after: string | null) => [...signingKeysKeys.all(access), after] as const,
};

/**
 * The workspace's handoff signing keys for operators, one server page at a time, and the rotation.
 * Page n reads after the cursor that ended page n - 1; while another page loads, and after it fails,
 * the last loaded page stays shown so Pagination and Retry remain in reach.
 */
export function useSigningKeys(access: WorkspaceAccess, onAccessChange: (error?: ApiError) => void) {
  const queryClient = useQueryClient();
  const scopeKey = sessionScopeKey(access).join("\0");
  const [scope, setScope] = useState(scopeKey);
  const [cursors, setCursors] = useState<string[]>([]);
  const [unavailable, setUnavailable] = useState(false);
  const [busy, setBusy] = useState(false);
  const request = useRef<string | undefined>(undefined);
  const kept = useRef<{ scope: string; data: SigningKeys; at: number } | undefined>(undefined);

  if (scope !== scopeKey) {
    setScope(scopeKey);
    setCursors([]);
    setUnavailable(false);
    kept.current = undefined;
  }

  const activeCursors = scope === scopeKey ? cursors : [];
  const activeUnavailable = scope === scopeKey && unavailable;
  const after = activeCursors.at(-1) ?? null;
  const family = signingKeysKeys.all(access);
  const familyRef = useRef(family);
  familyRef.current = family;

  const query = useQuery({
    queryKey: signingKeysKeys.page(access, after),
    queryFn: ({ signal }) => loadSigningKeys(access, withRequestTimeout(signal), after ?? undefined),
    placeholderData: keepPreviousData,
    enabled: !activeUnavailable,
  });

  if (!activeUnavailable && query.data !== undefined && !query.isPlaceholderData) {
    kept.current = { scope: scopeKey, data: query.data, at: query.dataUpdatedAt };
  }

  const failure = query.error;
  useLayoutEffect(() => {
    if (activeUnavailable || !failure || !isScopeFailure(failure)) return;
    setUnavailable(true);
    kept.current = undefined;
    void queryClient.cancelQueries({ queryKey: familyRef.current });
    queryClient.removeQueries({ queryKey: familyRef.current });
    if (failure instanceof ControlScopeError) onAccessChange();
  }, [activeUnavailable, failure, onAccessChange, queryClient]);

  const outOfScope = activeUnavailable || (failure !== null && isScopeFailure(failure));
  const keptForScope = kept.current?.scope === scopeKey ? kept.current : undefined;
  // A page that failed before it was ever read shows the one read last.
  const shown = outOfScope ? undefined
    : query.data !== undefined ? { data: query.data, at: query.dataUpdatedAt }
      : query.isError ? keptForScope : undefined;
  // The page the open key read itself: not one shown while it loads, nor one kept after it failed.
  const current = outOfScope || query.isPlaceholderData ? undefined : query.data;
  const nextAfter = current?.nextAfter ?? null;
  const settled = !query.isPlaceholderData && !(query.isError && query.isFetching);
  const page = activeCursors.length + 1;

  const goTo = useCallback((target: number) => {
    if (!settled) return;
    if (target > activeCursors.length + 1 && nextAfter) setCursors([...activeCursors, nextAfter]);
    else if (target < activeCursors.length + 1) setCursors(activeCursors.slice(0, Math.max(0, target - 1)));
  }, [activeCursors, nextAfter, settled]);

  /** Rotates the key; a retry after a lost answer reuses the request ID, so it never rotates twice. Returns an error message, or nothing on success. */
  const rotate = useCallback(async (): Promise<string | undefined> => {
    request.current ??= createRequestId("rotate-key");
    setBusy(true);
    try {
      const rotated = await rotateSigningKey(access, request.current);
      request.current = undefined;
      kept.current = { scope: scopeKey, data: rotated, at: Date.now() };
      queryClient.removeQueries({
        queryKey: signingKeysKeys.all(access),
        predicate: (cached) => cached.queryKey[cached.queryKey.length - 1] !== null,
      });
      queryClient.setQueryData(signingKeysKeys.page(access, null), rotated);
      setCursors([]);
      return undefined;
    } catch (err) {
      if (isScopeFailure(err)) {
        setUnavailable(true);
        kept.current = undefined;
        void queryClient.cancelQueries({ queryKey: signingKeysKeys.all(access) });
        queryClient.removeQueries({ queryKey: signingKeysKeys.all(access) });
        if (err instanceof ControlScopeError) onAccessChange();
        else if (err instanceof ApiError && [401, 403].includes(err.status)) onAccessChange(err);
        return "";
      }
      const code = err instanceof ControlApiError ? err.code : undefined;
      return (code && refusals[code]) || GENERIC;
    } finally {
      setBusy(false);
    }
  }, [access, onAccessChange, queryClient, scopeKey]);

  const forgetRequest = useCallback(() => { request.current = undefined; }, []);

  return {
    keys: shown?.data,
    loadedAt: shown?.at,
    loading: !outOfScope && !shown && !failure,
    failure: outOfScope ? null : failure,
    unavailable: outOfScope,
    page,
    hasMore: nextAfter !== null,
    settled,
    busy,
    retry: () => { if (!outOfScope) void query.refetch(); },
    goTo,
    rotate,
    forgetRequest,
  };
}
