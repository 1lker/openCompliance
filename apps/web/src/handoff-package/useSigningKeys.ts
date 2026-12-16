import { auditText } from "../i18n/audit-review";
import { useQueryClient } from "@tanstack/react-query";
import { useCallback, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { useCursorPagedQuery } from "../data/useCursorPagedQuery";
import { isScopeFailure } from "../program-scope/useScopeRecords";
import { sessionScopeKey } from "../shared/access";
import { apiErrorCode, isAuthError, type ApiError } from "../shared/apiError";
import { createRequestId } from "../shared/requestId";
import { loadSigningKeys, rotateSigningKey, type SigningKeys } from "./transport";

const refusals: Record<string, string> = {
  get handoff_signing_not_configured() { return auditText("signingIsNotSetUpOnThisServer"); },
};
function rotationError() { return auditText("theKeyWasNotRotatedTryAgain"); }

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
  const [busy, setBusy] = useState(false);
  const request = useRef<string | undefined>(undefined);

  const paged = useCursorPagedQuery<SigningKeys>({
    family: signingKeysKeys.all(access),
    pageKey: (after) => signingKeysKeys.page(access, after),
    read: (after, signal) => loadSigningKeys(access, signal, after ?? undefined),
    getNextCursor: (page) => page.nextAfter,
  });
  const { withdraw, setKept, resetToFirstPage } = paged;

  /** Rotates the key; a retry after a lost answer reuses the request ID, so it never rotates twice. Returns an error message, or nothing on success. */
  const rotate = useCallback(async (): Promise<string | undefined> => {
    request.current ??= createRequestId("rotate-key");
    setBusy(true);
    try {
      const rotated = await rotateSigningKey(access, request.current);
      request.current = undefined;
      setKept(null, rotated);
      queryClient.removeQueries({
        queryKey: signingKeysKeys.all(access),
        predicate: (cached) => cached.queryKey[cached.queryKey.length - 1] !== null,
      });
      queryClient.setQueryData(signingKeysKeys.page(access, null), rotated);
      resetToFirstPage();
      return undefined;
    } catch (err) {
      if (isScopeFailure(err)) {
        withdraw();
        if (isAuthError(err)) onAccessChange(err);
        return "";
      }
      const code = apiErrorCode(err);
      return (code && refusals[code]) || rotationError();
    } finally {
      setBusy(false);
    }
  }, [access, onAccessChange, queryClient, resetToFirstPage, setKept, withdraw]);

  const forgetRequest = useCallback(() => { request.current = undefined; }, []);

  return {
    keys: paged.data,
    loadedAt: paged.loadedAt,
    loading: paged.status === "loading",
    failure: paged.failure,
    unavailable: paged.unavailable,
    isFetching: paged.isFetching,
    page: paged.page,
    hasMore: paged.hasMore,
    settled: paged.settled,
    busy,
    retry: paged.retry,
    goTo: paged.goTo,
    rotate,
    forgetRequest,
  };
}
