import { translate } from "../i18n/activity-tokens";
import { useQueryClient } from "@tanstack/react-query";
import { useCallback, useLayoutEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import { useCursorPagedQuery } from "../data/useCursorPagedQuery";
import { ApiError, apiErrorCode, isAuthError } from "../shared/apiError";
import { createRequestId } from "../shared/requestId";
import { withRequestTimeout } from "../shared/timeouts";
import { refuseUnlessDeferred } from "../ui/overlay/formAuthGuard";
import { apiTokenKeys, apiTokenUploadTargetKeys } from "./queries";
import {
  createApiToken, listApiTokens, reassignServiceAccount, revokeApiToken, revokeServiceAccess, type GrantTarget,
  type ApiTokenRegister, type ApiTokenRow, type CreatedApiToken, type NewApiToken,
} from "./transport";

/** Why an action did not apply; `field` names the form field the message belongs under. */
export type ApiTokenFailure = { message: string; field?: "expiresOn"; changed?: true };

const refusals: Record<string, ApiTokenFailure> = {
  invalid_expiry: { field: "expiresOn", get message() { return translate("chooseADateAfterToday"); } },
  expiry_too_late: { field: "expiresOn", get message() { return translate("expiryTooLate"); } },
  request_id_reused: { get message() { return translate("requestConflict"); } },
  invalid_custom_rules: { get message() { return translate("invalidRules"); } },
  unknown_custom_rule: { get message() { return translate("unknownRule"); } },
  unknown_custom_list: { get message() { return translate("unknownList"); } },
  invalid_evidence_targets: { get message() { return translate("invalidTargets"); } },
  unknown_evidence_target: {
    get message() { return translate("unknownTarget"); },
  },
};
/** What the server answers before the request reaches the token code: the body is over its limit when many choices are made. */
const statusRefusals: Record<number, ApiTokenFailure> = {
  413: {
    get message() { return translate("tooManyTargets"); },
  },
};

/** Newest first, as the server orders them. */
function merge(existing: ApiTokenRow[], incoming: ApiTokenRow[]) {
  const rows = new Map([...existing, ...incoming].map((row) => [row.serviceAccountId ?? row.id, row]));
  const newer = (left: ApiTokenRow, right: ApiTokenRow) =>
    right.id.length - left.id.length || (left.id < right.id ? 1 : left.id > right.id ? -1 : 0);
  return [...rows.values()].sort(newer);
}

/**
 * The workspace's API tokens, one server page at a time. Page n reads after the cursor that ended page n - 1;
 * while another page loads, and after it fails, the page read last stays shown under the error banner so
 * Pagination and Retry stay in reach. A scope failure withdraws every page at once.
 */
export function useApiTokens(access: WorkspaceAccess, onAccessChange: (error?: ApiError) => void) {
  const queryClient = useQueryClient();
  const [busy, setBusy] = useState(false);
  const lifetime = useRef<AbortController | null>(null);
  const busyRef = useRef(false);
  const pendingRequest = useRef<{ key: string; id: string } | undefined>(undefined);

  const family = apiTokenKeys.all(access);
  const familyRef = useRef(family);
  familyRef.current = family;
  const abortLifetime = useCallback(() => { lifetime.current?.abort(); }, []);

  const paged = useCursorPagedQuery<ApiTokenRegister>({
    family,
    pageKey: (after) => apiTokenKeys.page(access, after),
    read: (after, signal) => listApiTokens(access, after, signal),
    getNextCursor: (page) => page.nextAfter,
    onWithdraw: abortLifetime,
  });
  const { withdraw, updateKept, resetToFirstPage, refetch } = paged;

  const afterRef = useRef(paged.cursor);
  afterRef.current = paged.cursor;
  const shownAfterRef = useRef(paged.shownCursor);
  shownAfterRef.current = paged.shownCursor;

  useLayoutEffect(() => {
    const controller = new AbortController();
    lifetime.current = controller;
    return () => controller.abort();
  }, []);

  const rejectScope = useCallback((error: unknown) => {
    if (!(error instanceof ControlScopeError) && !isAuthError(error)) return false;
    // A refused save in the open Create drawer: the drawer holds the refusal with what was typed, and the list stays.
    if (isAuthError(error)) refuseUnlessDeferred(onAccessChange, error, withdraw);
    else withdraw();
    return true;
  }, [onAccessChange, withdraw]);

  const applyMutation = useCallback((token: ApiTokenRow, kind: "create" | "revoke") => {
    if (kind === "create") {
      // New tokens are newest first, so they belong at the top of page 1; later pages' cursors shift.
      const page1Key = apiTokenKeys.page(access, null);
      queryClient.setQueryData<ApiTokenRegister>(page1Key, (existing) =>
        existing && { ...existing, tokens: merge(existing.tokens, [token]) });
      queryClient.removeQueries({
        queryKey: familyRef.current,
        predicate: (entry) => entry.queryKey[entry.queryKey.length - 1] !== null,
      });
      updateKept(null, (existing) => ({ ...existing, tokens: merge(existing.tokens, [token]) }));
      resetToFirstPage();
    } else {
      const targetAfter = shownAfterRef.current;
      const targetKey = apiTokenKeys.page(access, targetAfter);
      queryClient.setQueryData<ApiTokenRegister>(targetKey, (existing) =>
        existing && { ...existing, tokens: merge(existing.tokens, [token]) });
      updateKept(targetAfter, (existing) => ({ ...existing, tokens: merge(existing.tokens, [token]) }));
    }
  }, [access, queryClient, resetToFirstPage, updateKept]);

  /** An identical retry reuses its request ID, so the server answers it from the saved request. */
  const mutate = useCallback(async <T extends { token: ApiTokenRow }>(
    kind: "create" | "revoke",
    key: string,
    run: (signal: AbortSignal, requestId: string) => Promise<T>,
  ): Promise<T | ApiTokenFailure> => {
    const signal = lifetime.current?.signal;
    if (!signal || signal.aborted || busyRef.current) return { message: "" };
    busyRef.current = true;
    setBusy(true);
    const request = pendingRequest.current?.key === key ? pendingRequest.current : { key, id: createRequestId() };
    pendingRequest.current = request;
    try {
      const change = await run(withRequestTimeout(signal), request.id);
      pendingRequest.current = undefined;
      if (!signal.aborted) applyMutation(change.token, kind);
      return change;
    } catch (error) {
      if (signal.aborted) return { message: "" };
      const code = apiErrorCode(error);
      if (code === "request_id_reused") pendingRequest.current = undefined;
      if (error instanceof ApiError && error.status === 404) {
        queryClient.removeQueries({
          queryKey: familyRef.current,
          predicate: (entry) => entry.queryKey[entry.queryKey.length - 1] !== afterRef.current,
        });
        refetch();
        return { message: translate("tokenChanged"), changed: true };
      }
      if (rejectScope(error)) return { message: "" };
      if (code === "unknown_evidence_target") {
        void queryClient.invalidateQueries({
          queryKey: apiTokenUploadTargetKeys.list("evidence-requests", access),
          exact: true,
        });
        void queryClient.invalidateQueries({
          queryKey: apiTokenUploadTargetKeys.list("controls", access),
          exact: true,
        });
      }
      const refusal = (code && refusals[code]) || (error instanceof ApiError ? statusRefusals[error.status] : undefined);
      return { ...(refusal || { message: translate("saveError") }) };
    } finally {
      busyRef.current = false;
      if (!signal.aborted) setBusy(false);
    }
  }, [access, applyMutation, queryClient, refetch, rejectScope]);

  return {
    register: paged.data,
    loadedAt: paged.loadedAt,
    current: paged.current,
    status: paged.status,
    isFetching: paged.isFetching,
    busy,
    page: paged.page,
    hasMore: paged.hasMore,
    settled: paged.settled,
    retry: paged.retry,
    goTo: paged.goTo,
    create: (input: NewApiToken) => mutate<CreatedApiToken>("create", JSON.stringify(["create", input]),
      (signal, requestId) => createApiToken(access, input, requestId, signal)),
    revokeService: (account: string, grant?: GrantTarget) =>
      mutate("revoke", JSON.stringify(["service", account, grant]),
        async (signal) => ({ token: await revokeServiceAccess(access, account, grant, signal) })),
    revoke: (id: string) => mutate("revoke", JSON.stringify(["revoke", id]),
      async (signal) => ({ token: await revokeApiToken(access, id, signal) })),
    /**
     * Hands a service account to another member. It rejects when nothing was saved, so the responsible member
     * field can say so: a refusal of the session or role goes through the field's own refusal path.
     */
    reassign: async (account: string, memberId: string) => {
      const signal = lifetime.current?.signal;
      if (!signal || signal.aborted) throw new Error("The API token register closed");
      try {
        const token = await reassignServiceAccount(access, account, memberId, withRequestTimeout(signal));
        if (!signal.aborted) applyMutation(token, "revoke");
      } catch (error) {
        if (error instanceof ControlScopeError) withdraw();
        else if (error instanceof ApiError && error.status === 404) refetch();
        throw error;
      }
    },
  };
}

export function isFailure<T extends object>(result: T | ApiTokenFailure): result is ApiTokenFailure {
  return "message" in result;
}
