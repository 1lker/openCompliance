import { keepPreviousData, useQuery, useQueryClient } from "@tanstack/react-query";
import { useCallback, useLayoutEffect, useRef, useState } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { ControlApiError, ControlScopeError } from "../controls/transport";
import { isScopeFailure } from "../program-scope/useScopeRecords";
import { withRequestTimeout } from "../requestTimeout";
import { apiTokenKeys, apiTokenUploadTargetKeys } from "./queries";
import {
  createApiToken, listApiTokens, revokeApiToken,
  type ApiTokenRegister, type ApiTokenRow, type CreatedApiToken, type NewApiToken,
} from "./transport";

export type ApiTokensStatus = "loading" | "ready" | "error" | "unavailable";
/** Why an action did not apply; `field` names the form field the message belongs under. */
export type ApiTokenFailure = { message: string; field?: "expiresOn"; changed?: true };

const refusals: Record<string, ApiTokenFailure> = {
  invalid_expiry: { field: "expiresOn", message: "Choose a date after today." },
  expiry_too_late: { field: "expiresOn", message: "Choose a date no later than this server allows." },
  request_id_reused: { message: "This request conflicts with one already saved. Review the details and try again." },
  invalid_custom_rules: { message: "Choose the custom rules a token with the push scope reports for." },
  unknown_custom_rule: { message: "A chosen custom rule no longer exists. Close the form and try again." },
  invalid_evidence_targets: { message: "Choose the evidence requests or controls a token with the upload scope uploads to." },
  unknown_evidence_target: { message: "A chosen evidence request or control no longer exists. Close the form and try again." },
};
/** What the server answers before the request reaches the token code: the body is over its limit when many choices are made. */
const statusRefusals: Record<number, ApiTokenFailure> = {
  413: {
    message: "A token cannot be created with this many custom rules, evidence requests or controls. Choose fewer for this token, then create another token for the rest.",
  },
};
const TOKEN_CHANGED = "This API token was changed by another administrator. The list now shows the current state.";

/** Newest first, as the server orders them. */
function merge(existing: ApiTokenRow[], incoming: ApiTokenRow[]) {
  const rows = new Map([...existing, ...incoming].map((row) => [row.id, row]));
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
  const [cursors, setCursors] = useState<string[]>([]);
  const [unavailable, setUnavailable] = useState(false);
  const [busy, setBusy] = useState(false);
  const lifetime = useRef<AbortController | null>(null);
  const busyRef = useRef(false);
  const pendingRequest = useRef<{ key: string; id: string } | undefined>(undefined);

  const after = cursors.at(-1) ?? null;
  const family = apiTokenKeys.all(access);
  const queryKey = apiTokenKeys.page(access, after);
  const query = useQuery({
    queryKey,
    queryFn: ({ signal }) => listApiTokens(access, after, withRequestTimeout(signal)),
    placeholderData: keepPreviousData,
    enabled: !unavailable,
  });

  const kept = useRef<{ data: ApiTokenRegister; at: number; after: string | null } | undefined>(undefined);
  if (!unavailable && query.data !== undefined && !query.isPlaceholderData) {
    kept.current = { data: query.data, at: query.dataUpdatedAt, after };
  }
  const familyRef = useRef(family);
  familyRef.current = family;
  const afterRef = useRef(after);
  afterRef.current = after;
  const queryRef = useRef(query);
  queryRef.current = query;

  useLayoutEffect(() => {
    const controller = new AbortController();
    lifetime.current = controller;
    return () => controller.abort();
  }, []);

  const failure = query.error;
  useLayoutEffect(() => {
    if (unavailable || !failure || !isScopeFailure(failure)) return;
    lifetime.current?.abort();
    setUnavailable(true);
    kept.current = undefined;
    void queryClient.cancelQueries({ queryKey: familyRef.current });
    queryClient.removeQueries({ queryKey: familyRef.current });
    if (failure instanceof ControlScopeError) onAccessChange();
  }, [failure, onAccessChange, queryClient, unavailable]);

  const outOfScope = unavailable || (failure !== null && isScopeFailure(failure));
  // A page that failed before it was ever read shows the one read last.
  const shown = outOfScope ? undefined
    : query.data !== undefined
      ? { data: query.data, at: query.dataUpdatedAt, after: query.isPlaceholderData ? (kept.current?.after ?? after) : after }
      : query.isError ? kept.current : undefined;
  const shownAfterRef = useRef<string | null>(shown?.after ?? null);
  shownAfterRef.current = shown?.after ?? null;

  /** The page the open key read itself: not one shown while it loads, nor one kept after it failed. */
  const current = outOfScope || query.isPlaceholderData ? undefined : query.data;
  const nextAfter = current?.nextAfter ?? null;
  const settled = !query.isPlaceholderData && !query.isFetching;
  const status: ApiTokensStatus = outOfScope
    ? "unavailable"
    : query.isError ? "error" : shown ? "ready" : "loading";

  const rejectScope = useCallback((error: unknown) => {
    if (!(error instanceof ControlScopeError)
      && !(error instanceof ApiError && [401, 403].includes(error.status))) return false;
    lifetime.current?.abort();
    setUnavailable(true);
    kept.current = undefined;
    void queryClient.cancelQueries({ queryKey: familyRef.current });
    queryClient.removeQueries({ queryKey: familyRef.current });
    onAccessChange(error instanceof ApiError ? error : undefined);
    return true;
  }, [onAccessChange, queryClient]);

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
      if (kept.current?.after === null) {
        kept.current = { ...kept.current, data: { ...kept.current.data, tokens: merge(kept.current.data.tokens, [token]) } };
      }
      setCursors([]);
    } else {
      const targetAfter = shownAfterRef.current;
      const targetKey = apiTokenKeys.page(access, targetAfter);
      queryClient.setQueryData<ApiTokenRegister>(targetKey, (existing) =>
        existing && { ...existing, tokens: merge(existing.tokens, [token]) });
      if (kept.current && kept.current.after === targetAfter) {
        kept.current = { ...kept.current, data: { ...kept.current.data, tokens: merge(kept.current.data.tokens, [token]) } };
      }
    }
  }, [access, queryClient]);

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
    const request = pendingRequest.current?.key === key ? pendingRequest.current : { key, id: crypto.randomUUID() };
    pendingRequest.current = request;
    try {
      const change = await run(withRequestTimeout(signal), request.id);
      pendingRequest.current = undefined;
      if (!signal.aborted) applyMutation(change.token, kind);
      return change;
    } catch (error) {
      if (signal.aborted) return { message: "" };
      const code = error instanceof ControlApiError ? error.code : undefined;
      if (code === "request_id_reused") pendingRequest.current = undefined;
      if (error instanceof ApiError && error.status === 404) {
        queryClient.removeQueries({
          queryKey: familyRef.current,
          predicate: (entry) => entry.queryKey[entry.queryKey.length - 1] !== afterRef.current,
        });
        void queryRef.current.refetch();
        return { message: TOKEN_CHANGED, changed: true };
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
      return { ...(refusal || { message: "Could not save the change. Try again." }) };
    } finally {
      busyRef.current = false;
      if (!signal.aborted) setBusy(false);
    }
  }, [access, applyMutation, queryClient, rejectScope]);

  return {
    register: shown?.data,
    loadedAt: shown?.at,
    current,
    status,
    isFetching: query.isFetching,
    busy,
    page: cursors.length + 1,
    hasMore: nextAfter !== null,
    settled,
    retry: () => {
      if (!outOfScope && !query.isFetching) void query.refetch();
    },
    /** Moves one page forward or back; ignored while a read is in flight, so a cursor is never used twice. */
    goTo: (target: number) => {
      if (!settled) return;
      if (target > cursors.length + 1 && nextAfter) setCursors([...cursors, nextAfter]);
      else if (target < cursors.length + 1) setCursors(cursors.slice(0, Math.max(target - 1, 0)));
    },
    create: (input: NewApiToken) => mutate<CreatedApiToken>("create", JSON.stringify(["create", input]),
      (signal, requestId) => createApiToken(access, input, requestId, signal)),
    revoke: (id: string) => mutate("revoke", JSON.stringify(["revoke", id]),
      async (signal) => ({ token: await revokeApiToken(access, id, signal) })),
  };
}

export function isFailure<T extends object>(result: T | ApiTokenFailure): result is ApiTokenFailure {
  return "message" in result;
}
