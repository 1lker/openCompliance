import { useQueryClient } from "@tanstack/react-query";
import { useCallback, useLayoutEffect, useRef, useState } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { ControlApiError, ControlScopeError } from "../controls/transport";
import { bounded } from "../program-scope/useScopeRecords";
import { apiTokenUploadTargetKeys } from "./queries";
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

export function useApiTokens(access: WorkspaceAccess, onAccessChange: (error?: ApiError) => void) {
  const queryClient = useQueryClient();
  const [register, setRegister] = useState<ApiTokenRegister>();
  const [status, setStatus] = useState<ApiTokensStatus>("loading");
  const [pageState, setPageState] = useState<"idle" | "loading" | "error">("idle");
  const [busy, setBusy] = useState(false);
  const lifetime = useRef<AbortController | null>(null);
  // Each full load starts a new generation. An answer from an older generation is dropped, so a refresh that answers
  // late never replaces pages loaded after it, and a page asked for before a refresh never lands on the new list.
  const generation = useRef(0);
  const refreshing = useRef(false);
  const paging = useRef(false);
  const busyRef = useRef(false);
  const pendingRequest = useRef<{ key: string; id: string } | undefined>(undefined);

  const rejectScope = useCallback((failure: unknown) => {
    if (!(failure instanceof ControlScopeError)
      && !(failure instanceof ApiError && [401, 403].includes(failure.status))) return false;
    lifetime.current?.abort();
    setRegister(undefined);
    setStatus("unavailable");
    if (failure instanceof ApiError) onAccessChange(failure);
    return true;
  }, [onAccessChange]);

  /** The whole list again (`after` null), or the page after `after`, which waits while the list reloads. */
  const load = useCallback(async (after: string | null = null) => {
    const signal = lifetime.current?.signal;
    if (!signal || signal.aborted) return;
    if (after && (refreshing.current || paging.current)) return;
    const run = after ? generation.current : ++generation.current;
    const isCurrent = () => !signal.aborted && run === generation.current;
    if (after) {
      paging.current = true;
      setPageState("loading");
    } else {
      refreshing.current = true;
      paging.current = false;
      setStatus("loading");
      setPageState("idle");
    }
    try {
      const page = await listApiTokens(access, after, bounded(signal));
      if (!isCurrent()) return;
      setRegister((current) => after && current ? { ...page, tokens: merge(current.tokens, page.tokens) } : page);
      // Only a full load answers a failed refresh: an older page leaves its warning and Retry in place.
      if (!after) setStatus("ready");
      setPageState("idle");
    } catch (failure) {
      if (!isCurrent() || rejectScope(failure)) return;
      if (failure instanceof ApiError && failure.status === 404) {
        setRegister(undefined);
        setStatus("unavailable");
        return;
      }
      if (after) setPageState("error"); else setStatus("error");
    } finally {
      if (run === generation.current) {
        if (after) paging.current = false; else refreshing.current = false;
      }
    }
  }, [access, rejectScope]);

  useLayoutEffect(() => {
    const controller = new AbortController();
    lifetime.current = controller;
    void load();
    return () => controller.abort();
  }, [load]);

  /** An identical retry reuses its request ID, so the server answers it from the saved request. */
  const mutate = useCallback(async <T extends { token: ApiTokenRow }>(key: string,
    run: (signal: AbortSignal, requestId: string) => Promise<T>): Promise<T | ApiTokenFailure> => {
    const signal = lifetime.current?.signal;
    if (!signal || signal.aborted || busyRef.current) return { message: "" };
    busyRef.current = true;
    setBusy(true);
    const request = pendingRequest.current?.key === key ? pendingRequest.current : { key, id: crypto.randomUUID() };
    pendingRequest.current = request;
    try {
      const change = await run(bounded(signal), request.id);
      pendingRequest.current = undefined;
      if (!signal.aborted) {
        setRegister((current) => current && { ...current, tokens: merge(current.tokens, [change.token]) });
      }
      return change;
    } catch (failure) {
      if (signal.aborted) return { message: "" };
      const code = failure instanceof ControlApiError ? failure.code : undefined;
      if (code === "request_id_reused") pendingRequest.current = undefined;
      if (failure instanceof ApiError && failure.status === 404) {
        void load();
        return { message: TOKEN_CHANGED, changed: true };
      }
      if (rejectScope(failure)) return { message: "" };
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
      const refusal = (code && refusals[code]) || (failure instanceof ApiError ? statusRefusals[failure.status] : undefined);
      return { ...(refusal || { message: "Could not save the change. Try again." }) };
    } finally {
      busyRef.current = false;
      if (!signal.aborted) setBusy(false);
    }
  }, [access, load, queryClient, rejectScope]);

  return {
    register,
    status,
    paging: pageState,
    busy,
    retry: () => void load(),
    loadMore: () => void load(register?.nextAfter ?? null),
    create: (input: NewApiToken) => mutate<CreatedApiToken>(JSON.stringify(["create", input]),
      (signal, requestId) => createApiToken(access, input, requestId, signal)),
    revoke: (id: string) => mutate(JSON.stringify(["revoke", id]),
      async (signal) => ({ token: await revokeApiToken(access, id, signal) })),
  };
}

export function isFailure<T extends object>(result: T | ApiTokenFailure): result is ApiTokenFailure {
  return "message" in result;
}
