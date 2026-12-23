import { useQueryClient } from "@tanstack/react-query";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { sessionScopeKey } from "../shared/access";
import { ApiError, isAuthError, isServerBusyError } from "../shared/apiError";
import { createRequestId } from "../shared/requestId";
import {
  decideCheckDraft,
  generateCheckDraft,
  loadCheckDraft,
  type CheckDraftState,
  type DraftDecision,
} from "./transport";

export type DraftLoad =
  | { kind: "loading" }
  | { kind: "ready"; state: CheckDraftState }
  | { kind: "failed"; last?: CheckDraftState };

export type DraftFailure = "unavailable" | "timed_out" | "changed" | "paused" | "unverified" | "failed";

function failureOf(error: unknown): DraftFailure {
  if (!(error instanceof ApiError)) return "failed";
  if (error.status === 502 || (error.status === 503 && !isServerBusyError(error))) return "unavailable";
  // The server also answers 504 when its database connection was lost, which says nothing about the model.
  if (error.status === 504 && (!error.code || error.code === "drafting_timed_out")) return "timed_out";
  if (error.code === "draft_citations_unverified") return "unverified";
  if (error.code === "collection_paused") return "paused";
  if (error.status === 409) return "changed";
  return "failed";
}

export function useCheckDraft(
  access: WorkspaceAccess,
  checkId: string,
  onAccessChange: (error?: ApiError) => void,
  options?: { enabled?: boolean },
) {
  const enabled = options?.enabled ?? true;
  const queryClient = useQueryClient();
  const draftKey = useMemo(
    () => ["check-draft", ...sessionScopeKey(access), checkId] as const,
    [access, checkId],
  );
  const draftKeyRef = useRef(draftKey);
  draftKeyRef.current = draftKey;
  const scopeToken = enabled ? JSON.stringify(draftKey) : "";

  const initialLoadForScope = (): DraftLoad => {
    if (!enabled) return { kind: "loading" };
    const cached = queryClient.getQueryData<CheckDraftState>(draftKey);
    return cached ? { kind: "ready", state: cached } : { kind: "loading" };
  };

  const [activeScope, setActiveScope] = useState(scopeToken);
  const [load, setLoad] = useState<DraftLoad>(initialLoadForScope);
  const [busy, setBusy] = useState<"generate" | DraftDecision | null>(null);
  const [failure, setFailure] = useState<DraftFailure | null>(null);
  const generationRequest = useRef<string | null>(null);
  const decisionRequests = useRef(new Map<string, string>());
  const lifetime = useRef<AbortController | null>(null);

  const scopeChanged = activeScope !== scopeToken;
  const effectiveLoad = scopeChanged ? initialLoadForScope() : load;
  if (scopeChanged) {
    setActiveScope(scopeToken);
    setLoad(effectiveLoad);
    setBusy(null);
    setFailure(null);
  }

  const refresh = useCallback(async () => {
    const controller = lifetime.current;
    if (!controller) return;
    try {
      const state = await loadCheckDraft(checkId, controller.signal);
      if (!controller.signal.aborted) {
        queryClient.setQueryData<CheckDraftState>(draftKeyRef.current, state);
        setLoad({ kind: "ready", state });
      }
    } catch (error) {
      if (controller.signal.aborted) return;
      if (isAuthError(error)) {
        queryClient.removeQueries({ queryKey: draftKeyRef.current, exact: true });
        onAccessChange(error);
      }
      setLoad((current) => ({
        kind: "failed",
        last: current.kind === "ready" ? current.state : current.kind === "failed" ? current.last : undefined,
      }));
    }
  }, [checkId, onAccessChange, queryClient]);

  useEffect(() => {
    if (!enabled) {
      lifetime.current = null;
      return;
    }
    const controller = new AbortController();
    lifetime.current = controller;
    generationRequest.current = null;
    decisionRequests.current.clear();
    const cached = queryClient.getQueryData<CheckDraftState>(draftKeyRef.current);
    setLoad(cached ? { kind: "ready", state: cached } : { kind: "loading" });
    setFailure(null);
    void refresh();
    return () => controller.abort();
  }, [enabled, queryClient, refresh, scopeToken]);

  async function run(kind: "generate" | DraftDecision, action: (signal: AbortSignal) => Promise<CheckDraftState>) {
    const controller = lifetime.current;
    if (!controller || busy) return false;
    setBusy(kind);
    setFailure(null);
    try {
      const state = await action(controller.signal);
      if (controller.signal.aborted) return false;
      queryClient.setQueryData<CheckDraftState>(draftKeyRef.current, state);
      setLoad({ kind: "ready", state });
      return true;
    } catch (error) {
      if (controller.signal.aborted) return false;
      if (isAuthError(error)) {
        queryClient.removeQueries({ queryKey: draftKeyRef.current, exact: true });
        onAccessChange(error);
      }
      setFailure(failureOf(error));
      if (error instanceof ApiError && error.status === 409) void refresh();
      return false;
    } finally {
      if (!controller.signal.aborted) setBusy(null);
    }
  }

  const generate = (evidenceRevisionDigest?: string) => {
    generationRequest.current ??= createRequestId();
    const requestId = generationRequest.current;
    return run("generate", (signal) => generateCheckDraft(access, checkId, requestId, evidenceRevisionDigest, signal)).then((done) => {
      if (done) generationRequest.current = null;
      return done;
    });
  };

  const decide = (decision: DraftDecision, text?: string) => {
    const state = effectiveLoad.kind === "ready" ? effectiveLoad.state : undefined;
    const draft = state?.draft;
    if (!draft) return Promise.resolve(false);
    const key = JSON.stringify([draft.id, draft.version, decision, text ?? null]);
    const requestId = decisionRequests.current.get(key) ?? createRequestId();
    decisionRequests.current.set(key, requestId);
    return run(decision, (signal) => decideCheckDraft(access, checkId, draft, decision, text, requestId, signal)).then((done) => {
      if (done) decisionRequests.current.delete(key);
      return done;
    });
  };

  return {
    load: effectiveLoad,
    busy: scopeChanged ? null : busy,
    failure: scopeChanged ? null : failure,
    generate,
    decide,
    retry: refresh,
    clearFailure: () => setFailure(null),
  };
}

export type CheckDraftController = ReturnType<typeof useCheckDraft>;
