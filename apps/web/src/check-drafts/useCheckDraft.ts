import { useCallback, useEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import {
  CheckDraftError,
  createRequestId,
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

export type DraftFailure = "unavailable" | "timed_out" | "changed" | "unverified" | "failed";

function failureOf(error: unknown): DraftFailure {
  if (!(error instanceof CheckDraftError)) return "failed";
  if (error.status === 502 || error.status === 503) return "unavailable";
  if (error.status === 504) return "timed_out";
  if (error.code === "draft_citations_unverified") return "unverified";
  if (error.status === 409) return "changed";
  return "failed";
}

export function useCheckDraft(access: WorkspaceAccess, checkId: string, onAccessChange: (error?: CheckDraftError) => void) {
  const [load, setLoad] = useState<DraftLoad>({ kind: "loading" });
  const [busy, setBusy] = useState<"generate" | DraftDecision | null>(null);
  const [failure, setFailure] = useState<DraftFailure | null>(null);
  const generationRequest = useRef<string | null>(null);
  const decisionRequests = useRef(new Map<string, string>());
  const lifetime = useRef<AbortController | null>(null);

  const refresh = useCallback(async () => {
    const controller = lifetime.current;
    if (!controller) return;
    try {
      const state = await loadCheckDraft(checkId, controller.signal);
      if (!controller.signal.aborted) setLoad({ kind: "ready", state });
    } catch (error) {
      if (controller.signal.aborted) return;
      if (error instanceof CheckDraftError && (error.status === 401 || error.status === 403)) onAccessChange(error);
      setLoad((current) => ({ kind: "failed", last: current.kind === "ready" ? current.state : current.kind === "failed" ? current.last : undefined }));
    }
  }, [checkId, onAccessChange]);

  useEffect(() => {
    const controller = new AbortController();
    lifetime.current = controller;
    setLoad({ kind: "loading" });
    setFailure(null);
    void refresh();
    return () => controller.abort();
  }, [refresh]);

  async function run(kind: "generate" | DraftDecision, action: (signal: AbortSignal) => Promise<CheckDraftState>) {
    const controller = lifetime.current;
    if (!controller || busy) return false;
    setBusy(kind);
    setFailure(null);
    try {
      const state = await action(controller.signal);
      if (controller.signal.aborted) return false;
      setLoad({ kind: "ready", state });
      return true;
    } catch (error) {
      if (controller.signal.aborted) return false;
      if (error instanceof CheckDraftError && (error.status === 401 || error.status === 403)) onAccessChange(error);
      setFailure(failureOf(error));
      if (error instanceof CheckDraftError && error.status === 409) void refresh();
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
    const state = load.kind === "ready" ? load.state : undefined;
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

  return { load, busy, failure, generate, decide, retry: refresh, clearFailure: () => setFailure(null) };
}
