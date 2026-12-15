import { useCallback, useEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { ApiError } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import {
  loadPinnedEvidenceReceipt,
  PinnedEvidenceIntegrityError,
  type EvidenceLink,
  type PinnedEvidenceReceipt,
} from "./evidenceTransport";
import { ControlScopeError } from "./transport";

export type PinnedReceiptErrorKind = "not_found" | "integrity_mismatch" | "unavailable";

export type PinnedReceiptState =
  | { kind: "closed" }
  | { kind: "loading"; link: EvidenceLink }
  | { kind: "error"; link: EvidenceLink; errorKind: PinnedReceiptErrorKind }
  | { kind: "ready"; link: EvidenceLink; receipt: PinnedEvidenceReceipt };

function classifyReceiptFailure(failure: unknown): PinnedReceiptErrorKind {
  if (failure instanceof PinnedEvidenceIntegrityError) {
    return "integrity_mismatch";
  }
  if (failure instanceof ApiError && (failure.status === 404 || failure.status === 400)) {
    return "not_found";
  }
  return "unavailable";
}

export function usePinnedEvidenceReceipt(
  access: WorkspaceAccess,
  controlId: string,
  onAccessError: (failure: unknown) => boolean,
) {
  const [state, setState] = useState<PinnedReceiptState>({ kind: "closed" });
  const activeController = useRef<AbortController | null>(null);
  const scopeKey = `${access.workspaceId}\0${access.memberId}\0${access.role}\0${controlId}`;
  const previousScopeKey = useRef(scopeKey);

  if (previousScopeKey.current !== scopeKey) {
    previousScopeKey.current = scopeKey;
    activeController.current?.abort();
    activeController.current = null;
    if (state.kind !== "closed") {
      setState({ kind: "closed" });
    }
  }

  useEffect(() => () => {
    activeController.current?.abort();
    activeController.current = null;
  }, [scopeKey]);

  const openReceipt = useCallback(async (link: EvidenceLink) => {
    activeController.current?.abort();
    const controller = new AbortController();
    activeController.current = controller;
    setState({ kind: "loading", link });
    try {
      const receipt = await loadPinnedEvidenceReceipt(access, link, withRequestTimeout(controller.signal));
      if (controller.signal.aborted || activeController.current !== controller) return;
      activeController.current = null;
      setState({ kind: "ready", link, receipt });
    } catch (failure) {
      if (controller.signal.aborted || activeController.current !== controller) return;
      activeController.current = null;
      const isAccessFailure = failure instanceof ControlScopeError
        || (failure instanceof ApiError && (failure.status === 401 || failure.status === 403));
      if (isAccessFailure && onAccessError(failure)) {
        setState({ kind: "closed" });
        return;
      }
      setState({ kind: "error", link, errorKind: classifyReceiptFailure(failure) });
    }
  }, [access, onAccessError]);

  const closeReceipt = useCallback(() => {
    activeController.current?.abort();
    activeController.current = null;
    setState({ kind: "closed" });
  }, []);

  const toggleReceipt = useCallback((link: EvidenceLink) => {
    if (state.kind !== "closed" && state.link.id === link.id) {
      closeReceipt();
      return;
    }
    void openReceipt(link);
  }, [closeReceipt, openReceipt, state]);

  const retryReceipt = useCallback(() => {
    if (state.kind === "closed") return;
    void openReceipt(state.link);
  }, [openReceipt, state]);

  return {
    state,
    selectedLinkId: state.kind === "closed" ? undefined : state.link.id,
    openReceipt,
    closeReceipt,
    toggleReceipt,
    retryReceipt,
  };
}
