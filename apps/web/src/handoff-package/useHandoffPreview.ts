import { useCallback, useEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import { sameMemberScope } from "../shared/access";
import { apiErrorCode, isAuthError, isNotFoundError, type ApiError } from "../shared/apiError";
import { ENGAGEMENT_RECORDS_TIMEOUT_MS, withRequestTimeout } from "../shared/timeouts";
import { loadHandoffPreview, type HandoffPreview } from "./transport";

export type PreviewStatus = "loading" | "ready" | "error" | "too_large";

type PreviewFetchMode = "initial" | "retry" | "refresh";

/** Read-only handoff preview loaded fresh on every panel open and refreshed in place after export. */
export function useHandoffPreview({
  access,
  engagementId,
  isOpen,
  onMissing,
  onAuthFailure,
}: {
  access: WorkspaceAccess;
  engagementId: string;
  isOpen: boolean;
  onMissing: () => void;
  onAuthFailure: (error?: ApiError) => void;
}) {
  const { workspaceId, memberId, role } = access;
  const [preview, setPreview] = useState<HandoffPreview>();
  const [previewStatus, setPreviewStatus] = useState<PreviewStatus>("loading");
  const [previewRetrying, setPreviewRetrying] = useState(false);

  const lifetime = useRef<AbortController | null>(null);
  const previewRequest = useRef(0);
  const inFlightPreview = useRef(false);
  const onMissingRef = useRef(onMissing);
  onMissingRef.current = onMissing;
  const onAuthFailureRef = useRef(onAuthFailure);
  onAuthFailureRef.current = onAuthFailure;

  const fetchPreview = useCallback(async (mode: PreviewFetchMode) => {
    const signal = lifetime.current?.signal;
    if (!signal || signal.aborted) return;
    if (mode === "retry" && inFlightPreview.current) return;

    const requestId = ++previewRequest.current;
    inFlightPreview.current = true;
    if (mode === "retry") {
      setPreviewRetrying(true);
    } else if (mode === "initial") {
      setPreview(undefined);
      setPreviewRetrying(false);
      setPreviewStatus("loading");
    }

    try {
      const loaded = await loadHandoffPreview(engagementId, withRequestTimeout(signal, ENGAGEMENT_RECORDS_TIMEOUT_MS));
      if (signal.aborted || previewRequest.current !== requestId) return;
      if (!sameMemberScope(loaded.access, { workspaceId, memberId, role })) {
        throw new ControlScopeError();
      }
      setPreview({
        restrictedExportClasses: loaded.restrictedExportClasses,
        sections: loaded.sections,
        redacted: loaded.redacted,
        omitted: loaded.omitted,
        blocking: loaded.blocking,
        notIncluded: loaded.notIncluded,
      });
      setPreviewStatus("ready");
    } catch (failure: unknown) {
      if (signal.aborted || previewRequest.current !== requestId) return;
      if (failure instanceof ControlScopeError) {
        setPreview(undefined);
        onAuthFailureRef.current();
        return;
      }
      if (isAuthError(failure)) {
        setPreview(undefined);
        onAuthFailureRef.current(failure);
        return;
      }
      if (isNotFoundError(failure)) {
        setPreview(undefined);
        onMissingRef.current();
        return;
      }
      if (apiErrorCode(failure) === "audit_handoff_too_large") {
        setPreview(undefined);
        setPreviewStatus("too_large");
        return;
      }
      if (mode !== "refresh") {
        setPreviewStatus("error");
      }
    } finally {
      if (previewRequest.current === requestId) {
        inFlightPreview.current = false;
        if (!signal.aborted) setPreviewRetrying(false);
      }
    }
  }, [engagementId, memberId, role, workspaceId]);

  useEffect(() => {
    previewRequest.current += 1;
    inFlightPreview.current = false;
    setPreview(undefined);
    setPreviewStatus("loading");
    setPreviewRetrying(false);

    if (!isOpen) {
      lifetime.current = null;
      return undefined;
    }

    const controller = new AbortController();
    lifetime.current = controller;
    void fetchPreview("initial");
    return () => {
      previewRequest.current += 1;
      inFlightPreview.current = false;
      controller.abort();
      if (lifetime.current === controller) {
        lifetime.current = null;
      }
    };
  }, [engagementId, fetchPreview, isOpen, memberId, role, workspaceId]);

  const retryPreview = useCallback(() => fetchPreview("retry"), [fetchPreview]);
  const refreshPreview = useCallback(() => fetchPreview("refresh"), [fetchPreview]);

  return {
    preview,
    previewStatus,
    previewRetrying,
    retryPreview,
    refreshPreview,
  };
}
