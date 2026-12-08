import { useCallback, useEffect, useRef, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { EngagementApiError, type MissingRedaction } from "../audit-engagements/types";
import { isAuthError, isNotFoundError } from "../audit-engagements/helpers";
import { withRequestTimeout } from "../requestTimeout";
import {
  exportHandoffPackage, loadHandoffExports, PACKAGE_DOWNLOAD_TIMEOUT_MS, PACKAGE_FILE_NAME, type HandoffExports,
} from "./transport";

export type HistoryStatus = "loading" | "ready" | "error";

const refusals: Record<string, string> = {
  handoff_signing_not_configured: "Signing is not set up on this server, so no package can be exported.",
  handoff_signing_key_unreadable: "The signing key cannot be opened with this server's secret. An operator can rotate the key in Setup check.",
  audit_handoff_too_large: "This handoff exceeds the maximum export size.",
  redacted_derivative_required: "Redacted derivatives are required before exporting this restricted handoff.",
};
const GENERIC = "Could not export the package. Try again.";

/** The engagement's export history while the panel is open, and the export action. */
export function useHandoffExports({ access, engagementId, isOpen, onExported, onMissing, onAuthFailure }: {
  access: WorkspaceAccess;
  engagementId: string;
  isOpen: boolean;
  onExported: () => void;
  onMissing: () => void;
  onAuthFailure: (error?: ApiError) => void;
}) {
  const [history, setHistory] = useState<HandoffExports>();
  const [status, setStatus] = useState<HistoryStatus>("loading");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [missingRedactions, setMissingRedactions] = useState<readonly MissingRedaction[]>([]);
  const lifetime = useRef<AbortController | null>(null);

  const load = useCallback(async () => {
    const signal = lifetime.current?.signal;
    if (!signal || signal.aborted) return;
    setStatus("loading");
    try {
      const loaded = await loadHandoffExports(engagementId, withRequestTimeout(signal));
      if (signal.aborted) return;
      setHistory(loaded);
      setStatus("ready");
    } catch (failure) {
      if (signal.aborted) return;
      if (isAuthError(failure)) {
        onAuthFailure(failure);
        return;
      }
      if (isNotFoundError(failure)) {
        onMissing();
        return;
      }
      setStatus("error");
    }
  }, [engagementId, onAuthFailure, onMissing]);

  useEffect(() => {
    if (!isOpen) return undefined;
    const controller = new AbortController();
    lifetime.current = controller;
    setError("");
    setMissingRedactions([]);
    void load();
    return () => controller.abort();
  }, [isOpen, load]);

  const [loadingMore, setLoadingMore] = useState(false);
  const loadMore = useCallback(async () => {
    const signal = lifetime.current?.signal;
    const after = history?.nextAfter;
    if (!signal || signal.aborted || !after) return;
    setLoadingMore(true);
    try {
      const page = await loadHandoffExports(engagementId, withRequestTimeout(signal), after);
      if (signal.aborted) return;
      setHistory((current) => current && { ...page, exports: [...current.exports, ...page.exports] });
    } catch (failure) {
      if (signal.aborted) return;
      if (isAuthError(failure)) {
        onAuthFailure(failure);
        return;
      }
      setStatus("error");
    } finally {
      if (!signal.aborted) setLoadingMore(false);
    }
  }, [engagementId, history?.nextAfter, onAuthFailure]);

  const exportPackage = useCallback(async () => {
    const signal = lifetime.current?.signal;
    if (!signal || signal.aborted || busy) return;
    setBusy(true);
    setError("");
    setMissingRedactions([]);
    try {
      const blob = await exportHandoffPackage(
        engagementId,
        access,
        AbortSignal.any([signal, AbortSignal.timeout(PACKAGE_DOWNLOAD_TIMEOUT_MS)]),
      );
      if (signal.aborted) return;
      const url = URL.createObjectURL(blob);
      const anchor = document.createElement("a");
      anchor.href = url;
      anchor.download = PACKAGE_FILE_NAME;
      anchor.click();
      window.setTimeout(() => URL.revokeObjectURL(url), 1_000);
      onExported();
      void load();
    } catch (failure) {
      if (signal.aborted) return;
      if (isAuthError(failure)) {
        onAuthFailure(failure);
        return;
      }
      if (isNotFoundError(failure)) {
        onMissing();
        return;
      }
      const code = failure instanceof EngagementApiError ? failure.code : undefined;
      setError((code && refusals[code]) || GENERIC);
      if (failure instanceof EngagementApiError && code === "redacted_derivative_required") {
        setMissingRedactions(failure.missingRedactions);
      }
      if (code === "handoff_signing_not_configured") void load();
    } finally {
      if (!signal.aborted) setBusy(false);
    }
  }, [access, busy, engagementId, load, onAuthFailure, onExported, onMissing]);

  return { history, status, busy, error, missingRedactions, loadingMore, retry: load, loadMore, exportPackage };
}
