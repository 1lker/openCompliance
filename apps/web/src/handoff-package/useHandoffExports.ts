import { translate as commonText } from "../i18n/common";
import { translate } from "../i18n/incidents-actions-registers";
import { useCallback, useEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { EngagementApiError, type MissingRedaction } from "../audit-engagements/types";
import { apiErrorCode, isAuthError, isNotFoundError, type ApiError } from "../shared/apiError";
import { ENGAGEMENT_RECORDS_TIMEOUT_MS, withRequestTimeout } from "../shared/timeouts";
import {
  exportHandoffPackage, loadHandoffExports, PACKAGE_FILE_NAME, type HandoffExports,
} from "./transport";
import { saveBlob } from "../shared/download";

export type HistoryStatus = "loading" | "ready" | "error";

type FailedOperation = "load" | "loadMore" | null;

const refusals: Record<string, string> = {
  get handoff_signing_not_configured() { return translate("signingIsNotSetUpOnThis"); },
  get handoff_signing_key_unreadable() { return translate("theSigningKeyCannotBeOpenedWith"); },
  get audit_handoff_too_large() { return `${translate("handoffTooLarge")} ${translate("handoffTooLargeNext")}`; },
  get audit_handoff_pictures_too_large() { return translate("handoffPicturesTooLarge"); },
  get server_busy() { return commonText("download.serverBusy"); },
  get download_in_progress() { return commonText("download.inProgress"); },
  get redacted_derivative_required() { return translate("redactedCopiesAreRequiredBeforeExportingThis"); },
};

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
  const [loadedAt, setLoadedAt] = useState<string | null>(null);
  const [status, setStatus] = useState<HistoryStatus>("loading");
  const [retrying, setRetrying] = useState(false);
  const [loadingMore, setLoadingMore] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [missingRedactions, setMissingRedactions] = useState<readonly MissingRedaction[]>([]);
  const lifetime = useRef<AbortController | null>(null);
  const historyRequest = useRef(0);
  const failedOperation = useRef<FailedOperation>(null);
  const inFlightHistory = useRef(false);

  const load = useCallback(async (asRetry = false) => {
    const signal = lifetime.current?.signal;
    if (!signal || signal.aborted) return;
    if (asRetry && inFlightHistory.current) return;
    const requestId = ++historyRequest.current;
    inFlightHistory.current = true;
    if (asRetry) {
      setRetrying(true);
    } else {
      setRetrying(false);
      setLoadingMore(false);
      setStatus("loading");
    }
    try {
      const loaded = await loadHandoffExports(engagementId, withRequestTimeout(signal));
      if (signal.aborted || historyRequest.current !== requestId) return;
      failedOperation.current = null;
      setHistory(loaded);
      setLoadedAt(new Date().toISOString());
      setStatus("ready");
    } catch (failure) {
      if (signal.aborted || historyRequest.current !== requestId) return;
      if (isAuthError(failure)) {
        onAuthFailure(failure);
        return;
      }
      if (isNotFoundError(failure)) {
        onMissing();
        return;
      }
      failedOperation.current = "load";
      setStatus("error");
    } finally {
      if (historyRequest.current === requestId) {
        inFlightHistory.current = false;
        if (!signal.aborted) setRetrying(false);
      }
    }
  }, [engagementId, onAuthFailure, onMissing]);

  useEffect(() => {
    historyRequest.current += 1;
    inFlightHistory.current = false;
    failedOperation.current = null;
    setHistory(undefined);
    setLoadedAt(null);
    setStatus("loading");
    setRetrying(false);
    setLoadingMore(false);
  }, [engagementId]);

  useEffect(() => {
    if (!isOpen) return undefined;
    const controller = new AbortController();
    lifetime.current = controller;
    inFlightHistory.current = false;
    setError("");
    setMissingRedactions([]);
    setRetrying(false);
    setLoadingMore(false);
    void load();
    return () => {
      historyRequest.current += 1;
      inFlightHistory.current = false;
      controller.abort();
    };
  }, [isOpen, load]);

  const fetchMore = useCallback(async (asRetry = false) => {
    const signal = lifetime.current?.signal;
    const after = history?.nextAfter;
    if (!signal || signal.aborted || !after || inFlightHistory.current) return;
    const requestId = ++historyRequest.current;
    inFlightHistory.current = true;
    if (asRetry) {
      setRetrying(true);
    } else {
      setLoadingMore(true);
    }
    try {
      const page = await loadHandoffExports(engagementId, withRequestTimeout(signal), after);
      if (signal.aborted || historyRequest.current !== requestId) return;
      failedOperation.current = null;
      setHistory((current) => current && { ...page, exports: [...current.exports, ...page.exports] });
      setLoadedAt(new Date().toISOString());
      setStatus("ready");
    } catch (failure) {
      if (signal.aborted || historyRequest.current !== requestId) return;
      if (isAuthError(failure)) {
        onAuthFailure(failure);
        return;
      }
      if (isNotFoundError(failure)) {
        onMissing();
        return;
      }
      failedOperation.current = "loadMore";
      setStatus("error");
    } finally {
      if (historyRequest.current === requestId) {
        inFlightHistory.current = false;
        if (!signal.aborted) {
          setRetrying(false);
          setLoadingMore(false);
        }
      }
    }
  }, [engagementId, history?.nextAfter, onAuthFailure, onMissing]);

  const loadMore = useCallback(() => fetchMore(false), [fetchMore]);

  const retry = useCallback(() => {
    if (failedOperation.current === "loadMore" && history?.nextAfter) {
      return fetchMore(true);
    }
    return load(true);
  }, [fetchMore, history?.nextAfter, load]);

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
        withRequestTimeout(signal, ENGAGEMENT_RECORDS_TIMEOUT_MS),
      );
      if (signal.aborted) return;
      saveBlob(blob, PACKAGE_FILE_NAME);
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
      const code = apiErrorCode(failure);
      setError((code && refusals[code]) || translate("couldNotExportThePackageTryAgain"));
      if (failure instanceof EngagementApiError && code === "redacted_derivative_required") {
        setMissingRedactions(failure.missingRedactions);
      }
      if (code === "handoff_signing_not_configured") void load();
    } finally {
      if (!signal.aborted) setBusy(false);
    }
  }, [access, busy, engagementId, load, onAuthFailure, onExported, onMissing]);

  return {
    history,
    loadedAt,
    status,
    busy,
    error,
    missingRedactions,
    loadingMore,
    retrying,
    retry,
    loadMore,
    exportPackage,
  };
}
