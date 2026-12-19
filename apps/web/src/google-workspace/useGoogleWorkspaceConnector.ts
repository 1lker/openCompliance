import { onConnectorsReloaded } from "../connectors/connectorSettings";
import { connectorText } from "../connectors/connectorText";
import { useTranslation } from "react-i18next";
import { useCallback, useEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { loadInventory, type Connector } from "../connectors/transport";
import { useExampleIdentity } from "../example-roles/useExampleRoster";
import { ApiError, isAuthError } from "../shared/apiError";
import { EXPORT_TIMEOUT_MS, withRequestTimeout } from "../shared/timeouts";
import {
  decideGoogleRosterDifference,
  disconnectGoogleWorkspace,
  exportGoogleDirectoryRun,
  GoogleExportIntegrityError,
  GooglePayloadError,
  loadGoogleWorkspaceStatus,
  loadLatestGoogleWorkspaceRun,
  requestGoogleWorkspaceRun,
  saveGoogleWorkspaceSchedule,
  startGoogleWorkspaceConsent,
} from "./transport";
import type {
  GoogleAdministratorRoles,
  GoogleConnectionAction,
  GoogleConsentState,
  GoogleExportState,
  GoogleRosterDecision,
  GoogleWorkspaceStatus,
  GoogleWorkspaceViewState,
  NarrowedGoogleSelectedListRun,
} from "./types";
import { useActionToast } from "../ui/feedback";
import { refuseUnlessDeferred } from "../ui/overlay/formAuthGuard";

/** How often a connector screen reads its state again while it is open. */
export const REVALIDATE_INTERVAL_MS = 15_000;

/** The server refused a roster decision because the roster changed after the drawer opened. */
class RosterChangedError extends Error {
  constructor() {
    super(connectorText("providers.googleWorkspace.theRosterChanged"));
    this.name = "RosterChangedError";
  }
}

/** The connector's status; null when the server has no Google Workspace settings for this workspace. */
async function loadStatus(access: WorkspaceAccess, signal: AbortSignal): Promise<GoogleWorkspaceStatus | null> {
  try {
    return await loadGoogleWorkspaceStatus(access, signal);
  } catch (failure) {
    if (failure instanceof ApiError && failure.status === 404) return null;
    throw failure;
  }
}

/**
 * The connector as the inventory reports it, and whether the inventory was read. The inventory lists every
 * connector the server sets up for this workspace, so a read without Google Workspace means it is not set up
 * here. When the inventory cannot be read, the last known state stays and the server still refuses what it must.
 */
async function loadGoogleConnector(
  access: WorkspaceAccess,
  signal: AbortSignal,
  lastKnown: Connector | undefined,
): Promise<{ connector: Connector | undefined; listed: boolean | undefined }> {
  try {
    const connector = (await loadInventory(access, signal)).find((item) => item.provider === "google_workspace");
    return { connector, listed: connector !== undefined };
  } catch (failure) {
    if (isAuthError(failure)) throw failure;
    return { connector: lastKnown, listed: undefined };
  }
}

function triggerBrowserDownload(blob: Blob, filename: string) {
  const objectUrl = URL.createObjectURL(blob);
  try {
    const anchor = document.createElement("a");
    anchor.href = objectUrl;
    anchor.download = filename;
    anchor.click();
  } finally {
    window.setTimeout(() => URL.revokeObjectURL(objectUrl), 1_000);
  }
}

export function useGoogleWorkspaceConnector(
  access: WorkspaceAccess,
  onAccessChange: (error?: ApiError) => void,
) {
  const { t } = useTranslation("evidence-connectors");
  const { isExampleWorkspace, settled } = useExampleIdentity(access);
  const isDemo = access.workspaceId === "demo";
  const [viewState, setViewState] = useState<GoogleWorkspaceViewState>(() =>
    isDemo ? { kind: "demo_disabled" } : { kind: "loading" },
  );
  const [consentState, setConsentState] = useState<GoogleConsentState>({ kind: "idle" });
  const [exportState, setExportState] = useState<GoogleExportState>({ kind: "idle" });
  const [action, setAction] = useState<GoogleConnectionAction | null>(null);
  const actionRef = useRef<AbortController | null>(null);
  const toast = useActionToast();
  const [attempt, setAttempt] = useState(0);

  const lifetimeRef = useRef<AbortController | null>(null);
  const consentControllerRef = useRef<AbortController | null>(null);
  const exportControllerRef = useRef<AbortController | null>(null);
  /** The connector the screen shows, which a failed inventory read falls back to. */
  const shownConnectorRef = useRef<Connector | undefined>(undefined);
  /** The refresh in flight, which a change ends: what it read may be older than the change. */
  const refreshControllerRef = useRef<AbortController | null>(null);
  const onAccessChangeRef = useRef(onAccessChange);
  onAccessChangeRef.current = onAccessChange;

  const cancelMutations = useCallback(() => {
    consentControllerRef.current?.abort();
    consentControllerRef.current = null;
    exportControllerRef.current?.abort();
    exportControllerRef.current = null;
    actionRef.current?.abort();
    actionRef.current = null;
    setAction(null);
  }, []);

  const refuse = useCallback((lifetime: AbortController, failure: ApiError) => {
    refuseUnlessDeferred(onAccessChangeRef.current, failure, () => {
      lifetime.abort();
      cancelMutations();
    });
  }, [cancelMutations]);

  // Another workspace starts with no connector shown; a refresh of this one keeps it.
  useEffect(() => {
    shownConnectorRef.current = undefined;
  }, [access]);

  useEffect(() => {
    cancelMutations();
    setConsentState({ kind: "idle" });
    setExportState({ kind: "idle" });
    if (access.workspaceId === "demo") {
      lifetimeRef.current?.abort();
      lifetimeRef.current = null;
      setViewState({ kind: "demo_disabled" });
      return;
    }

    if (!settled) return;

    const controller = new AbortController();
    lifetimeRef.current = controller;
    let checking = false;

    async function revalidate() {
      if (
        controller.signal.aborted
        || checking
        || consentControllerRef.current !== null
        || exportControllerRef.current !== null
        || actionRef.current !== null
      ) {
        return;
      }
      checking = true;
      const read = new AbortController();
      refreshControllerRef.current = read;
      const boundedSignal = withRequestTimeout(AbortSignal.any([controller.signal, read.signal]));
      const superseded = () => controller.signal.aborted || read.signal.aborted;
      try {
        const [latestResult, { connector, listed }] = await Promise.all([
          loadLatestGoogleWorkspaceRun(access, boundedSignal),
          loadGoogleConnector(access, boundedSignal, shownConnectorRef.current),
        ]);
        // Read after the latest run, which refuses anyone who is not an operator here. A connector the
        // inventory does not list has no status to read: the server answers that request with 404.
        // The example inventory lists a synthetic account without live Google settings.
        const status = isExampleWorkspace || listed === false ? null : await loadStatus(access, boundedSignal);
        if (superseded()) return;
        shownConnectorRef.current = connector;
        const loadedAt = new Date().toISOString();
        setViewState({
          kind: "ready",
          connector,
          latest: latestResult.latest,
          health: latestResult.health,
          refusals: latestResult.refusals,
          status,
          loadedAt,
          refreshFailed: false,
        });
        setExportState((current) => {
          if (current.kind === "idle") return current;
          if (!latestResult.latest || current.runId !== latestResult.latest.id) {
            return { kind: "idle" };
          }
          return current;
        });
      } catch (failure) {
        if (superseded()) return;
        if (isAuthError(failure)) {
          refuse(controller, failure);
          return;
        }
        if (failure instanceof ApiError && failure.status === 404) {
          cancelMutations();
          setConsentState({ kind: "idle" });
          setExportState({ kind: "idle" });
          setViewState({ kind: "scope_unavailable" });
          return;
        }
        if (failure instanceof GooglePayloadError) {
          cancelMutations();
          setExportState({ kind: "idle" });
          setViewState({ kind: "error" });
          return;
        }
        setViewState((current) =>
          current.kind === "ready" ? { ...current, refreshFailed: true } : { kind: "error" },
        );
      } finally {
        checking = false;
        if (refreshControllerRef.current === read) refreshControllerRef.current = null;
      }
    }

    const onFocus = () => void revalidate();
    const onVisibilityChange = () => {
      if (!document.hidden) onFocus();
    };
    const interval = window.setInterval(onFocus, REVALIDATE_INTERVAL_MS);
    window.addEventListener("focus", onFocus);
    document.addEventListener("visibilitychange", onVisibilityChange);
    // Settings saved in the Connect form reach the server's connectors a moment later.
    const stopReloads = onConnectorsReloaded(onFocus);
    onFocus();

    return () => {
      controller.abort();
      if (lifetimeRef.current === controller) lifetimeRef.current = null;
      cancelMutations();
      window.clearInterval(interval);
      stopReloads();
      window.removeEventListener("focus", onFocus);
      document.removeEventListener("visibilitychange", onVisibilityChange);
    };
  }, [access, attempt, cancelMutations, isExampleWorkspace, refuse, settled]);

  const refresh = useCallback(() => {
    if (access.workspaceId === "demo") return;
    setViewState((current) => (current.kind === "ready" ? current : { kind: "loading" }));
    setAttempt((value) => value + 1);
  }, [access.workspaceId]);

  const startConsent = useCallback(async () => {
    const lifetime = lifetimeRef.current;
    if (
      !lifetime
      || lifetime.signal.aborted
      || consentControllerRef.current !== null
      || viewState.kind !== "ready"
    ) {
      return;
    }
    const controller = new AbortController();
    consentControllerRef.current = controller;
    setConsentState({ kind: "starting" });
    const signal = withRequestTimeout(AbortSignal.any([lifetime.signal, controller.signal]));

    try {
      const { authorizationUrl } = await startGoogleWorkspaceConsent(access, signal);
      if (signal.aborted) return;
      window.location.assign(authorizationUrl);
    } catch (failure) {
      if (lifetime.signal.aborted || controller.signal.aborted) return;
      if (isAuthError(failure)) {
        setConsentState({ kind: "idle" });
        refuse(lifetime, failure);
        return;
      }
      if (failure instanceof ApiError && failure.status === 404) {
        setConsentState({ kind: "unconfigured" });
        return;
      }
      setConsentState({ kind: "error" });
    } finally {
      if (consentControllerRef.current === controller) {
        consentControllerRef.current = null;
      }
    }
  }, [access, refuse, viewState]);

  const exportRun = useCallback(
    async (targetRun: NarrowedGoogleSelectedListRun) => {
      const lifetime = lifetimeRef.current;
      if (!lifetime || lifetime.signal.aborted || exportControllerRef.current !== null) {
        return;
      }
      const controller = new AbortController();
      exportControllerRef.current = controller;
      setExportState({ kind: "exporting", runId: targetRun.id });
      const signal = withRequestTimeout(AbortSignal.any([lifetime.signal, controller.signal]), EXPORT_TIMEOUT_MS);

      try {
        const verified = await exportGoogleDirectoryRun(access, targetRun, signal);
        if (signal.aborted) return;
        triggerBrowserDownload(verified.blob, verified.filename);
        setExportState({
          kind: "verified",
          runId: verified.runId,
          sha256: verified.sha256,
          filename: verified.filename,
        });
        toast.done(t("providers.googleWorkspace.fileDownloaded"));
      } catch (failure) {
        if (lifetime.signal.aborted || controller.signal.aborted) return;
        if (isAuthError(failure)) {
          lifetime.abort();
          cancelMutations();
          onAccessChangeRef.current(failure);
          return;
        }
        if (failure instanceof ApiError && failure.status === 404) {
          setExportState({ kind: "error", runId: targetRun.id, errorKind: "outside_scope" });
          return;
        }
        if (failure instanceof ApiError && failure.status === 422) {
          setExportState({ kind: "error", runId: targetRun.id, errorKind: "unexportable" });
          return;
        }
        if (failure instanceof GoogleExportIntegrityError) {
          setExportState({ kind: "error", runId: targetRun.id, errorKind: "integrity_failed" });
          return;
        }
        setExportState({ kind: "error", runId: targetRun.id, errorKind: "request_failed" });
      } finally {
        if (exportControllerRef.current === controller) {
          exportControllerRef.current = null;
        }
      }
    },
    [access, cancelMutations, t, toast],
  );

  /**
   * Runs one connection change and shows the status it returns. Whether it succeeded; a failure
   * the caller shows in its open form comes back as the message, otherwise it is a toast.
   */
  const change = useCallback(
    async (
      kind: GoogleConnectionAction,
      request: (signal: AbortSignal, cancelled: AbortSignal) => Promise<GoogleWorkspaceStatus>,
      done: string,
      failed: string,
      inForm: boolean,
      failedFor?: (failure: unknown) => string | null,
    ): Promise<string | null> => {
      const lifetime = lifetimeRef.current;
      if (!lifetime || lifetime.signal.aborted || actionRef.current !== null) return failed;
      const controller = new AbortController();
      actionRef.current = controller;
      setAction(kind);
      // A refresh already in flight read the server before this change, so it must not write after it.
      refreshControllerRef.current?.abort();
      // Leaving the screen or cancelling ends the change; running out of time only ends the request in flight.
      const cancelled = AbortSignal.any([lifetime.signal, controller.signal]);
      const signal = withRequestTimeout(cancelled);
      try {
        const status = await request(signal, cancelled);
        if (cancelled.aborted) return failed;
        setViewState((current) =>
          current.kind === "ready" ? { ...current, status, health: status.health } : current,
        );
        toast.done(done);
        return null;
      } catch (failure) {
        if (cancelled.aborted) return failed;
        if (isAuthError(failure)) {
          refuse(lifetime, failure);
          return failed;
        }
        const message = failedFor?.(failure) ?? failed;
        if (!inForm) toast.failed(message);
        return message;
      } finally {
        if (actionRef.current === controller) {
          actionRef.current = null;
          setAction(null);
        }
      }
    },
    [refuse, toast],
  );

  const saveSchedule = useCallback(
    (intervalHours: number) =>
      change(
        "schedule",
        (signal) => saveGoogleWorkspaceSchedule(access, { enabled: true, intervalHours }, signal),
        t("providers.googleWorkspace.scheduleSaved2"),
        t("providers.googleWorkspace.couldNotSaveTheScheduleTryAgain"),
        true,
      ),
    [access, change, t],
  );

  const requestRun = useCallback(
    () =>
      void change(
        "run",
        (signal) => requestGoogleWorkspaceRun(access, signal),
        t("providers.googleWorkspace.runStarted"),
        t("providers.googleWorkspace.couldNotStartTheRunTryAgain"),
        false,
      ),
    [access, change, t],
  );

  const disableSchedule = useCallback(
    (intervalHours: number) =>
      void change(
        "disable_schedule",
        (signal) => saveGoogleWorkspaceSchedule(access, { enabled: false, intervalHours }, signal),
        t("providers.googleWorkspace.scheduleDisabled"),
        t("providers.googleWorkspace.couldNotDisableTheScheduleTryAgain"),
        false,
      ),
    [access, change, t],
  );

  const decide = useCallback(
    (userId: string, decision: GoogleRosterDecision, reason: string, shownRoles: GoogleAdministratorRoles | null) =>
      change(
        "decide",
        async (signal) => {
          try {
            return await decideGoogleRosterDifference(access, userId, { decision, reason, shownRoles }, signal);
          } catch (failure) {
            // The roster changed since the drawer opened: show what is current, then ask again.
            if (failure instanceof ApiError && failure.status === 409) {
              const status = await loadGoogleWorkspaceStatus(access, signal);
              if (!signal.aborted) {
                setViewState((current) =>
                  current.kind === "ready" ? { ...current, status, health: status.health } : current,
                );
              }
              throw new RosterChangedError();
            }
            throw failure;
          }
        },
        decision === "accept" ? t("providers.googleWorkspace.differenceAccepted") : t("providers.googleWorkspace.administratorExcluded"),
        t("providers.googleWorkspace.couldNotSaveTheDecisionTryAgain"),
        true,
        (failure) => failure instanceof RosterChangedError
          ? connectorText("providers.googleWorkspace.thisAdministratorSRolesOrRosterStateChanged")
          : null,
      ),
    [access, change, t],
  );

  const disconnect = useCallback(
    () =>
      change(
        "disconnect",
        async (signal, cancelled) => {
          const result = await disconnectGoogleWorkspace(access, signal);
          if (!result.revokedAtGoogle) {
            toast.failed(t("providers.googleWorkspace.googleDidNotConfirmTheRevocationRemoveOpen"));
          }
          // The server marked the connector disconnected: read it now, so the screen stops offering collection at once.
          // The read has its own time limit, and one that fails never undoes the disconnect: the screen keeps
          // what it knew, and its next refresh reads it again.
          try {
            const read = withRequestTimeout(cancelled);
            const connector = (await loadInventory(access, read)).find((item) => item.provider === "google_workspace");
            if (!cancelled.aborted) {
              shownConnectorRef.current = connector;
              setViewState((current) => (current.kind === "ready" ? { ...current, connector } : current));
            }
          } catch (failure) {
            if (isAuthError(failure)) throw failure;
          }
          return result.status;
        },
        t("providers.googleWorkspace.googleWorkspaceDisconnected"),
        t("providers.googleWorkspace.couldNotDisconnectGoogleWorkspaceTryAgain"),
        true,
      ),
    [access, change, t, toast],
  );

  return {
    viewState,
    consentState,
    exportState,
    action,
    refresh,
    startConsent,
    exportRun,
    saveSchedule,
    requestRun,
    disableSchedule,
    decide,
    disconnect,
  };
}
