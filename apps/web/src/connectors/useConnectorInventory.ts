import { useTranslation } from "react-i18next";
import { connectorText } from "./connectorText";
import { useQueryClient } from "@tanstack/react-query";
import { useCallback, useEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { connectorCoverageKeys } from "../connector-coverage/queries";
import { ControlScopeError } from "../controls/transport";
import { ApiError, apiErrorCode, isAuthError } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import { refuseUnlessDeferred } from "../ui/overlay/formAuthGuard";
import { onConnectorsReloaded } from "./connectorSettings";
import { providerDisplay } from "./providerDisplay";
import {
  changeScope, loadInventoryRead, rotateSecretReference, setConnected, validateConnector,
  type Connector, type ConnectorProvider, type ConnectorRefusal, type Validation,
} from "./transport";

export type InventoryStatus = "loading" | "ready" | "error" | "unavailable";
export type Failure = { failed: true; message: string };

const refusals: Record<string, string> = {
  get connector_disconnected() { return connectorText("connectors.thisConnectorIsDisconnectedReconnectItFirst"); },
  get unsupported_for_provider() { return connectorText("connectors.serverSettingsControlThisConnectionAskThe"); },
  get secret_directory_not_configured() { return connectorText("connectors.secretRotationIsNotEnabledOnThis"); },
  get secret_reference_refused() { return connectorText("connectors.useAFileNameOrPathInside"); },
  get secret_reference_unreadable() { return connectorText("connectors.noReadableCredentialWasFoundAtThis"); },
  get secret_reference_unverified() { return connectorText("connectors.githubCouldNotVerifyTheNewCredential"); },
  get invalid_request() { return connectorText("connectors.enterEachRepositoryAsOwnerName"); },
};

export function isFailure<T>(result: T | Failure): result is Failure {
  return typeof result === "object" && result !== null && "failed" in result;
}

export function useConnectorInventory(access: WorkspaceAccess, onAccessChange: (error?: ApiError) => void) {
  const { t } = useTranslation("evidence-connectors");
  const queryClient = useQueryClient();
  const [connectors, setConnectors] = useState<Connector[]>();
  const [refused, setRefused] = useState<ConnectorRefusal[]>([]);
  const [status, setStatus] = useState<InventoryStatus>("loading");
  const [busy, setBusy] = useState(false);
  const lifetime = useRef<AbortController | null>(null);

  const withdraw = useCallback(() => {
    lifetime.current?.abort();
    setConnectors(undefined);
    setStatus("unavailable");
  }, []);

  /** For a save: a refused save in an open connector drawer holds the refusal with what was typed, and the inventory stays. */
  const rejectScope = useCallback((failure: unknown) => {
    if (!(failure instanceof ControlScopeError) && !isAuthError(failure)) return false;
    if (isAuthError(failure)) refuseUnlessDeferred(onAccessChange, failure, withdraw);
    else withdraw();
    return true;
  }, [onAccessChange, withdraw]);

  /** For a read: a refused read withdraws the inventory, also behind an open drawer, so it never stays on loading. */
  const rejectRead = useCallback((failure: unknown) => {
    if (!(failure instanceof ControlScopeError) && !isAuthError(failure)) return false;
    if (isAuthError(failure)) onAccessChange(failure);
    withdraw();
    return true;
  }, [onAccessChange, withdraw]);

  const load = useCallback(async () => {
    const signal = lifetime.current?.signal;
    if (!signal || signal.aborted) return;
    // The public demo has no inventory to read: it lists every connector, none of them enabled.
    if (access.workspaceId === "demo") {
      setConnectors([]);
      setStatus("ready");
      return;
    }
    setStatus("loading");
    try {
      const read = await loadInventoryRead(access, withRequestTimeout(signal));
      if (signal.aborted) return;
      setConnectors(read.connectors);
      setRefused(read.refused);
      setStatus("ready");
    } catch (failure) {
      if (signal.aborted || rejectRead(failure)) return;
      setStatus("error");
    }
  }, [access, rejectRead]);

  useEffect(() => {
    const controller = new AbortController();
    lifetime.current = controller;
    void load();
    return () => controller.abort();
  }, [load]);

  // A connector saved or turned off from this page changes the inventory on the server a moment later; the list reads
  // it again then, quietly: the rows stay in place and a failed read leaves them as they were.
  useEffect(() => onConnectorsReloaded(() => {
    const signal = lifetime.current?.signal;
    if (!signal || signal.aborted || access.workspaceId === "demo") return;
    void loadInventoryRead(access, withRequestTimeout(signal)).then(
      (read) => {
        if (signal.aborted) return;
        setConnectors(read.connectors);
        setRefused(read.refused);
        setStatus("ready");
      },
      (failure: unknown) => { if (!signal.aborted) rejectRead(failure); },
    );
  }), [access, rejectRead]);

  const replace = (connector: Connector) => setConnectors((current) =>
    current?.map((item) => (item.provider === connector.provider ? connector : item)));

  async function run<T extends Connector | Validation>(
    action: () => Promise<T>,
    onUnsupported?: string,
  ): Promise<T | Failure> {
    setBusy(true);
    try {
      const result = await action();
      replace("connector" in result ? result.connector : result);
      void queryClient.invalidateQueries({ queryKey: connectorCoverageKeys.view(access), exact: true });
      return result;
    } catch (failure) {
      if (rejectScope(failure)) return { failed: true, message: "" };
      const code = apiErrorCode(failure);
      if (code === "unsupported_for_provider" && onUnsupported) {
        return { failed: true, message: onUnsupported };
      }
      return { failed: true, message: (code && refusals[code]) || t("connectors.theChangeWasNotSavedTryAgain") };
    } finally {
      setBusy(false);
    }
  }

  return {
    connectors,
    /** The connectors the server refused at its last start or reload, so they are off. */
    refused,
    status,
    busy,
    reload: load,
    validate: (provider: ConnectorProvider) => run(() => validateConnector(access, provider)),
    changeScope: (provider: ConnectorProvider, resources: string[]) => run(() => changeScope(access, provider, resources)),
    rotate: (provider: ConnectorProvider, reference: string) => run(() => rotateSecretReference(access, provider, reference)),
    setConnected: (provider: ConnectorProvider, connected: boolean) => run(
      () => setConnected(access, provider, connected),
      connected ? t("connectors.reconnectOnThePage", { name: providerDisplay[provider].label, page: providerDisplay[provider].label }) : undefined,
    ),
  };
}
