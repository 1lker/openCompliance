import { useTranslation } from "react-i18next";
import { connectorText } from "./connectorText";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useCallback, useEffect, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { connectorCoverageKeys } from "../connector-coverage/queries";
import { ControlScopeError } from "../controls/transport";
import { ApiError, apiErrorCode, isAuthError } from "../shared/apiError";
import { connectionInventoryQuery } from "./queries";
import { refuseUnlessDeferred } from "../ui/overlay/formAuthGuard";
import { onConnectorsReloaded } from "./connectorSettings";
import { providerDisplay } from "./providerDisplay";
import {
  changeScope, rotateSecretReference, setConnected,
  type Connector, type ConnectorProvider, type Validation,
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
  const options = connectionInventoryQuery(access);
  const [withdrawn, setWithdrawn] = useState(false);
  const [busy, setBusy] = useState(false);
  const { data, error, refetch } = useQuery({ ...options, enabled: options.enabled && !withdrawn });
  const demo = access.workspaceId === "demo";
  const denied = withdrawn || error instanceof ControlScopeError || isAuthError(error);
  const status: InventoryStatus = denied ? "unavailable"
    : demo || data ? "ready" : error ? "error" : "loading";

  const withdraw = useCallback(() => {
    setWithdrawn(true);
    queryClient.removeQueries({ queryKey: connectionInventoryQuery(access).queryKey, exact: true });
  }, [access, queryClient]);

  /** For a save: a refused save in an open connector drawer holds the refusal with what was typed, and the inventory stays. */
  const rejectScope = useCallback((failure: unknown) => {
    if (!(failure instanceof ControlScopeError) && !isAuthError(failure)) return false;
    if (isAuthError(failure)) refuseUnlessDeferred(onAccessChange, failure, withdraw);
    else withdraw();
    return true;
  }, [onAccessChange, withdraw]);

  // A refused read withdraws all cached facts, including behind an open drawer.
  useEffect(() => {
    if (!denied || withdrawn) return;
    if (isAuthError(error)) onAccessChange(error);
    withdraw();
  }, [denied, error, onAccessChange, withdraw, withdrawn]);

  const load = useCallback(async () => {
    if (!demo && !denied) await refetch();
  }, [demo, denied, refetch]);
  useEffect(() => onConnectorsReloaded(() => { void load(); }), [load]);

  const replace = (connector: Connector) => queryClient.setQueryData(options.queryKey, (current) =>
    current && {
      ...current,
      connectors: current.connectors.map((item) => item.provider === connector.provider ? connector : item),
    });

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
    connectors: denied ? undefined : demo ? [] : data?.connectors,
    /** The connectors the server refused at its last start or reload, so they are off. */
    refused: denied || demo ? [] : data?.refused ?? [],
    status,
    busy,
    reload: load,
    changeScope: (provider: ConnectorProvider, resources: string[]) => run(() => changeScope(access, provider, resources)),
    rotate: (provider: ConnectorProvider, reference: string) => run(() => rotateSecretReference(access, provider, reference)),
    setConnected: (provider: ConnectorProvider, connected: boolean) => run(
      () => setConnected(access, provider, connected),
      connected ? t("connectors.reconnectOnThePage", { name: providerDisplay[provider].label, page: providerDisplay[provider].label }) : undefined,
    ),
  };
}
