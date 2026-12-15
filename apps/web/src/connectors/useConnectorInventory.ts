import { useQueryClient } from "@tanstack/react-query";
import { useCallback, useEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { connectorCoverageKeys } from "../connector-coverage/queries";
import { ControlScopeError } from "../controls/transport";
import { ApiError, apiErrorCode, isAuthError } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import { refuseUnlessDeferred } from "../ui/overlay/formAuthGuard";
import { providerDisplay } from "./providerDisplay";
import {
  changeScope, loadInventory, rotateSecretReference, setConnected, validateConnector,
  type Connector, type ConnectorProvider, type Validation,
} from "./transport";

export type InventoryStatus = "loading" | "ready" | "error" | "unavailable";
export type Failure = { failed: true; message: string };

const refusals: Record<string, string> = {
  connector_disconnected: "This connector is disconnected. Reconnect it first.",
  unsupported_for_provider: "Server settings control this connection. Ask the server administrator to enable it.",
  secret_directory_not_configured: "Secret rotation is not enabled on this server. Ask the server administrator to configure a connector secret directory.",
  secret_reference_refused: "Use a file name or path inside the connector secret directory.",
  secret_reference_unreadable: "No readable credential was found at this reference.",
  secret_reference_unverified: "GitHub could not verify the new credential. The current reference stays in use.",
  invalid_request: "Enter each repository as owner/name.",
};
const GENERIC = "The change was not saved. Try again.";

export function isFailure<T>(result: T | Failure): result is Failure {
  return typeof result === "object" && result !== null && "failed" in result;
}

export function useConnectorInventory(access: WorkspaceAccess, onAccessChange: (error?: ApiError) => void) {
  const queryClient = useQueryClient();
  const [connectors, setConnectors] = useState<Connector[]>();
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
      const items = await loadInventory(access, withRequestTimeout(signal));
      if (signal.aborted) return;
      setConnectors(items);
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
      return { failed: true, message: (code && refusals[code]) || GENERIC };
    } finally {
      setBusy(false);
    }
  }

  return {
    connectors,
    status,
    busy,
    reload: load,
    validate: (provider: ConnectorProvider) => run(() => validateConnector(access, provider)),
    changeScope: (provider: ConnectorProvider, resources: string[]) => run(() => changeScope(access, provider, resources)),
    rotate: (provider: ConnectorProvider, reference: string) => run(() => rotateSecretReference(access, provider, reference)),
    setConnected: (provider: ConnectorProvider, connected: boolean) => run(
      () => setConnected(access, provider, connected),
      connected ? `Reconnect ${providerDisplay[provider].label} on the ${providerDisplay[provider].label} page.` : undefined,
    ),
  };
}
