import type { WorkspaceAccess } from "../api";
import { connectorReturn, type ConnectorReturn } from "./connectorReturn";
import { useReturnedReason } from "./useReturnedReason";

/**
 * The connector a member whose role may not connect was sent back from. Such a member never reaches the
 * connector's screen, so the reason is read here, cleaned from the address and kept until they leave the view.
 * An operator's own screen reads its reason itself.
 */
export function useRefusedForRole(view: string, access: WorkspaceAccess | undefined): ConnectorReturn | undefined {
  const returned = connectorReturn(view);
  const { reason } = useReturnedReason(access && access.role !== "operator" ? returned?.param : undefined, view);
  return reason ? returned : undefined;
}
