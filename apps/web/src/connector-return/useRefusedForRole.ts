import type { WorkspaceAccess } from "../api";
import { isRoleRestricted } from "../workspace-session/selectors";
import { CONNECTOR_RETURNS, isConnectorReturnView, type ConnectorReturn } from "./connectorReturn";
import { useReturnedReason } from "./useReturnedReason";

/**
 * The connector a member who cannot open its screen was sent back from (an external role, or an
 * internal member without workspace administration). Such a member never reaches the connector's
 * screen, so the reason is read here, cleaned from the address and kept until they leave the view.
 * A member who reaches the connector's screen reads its reason there.
 */
export function useRefusedForRole(view: string, access: WorkspaceAccess | undefined): ConnectorReturn | undefined {
  const returned = isConnectorReturnView(view) ? CONNECTOR_RETURNS[view] : undefined;
  const restricted = isConnectorReturnView(view) && isRoleRestricted(access, view);
  const { reason } = useReturnedReason(restricted ? returned?.param : undefined, view);
  return reason ? returned : undefined;
}
