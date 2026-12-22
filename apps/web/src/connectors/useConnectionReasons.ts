import { useQuery } from "@tanstack/react-query";
import type { WorkspaceAccess } from "../api";
import { sessionScopeKey } from "../shared/access";
import { withRequestTimeout } from "../shared/timeouts";
import { isRoleRestricted } from "../workspace-session/selectors";
import { connectionState, type ConnectionState } from "./connectionState";
import { loadInventory } from "./transport";

/**
 * What is wrong with each connection a list names, in the words Connectors uses ("Source unreachable"), by provider.
 * Optional: until the inventory is read, when it cannot be, or for a member who may not open Connectors, a connection
 * has no reason and the list keeps its own words.
 */
export function useConnectionReasons(access: WorkspaceAccess, enabled: boolean): ReadonlyMap<string, ConnectionState> {
  const inventory = useQuery({
    queryKey: ["connection-reasons", ...sessionScopeKey(access)],
    queryFn: ({ signal }) => loadInventory(access, withRequestTimeout(signal)),
    enabled: enabled && access.workspaceId !== "demo" && !isRoleRestricted(access, "connectors"),
    refetchOnWindowFocus: false,
    meta: { shellBackground: true },
    select: (connectors) => new Map(connectors.map((connector) => [connector.provider as string, connectionState(connector)])),
  });
  return inventory.data ?? NO_REASONS;
}

/** One empty map, so a list without reasons does not render again for a new one. */
const NO_REASONS: ReadonlyMap<string, ConnectionState> = new Map();
