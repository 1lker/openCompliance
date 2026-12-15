import { useQuery } from "@tanstack/react-query";
import type { WorkspaceAccess } from "../api";
import { inboxKeys, readUnread } from "./transport";

/** How often the rail's unread count is read again while the page is open. */
const UNREAD_REFRESH_MS = 60_000;

/** The signed-in member's unread inbox count for the rail, or undefined while unknown or closed to them. */
export function useInboxUnread(access: WorkspaceAccess | undefined, enabled: boolean): number | undefined {
  const query = useQuery({
    queryKey: access ? inboxKeys.unread(access) : ["inbox", "signed-out", "unread"],
    queryFn: ({ signal }) => readUnread(access!, signal),
    enabled: Boolean(access) && enabled,
    refetchInterval: UNREAD_REFRESH_MS,
    refetchOnWindowFocus: true,
    retry: false,
  });
  return query.data;
}
