import type { WorkspaceAccess } from "../api";
import { sessionScopeKey } from "../shared/access";
import type { RoleChange } from "./transport";

/** Query keys of the workspace's member directory, one server page at a time, scoped to the signed-in session. */
export const memberKeys = {
  all: (access: WorkspaceAccess) => ["members", ...sessionScopeKey(access)] as const,
  list: (access: WorkspaceAccess, search: string) => [...memberKeys.all(access), search] as const,
  page: (access: WorkspaceAccess, search: string, after: string | null) =>
    [...memberKeys.list(access, search), after] as const,
  /** The work one member owns, checked against a role change when one is named. */
  ownedWork: (access: WorkspaceAccess, memberId: string, change: RoleChange | null) =>
    ["member-owned-work", ...sessionScopeKey(access), memberId, change?.role ?? null, change?.presets.join(",") ?? null] as const,
};
