import { queryOptions } from "@tanstack/react-query";
import type { WorkspaceAccess } from "../api";
import { listAssignmentMembers } from "../assignment-members/transport";
import { sessionScopeKey } from "../shared/access";
import { withRequestTimeout } from "../shared/timeouts";
import { readLibrary } from "./transport";
import { STALE_TIME } from "../shared/queryTiming";

/** Query keys of the starter controls, all scoped to the signed-in session. */
export const starterKeys = {
  all: (access: WorkspaceAccess) => ["starter-controls", ...sessionScopeKey(access)] as const,
  library: (access: WorkspaceAccess) => [...starterKeys.all(access), "library"] as const,
  owner: (access: WorkspaceAccess, memberId: string) => [...starterKeys.all(access), "owner", memberId] as const,
};

/** The starter library with each entry's state in this workspace, and which frameworks are active. */
export function libraryQuery(access: WorkspaceAccess) {
  return queryOptions({
    queryKey: starterKeys.library(access),
    queryFn: ({ signal }) => readLibrary(access, withRequestTimeout(signal)),
    staleTime: STALE_TIME.short,
    refetchOnWindowFocus: "always",
  });
}

/** The display name of the member chosen as owner, so the flow names a person and never an ID. */
export function ownerQuery(access: WorkspaceAccess, memberId: string) {
  return queryOptions({
    queryKey: starterKeys.owner(access, memberId),
    queryFn: async ({ signal }) => {
      const page = await listAssignmentMembers(
        { workspaceId: access.workspaceId, memberId: access.memberId, role: "operator", prefix: memberId },
        withRequestTimeout(signal),
      );
      const member = page.members?.find((candidate) => candidate.memberId === memberId);
      return member ? { id: member.memberId, displayName: member.displayName } : null;
    },
  });
}
