import type { WorkspaceAccess } from "../api";

/**
 * The session scope every query key includes, so cached data never crosses workspaces, members,
 * roles or presets: a member whose presets change reads again with what they now hold.
 */
export function sessionScopeKey(access: WorkspaceAccess) {
  const presets = (access.presets ?? []).join(",");
  const capabilities = (access.capabilities ?? []).map((grant) => `${grant.capability}:${grant.reach}`).join(",");
  const scope = [access.workspaceId, access.memberId, access.role, presets, capabilities] as const;
  return access.embeddedOrigin ? [...scope, access.embeddedOrigin] as const : scope;
}

/**
 * Whether two session scopes name the exact same workspace, member, role, presets, and capabilities.
 * Use this for session revalidation and cache scope boundaries.
 */
export function sameAccess(current: WorkspaceAccess, next: WorkspaceAccess): boolean {
  const before = sessionScopeKey(current);
  const after = sessionScopeKey(next);
  return before.length === after.length && before.every((part, index) => part === after[index]);
}

/** Whether two sessions belong to the same member of the same workspace, whatever role or scope each holds. */
export function sameMember(current: WorkspaceAccess, next: WorkspaceAccess): boolean {
  return current.workspaceId === next.workspaceId && current.memberId === next.memberId;
}

/**
 * Whether two access records identify the same workspace, member, and role (ignoring optional
 * `presets` and `capabilities`). Use this when comparing the active session against an API
 * response envelope whose `access` or review payload omits `presets`/`capabilities`.
 */
export function sameMemberScope(
  current: Pick<WorkspaceAccess, "workspaceId" | "memberId" | "role">,
  next: Pick<WorkspaceAccess, "workspaceId" | "memberId" | "role">,
): boolean {
  return current.workspaceId === next.workspaceId
    && current.memberId === next.memberId
    && current.role === next.role;
}
