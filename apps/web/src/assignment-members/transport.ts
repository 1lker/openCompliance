import type { components, operations } from "../generated/schema";
import { readApiError } from "../shared/apiError";
import { isNonEmptyString, isRecord, isValidId } from "../shared/decoders";

export type AssignmentRole = components["schemas"]["Role"];
export type Member = components["schemas"]["Member"];
/**
 * A member the picker can offer, by display name (empty when the member set none), with a contact email when recorded,
 * and the member's role when a page lists more than one role.
 */
export type AssignmentMember = { memberId: string; displayName: string; contactEmail?: string | null; role?: AssignmentRole };
export type MemberPage = Omit<components["schemas"]["MemberPage"], "members"> & { members?: AssignmentMember[] };
export type ListAssignmentMembersQuery =
  operations["listAssignmentMembers"]["parameters"]["query"];

/** Returns true when `value` matches the backend `valid_id` grammar (`[a-z0-9_-]{1,64}`). */
export { isValidId as isValidMemberId };

function isRole(value: unknown): value is AssignmentRole {
  return value === "operator" || value === "reviewer" || value === "tester";
}

function isMember(value: unknown): value is Member {
  return isRecord(value)
    && isNonEmptyString(value.workspaceId)
    && isNonEmptyString(value.memberId)
    && isRole(value.role);
}

function isMemberRole(value: unknown): value is AssignmentRole {
  return isRole(value) || value === "participant";
}

function isAssignmentMember(value: unknown): value is AssignmentMember {
  return isRecord(value) && isValidId(value.memberId) && typeof value.displayName === "string"
    && (value.contactEmail === undefined || value.contactEmail === null || typeof value.contactEmail === "string")
    && (value.role === undefined || isMemberRole(value.role));
}

/** A page of members as the member routes answer: the IDs in order and, for the same members, who they are. */
export function decodeMemberPage(value: unknown): MemberPage | null {
  if (!isRecord(value)
    || !isMember(value.access)
    || !Array.isArray(value.memberIds)
    || !value.memberIds.every(isValidId)
    || !(value.nextAfter === null || isValidId(value.nextAfter))) return null;
  const memberIds = value.memberIds as string[];
  const members = value.members ?? [];
  if (!Array.isArray(members) || !members.every(isAssignmentMember)) return null;
  return { access: value.access, memberIds, members, nextAfter: value.nextAfter as string | null };
}

/**
 * Fetches one cursor-paginated slice of provisioned workspace members for an assignment role.
 * `prefix` matches the start of a member ID or display name; empty `prefix` and `after` are omitted.
 */
export async function listAssignmentMembers(
  query: ListAssignmentMembersQuery,
  signal?: AbortSignal,
): Promise<MemberPage> {
  const params = new URLSearchParams({
    workspaceId: query.workspaceId,
    memberId: query.memberId,
    role: query.role,
  });
  if (query.prefix !== undefined && query.prefix !== "") {
    params.set("prefix", query.prefix);
  }
  if (query.after !== undefined && query.after !== "") {
    params.set("after", query.after);
  }
  if (query.capability !== undefined) {
    params.set("capability", query.capability);
  }
  if (query.reach !== undefined) {
    params.set("reach", query.reach);
  }
  if (query.ownerOf !== undefined) {
    params.set("ownerOf", query.ownerOf);
  }

  const response = await fetch(`/api/workspace/members?${params.toString()}`, {
    method: "GET",
    cache: "no-store",
    signal,
  });
  if (!response.ok) {
    throw await readApiError(response);
  }

  const page = decodeMemberPage(await response.json());
  if (!page) {
    throw new Error("Invalid assignment members page response");
  }
  return page;
}
