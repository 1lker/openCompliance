import { ApiError } from "../api";
import type { components, operations } from "../generated/schema";

export type AssignmentRole = components["schemas"]["Role"];
export type Member = components["schemas"]["Member"];
/** A member the picker can offer, by display name (empty when the member set none), with a contact email when recorded. */
export type AssignmentMember = { memberId: string; displayName: string; contactEmail?: string | null };
export type MemberPage = Omit<components["schemas"]["MemberPage"], "members"> & { members?: AssignmentMember[] };
export type ListAssignmentMembersQuery =
  operations["listAssignmentMembers"]["parameters"]["query"];

const MEMBER_ID_PATTERN = /^[a-z0-9_-]{1,64}$/;

/** Returns true when `value` matches the backend `valid_id` grammar (`[a-z0-9_-]{1,64}`). */
export function isValidMemberId(value: unknown): value is string {
  return typeof value === "string" && MEMBER_ID_PATTERN.test(value);
}

/** API error thrown by `/api/workspace/members` carrying an optional backend error code. */
export class AssignmentMembersApiError extends ApiError {
  readonly code?: string;

  constructor(status: number, code?: string) {
    super(status);
    this.name = "AssignmentMembersApiError";
    this.code = code;
  }
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isNonEmptyString(value: unknown): value is string {
  return typeof value === "string" && value.length > 0;
}

function isRole(value: unknown): value is AssignmentRole {
  return value === "operator" || value === "reviewer" || value === "tester";
}

function isMember(value: unknown): value is Member {
  return isRecord(value)
    && isNonEmptyString(value.workspaceId)
    && isNonEmptyString(value.memberId)
    && isRole(value.role);
}

function isAssignmentMember(value: unknown): value is AssignmentMember {
  return isRecord(value) && isValidMemberId(value.memberId) && typeof value.displayName === "string"
    && (value.contactEmail === undefined || value.contactEmail === null || typeof value.contactEmail === "string");
}

function decodeMemberPage(value: unknown): MemberPage | null {
  if (!isRecord(value)
    || !isMember(value.access)
    || !Array.isArray(value.memberIds)
    || !value.memberIds.every(isValidMemberId)
    || !(value.nextAfter === null || isValidMemberId(value.nextAfter))) return null;
  const memberIds = value.memberIds as string[];
  const members = value.members ?? [];
  if (!Array.isArray(members) || !members.every(isAssignmentMember)) return null;
  return { access: value.access, memberIds, members, nextAfter: value.nextAfter as string | null };
}

async function parseErrorResponse(response: Response): Promise<AssignmentMembersApiError> {
  let code: string | undefined;
  try {
    const body: unknown = await response.json();
    if (isRecord(body) && typeof body.error === "string" && body.error.length > 0) {
      code = body.error;
    }
  } catch {
    // Non-JSON or empty error responses fall back to HTTP status handling.
  }
  return new AssignmentMembersApiError(response.status, code);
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

  const response = await fetch(`/api/workspace/members?${params.toString()}`, {
    method: "GET",
    cache: "no-store",
    signal,
  });
  if (!response.ok) {
    throw await parseErrorResponse(response);
  }

  const page = decodeMemberPage(await response.json());
  if (!page) {
    throw new Error("Invalid assignment members page response");
  }
  return page;
}
