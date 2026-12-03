import { ApiError } from "../api";
import type { components, operations } from "../generated/schema";

export type AssignmentRole = components["schemas"]["Role"];
export type Member = components["schemas"]["Member"];
export type MemberPage = components["schemas"]["MemberPage"];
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

function isMemberPage(value: unknown): value is MemberPage {
  return isRecord(value)
    && isMember(value.access)
    && Array.isArray(value.memberIds)
    && value.memberIds.every(isValidMemberId)
    && (value.nextAfter === null || isValidMemberId(value.nextAfter));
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
 * Omits `prefix` and `after` when empty so backend `valid_id` validation is not tripped.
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

  const payload: unknown = await response.json();
  if (!isMemberPage(payload)) {
    throw new Error("Invalid assignment members page response");
  }
  return payload;
}
