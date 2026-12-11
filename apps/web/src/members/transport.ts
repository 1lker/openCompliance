import type { WorkspaceAccess } from "../api";
import { requestControlPayload } from "../controls/transport";
import type { components } from "../generated/schema";
import { isNullableString, isNullableTimestamp, isRecord, isTimestamp, isValidId } from "../shared/decoders";

export type MemberRow = components["schemas"]["MemberRow"];
export type MemberRole = components["schemas"]["Role"];
export type MemberPreset = components["schemas"]["Preset"];
export type SignInMethod = components["schemas"]["SignInMethod"];
export type OneTimeCode = components["schemas"]["OneTimeCode"];
type AddMemberBody = components["schemas"]["AddMember"];
type ChangeRoleBody = components["schemas"]["ChangeRole"];

export type MemberDirectory = {
  signInMethod: SignInMethod;
  members: MemberRow[];
  nextAfter: string | null;
};
export type MemberChange = { member: MemberRow; accessCode: OneTimeCode | null };
export type NewMember = Pick<AddMemberBody, "newMemberId" | "displayName" | "contactEmail" | "role" | "presets" | "oidcSubject">;

export const memberRoles: Record<MemberRole, string> = {
  operator: "Operator",
  reviewer: "Reviewer",
  tester: "Tester",
  participant: "Participant",
};

/** The presets of the permission matrix an operator can hold, in the order the API lists them. */
export const memberPresets: Record<MemberPreset, { label: string; description: string }> = {
  administrator: { label: "Administrator", description: "Members, connectors, legal holds and workspace settings." },
  compliance_manager: {
    label: "Compliance manager",
    description: "Frameworks, controls, risks, policies, vendors, audits and approvals.",
  },
  control_owner: { label: "Control owner", description: "Works on the controls they own and reads the others." },
  contributor: { label: "Contributor", description: "Only the evidence requests and tasks assigned to them." },
  approver: {
    label: "Approver",
    description: "Approves policies, vendors, check exceptions and risk acceptances.",
  },
};

/** Least-privilege permission checked by default when adding an operator on the web (no admin permissions). */
export const DEFAULT_OPERATOR_PRESETS: readonly MemberPreset[] = ["contributor"];

export function presetLabels(presets: readonly MemberPreset[] | undefined): string {
  return (presets ?? []).map((preset) => memberPresets[preset].label).join(", ");
}

const membersPath = "/api/members";

function isRole(value: unknown): value is MemberRole {
  return typeof value === "string" && value in memberRoles;
}

/** An operator's presets, each one the matrix knows; absent or empty for an external member. */
function isPresetList(value: unknown): boolean {
  return value === undefined
    || (Array.isArray(value) && value.every((preset) => typeof preset === "string" && Object.hasOwn(memberPresets, preset)));
}

function isMemberRow(value: unknown): value is MemberRow {
  return isRecord(value) && isValidId(value.memberId) && isPresetList(value.presets)
    && isNullableString(value.displayName) && isNullableString(value.contactEmail)
    && (value.role === null || isRole(value.role))
    && isNullableTimestamp(value.deactivatedAt) && (value.role === null) === (value.deactivatedAt !== null)
    && typeof value.identityLinked === "boolean"
    && isNullableTimestamp(value.codeExpiresAt) && isNullableTimestamp(value.lastSignedInAt)
    && (value.retentionDueAt === undefined || isNullableTimestamp(value.retentionDueAt))
    && (value.tombstonedAt === undefined || isNullableTimestamp(value.tombstonedAt))
    && typeof value.exampleRoster === "boolean";
}

function decodeChange(payload: Record<string, unknown>, memberId?: string | null): MemberChange {
  const { member, accessCode } = payload;
  if (!isMemberRow(member) || (memberId != null && member.memberId !== memberId)) throw new Error("Invalid member change");
  if (accessCode === null) return { member, accessCode: null };
  if (!isRecord(accessCode) || typeof accessCode.code !== "string" || !/^[0-9a-f]{64}$/.test(accessCode.code)
    || !isTimestamp(accessCode.expiresAt)) {
    throw new Error("Invalid one-time code");
  }
  return { member, accessCode: { code: accessCode.code, expiresAt: accessCode.expiresAt } };
}

export async function listMembers(
  access: WorkspaceAccess,
  after: string | null,
  signal: AbortSignal,
  search?: string,
): Promise<MemberDirectory> {
  const params = new URLSearchParams();
  if (after) params.set("after", after);
  const trimmed = search?.trim();
  if (trimmed) params.set("search", trimmed);
  const query = params.toString();
  const path = query ? `${membersPath}?${query}` : membersPath;
  const payload = await requestControlPayload(path, access, { signal });
  const { signInMethod, members, nextAfter } = payload;
  if ((signInMethod !== "accessCode" && signInMethod !== "oidc") || !Array.isArray(members) || !members.every(isMemberRow)
    || (nextAfter !== null && !isValidId(nextAfter))) {
    throw new Error("Invalid member directory");
  }
  return { signInMethod, members, nextAfter };
}

function post(access: WorkspaceAccess, path: string, body: object, signal: AbortSignal) {
  return requestControlPayload(path, access, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ workspaceId: access.workspaceId, memberId: access.memberId, ...body }),
    signal,
  });
}

function memberPath(memberId: string, action: "access-code" | "role" | "deactivate") {
  return `${membersPath}/${encodeURIComponent(memberId)}/${action}`;
}

export async function addMember(access: WorkspaceAccess, input: NewMember, requestId: string, signal: AbortSignal) {
  const body: Omit<AddMemberBody, "workspaceId" | "memberId"> = { ...input, requestId };
  return decodeChange(await post(access, membersPath, body, signal), input.newMemberId);
}

export async function reissueCode(access: WorkspaceAccess, memberId: string, requestId: string, signal: AbortSignal) {
  return decodeChange(await post(access, memberPath(memberId, "access-code"), { requestId }, signal), memberId);
}

export async function changeRole(access: WorkspaceAccess, memberId: string, role: MemberRole,
  presets: readonly MemberPreset[], requestId: string, signal: AbortSignal) {
  const body: Pick<ChangeRoleBody, "role" | "presets" | "requestId"> = presets.length
    ? { role, presets: [...presets], requestId }
    : { role, requestId };
  return decodeChange(await post(access, memberPath(memberId, "role"), body, signal), memberId);
}

export async function deactivateMember(access: WorkspaceAccess, memberId: string, requestId: string, signal: AbortSignal) {
  return decodeChange(await post(access, memberPath(memberId, "deactivate"), { requestId }, signal), memberId);
}
