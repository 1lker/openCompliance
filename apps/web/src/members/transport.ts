import { isRecord, type WorkspaceAccess } from "../api";
import { isValidMemberId } from "../assignment-members/transport";
import { requestControlPayload } from "../controls/transport";
import type { components } from "../generated/schema";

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
  administrator: { label: "Administrator", description: "Members, connectors and workspace settings." },
  compliance_manager: {
    label: "Compliance manager",
    description: "Frameworks, controls, risks, policies, vendors and audits, and their approvals.",
  },
  control_owner: { label: "Control owner", description: "Works on the controls they own and reads the others." },
  contributor: { label: "Contributor", description: "Only the evidence requests and tasks assigned to them." },
};

/** What an operator added without a choice holds, as the API gives it. */
export const DEFAULT_OPERATOR_PRESETS: readonly MemberPreset[] = ["administrator", "compliance_manager"];

export function presetLabels(presets: readonly MemberPreset[] | undefined): string {
  return (presets ?? []).map((preset) => memberPresets[preset].label).join(", ");
}

/** Bounds shared with the API: display names follow the record title bound, emails RFC 5321. */
export const DISPLAY_NAME_MAX_CHARS = 160;
export const CONTACT_EMAIL_MAX_CHARS = 254;
export const OIDC_SUBJECT_MAX_BYTES = 255;

const membersPath = "/api/members";

function isOptionalTimestamp(value: unknown): value is string | null {
  return value === null || (typeof value === "string" && Number.isFinite(Date.parse(value)));
}

function isOptionalTimestampOrAbsent(value: unknown): value is string | null | undefined {
  return value === undefined || isOptionalTimestamp(value);
}

function isOptionalText(value: unknown): value is string | null {
  return value === null || typeof value === "string";
}

function isRole(value: unknown): value is MemberRole {
  return typeof value === "string" && value in memberRoles;
}

/** An operator's presets, each one the matrix knows; absent or empty for an external member. */
function isPresetList(value: unknown): boolean {
  return value === undefined
    || (Array.isArray(value) && value.every((preset) => typeof preset === "string" && Object.hasOwn(memberPresets, preset)));
}

function isMemberRow(value: unknown): value is MemberRow {
  return isRecord(value) && isValidMemberId(value.memberId) && isPresetList(value.presets)
    && isOptionalText(value.displayName) && isOptionalText(value.contactEmail)
    && (value.role === null || isRole(value.role))
    && isOptionalTimestamp(value.deactivatedAt) && (value.role === null) === (value.deactivatedAt !== null)
    && typeof value.identityLinked === "boolean"
    && isOptionalTimestamp(value.codeExpiresAt) && isOptionalTimestamp(value.lastSignedInAt)
    && isOptionalTimestampOrAbsent(value.retentionDueAt)
    && isOptionalTimestampOrAbsent(value.tombstonedAt)
    && typeof value.exampleRoster === "boolean";
}

function decodeChange(payload: Record<string, unknown>, memberId: string): MemberChange {
  const { member, accessCode } = payload;
  if (!isMemberRow(member) || member.memberId !== memberId) throw new Error("Invalid member change");
  if (accessCode === null) return { member, accessCode: null };
  if (!isRecord(accessCode) || typeof accessCode.code !== "string" || !/^[0-9a-f]{64}$/.test(accessCode.code)
    || typeof accessCode.expiresAt !== "string" || !Number.isFinite(Date.parse(accessCode.expiresAt))) {
    throw new Error("Invalid one-time code");
  }
  return { member, accessCode: { code: accessCode.code, expiresAt: accessCode.expiresAt } };
}

export async function listMembers(access: WorkspaceAccess, after: string | null, signal: AbortSignal): Promise<MemberDirectory> {
  const path = after ? `${membersPath}?${new URLSearchParams({ after })}` : membersPath;
  const payload = await requestControlPayload(path, access, { signal });
  const { signInMethod, members, nextAfter } = payload;
  if ((signInMethod !== "accessCode" && signInMethod !== "oidc") || !Array.isArray(members) || !members.every(isMemberRow)
    || (nextAfter !== null && !isValidMemberId(nextAfter))) {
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
