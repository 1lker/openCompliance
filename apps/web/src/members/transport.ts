import { translate } from "../i18n/workspaceAdmin";
import type { WorkspaceAccess } from "../api";
import { decodeMemberPage, type MemberPage } from "../assignment-members/transport";
import { requestControlPayload } from "../controls/transport";
import type { components } from "../generated/schema";
import { readApiError } from "../shared/apiError";
import { isNullableString, isNullableTimestamp, isRecord, isTimestamp, isValidId } from "../shared/decoders";

export type MemberRow = components["schemas"]["MemberRow"];
export type MemberRole = components["schemas"]["Role"];
export type MemberStanding = components["schemas"]["MemberStanding"];
export type MemberPreset = components["schemas"]["Preset"];
export type SignInMethod = components["schemas"]["SignInMethod"];
export type OneTimeCode = components["schemas"]["OneTimeCode"];
type AddMemberBody = components["schemas"]["AddMember"];
type ChangeRoleBody = components["schemas"]["ChangeRole"];
type ChangeEmailBody = components["schemas"]["ChangeEmail"];
type MemberHandoverBody = components["schemas"]["MemberHandover"];
export type OwnedKind = components["schemas"]["OwnedKind"];
export type OwnedWorkItem = components["schemas"]["OwnedWorkItem"];
export type OwnedWorkGroup = components["schemas"]["OwnedWorkGroup"];
export type HandoverAssignment = components["schemas"]["HandoverAssignment"];
export type HandedOverItem = components["schemas"]["HandedOverItem"];
export type SkippedHandoverItem = components["schemas"]["SkippedHandoverItem"];
/** The deactivation or role change a handover makes in its own transaction once every chosen item was handed over. */
export type MemberChangeAfterHandover = components["schemas"]["MemberChangeAfterHandover"];

export type MemberStandingTotals = components["schemas"]["MemberStandingTotals"];
export type MemberDirectory = {
  signInMethod: SignInMethod;
  members: MemberRow[];
  /** The members of each group across every page; null when the page holds no member. */
  totals: MemberStandingTotals | null;
  nextAfter: string | null;
  /** The presets the signed-in administrator may give. */
  givablePresets: readonly MemberPreset[];
};
export type MemberChange = { member: MemberRow; accessCode: OneTimeCode | null };
/** The work a member owns, one group per kind, in the order the API lists them. */
export type OtherOwnedKind = components["schemas"]["OtherOwnedKind"];
/** How many records of a kind that a handover does not move a member owns. */
export type OtherOwnedWork = components["schemas"]["OtherOwnedWork"];
export type OwnedWork = { memberId: string; groups: OwnedWorkGroup[]; otherWork: OtherOwnedWork[] };
/** What a handover moved, what it left with the member, and the member after the change it named (null when none was made). */
export type HandoverOutcome = { handedOver: HandedOverItem[]; skipped: SkippedHandoverItem[]; member: MemberRow | null };
/** A role change the member's owned work is checked against before it is saved. */
export type RoleChange = { role: MemberRole; presets: readonly MemberPreset[] };
export type NewMember = Pick<AddMemberBody, "newMemberId" | "displayName" | "contactEmail" | "role" | "presets" | "oidcSubject">;

export const memberRoles: Record<MemberRole, string> = {
  get operator() { return translate("members.roles.operator"); },
  get reviewer() { return translate("members.roles.reviewer"); },
  get tester() { return translate("members.roles.tester"); },
  get participant() { return translate("members.roles.participant"); },
};

/** The presets of the permission matrix an operator can hold, in the order the API lists them. */
export const memberPresets: Record<MemberPreset, { label: string; description: string }> = {
  get administrator() { return preset("administrator"); },
  get compliance_manager() { return preset("compliance_manager"); },
  get control_owner() { return preset("control_owner"); },
  get contributor() { return preset("contributor"); },
  get approver() { return preset("approver"); },
};

/** Every preset, in the order the API lists them. */
export const presetOrder = Object.keys(memberPresets) as MemberPreset[];

/** What the server gives an internal member whose presets nobody chose, as a change of role does. */
const UNCHOSEN_PRESETS: readonly MemberPreset[] = ["administrator", "compliance_manager"];

/** Whether an administrator who may give `givable` may make somebody an internal member without choosing presets. */
export function mayGiveUnchosenPresets(givable: readonly MemberPreset[]) {
  return UNCHOSEN_PRESETS.every((preset) => givable.includes(preset));
}

/** Whether the signed-in administrator may change the member: not an ended or example one, nor one with permissions they lack. */
export function isManageable(member: MemberRow) {
  return member.role !== null && !member.exampleRoster && !member.hasMoreRights;
}

function preset(value: MemberPreset) {
  return {
    label: translate(`members.presets.${value}.label`),
    description: translate(`members.presets.${value}.description`),
  };
}

export function presetLabels(presets: readonly MemberPreset[] | undefined, customRoleName?: string): string {
  const labels = (presets ?? []).map((preset) => memberPresets[preset].label);
  if (customRoleName) labels.push(translate("members.customRole", { name: customRoleName }));
  return labels.join(", ");
}

/** Whether `value` is the role a membership closed with a departure opens again with. */
export function isClosedRole(value: unknown): value is components["schemas"]["ClosedRole"] {
  return isRecord(value) && typeof value.role === "string" && Object.hasOwn(memberRoles, value.role)
    && isPresetList(value.presets) && (value.customRoleName === null || typeof value.customRoleName === "string");
}

/** The role under the name: an operator's presets name what they do. */
export function memberRoleLabel(member: Pick<MemberRow, "role" | "presets" | "customRoleName">) {
  if (!member.role) return translate("members.noRole");
  return member.role === "operator" && member.presets?.length ? presetLabels(member.presets, member.customRoleName) : memberRoles[member.role];
}

const membersPath = "/api/members";

/** The groups of the member list, in the order the API lists their members. */
export const memberStandings: readonly MemberStanding[] = ["needsAction", "active", "deactivated"];

function isStanding(value: unknown): value is MemberStanding {
  return memberStandings.some((standing) => standing === value);
}

function isCount(value: unknown) {
  return Number.isSafeInteger(value) && Number(value) >= 0;
}

function isStandingTotals(value: unknown): value is MemberStandingTotals {
  return isRecord(value) && isCount(value.needsAction) && isCount(value.active) && isCount(value.deactivated);
}

/** The member list's cursor, `<standing rank>:<member id>`, which the next page's request sends back as it came. */
function isMemberCursor(value: string) {
  const [rank, memberId, ...rest] = value.split(":");
  return rest.length === 0 && (rank === "0" || rank === "1" || rank === "2") && isValidId(memberId);
}

export function isRole(value: unknown): value is MemberRole {
  return typeof value === "string" && value in memberRoles;
}

/** An operator's presets, each one the matrix knows; absent or empty for an external member. */
export function isPresetList(value: unknown): value is MemberPreset[] | undefined {
  return value === undefined
    || (Array.isArray(value) && value.every((preset) => typeof preset === "string" && Object.hasOwn(memberPresets, preset)));
}

function isMemberRow(value: unknown): value is MemberRow {
  return isRecord(value) && isValidId(value.memberId) && isPresetList(value.presets)
    && (value.customRoleName === undefined || typeof value.customRoleName === "string")
    && isNullableString(value.displayName) && isNullableString(value.contactEmail)
    && (value.role === null || isRole(value.role))
    && isNullableTimestamp(value.deactivatedAt) && (value.role === null) === (value.deactivatedAt !== null)
    && typeof value.identityLinked === "boolean"
    && typeof value.invitationIssued === "boolean"
    && isNullableTimestamp(value.codeExpiresAt) && isNullableTimestamp(value.lastSignedInAt)
    && (value.retentionDueAt === undefined || isNullableTimestamp(value.retentionDueAt))
    && (value.tombstonedAt === undefined || isNullableTimestamp(value.tombstonedAt))
    && typeof value.exampleRoster === "boolean"
    && isStanding(value.standing)
    && (value.hasMoreRights === undefined || typeof value.hasMoreRights === "boolean")
    && (value.secondFactor === undefined || value.secondFactor === null || typeof value.secondFactor === "boolean");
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
  ids?: readonly string[],
): Promise<MemberDirectory> {
  const params = new URLSearchParams();
  if (after) params.set("after", after);
  const trimmed = search?.trim();
  if (trimmed) params.set("search", trimmed);
  if (ids) params.set("ids", ids.join(","));
  const query = params.toString();
  const path = query ? `${membersPath}?${query}` : membersPath;
  const payload = await requestControlPayload(path, access, { signal });
  const { signInMethod, members, totals, nextAfter, givablePresets } = payload;
  if ((signInMethod !== "accessCode" && signInMethod !== "oidc") || !Array.isArray(members) || !members.every(isMemberRow)
    || (totals !== null && !isStandingTotals(totals))
    || !isPresetList(givablePresets)
    || (nextAfter !== null && (typeof nextAfter !== "string" || !isMemberCursor(nextAfter)))) {
    throw new Error("Invalid member directory");
  }
  return { signInMethod, members, totals, nextAfter, givablePresets: givablePresets ?? presetOrder };
}

function post(access: WorkspaceAccess, path: string, body: object, signal: AbortSignal) {
  return requestControlPayload(path, access, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ workspaceId: access.workspaceId, memberId: access.memberId, ...body }),
    signal,
  });
}

function memberPath(memberId: string, action: "access-code" | "role" | "email" | "deactivate" | "owned-work" | "handover" | "handover-owners") {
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

export async function changeEmail(access: WorkspaceAccess, memberId: string, contactEmail: string, requestId: string,
  signal: AbortSignal) {
  const body: Pick<ChangeEmailBody, "contactEmail" | "requestId"> = { contactEmail, requestId };
  return decodeChange(await post(access, memberPath(memberId, "email"), body, signal), memberId);
}

export async function deactivateMember(access: WorkspaceAccess, memberId: string, requestId: string, signal: AbortSignal) {
  return decodeChange(await post(access, memberPath(memberId, "deactivate"), { requestId }, signal), memberId);
}

const OWNED_KINDS: readonly OwnedKind[] = [
  "control", "risk", "evidence_request", "remediation_task", "corrective_action", "policy",
];

function isOwnedKind(value: unknown): value is OwnedKind {
  return typeof value === "string" && (OWNED_KINDS as readonly string[]).includes(value);
}

function isOwnedWorkItem(value: unknown): value is OwnedWorkItem {
  return isRecord(value) && isValidId(value.id) && typeof value.title === "string"
    && (value.parentId === undefined || isValidId(value.parentId)) && isNullableString(value.detail);
}

function isOwnedWorkGroup(value: unknown): value is OwnedWorkGroup {
  return isRecord(value) && isOwnedKind(value.kind) && Number.isSafeInteger(value.total) && Number(value.total) >= 0
    && typeof value.memberMayOwn === "boolean" && Array.isArray(value.items) && value.items.every(isOwnedWorkItem)
    && (value.nextAfter === null || isValidId(value.nextAfter));
}

const OTHER_OWNED_KINDS: readonly OtherOwnedKind[] = [
  "vendor", "processing_activity", "data_subject_request", "incident", "vulnerability",
  "risk_treatment_action", "audit_request", "task", "asset",
];

function isOtherOwnedWork(value: unknown): value is OtherOwnedWork {
  return isRecord(value) && typeof value.kind === "string" && (OTHER_OWNED_KINDS as readonly string[]).includes(value.kind)
    && Number.isSafeInteger(value.total) && Number(value.total) > 0;
}

/** The controls, open risks, waiting evidence requests, open remediation tasks, open corrective actions and policies a member owns, whether they may own each kind (after `change`, when given), and how many other records a handover does not move. */
export async function listOwnedWork(access: WorkspaceAccess, memberId: string, change: RoleChange | null, signal: AbortSignal): Promise<OwnedWork> {
  const params = new URLSearchParams();
  if (change) {
    params.set("role", change.role);
    if (change.presets.length > 0) params.set("presets", change.presets.join(","));
  }
  const query = params.toString();
  const path = query ? `${memberPath(memberId, "owned-work")}?${query}` : memberPath(memberId, "owned-work");
  const payload = await requestControlPayload(path, access, { signal });
  const { groups, otherWork } = payload;
  if (payload.memberId !== memberId || !Array.isArray(groups) || !groups.every(isOwnedWorkGroup)
    || !Array.isArray(otherWork) || !otherWork.every(isOtherOwnedWork)) {
    throw new Error("Invalid owned work");
  }
  return { memberId, groups, otherWork };
}

/**
 * One page of the active members who may take over `kind` of `memberId`'s work, read through a route of the members
 * who manage members, so an operator who holds only Administrator can choose them.
 */
export async function listHandoverOwners(memberId: string, kind: OwnedKind, prefix: string, signal: AbortSignal): Promise<MemberPage> {
  const params = new URLSearchParams({ kind });
  if (prefix !== "") params.set("prefix", prefix);
  const response = await fetch(`${memberPath(memberId, "handover-owners")}?${params.toString()}`, {
    method: "GET",
    cache: "no-store",
    signal,
  });
  if (!response.ok) throw await readApiError(response);
  const page = decodeMemberPage(await response.json());
  if (!page) throw new Error("Invalid handover owners page");
  return page;
}

const SKIP_REASONS: ReadonlySet<unknown> = new Set(["owner_not_allowed", "not_owned", "owner_deactivated"]);

function isItemOf(value: unknown): value is { kind: OwnedKind; id: string; ownerMemberId: string; parentId?: string } {
  return isRecord(value) && isOwnedKind(value.kind) && isValidId(value.id) && isValidId(value.ownerMemberId)
    && (value.parentId === undefined || isValidId(value.parentId));
}

/**
 * Hands the chosen groups and items to their new owners in one request, then makes `memberChange` in the same
 * transaction once nothing was skipped; an identical retry reuses `requestId`.
 */
export async function handOverWork(access: WorkspaceAccess, memberId: string, reason: string,
  assignments: readonly HandoverAssignment[], memberChange: MemberChangeAfterHandover | null, requestId: string,
  signal: AbortSignal): Promise<HandoverOutcome> {
  const body: Pick<MemberHandoverBody, "requestId" | "reason" | "assignments" | "memberChange"> = {
    requestId, reason, assignments: [...assignments], ...(memberChange ? { memberChange } : {}),
  };
  const payload = await post(access, memberPath(memberId, "handover"), body, signal);
  const { handedOver, skipped, member } = payload;
  if (!Array.isArray(handedOver) || !handedOver.every(isItemOf) || !Array.isArray(skipped)
    || !skipped.every((item) => isRecord(item) && SKIP_REASONS.has(item.reason) && isItemOf(item))
    || !(member === null || (isMemberRow(member) && member.memberId === memberId))
    || (memberChange !== null && skipped.length === 0) !== (member !== null)) {
    throw new Error("Invalid handover outcome");
  }
  return { handedOver: handedOver as HandedOverItem[], skipped: skipped as SkippedHandoverItem[], member: member as MemberRow | null };
}
