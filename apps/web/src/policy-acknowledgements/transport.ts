import type { WorkspaceAccess } from "../api";
import { isValidMemberId } from "../assignment-members/transport";
import { isRevisionNumber } from "../controls/controlChoices";
import { ControlScopeError, isControlDate, requestControlResponse } from "../controls/transport";
import type { components, paths } from "../generated/schema";
import { isClosedRole } from "../members/transport";
import { isPersonOf, peopleOf, personOf, type OptionalPeople } from "../people/personRecord";
import {
  decodePolicyLanguages,
  decodeRosterCounts,
  decodeSecondText,
  normalizePolicyDraft,
  parseContentDispositionFilename,
  type DownloadedExport,
  type PolicyRecipientState,
  type PolicyRevision,
  type PolicyRosterCounts,
  type PolicyRosterSourceKind,
} from "../policies/transport";
import { assignmentLanguage, isPolicyLanguage } from "../policies/secondText";
import { isPolicyRecipientState } from "../policies/recipientState";
import { isProgramRecordId, listProgramRecords } from "../program-scope/transport";
import { ALLOW_MISSING_CHARACTERS } from "../pdf-characters/missingCharacters";
import { sameMemberScope } from "../shared/access";
import { ApiError, errorCodeFromPayload, readApiError } from "../shared/apiError";
import {
  codePointLength,
  isNonNegativeSafeInteger,
  isNullableString,
  isNullableTimestamp,
  isOneOf,
  isPositiveSafeInteger,
  isRecord,
  isTimestamp,
  trimProgramText,
} from "../shared/decoders";
import { TITLE_MAX } from "../shared/limits";
import { csvSeparator } from "../shared/download";

type Schemas = components["schemas"];
type Acknowledge = paths["/api/policy-acknowledgements/{id}/acknowledge"]["post"]["requestBody"]["content"]["application/json"];
type AcknowledgeAll = paths["/api/policy-acknowledgements/acknowledge-all"]["post"]["requestBody"]["content"]["application/json"];
export type AcknowledgementSkipReason = Schemas["AcknowledgementSkipReason"];
export type AcknowledgeAllOutcome = {
  acknowledged: Assignment[];
  skipped: { id: string; reason: AcknowledgementSkipReason }[];
};

/** Most assignments one acknowledge-all request takes: `maxItems` of `AcknowledgeAllPolicies.assignments`. */
export const ACKNOWLEDGE_ALL_MAX = 500;

export type ParticipantAcknowledgementState = Schemas["ParticipantAcknowledgementState"];
export type Assignment = OptionalPeople<Schemas["PolicyAcknowledgementAssignment"], "recipient">;
export type AssignedPolicy = Omit<Schemas["PolicyAcknowledgementDetail"], "assignment"> & { assignment: Assignment };

export type PolicyAudienceGroup = Schemas["PolicyAudienceGroup"];
export type PolicyAudienceGroupMember = Schemas["PolicyAudienceGroupMember"];
export type PolicyAudienceGroupRef = Schemas["PolicyAudienceGroupRef"];
export type PolicyAudienceGroupsPage = Schemas["PolicyAudienceGroupsResponse"] & {
  nextBefore: string | null;
};
export type PolicyDirectoryExclusion = Schemas["PolicyDirectoryExclusion"];
export type PolicyDirectoryExclusionSummary = Schemas["PolicyDirectoryExclusionSummary"];
export type PolicyDirectoryExclusionsPage = Schemas["PolicyDirectoryExclusionsResponse"] & {
  nextBefore: string | null;
};
export type PolicyDirectoryPerson = Schemas["PolicyDirectoryPerson"];
export type PolicyDirectoryPeoplePage = Schemas["PolicyDirectoryPeoplePage"];
export type HrPersonConflictKind = Schemas["HrPersonConflictKind"];
export type PolicyDirectoryHrConflict = Schemas["PolicyDirectoryHrConflict"];
export type PolicyDirectorySyncResponse = Schemas["PolicyDirectorySyncResponse"];
export type PolicyAudienceGroupMembersAddedResponse = Schemas["PolicyAudienceGroupMembersAddedResponse"];
export type PolicyDirectoryLeaverResponse = Schemas["PolicyDirectoryLeaverResponse"];
export type PolicyDirectoryExclusionResponse = Schemas["PolicyDirectoryExclusionResponse"];

export type PolicyAudienceRuleGroup = Schemas["PolicyAudienceRuleGroup"];
export type PolicyAudienceRulePerson = Schemas["PolicyAudienceRulePerson"];
export type PolicyAudienceRules = Schemas["PolicyAudienceRules"];
export type PolicyDistributionSettings = Schemas["PolicyDistributionSettings"];
export type PolicyDistributionTrigger = Schemas["PolicyDistributionTrigger"];
export type PolicyDistributionManualTrigger = Schemas["PolicyDistributionManualTrigger"];
export type PolicyDistributionRoundSummary = Schemas["PolicyDistributionRoundSummary"];
export type PolicyDistributionOverview = Schemas["PolicyDistributionOverview"] & {
  nextBefore: string | null;
};
export type PolicyDistributionRecipient = Schemas["PolicyDistributionRecipient"];
export type PolicyRecipientAddedReason = Schemas["PolicyRecipientAddedReason"];
export type PolicyDistributionEvent = Schemas["PolicyDistributionEvent"];
export type PolicyDistributionEventKind = Schemas["PolicyDistributionEventKind"];
export type PolicyDistributionRoundDetail = Schemas["PolicyDistributionRoundDetail"] & {
  nextHistoryBefore: string | null;
  snapshotHistoryTotal: number;
};
export type RemindPolicyRoundResponse = Schemas["RemindPolicyRoundResponse"];

export type CreateDistributionRoundInput = Omit<Schemas["CreatePolicyDistributionRound"], "workspaceId" | "memberId" | "requestId">;
export type UpdateDistributionSettingsInput = Omit<Schemas["UpdatePolicyDistributionSettings"], "workspaceId" | "memberId" | "requestId">;
export type ReassignRecipientInput = Omit<Schemas["ReassignPolicyRecipient"], "workspaceId" | "memberId" | "requestId">;
export type AddRoundRecipientsInput = Omit<Schemas["AddPolicyRoundRecipients"], "workspaceId" | "memberId" | "requestId">;
export type CreateAudienceGroupInput = Omit<Schemas["CreatePolicyAudienceGroup"], "workspaceId" | "memberId" | "requestId">;
export type AddAudienceGroupMembersInput = Omit<Schemas["AddPolicyAudienceGroupMembers"], "workspaceId" | "memberId" | "requestId">;
export type CreateAudiencePersonInput = Omit<Schemas["CreatePolicyDirectoryPerson"], "workspaceId" | "memberId" | "requestId">;
export type MarkPersonLeftInput = Omit<Schemas["MarkPolicyPersonLeft"], "workspaceId" | "memberId" | "requestId">;
export type CreateDirectoryExclusionInput = Omit<Schemas["CreatePolicyDirectoryExclusion"], "workspaceId" | "memberId" | "requestId">;

/** What the server asks people to confirm when a workspace sets no words of its own; shown in the reader's language. */
export const DEFAULT_AGREEMENT_STATEMENT = "I have read and understood this policy.";
const SHA256_PATTERN = /^sha256:[0-9a-f]{64}$/;

const PARTICIPANT_STATES: ReadonlySet<string> = new Set<ParticipantAcknowledgementState>([
  "pending",
  "overdue",
  "acknowledged",
]);
const TRIGGERS: ReadonlySet<string> = new Set<PolicyDistributionTrigger>([
  "initial",
  "material_revision",
  "renewal",
  "reissue",
]);
const ADDED_REASONS: ReadonlySet<string> = new Set<PolicyRecipientAddedReason>([
  "initial_snapshot",
  "joiner_added",
  "manual_addition",
  "reassignment",
]);
const EVENT_KINDS: ReadonlySet<string> = new Set<PolicyDistributionEventKind>([
  "round_issued",
  "joiner_added",
  "leaver_closed",
  "recipient_excluded",
  "exclusion_lifted",
  "recipient_reassigned",
  "recipient_reminded",
  "recipient_acknowledged",
]);
const ROLES: ReadonlySet<string> = new Set<Schemas["Role"]>([
  "operator",
  "reviewer",
  "tester",
  "participant",
]);
const APP_MEMBERSHIPS = ["open", "last_administrator", "recovery_account", "closed_with_departure",
  "closed_since", "several_accounts"] as const satisfies
  readonly Schemas["AppMembership"][];
const HR_CONFLICT_KINDS: ReadonlySet<string> = new Set<HrPersonConflictKind>([
  "conflicting_status",
  "unmapped_status",
  "conflicting_start_date",
  "conflicting_end_date",
  "unconfirmed_leaver",
  "unconfirmed_holder",
  "duplicate_work_email",
]);

function record(value: unknown): Record<string, unknown> {
  if (!isRecord(value)) throw new ControlScopeError();
  return value;
}

function isDigest(value: unknown): value is string {
  return typeof value === "string" && SHA256_PATTERN.test(value);
}

function isNullableDate(value: unknown): value is string | null {
  return value === null || isControlDate(value);
}

function isNullableInt(value: unknown): value is number | null {
  return value === null || isPositiveSafeInteger(value);
}

function isNullableMemberId(value: unknown): value is string | null {
  return value === null || isValidMemberId(value);
}

function isSourceKind(value: unknown): value is PolicyRosterSourceKind {
  return value === "group" || value === "direct";
}

function decodeAssignment(value: unknown): Assignment {
  const raw = record(value);
  const {
    id,
    policyId,
    revision,
    title,
    publishedAt,
    recipientMemberId,
    assignedAt,
    active,
    acknowledgedAt,
    dueOn,
    revisionDigest,
    roundNumber,
    state,
    acknowledgedLanguage,
  } = raw;
  const languages = decodePolicyLanguages(raw.languages);
  const people = peopleOf(raw, { recipient: "recipientMemberId" });
  if (!people) throw new ControlScopeError();
  if (!isProgramRecordId(id) || !isProgramRecordId(policyId) || !isRevisionNumber(revision)
    || typeof title !== "string" || !title || title !== trimProgramText(title)
    || codePointLength(title) > TITLE_MAX || /\p{Cc}/u.test(title) || !isTimestamp(publishedAt) || !isValidMemberId(recipientMemberId)
    || !isTimestamp(assignedAt) || typeof active !== "boolean" || !isNullableTimestamp(acknowledgedAt)) {
    throw new ControlScopeError();
  }
  if (dueOn !== undefined && !isNullableDate(dueOn)) throw new ControlScopeError();
  if (roundNumber !== undefined && !isNullableInt(roundNumber)) throw new ControlScopeError();
  if (revisionDigest !== undefined && revisionDigest !== "" && !isDigest(revisionDigest)) throw new ControlScopeError();
  if (state !== undefined && (typeof state !== "string" || !PARTICIPANT_STATES.has(state))) throw new ControlScopeError();

  if (acknowledgedLanguage !== undefined && acknowledgedLanguage !== null && !isPolicyLanguage(acknowledgedLanguage)) {
    throw new ControlScopeError();
  }

  const resolvedState: ParticipantAcknowledgementState =
    state !== undefined
      ? (state as ParticipantAcknowledgementState)
      : acknowledgedAt !== null
        ? "acknowledged"
        : "pending";

  return {
    ...people,
    id,
    policyId,
    revision,
    title,
    publishedAt,
    recipientMemberId,
    assignedAt,
    active,
    acknowledgedAt,
    dueOn: dueOn ?? null,
    revisionDigest: typeof revisionDigest === "string" ? revisionDigest : "",
    roundNumber: roundNumber ?? null,
    state: resolvedState,
    ...(languages ? { languages } : {}),
    ...(acknowledgedLanguage ? { acknowledgedLanguage } : {}),
  };
}

function assignPath(revision: PolicyRevision) {
  return `/api/program/policies/${encodeURIComponent(revision.policyId)}/revisions/${revision.revision}/acknowledgements`;
}

function assignmentMatchesRevision(assignment: Assignment, revision: PolicyRevision) {
  return (
    assignment.policyId === revision.policyId &&
    assignment.revision === revision.revision &&
    assignment.title === revision.title &&
    assignment.publishedAt === revision.publication?.publishedAt
  );
}

function sameAssignment(observed: Assignment, expected: Assignment, access: WorkspaceAccess) {
  return (
    observed.id === expected.id &&
    observed.policyId === expected.policyId &&
    observed.revision === expected.revision &&
    observed.title === expected.title &&
    observed.publishedAt === expected.publishedAt &&
    observed.assignedAt === expected.assignedAt &&
    observed.active &&
    observed.recipientMemberId === access.memberId &&
    observed.recipientMemberId === expected.recipientMemberId &&
    (expected.acknowledgedAt === null || observed.acknowledgedAt === expected.acknowledgedAt)
  );
}

export function listPolicyAssignments(
  access: WorkspaceAccess,
  revision: PolicyRevision,
  before: string | null,
  signal: AbortSignal,
) {
  return listProgramRecords(
    assignPath(revision),
    "assignments",
    (value) => {
      const assignment = decodeAssignment(value);
      if (!assignmentMatchesRevision(assignment, revision)) throw new ControlScopeError();
      return assignment;
    },
    access,
    before,
    signal,
  );
}

async function assignedPolicyRequest(
  path: string,
  access: WorkspaceAccess,
  options: RequestInit,
): Promise<{ payload: Record<string, unknown>; status: number }> {
  if (access.workspaceId === "demo") throw new ControlScopeError();
  const response = await fetch(path, { ...options, cache: "no-store" });
  const payload: unknown = await response.json().catch(() => undefined);
  if (!response.ok) {
    throw new ApiError(response.status, errorCodeFromPayload(payload), payload);
  }
  if (
    !isRecord(payload)
    || !isRecord(payload.access)
    || !sameMemberScope(payload.access as Pick<WorkspaceAccess, "workspaceId" | "memberId" | "role">, access)
  ) {
    throw new ControlScopeError();
  }
  return { payload, status: response.status };
}

export function listAssignedPolicies(access: WorkspaceAccess, before: string | null, signal: AbortSignal) {
  return listProgramRecords(
    "/api/policy-acknowledgements",
    "assignments",
    (value) => {
      const assignment = decodeAssignment(value);
      if (!assignment.active || assignment.recipientMemberId !== access.memberId) throw new ControlScopeError();
      return assignment;
    },
    access,
    before,
    signal,
    assignedPolicyRequest,
  );
}

async function matchesDigest(workspaceId: string, policy: AssignedPolicy["policy"]) {
  // The API encodes the ID as an i64 JSON number. Keep its validated decimal digits intact.
  const tuple = `[${JSON.stringify(workspaceId)},${policy.policyId},${policy.revision},${JSON.stringify(policy.title)},${JSON.stringify(policy.content)}]`;
  const second = policy.secondText;
  const text = second
    ? `v2\0[${tuple},${JSON.stringify([second.firstLanguage, second.language, second.title, second.content, second.prevailingLanguage])}]`
    : `v1\0${tuple}`;
  const bytes = new TextEncoder().encode(`oc-policy-acknowledgement-${text}`);
  const hash = await crypto.subtle.digest("SHA-256", bytes);
  const hex = Array.from(new Uint8Array(hash), (byte) => byte.toString(16).padStart(2, "0")).join("");
  return policy.revisionDigest === `sha256:${hex}`;
}

export async function readAssignedPolicy(
  access: WorkspaceAccess,
  expected: Assignment,
  signal: AbortSignal,
): Promise<AssignedPolicy> {
  const { payload, status } = await assignedPolicyRequest(`/api/policy-acknowledgements/${encodeURIComponent(expected.id)}`, access, { signal });
  const assignment = decodeAssignment(payload.assignment);
  const rawPolicy = record(payload.policy);
  const {
    policyId,
    revision,
    title,
    content,
    publishedAt,
    revisionDigest,
    effectiveFrom,
    dueOn,
    agreementStatement,
  } = rawPolicy;
  if (
    status !== 200 ||
    !sameAssignment(assignment, expected, access) ||
    policyId !== assignment.policyId ||
    revision !== assignment.revision ||
    title !== assignment.title ||
    publishedAt !== assignment.publishedAt ||
    typeof content !== "string" ||
    !isDigest(revisionDigest) ||
    normalizePolicyDraft(title, content)?.content !== content
  ) {
    throw new ControlScopeError();
  }
  if (effectiveFrom !== undefined && !isControlDate(effectiveFrom)) throw new ControlScopeError();
  if (dueOn !== undefined && !isNullableDate(dueOn)) throw new ControlScopeError();
  if (agreementStatement !== undefined && (typeof agreementStatement !== "string" || !agreementStatement.trim())) {
    throw new ControlScopeError();
  }
  const fallbackEffective = publishedAt.slice(0, 10);
  if (effectiveFrom === undefined && !isControlDate(fallbackEffective)) throw new ControlScopeError();
  const secondText = decodeSecondText(rawPolicy.secondText);
  const policy: AssignedPolicy["policy"] = {
    policyId,
    revision,
    title,
    content,
    ...(secondText ? { secondText } : {}),
    publishedAt,
    revisionDigest,
    effectiveFrom: effectiveFrom ?? fallbackEffective,
    dueOn: dueOn !== undefined ? dueOn : assignment.dueOn,
    agreementStatement: agreementStatement ?? DEFAULT_AGREEMENT_STATEMENT,
    pictures: Array.isArray(rawPolicy.pictures) ? rawPolicy.pictures : [],
  };
  if (!(await matchesDigest(access.workspaceId, policy))) throw new ControlScopeError();
  signal.throwIfAborted();
  return { access, assignment, policy };
}

/** `readLanguage` is the language the member had open; a policy in one language has none. */
export async function acknowledgePolicy(
  access: WorkspaceAccess,
  selected: AssignedPolicy,
  readLanguage: string | undefined,
  requestId: string,
  signal: AbortSignal,
) {
  const body: Acknowledge = {
    workspaceId: access.workspaceId,
    memberId: access.memberId,
    requestId,
    revisionDigest: selected.policy.revisionDigest,
    ...(readLanguage ? { readLanguage } : {}),
  };
  const { payload, status } = await assignedPolicyRequest(
    `/api/policy-acknowledgements/${encodeURIComponent(selected.assignment.id)}/acknowledge`,
    access,
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
      signal,
    },
  );
  const assignment = decodeAssignment(payload.assignment);
  if (
    (status !== 200 && status !== 201) ||
    !sameAssignment(assignment, selected.assignment, access) ||
    assignment.acknowledgedAt === null
  ) {
    throw new ControlScopeError();
  }
  return assignment;
}

/** The assigned revision as a PDF: facts first, then the text the member is asked to acknowledge. */
export function assignedPolicyPdfPath(assignmentId: string) {
  return `/api/policy-acknowledgements/${encodeURIComponent(assignmentId)}/pdf`;
}

/** The assigned revision's PDF, read first so a failure is reported on the page instead of replacing it. */
export async function downloadAssignedPolicyPdf(
  assignmentId: string,
  signal: AbortSignal,
  allowMissingCharacters = false,
  language?: string,
): Promise<DownloadedExport> {
  const parameters = [
    ...(allowMissingCharacters ? [ALLOW_MISSING_CHARACTERS] : []),
    ...(language ? [`language=${encodeURIComponent(language)}`] : []),
  ];
  const query = parameters.length > 0 ? `?${parameters.join("&")}` : "";
  const response = await fetch(assignedPolicyPdfPath(assignmentId) + query, { method: "GET", cache: "no-store", signal });
  if (!response.ok) throw await readApiError(response, { includePayload: true });
  const blob = await response.blob();
  return { blob, filename: parseContentDispositionFilename(response.headers.get("content-disposition"), "policy.pdf") };
}

/** The assignments one acknowledge-all request takes, out of `total` the member still has to acknowledge. */
export type OutstandingAssignments = { items: Assignment[]; total: number };

/**
 * The newest assignments of the member that are still to acknowledge, up to what one acknowledge-all request takes,
 * and how many there are in all: every page is read, so the member can be told how many stay outstanding.
 */
export async function listOutstandingAssignments(access: WorkspaceAccess, signal: AbortSignal): Promise<OutstandingAssignments> {
  const items: Assignment[] = [];
  let total = 0;
  let before: string | null = null;
  do {
    const page = await listAssignedPolicies(access, before, signal);
    for (const item of page.items) {
      if (item.acknowledgedAt !== null) continue;
      total += 1;
      if (items.length < ACKNOWLEDGE_ALL_MAX) items.push(item);
    }
    before = page.nextBefore;
  } while (before !== null);
  return { items, total };
}

const SKIP_REASONS: ReadonlySet<string> = new Set<AcknowledgementSkipReason>(["unavailable", "changed", "already_acknowledged"]);

/**
 * Acknowledges each listed assignment with the digest of the revision the list showed, as one acknowledgement at a
 * time would; the server skips, with the reason, an assignment that is gone, changed or already acknowledged.
 */
export async function acknowledgeAllPolicies(
  access: WorkspaceAccess,
  assignments: readonly Assignment[],
  requestId: string,
  signal: AbortSignal,
): Promise<AcknowledgeAllOutcome> {
  const body: AcknowledgeAll = {
    workspaceId: access.workspaceId,
    memberId: access.memberId,
    requestId,
    assignments: assignments.map((assignment) => {
      const readLanguage = assignmentLanguage(assignment);
      return { id: assignment.id, revisionDigest: assignment.revisionDigest, ...(readLanguage ? { readLanguage } : {}) };
    }),
  };
  const { payload, status } = await assignedPolicyRequest("/api/policy-acknowledgements/acknowledge-all", access, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
    signal,
  });
  if (status !== 200 || !Array.isArray(payload.acknowledged) || !Array.isArray(payload.skipped)) {
    throw new ControlScopeError();
  }
  const listed = new Map(assignments.map((assignment) => [assignment.id, assignment]));
  const acknowledged = payload.acknowledged.map((value) => {
    const assignment = decodeAssignment(value);
    const expected = listed.get(assignment.id);
    if (!expected || !sameAssignment(assignment, expected, access) || assignment.acknowledgedAt === null) {
      throw new ControlScopeError();
    }
    return assignment;
  });
  const skipped = payload.skipped.map((value) => {
    const { id, reason } = record(value);
    if (typeof id !== "string" || !listed.has(id) || typeof reason !== "string" || !SKIP_REASONS.has(reason)) {
      throw new ControlScopeError();
    }
    return { id, reason: reason as AcknowledgementSkipReason };
  });
  return { acknowledged, skipped };
}

// ---------------------------------------------------------------------------
// Audience directory decoders & transport (groups, people, exclusions)
// ---------------------------------------------------------------------------

function decodeGroupRef(value: unknown): PolicyAudienceGroupRef {
  const raw = record(value);
  if (!isProgramRecordId(raw.id) || typeof raw.name !== "string" || !raw.name.trim()) throw new ControlScopeError();
  return { id: raw.id, name: raw.name };
}

function decodeExclusionSummary(value: unknown): PolicyDirectoryExclusionSummary {
  const raw = record(value);
  if (!isProgramRecordId(raw.id) || typeof raw.reason !== "string" || !isTimestamp(raw.excludedAt)) {
    throw new ControlScopeError();
  }
  return { id: raw.id, reason: raw.reason, excludedAt: raw.excludedAt };
}

export function decodeDirectoryPerson(value: unknown): PolicyDirectoryPerson {
  const raw = record(value);
  const {
    id,
    memberId,
    memberRole,
    externalRef,
    displayName,
    email,
    department,
    active,
    joinedOn,
    firstDay,
    leftOn,
    leftAt,
    appMembership,
    appAccount,
    appAccountEmail,
    closedRole,
    groups,
    activeWorkspaceExclusion,
  } = raw;
  if (
    !isProgramRecordId(id) ||
    !isNullableMemberId(memberId) ||
    (memberRole !== null && (typeof memberRole !== "string" || !ROLES.has(memberRole))) ||
    !isNullableString(externalRef) ||
    typeof displayName !== "string" ||
    !displayName.trim() ||
    !isNullableString(email) ||
    !isNullableString(department) ||
    typeof active !== "boolean" ||
    !isControlDate(joinedOn) ||
    !isNullableDate(firstDay) ||
    !isNullableDate(leftOn) ||
    (leftAt !== null && !isTimestamp(leftAt)) ||
    (appMembership !== null && !isOneOf(APP_MEMBERSHIPS, appMembership)) ||
    (appAccount !== null && !(isRecord(appAccount) && isValidMemberId(appAccount.id) && isPersonOf(appAccount, appAccount.id))) ||
    !isNullableString(appAccountEmail) ||
    (closedRole !== null && !isClosedRole(closedRole)) ||
    !Array.isArray(groups)
  ) {
    throw new ControlScopeError();
  }
  return {
    id,
    memberId,
    memberRole: memberRole as Schemas["Role"] | null,
    externalRef,
    displayName,
    email,
    department,
    active,
    joinedOn,
    firstDay,
    leftOn,
    leftAt,
    appMembership,
    appAccount,
    appAccountEmail,
    closedRole,
    groups: groups.map(decodeGroupRef),
    activeWorkspaceExclusion:
      activeWorkspaceExclusion === null ? null : decodeExclusionSummary(activeWorkspaceExclusion),
  };
}

function decodeGroupMember(value: unknown): PolicyAudienceGroupMember {
  const raw = record(value);
  if (
    !isProgramRecordId(raw.personId) ||
    !isNullableMemberId(raw.memberId) ||
    typeof raw.displayName !== "string" ||
    !raw.displayName.trim() ||
    !isNullableString(raw.email) ||
    typeof raw.active !== "boolean" ||
    !isTimestamp(raw.addedAt)
  ) {
    throw new ControlScopeError();
  }
  return {
    personId: raw.personId,
    memberId: raw.memberId,
    displayName: raw.displayName,
    email: raw.email,
    active: raw.active,
    addedAt: raw.addedAt,
  };
}

function decodeAudienceGroup(value: unknown): PolicyAudienceGroup {
  const raw = record(value);
  if (
    !isProgramRecordId(raw.id) ||
    typeof raw.name !== "string" ||
    !raw.name.trim() ||
    !isNullableString(raw.description) ||
    !isTimestamp(raw.createdAt) ||
    !isValidMemberId(raw.createdByMemberId) ||
    !isNonNegativeSafeInteger(raw.memberCount) ||
    !Array.isArray(raw.members)
  ) {
    throw new ControlScopeError();
  }
  return {
    id: raw.id,
    name: raw.name,
    description: raw.description,
    createdAt: raw.createdAt,
    createdByMemberId: raw.createdByMemberId,
    memberCount: raw.memberCount,
    members: raw.members.map(decodeGroupMember),
  };
}

function decodeDirectoryExclusion(value: unknown): PolicyDirectoryExclusion {
  const raw = record(value);
  const {
    id,
    personId,
    memberId,
    personDisplayName,
    personEmail,
    policyId,
    policyTitle,
    reason,
    active,
    excludedAt,
    excludedByMemberId,
    excludedBy,
    endedAt,
    endedByMemberId,
    endedBy,
  } = raw;
  if (
    !isProgramRecordId(id) ||
    !isProgramRecordId(personId) ||
    !isNullableMemberId(memberId) ||
    typeof personDisplayName !== "string" ||
    !personDisplayName.trim() ||
    !isNullableString(personEmail) ||
    (policyId !== null && !isProgramRecordId(policyId)) ||
    !isNullableString(policyTitle) ||
    typeof reason !== "string" ||
    typeof active !== "boolean" ||
    !isTimestamp(excludedAt) ||
    !isValidMemberId(excludedByMemberId) ||
    (endedAt !== null && !isTimestamp(endedAt)) ||
    !isNullableMemberId(endedByMemberId)
  ) {
    throw new ControlScopeError();
  }
  const decodedExcludedBy = personOf(excludedBy, excludedByMemberId);
  if (!decodedExcludedBy) throw new ControlScopeError();
  const decodedEndedBy =
    endedByMemberId === null
      ? (endedBy === null || endedBy === undefined ? null : undefined)
      : personOf(endedBy, endedByMemberId);
  if (decodedEndedBy === undefined) throw new ControlScopeError();
  return {
    id,
    personId,
    memberId,
    personDisplayName,
    personEmail,
    policyId,
    policyTitle,
    reason,
    active,
    excludedAt,
    excludedByMemberId,
    excludedBy: decodedExcludedBy,
    endedAt,
    endedByMemberId,
    endedBy: decodedEndedBy,
  };
}

export async function listAudiencePeople(
  access: WorkspaceAccess,
  options: { active?: boolean; q?: string; before?: string | null },
  signal: AbortSignal,
): Promise<PolicyDirectoryPeoplePage> {
  const params = new URLSearchParams();
  if (options.active !== undefined) params.set("active", String(options.active));
  if (options.q?.trim()) params.set("q", options.q.trim());
  if (options.before) params.set("before", options.before);
  const suffix = params.toString() ? `?${params}` : "";
  const { payload, status } = await requestControlResponse(`/api/program/policy-audience/people${suffix}`, access, { signal });
  if (
    status !== 200 ||
    !Array.isArray(payload.people) ||
    (payload.nextBefore !== null && !isProgramRecordId(payload.nextBefore))
  ) {
    throw new ControlScopeError();
  }
  return {
    access,
    people: payload.people.map(decodeDirectoryPerson),
    nextBefore: payload.nextBefore,
  };
}

export async function createAudiencePerson(
  access: WorkspaceAccess,
  input: CreateAudiencePersonInput,
  requestId: string,
  signal: AbortSignal,
): Promise<PolicyDirectoryPerson> {
  const body: Schemas["CreatePolicyDirectoryPerson"] = {
    workspaceId: access.workspaceId,
    memberId: access.memberId,
    requestId,
    ...input,
  };
  const { payload, status } = await requestControlResponse("/api/program/policy-audience/people", access, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
    signal,
  });
  if (status !== 200 && status !== 201) throw new ControlScopeError();
  return decodeDirectoryPerson(payload.person);
}

function decodeHrConflict(value: unknown): PolicyDirectoryHrConflict {
  const raw = record(value);
  if (
    typeof raw.workEmail !== "string" ||
    !raw.workEmail.trim() ||
    typeof raw.kind !== "string" ||
    !HR_CONFLICT_KINDS.has(raw.kind) ||
    typeof raw.detail !== "string" ||
    !raw.detail.trim()
  ) {
    throw new ControlScopeError();
  }
  return {
    workEmail: raw.workEmail,
    kind: raw.kind as HrPersonConflictKind,
    detail: raw.detail,
  };
}

export async function syncAudiencePeople(
  access: WorkspaceAccess,
  requestId: string,
  signal: AbortSignal,
): Promise<PolicyDirectorySyncResponse> {
  const body: Schemas["SyncPolicyAudiencePeople"] = {
    workspaceId: access.workspaceId,
    memberId: access.memberId,
    requestId,
  };
  const { payload, status } = await requestControlResponse("/api/program/policy-audience/people/sync", access, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
    signal,
  });
  if (
    status !== 200 ||
    !isNonNegativeSafeInteger(payload.addedCount) ||
    !isNonNegativeSafeInteger(payload.updatedCount) ||
    !isNonNegativeSafeInteger(payload.joinersPropagatedCount) ||
    !isNonNegativeSafeInteger(payload.leaversClosedCount) ||
    !isNullableString(payload.hrProvider) ||
    !isNonNegativeSafeInteger(payload.hrConflictCount) ||
    !Array.isArray(payload.hrConflicts)
  ) {
    throw new ControlScopeError();
  }
  const hrConflicts = payload.hrConflicts.map(decodeHrConflict);
  if (payload.hrConflictCount !== hrConflicts.length) {
    throw new ControlScopeError();
  }
  return {
    access,
    addedCount: payload.addedCount,
    updatedCount: payload.updatedCount,
    joinersPropagatedCount: payload.joinersPropagatedCount,
    leaversClosedCount: payload.leaversClosedCount,
    hrProvider: payload.hrProvider,
    hrConflictCount: payload.hrConflictCount,
    hrConflicts,
  };
}

export async function markAudiencePersonLeft(
  access: WorkspaceAccess,
  personId: string,
  input: MarkPersonLeftInput,
  requestId: string,
  signal: AbortSignal,
): Promise<PolicyDirectoryLeaverResponse> {
  const body: Schemas["MarkPolicyPersonLeft"] = {
    workspaceId: access.workspaceId,
    memberId: access.memberId,
    requestId,
    ...input,
  };
  const { payload, status } = await requestControlResponse(
    `/api/program/policy-audience/people/${encodeURIComponent(personId)}/leave`,
    access,
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
      signal,
    },
  );
  if (status !== 200 || !isNonNegativeSafeInteger(payload.closedRecipientsCount)
    || typeof payload.membershipClosed !== "boolean") throw new ControlScopeError();
  return {
    access,
    closedRecipientsCount: payload.closedRecipientsCount,
    membershipClosed: payload.membershipClosed,
    person: decodeDirectoryPerson(payload.person),
  };
}

export async function listAudienceGroupsPage(
  access: WorkspaceAccess,
  options: { before?: string | null },
  signal: AbortSignal,
): Promise<PolicyAudienceGroupsPage> {
  const params = new URLSearchParams();
  if (options.before) params.set("before", options.before);
  const suffix = params.toString() ? `?${params}` : "";
  const { payload, status } = await requestControlResponse(`/api/program/policy-audience/groups${suffix}`, access, { signal });
  if (
    status !== 200 ||
    !Array.isArray(payload.groups) ||
    (payload.nextBefore !== null && !isProgramRecordId(payload.nextBefore))
  ) {
    throw new ControlScopeError();
  }
  return {
    access,
    groups: payload.groups.map(decodeAudienceGroup),
    nextBefore: payload.nextBefore,
  };
}

export async function createAudienceGroup(
  access: WorkspaceAccess,
  input: CreateAudienceGroupInput,
  requestId: string,
  signal: AbortSignal,
): Promise<PolicyAudienceGroup> {
  const body: Schemas["CreatePolicyAudienceGroup"] = {
    workspaceId: access.workspaceId,
    memberId: access.memberId,
    requestId,
    ...input,
  };
  const { payload, status } = await requestControlResponse("/api/program/policy-audience/groups", access, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
    signal,
  });
  if (status !== 200 && status !== 201) throw new ControlScopeError();
  return decodeAudienceGroup(payload.group);
}

export async function addAudienceGroupMembers(
  access: WorkspaceAccess,
  groupId: string,
  input: AddAudienceGroupMembersInput,
  requestId: string,
  signal: AbortSignal,
): Promise<PolicyAudienceGroupMembersAddedResponse> {
  const body: Schemas["AddPolicyAudienceGroupMembers"] = {
    workspaceId: access.workspaceId,
    memberId: access.memberId,
    requestId,
    ...input,
  };
  const { payload, status } = await requestControlResponse(
    `/api/program/policy-audience/groups/${encodeURIComponent(groupId)}/members`,
    access,
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
      signal,
    },
  );
  if (
    status !== 200 ||
    !isNonNegativeSafeInteger(payload.addedCount) ||
    !isNonNegativeSafeInteger(payload.propagatedRoundsCount)
  ) {
    throw new ControlScopeError();
  }
  return {
    access,
    addedCount: payload.addedCount,
    propagatedRoundsCount: payload.propagatedRoundsCount,
    group: decodeAudienceGroup(payload.group),
  };
}

export async function removeAudienceGroupMember(
  access: WorkspaceAccess,
  groupId: string,
  personId: string,
  signal: AbortSignal,
): Promise<PolicyAudienceGroup> {
  const { payload, status } = await requestControlResponse(
    `/api/program/policy-audience/groups/${encodeURIComponent(groupId)}/members/${encodeURIComponent(personId)}`,
    access,
    { method: "DELETE", signal },
  );
  if (status !== 200) throw new ControlScopeError();
  return decodeAudienceGroup(payload.group);
}

export async function listDirectoryExclusionsPage(
  access: WorkspaceAccess,
  options: { policyId?: string; activeOnly?: boolean; before?: string | null },
  signal: AbortSignal,
): Promise<PolicyDirectoryExclusionsPage> {
  const params = new URLSearchParams();
  if (options.policyId) params.set("policyId", options.policyId);
  if (options.activeOnly !== undefined) params.set("activeOnly", String(options.activeOnly));
  if (options.before) params.set("before", options.before);
  const suffix = params.toString() ? `?${params}` : "";
  const { payload, status } = await requestControlResponse(`/api/program/policy-audience/exclusions${suffix}`, access, { signal });
  if (
    status !== 200 ||
    !Array.isArray(payload.exclusions) ||
    (payload.nextBefore !== null && !isProgramRecordId(payload.nextBefore))
  ) {
    throw new ControlScopeError();
  }
  return {
    access,
    exclusions: payload.exclusions.map(decodeDirectoryExclusion),
    nextBefore: payload.nextBefore,
  };
}

export async function createDirectoryExclusion(
  access: WorkspaceAccess,
  input: CreateDirectoryExclusionInput,
  requestId: string,
  signal: AbortSignal,
): Promise<PolicyDirectoryExclusionResponse> {
  const body: Schemas["CreatePolicyDirectoryExclusion"] = {
    workspaceId: access.workspaceId,
    memberId: access.memberId,
    requestId,
    ...input,
  };
  const { payload, status } = await requestControlResponse("/api/program/policy-audience/exclusions", access, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
    signal,
  });
  if ((status !== 200 && status !== 201) || !isNonNegativeSafeInteger(payload.affectedRecipientsCount)) {
    throw new ControlScopeError();
  }
  return {
    access,
    affectedRecipientsCount: payload.affectedRecipientsCount,
    exclusion: decodeDirectoryExclusion(payload.exclusion),
  };
}

export async function endDirectoryExclusion(
  access: WorkspaceAccess,
  exclusionId: string,
  requestId: string,
  signal: AbortSignal,
): Promise<PolicyDirectoryExclusionResponse> {
  const body: Schemas["EndPolicyDirectoryExclusion"] = {
    workspaceId: access.workspaceId,
    memberId: access.memberId,
    requestId,
  };
  const { payload, status } = await requestControlResponse(
    `/api/program/policy-audience/exclusions/${encodeURIComponent(exclusionId)}/end`,
    access,
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
      signal,
    },
  );
  if (status !== 200 || !isNonNegativeSafeInteger(payload.affectedRecipientsCount)) throw new ControlScopeError();
  return {
    access,
    affectedRecipientsCount: payload.affectedRecipientsCount,
    exclusion: decodeDirectoryExclusion(payload.exclusion),
  };
}

// ---------------------------------------------------------------------------
// Policy distribution rounds, settings, reassignment, reminders & export
// ---------------------------------------------------------------------------

function decodeDistributionSettings(value: unknown): PolicyDistributionSettings {
  const raw = record(value);
  const { dueDays, renewalIntervalMonths, updatedAt, updatedBy, updatedByMemberId } = raw;
  if (
    !isNullableInt(dueDays) ||
    !isNullableInt(renewalIntervalMonths) ||
    (updatedAt !== null && !isTimestamp(updatedAt)) ||
    !isNullableMemberId(updatedByMemberId)
  ) {
    throw new ControlScopeError();
  }
  const decodedUpdatedBy =
    updatedByMemberId === null
      ? (updatedBy === null || updatedBy === undefined ? null : undefined)
      : personOf(updatedBy, updatedByMemberId);
  if (decodedUpdatedBy === undefined) throw new ControlScopeError();
  return {
    dueDays,
    renewalIntervalMonths,
    updatedAt,
    updatedByMemberId,
    updatedBy: decodedUpdatedBy,
  };
}

function decodeAudienceRules(value: unknown): PolicyAudienceRules {
  const raw = record(value);
  if (!Array.isArray(raw.groups) || !Array.isArray(raw.people)) throw new ControlScopeError();
  const groups = raw.groups.map((item) => {
    const g = record(item);
    if (!isProgramRecordId(g.id) || typeof g.name !== "string" || !isNonNegativeSafeInteger(g.memberCount)) {
      throw new ControlScopeError();
    }
    return { id: g.id, name: g.name, memberCount: g.memberCount };
  });
  const people = raw.people.map((item) => {
    const p = record(item);
    if (
      !isProgramRecordId(p.id) ||
      !isNullableMemberId(p.memberId) ||
      typeof p.displayName !== "string" ||
      !isNullableString(p.email) ||
      typeof p.active !== "boolean"
    ) {
      throw new ControlScopeError();
    }
    return { id: p.id, memberId: p.memberId, displayName: p.displayName, email: p.email, active: p.active };
  });
  return { groups, people };
}

function decodeRoundSummary(value: unknown): PolicyDistributionRoundSummary {
  const raw = record(value);
  const {
    id,
    policyId,
    revision,
    roundNumber,
    trigger,
    revisionDigest,
    dueDays,
    dueOn,
    nextRenewalOn,
    renewalDue,
    issuedAt,
    issuedByMemberId,
    issuedBy,
    closedAt,
    counts,
  } = raw;
  if (
    !isProgramRecordId(id) ||
    !isProgramRecordId(policyId) ||
    !isPositiveSafeInteger(revision) ||
    !isPositiveSafeInteger(roundNumber) ||
    typeof trigger !== "string" ||
    !TRIGGERS.has(trigger) ||
    !isDigest(revisionDigest) ||
    !isNullableInt(dueDays) ||
    !isControlDate(dueOn) ||
    !isNullableDate(nextRenewalOn) ||
    typeof renewalDue !== "boolean" ||
    !isTimestamp(issuedAt) ||
    !isValidMemberId(issuedByMemberId) ||
    (closedAt !== null && !isTimestamp(closedAt))
  ) {
    throw new ControlScopeError();
  }
  const decodedIssuer = personOf(issuedBy, issuedByMemberId);
  if (!decodedIssuer) throw new ControlScopeError();
  return {
    id,
    policyId,
    revision,
    roundNumber,
    trigger: trigger as PolicyDistributionTrigger,
    revisionDigest,
    dueDays,
    dueOn,
    nextRenewalOn,
    renewalDue,
    issuedAt,
    issuedByMemberId,
    issuedBy: decodedIssuer,
    closedAt,
    counts: decodeRosterCounts(counts),
  };
}

function decodeDistributionRecipient(value: unknown): PolicyDistributionRecipient {
  const raw = record(value);
  const {
    id,
    personId,
    memberId,
    displayName,
    email,
    sourceKind,
    sourceGroupId,
    sourceGroupName,
    addedAt,
    addedReason,
    dueOn,
    assignmentId,
    state,
    acknowledgedAt,
    acknowledgedRevisionDigest,
    closedReason,
    closedAt,
    lastRemindedAt,
    reminderCount,
    acknowledgedLanguage,
  } = raw;
  if (
    !isProgramRecordId(id) ||
    !isProgramRecordId(personId) ||
    !isNullableMemberId(memberId) ||
    typeof displayName !== "string" ||
    !displayName.trim() ||
    !isNullableString(email) ||
    !isSourceKind(sourceKind) ||
    (sourceGroupId !== null && !isProgramRecordId(sourceGroupId)) ||
    !isNullableString(sourceGroupName) ||
    !isTimestamp(addedAt) ||
    typeof addedReason !== "string" ||
    !ADDED_REASONS.has(addedReason) ||
    !isControlDate(dueOn) ||
    (assignmentId !== null && !isProgramRecordId(assignmentId)) ||
    !isPolicyRecipientState(state) ||
    (acknowledgedAt !== null && !isTimestamp(acknowledgedAt)) ||
    (acknowledgedRevisionDigest !== null && !isDigest(acknowledgedRevisionDigest)) ||
    !isNullableString(closedReason) ||
    (closedAt !== null && !isTimestamp(closedAt)) ||
    (lastRemindedAt !== null && !isTimestamp(lastRemindedAt)) ||
    !isNonNegativeSafeInteger(reminderCount) ||
    (acknowledgedLanguage !== undefined && acknowledgedLanguage !== null && !isPolicyLanguage(acknowledgedLanguage))
  ) {
    throw new ControlScopeError();
  }
  return {
    id,
    personId,
    memberId,
    displayName,
    email,
    sourceKind,
    sourceGroupId,
    sourceGroupName,
    addedAt,
    addedReason: addedReason as PolicyRecipientAddedReason,
    dueOn,
    assignmentId,
    state,
    acknowledgedAt,
    acknowledgedRevisionDigest,
    closedReason,
    closedAt,
    lastRemindedAt,
    reminderCount,
    ...(acknowledgedLanguage ? { acknowledgedLanguage } : {}),
  };
}

function decodeDistributionEvent(value: unknown): PolicyDistributionEvent {
  const raw = record(value);
  const { id, roundId, recipientId, kind, detail, actorMemberId, actor, recordedAt } = raw;
  if (
    !isProgramRecordId(id) ||
    !isProgramRecordId(roundId) ||
    (recipientId !== null && !isProgramRecordId(recipientId)) ||
    typeof kind !== "string" ||
    !EVENT_KINDS.has(kind) ||
    !isNullableString(detail) ||
    !isNullableMemberId(actorMemberId) ||
    !isTimestamp(recordedAt)
  ) {
    throw new ControlScopeError();
  }
  const decodedActor =
    actorMemberId === null
      ? (actor === null || actor === undefined ? null : undefined)
      : personOf(actor, actorMemberId);
  if (decodedActor === undefined) throw new ControlScopeError();
  return {
    id,
    roundId,
    recipientId,
    kind: kind as PolicyDistributionEventKind,
    detail,
    actorMemberId,
    actor: decodedActor,
    recordedAt,
  };
}

function decodeDistributionOverview(payload: Record<string, unknown>, access: WorkspaceAccess, policyId: string): PolicyDistributionOverview {
  if (
    payload.policyId !== policyId ||
    !isNullableInt(payload.inForceRevision) ||
    (payload.nextBefore !== null && !isProgramRecordId(payload.nextBefore)) ||
    (payload.latestOpenRoundId !== null && !isProgramRecordId(payload.latestOpenRoundId)) ||
    !isNullableDate(payload.renewalDueOn) ||
    !isNonNegativeSafeInteger(payload.legacyAssignmentsCount) ||
    !isNonNegativeSafeInteger(payload.legacyAcknowledgedCount) ||
    !Array.isArray(payload.rounds)
  ) {
    throw new ControlScopeError();
  }
  const latestOpenCounts: PolicyRosterCounts | null =
    payload.latestOpenCounts === null ? null : decodeRosterCounts(payload.latestOpenCounts);
  return {
    access,
    policyId,
    inForceRevision: payload.inForceRevision,
    settings: decodeDistributionSettings(payload.settings),
    audienceRules: decodeAudienceRules(payload.audienceRules),
    rounds: payload.rounds.map(decodeRoundSummary),
    nextBefore: payload.nextBefore,
    latestOpenRoundId: payload.latestOpenRoundId,
    latestOpenCounts,
    renewalDueOn: payload.renewalDueOn,
    legacyAssignmentsCount: payload.legacyAssignmentsCount,
    legacyAcknowledgedCount: payload.legacyAcknowledgedCount,
  };
}

function decodeRoundDetail(payload: Record<string, unknown>, access: WorkspaceAccess, policyId: string): PolicyDistributionRoundDetail {
  if (
    payload.policyId !== policyId ||
    typeof payload.policyTitle !== "string" ||
    !payload.policyTitle.trim() ||
    !Array.isArray(payload.recipients) ||
    !Array.isArray(payload.snapshotHistory) ||
    (payload.nextBefore !== null && !isProgramRecordId(payload.nextBefore)) ||
    (payload.nextHistoryBefore !== null && !isProgramRecordId(payload.nextHistoryBefore)) ||
    !isNonNegativeSafeInteger(payload.snapshotHistoryTotal)
  ) {
    throw new ControlScopeError();
  }
  return {
    access,
    policyId,
    policyTitle: payload.policyTitle,
    round: decodeRoundSummary(payload.round),
    counts: decodeRosterCounts(payload.counts),
    recipients: payload.recipients.map(decodeDistributionRecipient),
    nextBefore: payload.nextBefore,
    snapshotHistory: payload.snapshotHistory.map(decodeDistributionEvent),
    nextHistoryBefore: payload.nextHistoryBefore,
    snapshotHistoryTotal: payload.snapshotHistoryTotal,
  };
}

export async function getPolicyDistribution(
  access: WorkspaceAccess,
  policyId: string,
  signal: AbortSignal,
  options?: { before?: string | null },
): Promise<PolicyDistributionOverview> {
  const params = new URLSearchParams();
  if (options?.before) params.set("before", options.before);
  const suffix = params.toString() ? `?${params}` : "";
  const { payload, status } = await requestControlResponse(
    `/api/program/policies/${encodeURIComponent(policyId)}/distribution${suffix}`,
    access,
    { signal },
  );
  if (status !== 200) throw new ControlScopeError();
  return decodeDistributionOverview(payload, access, policyId);
}

export async function updatePolicyDistributionSettings(
  access: WorkspaceAccess,
  policyId: string,
  input: UpdateDistributionSettingsInput,
  requestId: string,
  signal: AbortSignal,
): Promise<PolicyDistributionOverview> {
  const body: Schemas["UpdatePolicyDistributionSettings"] = {
    workspaceId: access.workspaceId,
    memberId: access.memberId,
    requestId,
    ...input,
  };
  const { payload, status } = await requestControlResponse(
    `/api/program/policies/${encodeURIComponent(policyId)}/distribution/settings`,
    access,
    {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
      signal,
    },
  );
  if (status !== 200) throw new ControlScopeError();
  return decodeDistributionOverview(payload, access, policyId);
}

export async function createPolicyDistributionRound(
  access: WorkspaceAccess,
  policyId: string,
  input: CreateDistributionRoundInput,
  requestId: string,
  signal: AbortSignal,
): Promise<PolicyDistributionRoundDetail> {
  const body: Schemas["CreatePolicyDistributionRound"] = {
    workspaceId: access.workspaceId,
    memberId: access.memberId,
    requestId,
    ...input,
  };
  const { payload, status } = await requestControlResponse(
    `/api/program/policies/${encodeURIComponent(policyId)}/distribution/rounds`,
    access,
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
      signal,
    },
  );
  if (status !== 200 && status !== 201) throw new ControlScopeError();
  return decodeRoundDetail(payload, access, policyId);
}

export async function getPolicyDistributionRound(
  access: WorkspaceAccess,
  policyId: string,
  roundId: string,
  options: { status?: PolicyRecipientState; q?: string; before?: string | null; historyBefore?: string | null },
  signal: AbortSignal,
): Promise<PolicyDistributionRoundDetail> {
  const params = new URLSearchParams();
  if (options.status) params.set("status", options.status);
  if (options.q?.trim()) params.set("q", options.q.trim());
  if (options.before) params.set("before", options.before);
  if (options.historyBefore) params.set("historyBefore", options.historyBefore);
  const suffix = params.toString() ? `?${params}` : "";
  const { payload, status } = await requestControlResponse(
    `/api/program/policies/${encodeURIComponent(policyId)}/distribution/rounds/${encodeURIComponent(roundId)}${suffix}`,
    access,
    { signal },
  );
  if (status !== 200) throw new ControlScopeError();
  return decodeRoundDetail(payload, access, policyId);
}

export async function addPolicyRoundRecipients(
  access: WorkspaceAccess,
  policyId: string,
  roundId: string,
  input: AddRoundRecipientsInput,
  requestId: string,
  signal: AbortSignal,
): Promise<PolicyDistributionRoundDetail> {
  const body: Schemas["AddPolicyRoundRecipients"] = {
    workspaceId: access.workspaceId,
    memberId: access.memberId,
    requestId,
    ...input,
  };
  const { payload, status } = await requestControlResponse(
    `/api/program/policies/${encodeURIComponent(policyId)}/distribution/rounds/${encodeURIComponent(roundId)}/recipients`,
    access,
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
      signal,
    },
  );
  if (status !== 200) throw new ControlScopeError();
  return decodeRoundDetail(payload, access, policyId);
}

export async function reassignPolicyRecipient(
  access: WorkspaceAccess,
  policyId: string,
  roundId: string,
  recipientId: string,
  input: ReassignRecipientInput,
  requestId: string,
  signal: AbortSignal,
): Promise<PolicyDistributionRoundDetail> {
  const body: Schemas["ReassignPolicyRecipient"] = {
    workspaceId: access.workspaceId,
    memberId: access.memberId,
    requestId,
    ...input,
  };
  const { payload, status } = await requestControlResponse(
    `/api/program/policies/${encodeURIComponent(policyId)}/distribution/rounds/${encodeURIComponent(roundId)}/recipients/${encodeURIComponent(recipientId)}/reassign`,
    access,
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
      signal,
    },
  );
  if (status !== 200) throw new ControlScopeError();
  return decodeRoundDetail(payload, access, policyId);
}

export async function remindPolicyRound(
  access: WorkspaceAccess,
  policyId: string,
  roundId: string,
  recipientIds: string[] | undefined,
  requestId: string,
  signal: AbortSignal,
): Promise<RemindPolicyRoundResponse> {
  const body: Schemas["RemindPolicyRoundRequest"] = {
    workspaceId: access.workspaceId,
    memberId: access.memberId,
    requestId,
    ...(recipientIds && recipientIds.length > 0 ? { recipientIds } : {}),
  };
  const { payload, status } = await requestControlResponse(
    `/api/program/policies/${encodeURIComponent(policyId)}/distribution/rounds/${encodeURIComponent(roundId)}/remind`,
    access,
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
      signal,
    },
  );
  if (
    status !== 200 ||
    !isNonNegativeSafeInteger(payload.remindedCount) ||
    !isNonNegativeSafeInteger(payload.alreadyRemindedTodayCount) ||
    !isNonNegativeSafeInteger(payload.suppressedCount) ||
    !isNonNegativeSafeInteger(payload.skippedClosedCount)
  ) {
    throw new ControlScopeError();
  }
  return {
    access,
    remindedCount: payload.remindedCount,
    alreadyRemindedTodayCount: payload.alreadyRemindedTodayCount,
    suppressedCount: payload.suppressedCount,
    skippedClosedCount: payload.skippedClosedCount,
  };
}

export async function exportPolicyDistributionRound(
  access: WorkspaceAccess,
  policyId: string,
  roundId: string,
  format: "csv" | "json",
  signal: AbortSignal,
): Promise<DownloadedExport> {
  if (access.role !== "operator") throw new ControlScopeError();
  const params = new URLSearchParams({ format });
  if (format === "csv") params.set("separator", csvSeparator());
  const response = await fetch(
    `/api/program/policies/${encodeURIComponent(policyId)}/distribution/rounds/${encodeURIComponent(roundId)}/export?${params}`,
    { method: "GET", cache: "no-store", signal },
  );
  if (!response.ok) {
    throw await readApiError(response, { includePayload: true });
  }
  const blob = await response.blob();
  const fallback = `policy-${policyId}-round-${roundId}.${format}`;
  return {
    blob,
    filename: parseContentDispositionFilename(response.headers.get("content-disposition"), fallback),
  };
}
