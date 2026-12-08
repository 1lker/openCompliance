import { ApiError, type WorkspaceAccess } from "../api";
import { isValidMemberId } from "../assignment-members/transport";
import { isRevisionNumber } from "../controls/controlChoices";
import { ControlScopeError, isControlDate, requestControlResponse, requestWorkspaceRoleResponse } from "../controls/transport";
import type { components, paths } from "../generated/schema";
import { peopleOf, personOf, type OptionalPeople } from "../people/personRecord";
import {
  decodeRosterCounts,
  isPolicyRecipientState,
  normalizePolicyDraft,
  parseContentDispositionFilename,
  type DownloadedExport,
  type PolicyRecipientState,
  type PolicyRevision,
  type PolicyRosterCounts,
  type PolicyRosterSourceKind,
} from "../policies/transport";
import { isProgramRecordId, listProgramRecords } from "../program-scope/transport";
import { readApiError } from "../shared/apiError";
import {
  codePointLength,
  isNonNegativeSafeInteger,
  isNullableString,
  isNullableTimestamp,
  isPositiveSafeInteger,
  isRecord,
  isTimestamp,
  trimProgramText,
} from "../shared/decoders";
import { TITLE_MAX } from "../shared/limits";

type Schemas = components["schemas"];
type Assign = paths["/api/program/policies/{id}/revisions/{revision}/acknowledgements"]["post"]["requestBody"]["content"]["application/json"];
type Acknowledge = paths["/api/policy-acknowledgements/{id}/acknowledge"]["post"]["requestBody"]["content"]["application/json"];

export type ParticipantAcknowledgementState = Schemas["ParticipantAcknowledgementState"];
export type Assignment = OptionalPeople<Schemas["PolicyAcknowledgementAssignment"], "recipient">;
export type AssignedPolicy = Omit<Schemas["PolicyAcknowledgementDetail"], "assignment"> & { assignment: Assignment };

export type PolicyAudienceGroup = Schemas["PolicyAudienceGroup"];
export type PolicyAudienceGroupMember = Schemas["PolicyAudienceGroupMember"];
export type PolicyAudienceGroupRef = Schemas["PolicyAudienceGroupRef"];
export type PolicyDirectoryExclusion = Schemas["PolicyDirectoryExclusion"];
export type PolicyDirectoryExclusionSummary = Schemas["PolicyDirectoryExclusionSummary"];
export type PolicyDirectoryPerson = Schemas["PolicyDirectoryPerson"];
export type PolicyDirectoryPeoplePage = Schemas["PolicyDirectoryPeoplePage"];
export type PolicyDirectorySyncResponse = Schemas["PolicyDirectorySyncResponse"];
export type PolicyAudienceGroupMembersAddedResponse = Schemas["PolicyAudienceGroupMembersAddedResponse"];
export type PolicyDirectoryLeaverResponse = Schemas["PolicyDirectoryLeaverResponse"];
export type PolicyDirectoryExclusionResponse = Schemas["PolicyDirectoryExclusionResponse"];

export type PolicyAudienceRules = Schemas["PolicyAudienceRules"];
export type PolicyDistributionSettings = Schemas["PolicyDistributionSettings"];
export type PolicyDistributionTrigger = Schemas["PolicyDistributionTrigger"];
export type PolicyDistributionManualTrigger = Schemas["PolicyDistributionManualTrigger"];
export type PolicyDistributionRoundSummary = Schemas["PolicyDistributionRoundSummary"];
export type PolicyDistributionOverview = Schemas["PolicyDistributionOverview"];
export type PolicyDistributionRecipient = Schemas["PolicyDistributionRecipient"];
export type PolicyRecipientAddedReason = Schemas["PolicyRecipientAddedReason"];
export type PolicyDistributionEvent = Schemas["PolicyDistributionEvent"];
export type PolicyDistributionEventKind = Schemas["PolicyDistributionEventKind"];
export type PolicyDistributionRoundDetail = Schemas["PolicyDistributionRoundDetail"];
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

const assignedPath = "/api/policy-acknowledgements";
const audienceBase = "/api/program/policy-audience";
const policiesBase = "/api/program/policies";
const DEFAULT_AGREEMENT_STATEMENT = "I have read and understood this policy.";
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

function record(value: unknown): Record<string, unknown> {
  if (!isRecord(value)) throw new ControlScopeError();
  return value;
}

function isPositiveInt(value: unknown): value is number {
  return typeof value === "number" && Number.isInteger(value) && value >= 1 && value <= 2147483647;
}

function isNonNegativeCount(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
}

function isDigest(value: unknown): value is string {
  return typeof value === "string" && SHA256_PATTERN.test(value);
}

function isNullableDate(value: unknown): value is string | null {
  return value === null || isControlDate(value);
}

function isNullableString(value: unknown): value is string | null {
  return value === null || typeof value === "string";
}

function isNullableInt(value: unknown): value is number | null {
  return value === null || isPositiveInt(value);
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
  } = raw;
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
  };
}

function assignPath(revision: PolicyRevision) {
  return `${policiesBase}/${encodeURIComponent(revision.policyId)}/revisions/${revision.revision}/acknowledgements`;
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

export async function assignAcknowledgement(
  access: WorkspaceAccess,
  revision: PolicyRevision,
  recipientMemberId: string,
  requestId: string,
  signal: AbortSignal,
) {
  const body: Assign = { workspaceId: access.workspaceId, memberId: access.memberId, requestId, recipientMemberId };
  const { payload, status } = await requestControlResponse(assignPath(revision), access, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
    signal,
  });
  const assignment = decodeAssignment(payload.assignment);
  if (
    (status !== 200 && status !== 201) ||
    !assignmentMatchesRevision(assignment, revision) ||
    assignment.recipientMemberId !== recipientMemberId ||
    (status === 201 && (!assignment.active || assignment.acknowledgedAt !== null))
  ) {
    throw new ControlScopeError();
  }
  return assignment;
}

function participantRequest(path: string, access: WorkspaceAccess, options: RequestInit) {
  return requestWorkspaceRoleResponse(path, access, "participant", options);
}

export function listAssignedPolicies(access: WorkspaceAccess, before: string | null, signal: AbortSignal) {
  return listProgramRecords(
    assignedPath,
    "assignments",
    (value) => {
      const assignment = decodeAssignment(value);
      if (!assignment.active || assignment.recipientMemberId !== access.memberId) throw new ControlScopeError();
      return assignment;
    },
    access,
    before,
    signal,
    participantRequest,
  );
}

async function matchesDigest(workspaceId: string, policy: AssignedPolicy["policy"]) {
  // The API encodes the ID as an i64 JSON number. Keep its validated decimal digits intact.
  const tuple = `[${JSON.stringify(workspaceId)},${policy.policyId},${policy.revision},${JSON.stringify(policy.title)},${JSON.stringify(policy.content)}]`;
  const bytes = new TextEncoder().encode(`oc-policy-acknowledgement-v1\0${tuple}`);
  const hash = await crypto.subtle.digest("SHA-256", bytes);
  const hex = Array.from(new Uint8Array(hash), (byte) => byte.toString(16).padStart(2, "0")).join("");
  return policy.revisionDigest === `sha256:${hex}`;
}

export async function readAssignedPolicy(
  access: WorkspaceAccess,
  expected: Assignment,
  signal: AbortSignal,
): Promise<AssignedPolicy> {
  const { payload, status } = await participantRequest(`${assignedPath}/${encodeURIComponent(expected.id)}`, access, { signal });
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
  const policy: AssignedPolicy["policy"] = {
    policyId,
    revision,
    title,
    content,
    publishedAt,
    revisionDigest,
    effectiveFrom: effectiveFrom ?? fallbackEffective,
    dueOn: dueOn !== undefined ? dueOn : assignment.dueOn,
    agreementStatement: agreementStatement ?? DEFAULT_AGREEMENT_STATEMENT,
  };
  if (!(await matchesDigest(access.workspaceId, policy))) throw new ControlScopeError();
  signal.throwIfAborted();
  return { access, assignment, policy };
}

export async function acknowledgePolicy(
  access: WorkspaceAccess,
  selected: AssignedPolicy,
  requestId: string,
  signal: AbortSignal,
) {
  const body: Acknowledge = {
    workspaceId: access.workspaceId,
    memberId: access.memberId,
    requestId,
    revisionDigest: selected.policy.revisionDigest,
  };
  const { payload, status } = await participantRequest(
    `${assignedPath}/${encodeURIComponent(selected.assignment.id)}/acknowledge`,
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
  if (!isProgramRecordId(raw.id) || typeof raw.reason !== "string" || !timestamp(raw.excludedAt)) {
    throw new ControlScopeError();
  }
  return { id: raw.id, reason: raw.reason, excludedAt: raw.excludedAt };
}

function decodeDirectoryPerson(value: unknown): PolicyDirectoryPerson {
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
    leftOn,
    leftAt,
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
    !isNullableDate(leftOn) ||
    (leftAt !== null && !timestamp(leftAt)) ||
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
    leftOn,
    leftAt,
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
    !timestamp(raw.addedAt)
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
    !timestamp(raw.createdAt) ||
    !isValidMemberId(raw.createdByMemberId) ||
    !isNonNegativeCount(raw.memberCount) ||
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
    !timestamp(excludedAt) ||
    !isValidMemberId(excludedByMemberId) ||
    (endedAt !== null && !timestamp(endedAt)) ||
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
  const { payload, status } = await requestControlResponse(`${audienceBase}/people${suffix}`, access, { signal });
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

export async function listAllActiveAudiencePeople(
  access: WorkspaceAccess,
  signal: AbortSignal,
): Promise<PolicyDirectoryPerson[]> {
  const collected: PolicyDirectoryPerson[] = [];
  let before: string | null = null;
  let pages = 0;
  do {
    const page = await listAudiencePeople(access, { active: true, before }, signal);
    collected.push(...page.people);
    before = page.nextBefore;
    pages += 1;
  } while (before !== null && pages < 20);
  return collected;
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
  const { payload, status } = await requestControlResponse(`${audienceBase}/people`, access, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
    signal,
  });
  if (status !== 200 && status !== 201) throw new ControlScopeError();
  return decodeDirectoryPerson(payload.person);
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
  const { payload, status } = await requestControlResponse(`${audienceBase}/people/sync`, access, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
    signal,
  });
  if (
    status !== 200 ||
    !isNonNegativeCount(payload.addedCount) ||
    !isNonNegativeCount(payload.updatedCount) ||
    !isNonNegativeCount(payload.joinersPropagatedCount) ||
    !isNonNegativeCount(payload.leaversClosedCount) ||
    !isNullableString(payload.hrProvider)
  ) {
    throw new ControlScopeError();
  }
  return {
    access,
    addedCount: payload.addedCount,
    updatedCount: payload.updatedCount,
    joinersPropagatedCount: payload.joinersPropagatedCount,
    leaversClosedCount: payload.leaversClosedCount,
    hrProvider: payload.hrProvider,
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
    `${audienceBase}/people/${encodeURIComponent(personId)}/leave`,
    access,
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
      signal,
    },
  );
  if (status !== 200 || !isNonNegativeCount(payload.closedRecipientsCount)) throw new ControlScopeError();
  return {
    access,
    closedRecipientsCount: payload.closedRecipientsCount,
    person: decodeDirectoryPerson(payload.person),
  };
}

export async function listAudienceGroups(
  access: WorkspaceAccess,
  signal: AbortSignal,
): Promise<PolicyAudienceGroup[]> {
  const { payload, status } = await requestControlResponse(`${audienceBase}/groups`, access, { signal });
  if (status !== 200 || !Array.isArray(payload.groups)) throw new ControlScopeError();
  return payload.groups.map(decodeAudienceGroup);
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
  const { payload, status } = await requestControlResponse(`${audienceBase}/groups`, access, {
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
    `${audienceBase}/groups/${encodeURIComponent(groupId)}/members`,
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
    !isNonNegativeCount(payload.addedCount) ||
    !isNonNegativeCount(payload.propagatedRoundsCount)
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
    `${audienceBase}/groups/${encodeURIComponent(groupId)}/members/${encodeURIComponent(personId)}`,
    access,
    { method: "DELETE", signal },
  );
  if (status !== 200) throw new ControlScopeError();
  return decodeAudienceGroup(payload.group);
}

export async function listDirectoryExclusions(
  access: WorkspaceAccess,
  options: { policyId?: string; activeOnly?: boolean },
  signal: AbortSignal,
): Promise<PolicyDirectoryExclusion[]> {
  const params = new URLSearchParams();
  if (options.policyId) params.set("policyId", options.policyId);
  if (options.activeOnly !== undefined) params.set("activeOnly", String(options.activeOnly));
  const suffix = params.toString() ? `?${params}` : "";
  const { payload, status } = await requestControlResponse(`${audienceBase}/exclusions${suffix}`, access, { signal });
  if (status !== 200 || !Array.isArray(payload.exclusions)) throw new ControlScopeError();
  return payload.exclusions.map(decodeDirectoryExclusion);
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
  const { payload, status } = await requestControlResponse(`${audienceBase}/exclusions`, access, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
    signal,
  });
  if ((status !== 200 && status !== 201) || !isNonNegativeCount(payload.affectedRecipientsCount)) {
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
    `${audienceBase}/exclusions/${encodeURIComponent(exclusionId)}/end`,
    access,
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
      signal,
    },
  );
  if (status !== 200 || !isNonNegativeCount(payload.affectedRecipientsCount)) throw new ControlScopeError();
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
    (updatedAt !== null && !timestamp(updatedAt)) ||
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
    if (!isProgramRecordId(g.id) || typeof g.name !== "string" || !isNonNegativeCount(g.memberCount)) {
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
    !isPositiveInt(revision) ||
    !isPositiveInt(roundNumber) ||
    typeof trigger !== "string" ||
    !TRIGGERS.has(trigger) ||
    !isDigest(revisionDigest) ||
    !isNullableInt(dueDays) ||
    !isControlDate(dueOn) ||
    !isNullableDate(nextRenewalOn) ||
    typeof renewalDue !== "boolean" ||
    !timestamp(issuedAt) ||
    !isValidMemberId(issuedByMemberId) ||
    (closedAt !== null && !timestamp(closedAt))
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
    !timestamp(addedAt) ||
    typeof addedReason !== "string" ||
    !ADDED_REASONS.has(addedReason) ||
    !isControlDate(dueOn) ||
    (assignmentId !== null && !isProgramRecordId(assignmentId)) ||
    !isPolicyRecipientState(state) ||
    (acknowledgedAt !== null && !timestamp(acknowledgedAt)) ||
    (acknowledgedRevisionDigest !== null && !isDigest(acknowledgedRevisionDigest)) ||
    !isNullableString(closedReason) ||
    (closedAt !== null && !timestamp(closedAt)) ||
    (lastRemindedAt !== null && !timestamp(lastRemindedAt)) ||
    !isNonNegativeCount(reminderCount)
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
    !timestamp(recordedAt)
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
    (payload.latestOpenRoundId !== null && !isProgramRecordId(payload.latestOpenRoundId)) ||
    !isNullableDate(payload.renewalDueOn) ||
    !isNonNegativeCount(payload.legacyAssignmentsCount) ||
    !isNonNegativeCount(payload.legacyAcknowledgedCount) ||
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
    (payload.nextBefore !== null && !isProgramRecordId(payload.nextBefore))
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
  };
}

export async function getPolicyDistribution(
  access: WorkspaceAccess,
  policyId: string,
  signal: AbortSignal,
): Promise<PolicyDistributionOverview> {
  const { payload, status } = await requestControlResponse(
    `${policiesBase}/${encodeURIComponent(policyId)}/distribution`,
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
    `${policiesBase}/${encodeURIComponent(policyId)}/distribution/settings`,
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
    `${policiesBase}/${encodeURIComponent(policyId)}/distribution/rounds`,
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
  options: { status?: PolicyRecipientState; q?: string; before?: string | null },
  signal: AbortSignal,
): Promise<PolicyDistributionRoundDetail> {
  const params = new URLSearchParams();
  if (options.status) params.set("status", options.status);
  if (options.q?.trim()) params.set("q", options.q.trim());
  if (options.before) params.set("before", options.before);
  const suffix = params.toString() ? `?${params}` : "";
  const { payload, status } = await requestControlResponse(
    `${policiesBase}/${encodeURIComponent(policyId)}/distribution/rounds/${encodeURIComponent(roundId)}${suffix}`,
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
    `${policiesBase}/${encodeURIComponent(policyId)}/distribution/rounds/${encodeURIComponent(roundId)}/recipients`,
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
    `${policiesBase}/${encodeURIComponent(policyId)}/distribution/rounds/${encodeURIComponent(roundId)}/recipients/${encodeURIComponent(recipientId)}/reassign`,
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
    `${policiesBase}/${encodeURIComponent(policyId)}/distribution/rounds/${encodeURIComponent(roundId)}/remind`,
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
    !isNonNegativeCount(payload.remindedCount) ||
    !isNonNegativeCount(payload.alreadyRemindedTodayCount) ||
    !isNonNegativeCount(payload.suppressedCount) ||
    !isNonNegativeCount(payload.skippedClosedCount)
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
  const response = await fetch(
    `${policiesBase}/${encodeURIComponent(policyId)}/distribution/rounds/${encodeURIComponent(roundId)}/export?${params}`,
    { method: "GET", cache: "no-store", signal },
  );
  if (!response.ok) {
    const errorPayload: unknown = await response.json().catch(() => undefined);
    const code =
      typeof errorPayload === "object" &&
      errorPayload !== null &&
      "error" in errorPayload &&
      typeof (errorPayload as { error?: unknown }).error === "string"
        ? (errorPayload as { error: string }).error
        : undefined;
    throw code ? new ControlApiError(response.status, code, errorPayload) : new ApiError(response.status);
  }
  const blob = await response.blob();
  const fallback = `policy-${policyId}-round-${roundId}.${format}`;
  return {
    blob,
    filename: parseContentDispositionFilename(response.headers.get("content-disposition"), fallback),
  };
}
