import type { WorkspaceAccess } from "../api";
import { listPolicies, type Policy } from "./transport";
import { isValidMemberId } from "../assignment-members/transport";
import { ControlScopeError, requestControlResponse } from "../controls/transport";
import type { components } from "../generated/schema";
import { isPersonOf } from "../people/personRecord";

type Schemas = components["schemas"];
export type RequiredPolicy = Schemas["RequiredPolicy"];
export type RequiredPolicyStatus = Schemas["RequiredPolicyStatus"];
export type PolicyStanding = Schemas["PolicyStanding"];
export type PolicyControlLink = Schemas["PolicyControlLink"];
export type LinkedRequirement = Schemas["LinkedRequirement"];
export type PolicyNeed = Schemas["PolicyNeed"];
export type RequiredPolicyNeed = Schemas["RequiredPolicyNeed"];
export type UnadoptedRequiredPolicy = Schemas["UnadoptedRequiredPolicy"];

/** The listed policies on adopted starter controls, and those whose starter control is not adopted. */
export type RequiredPolicyList = { rows: RequiredPolicy[]; notAdopted: UnadoptedRequiredPolicy[] };

const policiesPath = "/api/program/policies";
const statuses: readonly RequiredPolicyStatus[] = ["missing", "in_force", "due_for_review"];
const needs: readonly PolicyNeed[] = ["required", "required_when_applicable", "expected_by_auditors", "required_when_proportionate"];
const states: readonly PolicyStanding["state"][] = [
  "draft", "in_review", "changes_requested", "approved", "in_force", "superseded", "retired",
];

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isId(value: unknown): value is string {
  return typeof value === "string" && /^[1-9][0-9]{0,18}$/.test(value) && BigInt(value) <= 9223372036854775807n;
}

function isRevision(value: unknown): value is number {
  return typeof value === "number" && Number.isInteger(value) && value > 0 && value <= 2147483647;
}

function isTime(value: unknown): value is string {
  return typeof value === "string" && Number.isFinite(Date.parse(value));
}

function isText(value: unknown): value is string {
  return typeof value === "string" && value.length > 0;
}

function isRequirement(value: unknown): value is LinkedRequirement {
  return isRecord(value) && isText(value.framework) && isText(value.edition) && isText(value.packName)
    && isText(value.identifier) && typeof value.title === "string";
}

function isNeed(value: unknown): value is RequiredPolicyNeed {
  return isRecord(value) && isText(value.framework) && isText(value.edition) && isText(value.packName)
    && needs.includes(value.need as PolicyNeed);
}

function isStanding(value: unknown): value is PolicyStanding {
  return isRecord(value) && isId(value.policyId) && isText(value.title)
    && states.includes(value.state as PolicyStanding["state"]) && isRevision(value.currentRevision)
    && (value.inForceRevision === null || isRevision(value.inForceRevision))
    && (value.nextReviewOn === null || (typeof value.nextReviewOn === "string" && /^\d{4}-\d{2}-\d{2}$/.test(value.nextReviewOn)))
    && typeof value.reviewDue === "boolean";
}

function isLink(value: unknown): value is PolicyControlLink {
  if (!isRecord(value)) return false;
  const ended = value.unlinkedAt !== null;
  return isId(value.id) && isStanding(value.policy) && isId(value.controlId) && isText(value.controlTitle)
    && isRevision(value.policyRevision) && isRevision(value.controlRevision) && isTime(value.linkedAt)
    && isValidMemberId(value.linkedByMemberId) && isPersonOf(value.linkedBy, value.linkedByMemberId)
    && (ended ? isTime(value.unlinkedAt) && isValidMemberId(value.unlinkedByMemberId)
      && isPersonOf(value.unlinkedBy, value.unlinkedByMemberId)
      : value.unlinkedByMemberId === null && value.unlinkedBy === null)
    && Array.isArray(value.requirements) && value.requirements.every(isRequirement)
    && typeof value.current === "boolean" && (!value.current || !ended);
}

function isCount(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
}

/** Counts exist exactly while a revision is in force, and nobody acknowledges more than is assigned. */
function isAcknowledgements(value: unknown, inForceRevision: number | null) {
  if (inForceRevision === null) return value === null;
  return isRecord(value) && isCount(value.assigned) && isCount(value.acknowledged) && value.acknowledged <= value.assigned;
}

function isRequired(value: unknown): value is RequiredPolicy {
  return isRecord(value) && isText(value.title) && Array.isArray(value.needs) && value.needs.length > 0
    && value.needs.every(isNeed) && isId(value.controlId) && isText(value.controlTitle) && isRevision(value.controlRevision)
    && statuses.includes(value.status as RequiredPolicyStatus)
    && Array.isArray(value.requirements) && value.requirements.every(isRequirement)
    && Array.isArray(value.policies) && value.policies.every((link) => isRecord(link) && isId(link.linkId)
      && isTime(link.linkedAt) && isValidMemberId(link.linkedByMemberId) && isPersonOf(link.linkedBy, link.linkedByMemberId)
      && isStanding(link.policy) && isAcknowledgements(link.acknowledgements, link.policy.inForceRevision));
}

function isUnadopted(value: unknown): value is UnadoptedRequiredPolicy {
  return isRecord(value) && isText(value.title) && isText(value.starterEntryId)
    && Array.isArray(value.needs) && value.needs.length > 0 && value.needs.every(isNeed)
    && Array.isArray(value.requirements) && value.requirements.every(isRequirement);
}

function cursorAfter(value: unknown, previous: string | null): value is string | null {
  return value === null || (isId(value) && (previous === null || BigInt(value) > BigInt(previous)));
}

function cursorBefore(value: unknown, previous: string | null): value is string | null {
  return value === null || (isId(value) && (previous === null || BigInt(value) < BigInt(previous)));
}

/**
 * Every policy an active framework's pack lists: on its adopted starter control, or, from the first page, without
 * one when the starter control is not adopted.
 */
export async function listRequiredPolicies(access: WorkspaceAccess, signal: AbortSignal): Promise<RequiredPolicyList> {
  const rows: RequiredPolicy[] = [];
  const unadopted: UnadoptedRequiredPolicy[] = [];
  let after: string | null = null;
  do {
    const query: string = after === null ? "" : `?${new URLSearchParams({ after })}`;
    const { payload, status } = await requestControlResponse(`${policiesPath}/required${query}`, access, { signal });
    const { required, notAdopted, nextAfter } = payload;
    if (status !== 200 || !Array.isArray(required) || !required.every(isRequired) || !cursorAfter(nextAfter, after)
      || !Array.isArray(notAdopted) || !notAdopted.every(isUnadopted)
      || (nextAfter !== null && required.length === 0)) throw new ControlScopeError();
    rows.push(...required);
    if (after === null) unadopted.push(...notAdopted);
    after = nextAfter;
  } while (after !== null);
  return { rows, notAdopted: unadopted };
}

async function listLinks(access: WorkspaceAccess, path: string, signal: AbortSignal): Promise<PolicyControlLink[]> {
  const links: PolicyControlLink[] = [];
  let before: string | null = null;
  do {
    const query: string = before === null ? "" : `?${new URLSearchParams({ before })}`;
    const { payload, status } = await requestControlResponse(`${path}${query}`, access, { signal });
    const { links: page, nextBefore } = payload;
    if (status !== 200 || !Array.isArray(page) || !page.every(isLink) || !cursorBefore(nextBefore, before)
      || (nextBefore !== null && page.length === 0)) throw new ControlScopeError();
    links.push(...page);
    before = nextBefore;
  } while (before !== null);
  return links;
}

/** The policy's links to controls, current and ended, newest first. */
export function listPolicyControls(access: WorkspaceAccess, policyId: string, signal: AbortSignal) {
  return listLinks(access, `${policiesPath}/${encodeURIComponent(policyId)}/controls`, signal);
}

/** The control's links to policies, current and ended, newest first. */
export function listControlPolicies(access: WorkspaceAccess, controlId: string, signal: AbortSignal) {
  return listLinks(access, `/api/controls/${encodeURIComponent(controlId)}/policies`, signal);
}

export async function linkPolicyControls(
  access: WorkspaceAccess, policyId: string, controlIds: string[], requestId: string, signal: AbortSignal,
): Promise<PolicyControlLink[]> {
  const { payload } = await requestControlResponse(`${policiesPath}/${encodeURIComponent(policyId)}/controls`, access, {
    method: "POST", headers: { "Content-Type": "application/json" }, signal,
    body: JSON.stringify({ workspaceId: access.workspaceId, memberId: access.memberId, requestId, controlIds }),
  });
  const { links } = payload;
  if (!Array.isArray(links) || !links.every(isLink) || links.some((link) => link.policy.policyId !== policyId)) {
    throw new ControlScopeError();
  }
  return links;
}

export async function unlinkPolicyControl(
  access: WorkspaceAccess, link: PolicyControlLink, requestId: string, signal: AbortSignal,
): Promise<PolicyControlLink> {
  const path = `${policiesPath}/${encodeURIComponent(link.policy.policyId)}/controls/${encodeURIComponent(link.id)}/unlink`;
  const { payload } = await requestControlResponse(path, access, {
    method: "POST", headers: { "Content-Type": "application/json" }, signal,
    body: JSON.stringify({ workspaceId: access.workspaceId, memberId: access.memberId, requestId }),
  });
  if (!isLink(payload.link) || payload.link.id !== link.id || payload.link.unlinkedAt === null) throw new ControlScopeError();
  return payload.link;
}

/** Every policy of the workspace, newest first, for choosing one by title with search. */
export async function listPolicyChoices(access: WorkspaceAccess, signal: AbortSignal): Promise<Policy[]> {
  const policies: Policy[] = [];
  let before: string | null = null;
  do {
    const page = await listPolicies(access, before, signal);
    policies.push(...page.items);
    before = page.nextBefore;
  } while (before !== null);
  return policies;
}

/** Requirement codes per framework, in pack order: `SOC 2 CC8.1`. */
export function requirementGroups(requirements: LinkedRequirement[]) {
  const groups = new Map<string, { packName: string; identifiers: string[] }>();
  for (const requirement of requirements) {
    const key = `${requirement.framework}/${requirement.edition}`;
    const group = groups.get(key) ?? { packName: requirement.packName, identifiers: [] };
    group.identifiers.push(requirement.identifier);
    groups.set(key, group);
  }
  return [...groups.entries()].map(([key, group]) => ({ key, ...group }));
}
