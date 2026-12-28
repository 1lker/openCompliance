import type { WorkspaceAccess } from "../api";
import { ControlScopeError, isControlDate, requestControlResponse } from "../controls/transport";
import type { components } from "../generated/schema";
import { isProgramRecordId, type ScopePage } from "../program-scope/transport";
import { isNonEmptyString, isPositiveSafeInteger, isRecord, isTimestamp } from "../shared/decoders";

type Schemas = components["schemas"];
export type PolicyException = Schemas["PolicyException"];
export type PolicyExceptionState = Schemas["PolicyExceptionState"];
export type PolicyExceptionPage = ScopePage<PolicyException> & {
  /** The latest last day the server accepts for a proposal made now. */
  latestExpiresOn: string;
  maximumMonths: number;
};
/** Who or what a proposal exempts: a person in People, or a team, system or device by name. */
export type PolicyExceptionProposal =
  & ({ personId: string } | { subject: string })
  & { reason: string; expiresOn: string; renewsExceptionId?: string };
export type PolicyExceptionDecisionInput = { decision: "approved" | "rejected"; reason: string; singleOperator: boolean };

const STATES: readonly PolicyExceptionState[] = ["pending", "approved", "rejected", "expired", "lapsed", "withdrawn", "ended"];

function isPerson(value: unknown) {
  return isRecord(value) && (value.id === null || typeof value.id === "string") && typeof value.displayName === "string";
}

function isDecision(value: unknown) {
  return isRecord(value) && (value.decision === "approved" || value.decision === "rejected") && isNonEmptyString(value.reason)
    && isTimestamp(value.decidedAt) && isPerson(value.decidedBy) && typeof value.singleOperator === "boolean";
}

function isException(value: unknown, policyId: string): value is PolicyException {
  return isRecord(value) && isProgramRecordId(value.id) && value.policyId === policyId && isPositiveSafeInteger(value.policyRevision)
    && isRecord(value.subject) && isNonEmptyString(value.subject.name)
    && typeof value.subject.personLeft === "boolean"
    && (value.subject.personId === null || isProgramRecordId(value.subject.personId))
    && isNonEmptyString(value.reason) && isControlDate(value.expiresOn) && STATES.includes(value.state as PolicyExceptionState)
    && isTimestamp(value.proposedAt) && isPerson(value.proposedBy) && typeof value.renewed === "boolean"
    && (value.decision === null || isDecision(value.decision))
    && (value.end === null || (isRecord(value.end) && isTimestamp(value.end.endedAt) && isPerson(value.end.endedBy)))
    && (value.decidableAs === null || ["independent", "single_operator", "involved"].includes(value.decidableAs as string));
}

function exceptionsPath(policyId: string) {
  return `/api/program/policies/${encodeURIComponent(policyId)}/exceptions`;
}

/** One page of the policy's exceptions: those the caller may decide first, then the others that wait, those in force and the rest. */
export async function listPolicyExceptions(
  access: WorkspaceAccess, policyId: string, before: string | null, signal: AbortSignal,
): Promise<PolicyExceptionPage> {
  const query = before === null ? "" : `?${new URLSearchParams({ before })}`;
  const { payload, status } = await requestControlResponse(`${exceptionsPath(policyId)}${query}`, access, { signal });
  const { exceptions, nextBefore, latestExpiresOn, maximumMonths } = payload;
  if (status !== 200 || payload.policyId !== policyId || !Array.isArray(exceptions)
    || !exceptions.every((item): item is PolicyException => isException(item, policyId))
    || (nextBefore !== null && !isProgramRecordId(nextBefore))
    || !isControlDate(latestExpiresOn) || !isPositiveSafeInteger(maximumMonths)) throw new ControlScopeError();
  return { items: exceptions, nextBefore, latestExpiresOn, maximumMonths };
}

async function write(
  access: WorkspaceAccess, policyId: string, path: string, input: object, requestId: string, signal: AbortSignal,
): Promise<PolicyException> {
  const { payload, status } = await requestControlResponse(`${exceptionsPath(policyId)}${path}`, access, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ workspaceId: access.workspaceId, memberId: access.memberId, requestId, ...input }),
    signal,
  });
  if ((status !== 200 && status !== 201) || !isException(payload.exception, policyId)) throw new ControlScopeError();
  return payload.exception;
}

export function proposePolicyException(
  access: WorkspaceAccess, policyId: string, proposal: PolicyExceptionProposal, requestId: string, signal: AbortSignal,
) {
  return write(access, policyId, "", proposal, requestId, signal);
}

export function decidePolicyException(
  access: WorkspaceAccess, exception: PolicyException, input: PolicyExceptionDecisionInput, requestId: string, signal: AbortSignal,
) {
  return write(access, exception.policyId, `/${encodeURIComponent(exception.id)}/decision`, input, requestId, signal);
}

/** Takes a waiting proposal back, or ends an approved exception before its last day. */
export function endPolicyException(access: WorkspaceAccess, exception: PolicyException, requestId: string, signal: AbortSignal) {
  return write(access, exception.policyId, `/${encodeURIComponent(exception.id)}/end`, {}, requestId, signal);
}
