import type { WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import { postOwnerBatch, type OwnerBatchOutcome } from "../controls/ownerBatchTransport";
import type { components } from "../generated/schema";
import { sameAccess } from "../shared/access";
import { ApiError, errorCodeFromPayload } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import {
  decodeActivityPage,
  decodeFollowUpPage,
  decodeFollowUpResponse,
  decodeIncidentDetailResponse,
  decodeIncidentPage,
  decodeSettingsResponse,
  decodeTimelineEntryResponse,
  decodeTimelinePage,
  type AppendTimelineEntryInput,
  type ChangeIncidentSeverityInput,
  type ChangeIncidentStateInput,
  type CloseIncidentInput,
  type CreateIncidentInput,
  type IncidentActivityPage,
  type IncidentDetail,
  type IncidentDetailResponse,
  type IncidentFollowUpPage,
  type IncidentFollowUpResponse,
  type IncidentListQuery,
  type IncidentPage,
  type IncidentSettingsResponse,
  type IncidentState,
  type IncidentTimelineEntryResponse,
  type IncidentTimelinePage,
  type AuthorityReportKind,
  type DecideReportingDutyInput,
  type PinIncidentEngagementInput,
  type RecordAuthorityReportInput,
  type ReportingLaw,
  type UpdateBreachAssessmentInput,
  type UpsertExerciseInput,
  type UpdateIncidentInput,
  type UpdateIncidentSettingsInput,
} from "./types";

type Schemas = components["schemas"];

const INCIDENTS_PATH = "/api/incidents";

async function requestJson(path: string, init: RequestInit): Promise<unknown> {
  const signal = withRequestTimeout(init.signal ?? undefined);
  const response = await fetch(path, { ...init, signal, cache: "no-store" });
  const payload: unknown = await response.json().catch(() => undefined);
  if (!response.ok) {
    throw new ApiError(response.status, errorCodeFromPayload(payload));
  }
  return payload;
}

function assertSameScope(expected: WorkspaceAccess, actual: WorkspaceAccess): void {
  if (!sameAccess(expected, actual)) throw new ControlScopeError();
}

function jsonPost(body: unknown, signal?: AbortSignal): RequestInit {
  return {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
    signal,
  };
}

function jsonPut(body: unknown, signal?: AbortSignal): RequestInit {
  return {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
    signal,
  };
}

function writeEnvelope(access: WorkspaceAccess, requestId: string) {
  return { workspaceId: access.workspaceId, memberId: access.memberId, requestId };
}

export function buildIncidentListParams(query: IncidentListQuery): URLSearchParams {
  const params = new URLSearchParams();
  if (query.before) params.set("before", query.before);
  if (query.search?.trim()) params.set("search", query.search.trim());
  if (query.kinds && query.kinds.length > 0) params.set("kind", query.kinds.join(","));
  if (query.severities && query.severities.length > 0) params.set("severity", query.severities.join(","));
  if (query.states && query.states.length > 0) params.set("state", query.states.join(","));
  if (query.exercises && query.exercises !== "exclude") params.set("exercises", query.exercises);
  if (query.breachStatuses && query.breachStatuses.length > 0) params.set("breachStatus", query.breachStatuses.join(","));
  if (query.owner) params.set("owner", query.owner);
  if (query.engagementId) params.set("engagementId", query.engagementId);
  if (query.sort && query.sort !== "newest") params.set("sort", query.sort);
  if (!query.before && query.page && query.page > 1) params.set("page", String(query.page));
  return params;
}

export async function listIncidents(
  access: WorkspaceAccess,
  query: IncidentListQuery,
  signal: AbortSignal,
): Promise<IncidentPage> {
  const params = buildIncidentListParams(query);
  const path = params.size > 0 ? `${INCIDENTS_PATH}?${params}` : INCIDENTS_PATH;
  const decoded = decodeIncidentPage(await requestJson(path, { signal }));
  assertSameScope(access, decoded.access);
  return decoded;
}

export async function loadIncidentDetail(
  access: WorkspaceAccess,
  id: string,
  signal: AbortSignal,
): Promise<IncidentDetailResponse> {
  const decoded = decodeIncidentDetailResponse(
    await requestJson(`${INCIDENTS_PATH}/${encodeURIComponent(id)}`, { signal }),
  );
  assertSameScope(access, decoded.access);
  return decoded;
}

export async function loadIncidentTimeline(
  access: WorkspaceAccess,
  id: string,
  before: string | null,
  signal: AbortSignal,
): Promise<IncidentTimelinePage> {
  const params = new URLSearchParams();
  if (before) params.set("before", before);
  const suffix = params.size > 0 ? `?${params}` : "";
  const decoded = decodeTimelinePage(
    await requestJson(`${INCIDENTS_PATH}/${encodeURIComponent(id)}/timeline${suffix}`, { signal }),
  );
  assertSameScope(access, decoded.access);
  return decoded;
}

export async function loadIncidentActivity(
  access: WorkspaceAccess,
  id: string,
  before: string | null,
  signal: AbortSignal,
): Promise<IncidentActivityPage> {
  const params = new URLSearchParams();
  if (before) params.set("before", before);
  const suffix = params.size > 0 ? `?${params}` : "";
  const decoded = decodeActivityPage(
    await requestJson(`${INCIDENTS_PATH}/${encodeURIComponent(id)}/activity${suffix}`, { signal }),
  );
  assertSameScope(access, decoded.access);
  return decoded;
}

export async function loadIncidentFollowUps(
  access: WorkspaceAccess,
  options: { page?: number; owner?: string; status?: "open" | "completed"; incidentId?: string },
  signal: AbortSignal,
): Promise<IncidentFollowUpPage> {
  const params = new URLSearchParams();
  if (options.page && options.page > 1) params.set("page", String(options.page));
  if (options.owner) params.set("owner", options.owner);
  if (options.status) params.set("status", options.status);
  if (options.incidentId) params.set("incidentId", options.incidentId);
  const suffix = params.size > 0 ? `?${params}` : "";
  const decoded = decodeFollowUpPage(await requestJson(`${INCIDENTS_PATH}/follow-ups${suffix}`, { signal }));
  assertSameScope(access, decoded.access);
  return decoded;
}

export async function loadIncidentSettings(
  access: WorkspaceAccess,
  signal: AbortSignal,
): Promise<IncidentSettingsResponse> {
  const decoded = decodeSettingsResponse(await requestJson(`${INCIDENTS_PATH}/settings`, { signal }));
  assertSameScope(access, decoded.access);
  return decoded;
}

export async function updateIncidentSettings(
  access: WorkspaceAccess,
  requestId: string,
  input: UpdateIncidentSettingsInput,
  signal?: AbortSignal,
): Promise<IncidentSettingsResponse> {
  const body: Schemas["UpdateIncidentSettings"] = { ...writeEnvelope(access, requestId), ...input };
  const decoded = decodeSettingsResponse(await requestJson(`${INCIDENTS_PATH}/settings`, jsonPut(body, signal)));
  assertSameScope(access, decoded.access);
  return decoded;
}

export async function createIncident(
  access: WorkspaceAccess,
  requestId: string,
  input: CreateIncidentInput,
  signal?: AbortSignal,
): Promise<IncidentDetailResponse> {
  const body: Schemas["CreateIncident"] = { ...writeEnvelope(access, requestId), ...input };
  const decoded = decodeIncidentDetailResponse(await requestJson(INCIDENTS_PATH, jsonPost(body, signal)));
  assertSameScope(access, decoded.access);
  return decoded;
}

export async function updateIncident(
  access: WorkspaceAccess,
  id: string,
  requestId: string,
  input: UpdateIncidentInput,
  signal?: AbortSignal,
): Promise<IncidentDetailResponse> {
  const body: Schemas["UpdateIncident"] = { ...writeEnvelope(access, requestId), ...input };
  const decoded = decodeIncidentDetailResponse(
    await requestJson(`${INCIDENTS_PATH}/${encodeURIComponent(id)}`, jsonPut(body, signal)),
  );
  assertSameScope(access, decoded.access);
  return decoded;
}

export async function changeIncidentState(
  access: WorkspaceAccess,
  id: string,
  requestId: string,
  input: Omit<ChangeIncidentStateInput, "state"> & { state: Exclude<IncidentState, "closed"> },
  signal?: AbortSignal,
): Promise<IncidentDetailResponse> {
  const body: Schemas["ChangeIncidentState"] = { ...writeEnvelope(access, requestId), ...input };
  const decoded = decodeIncidentDetailResponse(
    await requestJson(`${INCIDENTS_PATH}/${encodeURIComponent(id)}/state`, jsonPost(body, signal)),
  );
  assertSameScope(access, decoded.access);
  return decoded;
}

export async function changeIncidentOwner(
  access: WorkspaceAccess,
  id: string,
  requestId: string,
  ownerMemberId: string,
  signal?: AbortSignal,
): Promise<IncidentDetailResponse> {
  const body: Schemas["ChangeIncidentOwner"] = { ...writeEnvelope(access, requestId), ownerMemberId };
  const decoded = decodeIncidentDetailResponse(
    await requestJson(`${INCIDENTS_PATH}/${encodeURIComponent(id)}/owner`, jsonPost(body, signal)),
  );
  assertSameScope(access, decoded.access);
  return decoded;
}

export async function changeIncidentSeverity(
  access: WorkspaceAccess,
  id: string,
  requestId: string,
  input: ChangeIncidentSeverityInput,
  signal?: AbortSignal,
): Promise<IncidentDetailResponse> {
  const body: Schemas["ChangeIncidentSeverity"] = { ...writeEnvelope(access, requestId), ...input };
  const decoded = decodeIncidentDetailResponse(
    await requestJson(`${INCIDENTS_PATH}/${encodeURIComponent(id)}/severity`, jsonPost(body, signal)),
  );
  assertSameScope(access, decoded.access);
  return decoded;
}

export async function appendTimelineEntry(
  access: WorkspaceAccess,
  id: string,
  requestId: string,
  input: AppendTimelineEntryInput,
  signal?: AbortSignal,
): Promise<IncidentTimelineEntryResponse> {
  const body: Schemas["AppendTimelineEntry"] = { ...writeEnvelope(access, requestId), ...input };
  const decoded = decodeTimelineEntryResponse(
    await requestJson(`${INCIDENTS_PATH}/${encodeURIComponent(id)}/timeline`, jsonPost(body, signal)),
  );
  assertSameScope(access, decoded.access);
  return decoded;
}

export async function updateBreachAssessment(
  access: WorkspaceAccess,
  id: string,
  requestId: string,
  input: UpdateBreachAssessmentInput,
  signal?: AbortSignal,
): Promise<IncidentDetailResponse> {
  const body: Schemas["UpsertBreachAssessment"] = { ...writeEnvelope(access, requestId), ...input };
  const decoded = decodeIncidentDetailResponse(
    await requestJson(`${INCIDENTS_PATH}/${encodeURIComponent(id)}/breach`, jsonPut(body, signal)),
  );
  assertSameScope(access, decoded.access);
  return decoded;
}

/** Saves the exercise record over the incident as it was read: the server refuses the save if the incident changed since. */
export async function saveIncidentExercise(
  access: WorkspaceAccess,
  read: Pick<IncidentDetail, "id" | "updatedAt">,
  requestId: string,
  input: UpsertExerciseInput,
  signal?: AbortSignal,
): Promise<IncidentDetailResponse> {
  const body: Schemas["UpsertExercise"] = { ...writeEnvelope(access, requestId), ...input, expectedUpdatedAt: read.updatedAt };
  const decoded = decodeIncidentDetailResponse(
    await requestJson(`${INCIDENTS_PATH}/${encodeURIComponent(read.id)}/exercise`, jsonPut(body, signal)),
  );
  assertSameScope(access, decoded.access);
  return decoded;
}

/** Saves whether a law's reporting applies, over the incident as it was read. */
export async function decideIncidentReporting(
  access: WorkspaceAccess,
  read: Pick<IncidentDetail, "id" | "updatedAt">,
  requestId: string,
  law: ReportingLaw,
  input: DecideReportingDutyInput,
  signal?: AbortSignal,
): Promise<IncidentDetailResponse> {
  const body: Schemas["DecideReportingDuty"] = { ...writeEnvelope(access, requestId), ...input, expectedUpdatedAt: read.updatedAt };
  const decoded = decodeIncidentDetailResponse(
    await requestJson(`${INCIDENTS_PATH}/${encodeURIComponent(read.id)}/reporting/${law}`, jsonPut(body, signal)),
  );
  assertSameScope(access, decoded.access);
  return decoded;
}

/** Records that a report was sent, or takes it back with a null `submittedAt`, over the incident as it was read. */
export async function recordAuthorityReport(
  access: WorkspaceAccess,
  read: Pick<IncidentDetail, "id" | "updatedAt">,
  requestId: string,
  { law, report }: { law: ReportingLaw; report: AuthorityReportKind },
  input: RecordAuthorityReportInput,
  signal?: AbortSignal,
): Promise<IncidentDetailResponse> {
  const body: Schemas["RecordAuthorityReport"] = { ...writeEnvelope(access, requestId), ...input, expectedUpdatedAt: read.updatedAt };
  const decoded = decodeIncidentDetailResponse(
    await requestJson(`${INCIDENTS_PATH}/${encodeURIComponent(read.id)}/reporting/${law}/reports/${report}`, jsonPut(body, signal)),
  );
  assertSameScope(access, decoded.access);
  return decoded;
}

/** Approves the exercise as the person read it: the server refuses the approval if the record changed since. */
export async function approveIncidentExercise(
  access: WorkspaceAccess,
  opened: Pick<IncidentDetail, "id" | "updatedAt">,
  requestId: string,
  note: string | null,
  signal?: AbortSignal,
): Promise<IncidentDetailResponse> {
  const body: Schemas["ApproveExercise"] = { ...writeEnvelope(access, requestId), note, expectedUpdatedAt: opened.updatedAt };
  const decoded = decodeIncidentDetailResponse(
    await requestJson(`${INCIDENTS_PATH}/${encodeURIComponent(opened.id)}/exercise/approval`, jsonPost(body, signal)),
  );
  assertSameScope(access, decoded.access);
  return decoded;
}

export async function closeIncident(
  access: WorkspaceAccess,
  id: string,
  requestId: string,
  input: CloseIncidentInput,
  signal?: AbortSignal,
): Promise<IncidentDetailResponse> {
  const body: Schemas["CloseIncident"] = { ...writeEnvelope(access, requestId), ...input };
  const decoded = decodeIncidentDetailResponse(
    await requestJson(`${INCIDENTS_PATH}/${encodeURIComponent(id)}/close`, jsonPost(body, signal)),
  );
  assertSameScope(access, decoded.access);
  return decoded;
}

export async function completeIncidentFollowUp(
  access: WorkspaceAccess,
  incidentId: string,
  followUpId: string,
  requestId: string,
  note?: string | null,
  signal?: AbortSignal,
): Promise<IncidentFollowUpResponse> {
  const body: Schemas["CompleteFollowUp"] = {
    ...writeEnvelope(access, requestId),
    ...(note ? { note } : {}),
  };
  const decoded = decodeFollowUpResponse(
    await requestJson(
      `${INCIDENTS_PATH}/${encodeURIComponent(incidentId)}/follow-ups/${encodeURIComponent(followUpId)}/complete`,
      jsonPost(body, signal),
    ),
  );
  assertSameScope(access, decoded.access);
  return decoded;
}

export async function pinIncidentToEngagement(
  access: WorkspaceAccess,
  incidentId: string,
  requestId: string,
  input: PinIncidentEngagementInput,
  signal?: AbortSignal,
): Promise<IncidentDetailResponse> {
  const body: Schemas["PinIncidentEngagement"] = { ...writeEnvelope(access, requestId), ...input };
  const decoded = decodeIncidentDetailResponse(
    await requestJson(`${INCIDENTS_PATH}/${encodeURIComponent(incidentId)}/engagements`, jsonPost(body, signal)),
  );
  assertSameScope(access, decoded.access);
  return decoded;
}

export async function unpinIncidentFromEngagement(
  access: WorkspaceAccess,
  incidentId: string,
  engagementId: string,
  signal?: AbortSignal,
): Promise<IncidentDetailResponse> {
  const decoded = decodeIncidentDetailResponse(
    await requestJson(
      `${INCIDENTS_PATH}/${encodeURIComponent(incidentId)}/engagements/${encodeURIComponent(engagementId)}`,
      { method: "DELETE", signal },
    ),
  );
  assertSameScope(access, decoded.access);
  return decoded;
}

/** Moves up to one page of incidents to one owner; closed incidents and ones already theirs are skipped. */
export function reassignIncidentOwners(
  access: WorkspaceAccess,
  ids: readonly string[],
  ownerMemberId: string,
  requestId: string,
  signal: AbortSignal,
): Promise<OwnerBatchOutcome<"unchanged" | "closed">> {
  return postOwnerBatch({
    path: "/api/incidents/reassign-owner",
    idsField: "incidentIds",
    reasons: ["unchanged", "closed"],
    access,
    ids,
    ownerMemberId,
    requestId,
    signal,
  });
}
