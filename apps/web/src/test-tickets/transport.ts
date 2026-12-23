import { queryOptions } from "@tanstack/react-query";
import type { WorkspaceAccess } from "../api";
import { requestControlPayload } from "../controls/transport";
import type { components } from "../generated/schema";
import { sessionScopeKey } from "../shared/access";
import { ApiError } from "../shared/apiError";
import { isRecord } from "../shared/decoders";
import { STALE_TIME } from "../shared/queryTiming";
import { VERIFICATION_TIMEOUT_MS, withRequestTimeout } from "../shared/timeouts";

type Schemas = components["schemas"];
export type TicketProvider = Schemas["TicketProvider"];
export type TicketDestination = Schemas["TicketDestination"];
export type TicketSettings = Schemas["TicketSettings"];
export type TicketConnection = Schemas["TicketConnection"];
export type TicketAccount = Schemas["TicketAccount"];
export type TicketTarget = Schemas["TicketTarget"];
export type TicketTargets = Schemas["TicketTargets"];
export type SaveTicketConnection = Schemas["SaveTicketConnection"];
export type TicketDraft = Schemas["TicketDraft"];
export type TestTicketView = Schemas["TestTicketView"];
export type TestTicket = Schemas["TestTicket"];
export type OpenTestTicket = Schemas["OpenTestTicket"];

export const TICKET_PROVIDERS: readonly TicketProvider[] = ["linear", "jira"];

const CONNECTION_PATH = "/api/ticket-connection";
const ticketPath = (ruleId: string) => `/api/test-catalog/${encodeURIComponent(ruleId)}/ticket`;

/** Query keys of tickets, scoped to the signed-in session. */
export const ticketKeys = {
  connection: (access: WorkspaceAccess) => ["ticket-connection", ...sessionScopeKey(access)] as const,
  tests: (access: WorkspaceAccess) => ["test-ticket", ...sessionScopeKey(access)] as const,
  test: (access: WorkspaceAccess, ruleId: string) => [...ticketKeys.tests(access), ruleId] as const,
};

function decode<T>(payload: unknown, valid: (value: Record<string, unknown>) => boolean): T {
  if (!isRecord(payload) || !valid(payload)) throw new ApiError(500);
  return payload as T;
}

const decodeSettings = (payload: unknown) => decode<TicketSettings>(payload, (value) =>
  typeof value.canChange === "boolean" && (value.connection === undefined || isRecord(value.connection)));

const decodeView = (payload: unknown) => decode<TestTicketView>(payload, (value) =>
  (value.ticket === null || isRecord(value.ticket)) && (value.destination === null || isRecord(value.destination)));

/** The tracker is asked before the server answers, so these requests may take longer than others. */
function send(method: "POST" | "PUT", body: unknown): RequestInit {
  return {
    method,
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
    signal: withRequestTimeout(undefined, VERIFICATION_TIMEOUT_MS),
  };
}

export const ticketConnectionQuery = (access: WorkspaceAccess) => queryOptions({
  queryKey: ticketKeys.connection(access),
  queryFn: async ({ signal }) => decodeSettings(await requestControlPayload(CONNECTION_PATH, access, { signal })),
});

export const testTicketQuery = (access: WorkspaceAccess, ruleId: string) => queryOptions({
  queryKey: ticketKeys.test(access, ruleId),
  queryFn: async ({ signal }) => decodeView(await requestControlPayload(ticketPath(ruleId), access, { signal })),
  staleTime: STALE_TIME.standard,
  // The test stays readable when its ticket is not.
  meta: { shellBackground: true },
});

export async function listTicketTargets(access: WorkspaceAccess, account: TicketAccount, search?: string): Promise<TicketTargets> {
  const payload = await requestControlPayload(`${CONNECTION_PATH}/targets`, access, send("POST", { account, ...(search ? { search } : {}) }));
  return decode<TicketTargets>(payload, (value) => Array.isArray(value.targets));
}

export async function saveTicketConnection(access: WorkspaceAccess, input: SaveTicketConnection): Promise<TicketSettings> {
  return decodeSettings(await requestControlPayload(CONNECTION_PATH, access, send("PUT", input)));
}

export async function removeTicketConnection(access: WorkspaceAccess): Promise<TicketSettings> {
  return decodeSettings(await requestControlPayload(CONNECTION_PATH, access, { method: "DELETE", signal: withRequestTimeout() }));
}

export async function readTicketDraft(access: WorkspaceAccess, ruleId: string): Promise<TicketDraft> {
  const payload = await requestControlPayload(`${ticketPath(ruleId)}/draft`, access, { signal: withRequestTimeout() });
  return decode<TicketDraft>(payload, (value) => Array.isArray(value.failing) && isRecord(value.destination));
}

export async function openTestTicket(access: WorkspaceAccess, ruleId: string, input: OpenTestTicket): Promise<TestTicketView> {
  return decodeView(await requestControlPayload(ticketPath(ruleId), access, send("POST", input)));
}
