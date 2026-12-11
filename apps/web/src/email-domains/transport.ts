import type { WorkspaceAccess } from "../api";
import { requestControlPayload } from "../controls/transport";
import type { components } from "../generated/schema";
import { isNullableTimestamp, isRecord, isStringArray, isTimestamp } from "../shared/decoders";

export type EmailDomains = components["schemas"]["EmailDomains"];
export type EmailDomain = components["schemas"]["EmailDomain"];
export type EmailDomainResult = components["schemas"]["EmailDomainResult"];
export type EmailDomainObservation = components["schemas"]["EmailDomainObservation"];

export const EMAIL_DOMAINS_PATH = "/api/email-domains";

const outcomes = ["passed", "failed", "insufficient_evidence", "not_applicable"];
const dnssecStates = ["validated", "not_signed", "not_determinable"];

function isObservation(value: unknown): value is EmailDomainObservation {
  return isRecord(value) && typeof value.label === "string" && typeof value.detail === "string"
    && typeof value.source === "string" && isTimestamp(value.observedAt);
}

function isResult(value: unknown): value is EmailDomainResult {
  return isRecord(value) && typeof value.ruleId === "string" && typeof value.title === "string"
    && typeof value.statement === "string" && typeof value.howToFix === "string"
    && typeof value.outcome === "string" && outcomes.includes(value.outcome)
    && typeof value.coverage === "string" && typeof value.description === "string" && isTimestamp(value.checkedAt)
    && Array.isArray(value.observations) && value.observations.every(isObservation);
}

function isDomain(value: unknown): value is EmailDomain {
  return isRecord(value) && typeof value.name === "string" && typeof value.sendsMail === "boolean"
    && isStringArray(value.selectors)
    && (value.dnssec === null || (typeof value.dnssec === "string" && dnssecStates.includes(value.dnssec)))
    && isNullableTimestamp(value.lastCheckedAt) && isTimestamp(value.addedAt)
    && Array.isArray(value.results) && value.results.every(isResult);
}

function decode(payload: Record<string, unknown>): EmailDomains {
  const schedule = payload.schedule;
  const lastRun = payload.lastRun;
  if (!isRecord(payload.access) || typeof payload.resolver !== "string"
    || !Array.isArray(payload.domains) || !payload.domains.every(isDomain)
    || typeof payload.running !== "boolean"
    || !(schedule === null || (isRecord(schedule) && typeof schedule.intervalHours === "number"
      && isTimestamp(schedule.nextRunAt)))
    || !(lastRun === null || (isRecord(lastRun) && isTimestamp(lastRun.finishedAt) && typeof lastRun.complete === "boolean"))) {
    throw new Error("Invalid email domains");
  }
  return payload as unknown as EmailDomains;
}

function write(access: WorkspaceAccess, path: string, method: "POST" | "PUT" | "DELETE", body?: object) {
  return requestControlPayload(path, access, {
    method,
    headers: body ? { "Content-Type": "application/json" } : undefined,
    body: body ? JSON.stringify(body) : undefined,
  });
}

export async function loadEmailDomains(access: WorkspaceAccess, signal: AbortSignal): Promise<EmailDomains> {
  return decode(await requestControlPayload(EMAIL_DOMAINS_PATH, access, { signal }));
}

export async function addEmailDomain(
  access: WorkspaceAccess, domain: { name: string; sendsMail: boolean; selectors: string[] },
): Promise<EmailDomains> {
  return decode(await write(access, EMAIL_DOMAINS_PATH, "POST", domain));
}

export async function updateEmailDomain(
  access: WorkspaceAccess, name: string, update: { sendsMail: boolean; selectors: string[] },
): Promise<EmailDomains> {
  return decode(await write(access, `${EMAIL_DOMAINS_PATH}/${encodeURIComponent(name)}`, "PUT", update));
}

export async function removeEmailDomain(access: WorkspaceAccess, name: string): Promise<EmailDomains> {
  return decode(await write(access, `${EMAIL_DOMAINS_PATH}/${encodeURIComponent(name)}`, "DELETE"));
}

export async function setEmailDomainSchedule(access: WorkspaceAccess, intervalHours: number): Promise<EmailDomains> {
  return decode(await write(access, `${EMAIL_DOMAINS_PATH}/schedule`, "PUT", { intervalHours }));
}

/** Turns the schedule off. The listed domains stay, and Run now still reads them. */
export async function clearEmailDomainSchedule(access: WorkspaceAccess): Promise<EmailDomains> {
  return decode(await write(access, `${EMAIL_DOMAINS_PATH}/schedule`, "DELETE"));
}

export async function runEmailDomains(access: WorkspaceAccess): Promise<EmailDomains> {
  return decode(await write(access, `${EMAIL_DOMAINS_PATH}/run`, "POST"));
}
