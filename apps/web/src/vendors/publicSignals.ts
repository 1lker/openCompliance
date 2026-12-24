import { queryOptions } from "@tanstack/react-query";
import { decodeWorkspaceAccess, type WorkspaceAccess } from "../api";
import type { components } from "../generated/schema";
import { readApiError } from "../shared/apiError";
import { ApiError } from "../shared/apiError";
import {
  isNonEmptyString,
  isNonNegativeSafeInteger,
  isNullableString,
  isNullableTimestamp,
  isOneOf,
  isRecord,
  isStringArray,
  isTimestamp,
} from "../shared/decoders";
import { DOMAIN_MAX } from "../shared/limits";
import { withRequestTimeout } from "../shared/timeouts";
import { isHttpsLink } from "./catalog";
import { vendorKeys } from "./queries";
import { decodeSignalSummary } from "./transport";

export type VendorPublicSignals = components["schemas"]["VendorPublicSignals"];
export type VendorSignalDomain = components["schemas"]["VendorSignalDomain"];
export type DomainSignals = components["schemas"]["DomainSignals"];
export type SignalState = components["schemas"]["SignalState"];

export type WebsiteFinding = components["schemas"]["WebsiteFinding"];
const KINDS: readonly WebsiteFinding["kind"][] = [
  "security", "subprocessors", "dpa", "iso27001", "iso27701", "iso42001", "soc2_type1", "soc2_type2", "pci_dss",
];

function websiteFindings(value: unknown): WebsiteFinding[] | null {
  if (value == null) return null;
  if (!Array.isArray(value)) throw new ApiError(500);
  return value.map((item) => {
    if (!isRecord(item) || !isOneOf(KINDS, item.kind)
      || !isNonEmptyString(item.url) || !isHttpsLink(item.url)
      || !isNonEmptyString(item.sourceUrl) || !isHttpsLink(item.sourceUrl)) throw new ApiError(500);
    return { kind: item.kind, url: item.url, sourceUrl: item.sourceUrl };
  });
}

export type BreachNotice = components["schemas"]["BreachNotice"];

const ISO_DAY = /^\d{4}-\d{2}-\d{2}$/;

/** Null when the breach catalogue was not read; an empty list when it listed no breach. */
function breachNotices(value: unknown): BreachNotice[] | null {
  if (value == null) return null;
  if (!Array.isArray(value)) throw new ApiError(500);
  return value.map((item) => {
    if (!isRecord(item) || !isNonEmptyString(item.title)
      || typeof item.breachDate !== "string" || !ISO_DAY.test(item.breachDate)
      || !isTimestamp(item.listedAt) || !isNonNegativeSafeInteger(item.accounts)
      || !isStringArray(item.dataClasses) || typeof item.verified !== "boolean") throw new ApiError(500);
    return {
      title: item.title,
      breachDate: item.breachDate,
      listedAt: item.listedAt,
      accounts: item.accounts,
      dataClasses: item.dataClasses,
      verified: item.verified,
    };
  });
}

export type VendorSignalChange = components["schemas"]["VendorSignalChange"];
export type SignalChangeKind = components["schemas"]["SignalChangeKind"];
const CHANGE_KINDS: readonly SignalChangeKind[] = [
  "breach_listed", "certificate_expired", "tls_lost", "email_lost", "security_txt_lost", "security_page_gone",
];
const SCHEDULES = ["daily", "weekly"] as const;
/** The member ID of the server itself, which lists the domain of a vendor's website. */
export const SYSTEM_MEMBER = "system";

function signalChanges(value: unknown): VendorSignalChange[] {
  if (!Array.isArray(value)) throw new ApiError(500);
  return value.map((item) => {
    if (!isRecord(item) || !isNonEmptyString(item.id) || !isNonEmptyString(item.domain)
      || !isOneOf(CHANGE_KINDS, item.kind) || !isNullableString(item.sourceUrl) || !isNullableString(item.title)
      || !(item.accounts === null || isNonNegativeSafeInteger(item.accounts))
      || !(item.occurredOn === null || (typeof item.occurredOn === "string" && ISO_DAY.test(item.occurredOn)))
      || !isTimestamp(item.foundAt) || !isNullableTimestamp(item.endedAt) || !isNullableTimestamp(item.seenAt)
      || !(item.seenBy === null || isRecord(item.seenBy)) || typeof item.open !== "boolean") throw new ApiError(500);
    return {
      id: item.id,
      domain: item.domain,
      kind: item.kind,
      sourceUrl: item.sourceUrl,
      title: item.title,
      accounts: item.accounts,
      occurredOn: item.occurredOn,
      foundAt: item.foundAt,
      endedAt: item.endedAt,
      seenAt: item.seenAt,
      seenBy: item.seenBy && person(item.seenBy),
      open: item.open,
    };
  });
}

function person(value: Record<string, unknown>): VendorSignalDomain["addedBy"] {
  if (!isNonEmptyString(value.id) || typeof value.displayName !== "string") throw new ApiError(500);
  return {
    id: value.id,
    displayName: value.displayName,
    ...(typeof value.active === "boolean" ? { active: value.active } : {}),
  };
}

const STATES: readonly SignalState[] = ["met", "not_met", "unknown"];
const OUTCOMES = ["passed", "failed", "insufficient_evidence"] as const;

/** The most domains one vendor may list, as the server allows. */
export const MAX_SIGNAL_DOMAINS = 5;

function decodeSignals(value: unknown): DomainSignals {
  if (
    !isRecord(value)
    || !isTimestamp(value.readAt)
    || !isRecord(value.email)
    || !isOneOf(STATES, value.email.state)
    || !Array.isArray(value.email.checks)
    || !isRecord(value.tls)
    || !isOneOf(STATES, value.tls.state)
    || !isNullableString(value.tls.protocol)
    || !isNullableTimestamp(value.tls.certificateExpiresAt)
    || !isNullableString(value.tls.problem)
    || !isRecord(value.securityTxt)
    || !isOneOf(STATES, value.securityTxt.state)
    || !isNullableString(value.securityTxt.url)
    || !isStringArray(value.securityTxt.contacts)
    || !isNullableString(value.securityTxt.policy)
    || !isNullableTimestamp(value.securityTxt.expiresAt)
    || !isNullableString(value.securityTxt.problem)
  ) {
    throw new ApiError(500);
  }
  const checks = value.email.checks.map((check) => {
    if (
      !isRecord(check)
      || !isNonEmptyString(check.title)
      || !isOneOf(OUTCOMES, check.outcome)
      || typeof check.summary !== "string"
    ) {
      throw new ApiError(500);
    }
    return { title: check.title, outcome: check.outcome, summary: check.summary };
  });
  return {
    readAt: value.readAt,
    website: websiteFindings(value.website),
    breaches: breachNotices(value.breaches),
    ...(isNonNegativeSafeInteger(value.breachesUnreadable) ? { breachesUnreadable: value.breachesUnreadable } : {}),
    ...(isTimestamp(value.breachesReadAt) ? { breachesReadAt: value.breachesReadAt } : {}),
    email: { state: value.email.state, checks },
    tls: {
      state: value.tls.state,
      protocol: value.tls.protocol,
      certificateExpiresAt: value.tls.certificateExpiresAt,
      problem: value.tls.problem,
    },
    securityTxt: {
      state: value.securityTxt.state,
      url: value.securityTxt.url,
      contacts: value.securityTxt.contacts,
      policy: value.securityTxt.policy,
      expiresAt: value.securityTxt.expiresAt,
      problem: value.securityTxt.problem,
    },
  };
}

/** Decodes an untrusted `/api/vendors/{id}/public-signals` payload at the transport boundary. */
export function decodeVendorPublicSignals(value: unknown): VendorPublicSignals {
  if (
    !isRecord(value)
    || !isNonEmptyString(value.vendorId)
    || !Array.isArray(value.domains)
    || !isNullableString(value.trustPage)
    || !(value.schedule === null || isOneOf(SCHEDULES, value.schedule))
  ) {
    throw new ApiError(500);
  }
  const domains = value.domains.map((domain): VendorSignalDomain => {
    if (
      !isRecord(domain)
      || !isNonEmptyString(domain.domain)
      || !isTimestamp(domain.addedAt)
      || !isRecord(domain.addedBy)
      || !isNullableTimestamp(domain.nextReadAt)
      || !isNullableTimestamp(domain.comparedSince)
      || typeof domain.securityTxtNotCompared !== "boolean"
      || !isStringArray(domain.pagesUnread)
    ) {
      throw new ApiError(500);
    }
    return {
      domain: domain.domain,
      addedAt: domain.addedAt,
      addedBy: person(domain.addedBy),
      nextReadAt: domain.nextReadAt,
      comparedSince: domain.comparedSince,
      securityTxtNotCompared: domain.securityTxtNotCompared,
      pagesUnread: domain.pagesUnread,
      signals: domain.signals === null ? null : decodeSignals(domain.signals),
    };
  });
  return {
    access: decodeWorkspaceAccess(value.access),
    vendorId: value.vendorId,
    domains,
    trustPage: value.trustPage,
    schedule: value.schedule,
    changes: signalChanges(value.changes),
    summary: decodeSignalSummary(value.summary) ?? null,
  };
}

async function readSignals(response: Response): Promise<VendorPublicSignals> {
  if (!response.ok) throw await readApiError(response);
  return decodeVendorPublicSignals(await response.json());
}

function signalsPath(vendorId: string, suffix = "") {
  return `/api/vendors/${encodeURIComponent(vendorId)}/public-signals${suffix}`;
}

export async function loadVendorPublicSignals(vendorId: string, signal: AbortSignal): Promise<VendorPublicSignals> {
  return readSignals(await fetch(signalsPath(vendorId), { cache: "no-store", signal: withRequestTimeout(signal) }));
}

function post(path: string, body: Record<string, unknown>, signal?: AbortSignal) {
  return fetch(path, {
    method: "POST",
    cache: "no-store",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(body),
    signal: withRequestTimeout(signal),
  });
}

/** Lists a domain for the vendor and reads its signals; the server answers once the read is stored. */
export async function addVendorSignalDomain(
  access: WorkspaceAccess,
  vendorId: string,
  domain: string,
  signal?: AbortSignal,
): Promise<VendorPublicSignals> {
  return readSignals(await post(
    signalsPath(vendorId, "/domains"),
    { workspaceId: access.workspaceId, memberId: access.memberId, domain },
    signal,
  ));
}

export async function removeVendorSignalDomain(vendorId: string, domain: string, signal?: AbortSignal): Promise<VendorPublicSignals> {
  return readSignals(await fetch(signalsPath(vendorId, `/domains/${encodeURIComponent(domain)}`), {
    method: "DELETE",
    cache: "no-store",
    signal: withRequestTimeout(signal),
  }));
}

/** Reads every listed domain again; a domain read in the last minute keeps its last read. */
export async function readVendorSignalsAgain(
  access: WorkspaceAccess,
  vendorId: string,
  signal?: AbortSignal,
): Promise<VendorPublicSignals> {
  return readSignals(await post(
    signalsPath(vendorId, "/read"),
    { workspaceId: access.workspaceId, memberId: access.memberId },
    signal,
  ));
}

/** Marks the changes a member had in front of them as seen; they then leave My work. */
export async function markVendorSignalChangesSeen(
  access: WorkspaceAccess,
  vendorId: string,
  ids: readonly string[],
  signal?: AbortSignal,
): Promise<VendorPublicSignals> {
  return readSignals(await post(
    signalsPath(vendorId, "/changes/seen"),
    { workspaceId: access.workspaceId, memberId: access.memberId, ids },
    signal,
  ));
}

export function publicSignalsKey(access: WorkspaceAccess, vendorId: string) {
  return [...vendorKeys.all(access), "public-signals", vendorId] as const;
}

export function vendorPublicSignalsQuery(access: WorkspaceAccess, vendorId: string) {
  return queryOptions({
    queryKey: publicSignalsKey(access, vendorId),
    queryFn: ({ signal }) => loadVendorPublicSignals(vendorId, signal),
  });
}

/**
 * The domain a person typed, as the server accepts it: a pasted address loses its scheme, path and trailing dot.
 * Returns undefined when what remains cannot be a public DNS name.
 */
export function domainFromInput(raw: string): string | undefined {
  let value = raw.trim().toLowerCase();
  value = value.replace(/^[a-z][a-z0-9+.-]*:\/\//, "");
  value = value.split(/[/?#]/)[0] ?? "";
  value = value.replace(/\.$/, "");
  const labels = value.split(".");
  if (value.length > DOMAIN_MAX || labels.length < 2) return undefined;
  if (!labels.every((label) => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label))) return undefined;
  if (/^[0-9]+$/.test(labels.at(-1) ?? "")) return undefined;
  return value;
}

/** The domain a vendor's website names, offered when no domain is listed yet. */
export function websiteDomain(vendor: { website?: string | null }): string {
  if (!vendor.website) return "";
  try {
    return domainFromInput(new URL(vendor.website).hostname) ?? "";
  } catch {
    return "";
  }
}
