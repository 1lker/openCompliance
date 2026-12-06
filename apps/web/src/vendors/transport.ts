import { ApiError, type WorkspaceAccess } from "../api";
import type { components } from "../generated/schema";
import { REQUEST_TIMEOUT_MS } from "../evidence-documents/transport";

export type Vendor = components["schemas"]["Vendor"];
export type VendorOwnerRef = components["schemas"]["PersonRef"];
export type VendorPage = Omit<components["schemas"]["VendorPage"], "owners"> & { owners?: VendorOwnerRef[] };
export type VendorDetail = components["schemas"]["VendorDetail"];
export type VendorReview = components["schemas"]["VendorReview"];
export type VendorFinding = components["schemas"]["VendorFinding"];
export type VendorRevisionPage = components["schemas"]["VendorRevisionPage"];
export type Tiering = components["schemas"]["Tiering"];
export type TierRule = components["schemas"]["TierRule"];
export type ExaminedKind = components["schemas"]["ExaminedKind"];
export type DataShared = components["schemas"]["DataShared"];
export type ProcessingRole = components["schemas"]["ProcessingRole"];
export type VendorStatus = components["schemas"]["VendorStatus"];
export type VendorTier = components["schemas"]["Tier"];
export type VendorChange = components["schemas"]["VendorChange"];
export type DataDisposition = components["schemas"]["DataDisposition"];
export type ReviewDecision = components["schemas"]["VendorReviewDecision"];
export type VendorFields = components["schemas"]["VendorFields"];
export type VendorView = "all" | "subprocessors";
export type VendorCatalog = components["schemas"]["VendorCatalogResponse"];
export type CatalogVendor = components["schemas"]["CatalogVendor"];
export type CatalogLegalEntity = components["schemas"]["CatalogLegalEntity"];
export type CatalogCertification = components["schemas"]["CatalogCertification"];
export type VendorCategory = components["schemas"]["VendorCategory"];

export const dataSharedLabels: Record<DataShared, string> = {
  none: "No company data",
  internal: "Internal data",
  personal: "Personal data",
  special_category: "Special categories of personal data",
};

export const processingRoleLabels: Record<ProcessingRole, string> = {
  none: "Not a processor",
  processor: "Processor",
  subprocessor: "Subprocessor",
};

export const examinedKindNouns: Record<ExaminedKind, string> = {
  report: "a report",
  questionnaire: "a questionnaire",
  certificate: "a certificate with its document",
};

export const statusLabels: Record<VendorStatus, string> = {
  proposed: "Proposed",
  approved: "Approved",
  in_use: "In use",
  ended: "Ended",
};

export const tierLabels: Record<VendorTier, string> = { low: "Low", medium: "Medium", high: "High" };

export const decisionLabels: Record<ReviewDecision, string> = {
  continue: "Continue",
  continue_with_conditions: "Continue with conditions",
  end_relationship: "End the relationship",
};

export const dispositionLabels: Record<DataDisposition, string> = {
  returned: "Data returned",
  deleted: "Data deleted",
};

export const changeLabels: Record<VendorChange, string> = {
  created: "Proposed",
  edited: "Details changed",
  tiered: "Tier questions answered",
  approved: "Approved",
  in_use: "Marked in use",
  reviewed: "Review recorded",
  ended: "Offboarded",
};

/** API failure with the server's reason code, such as dpa_reference_required. */
export class VendorApiError extends ApiError {
  constructor(status: number, readonly reason?: string) {
    super(status);
    this.name = "VendorApiError";
  }
}

async function readJson<T>(response: Response): Promise<T> {
  if (response.ok) return await response.json() as T;
  let reason: string | undefined;
  try {
    const body: unknown = await response.json();
    if (typeof body === "object" && body !== null && "error" in body && typeof body.error === "string") reason = body.error;
  } catch {
    reason = undefined;
  }
  throw new VendorApiError(response.status, reason);
}

function timed(signal: AbortSignal): AbortSignal {
  return AbortSignal.any([signal, AbortSignal.timeout(REQUEST_TIMEOUT_MS)]);
}

export interface VendorQuery {
  view: VendorView;
  search: string;
  status?: readonly VendorStatus[];
  tier?: readonly (VendorTier | "none")[];
  owner?: readonly string[];
  catalogVendorId?: string;
}

export async function listVendors(query: VendorQuery, before: string | null, signal: AbortSignal): Promise<VendorPage> {
  const params = new URLSearchParams();
  if (query.view !== "all") params.set("view", query.view);
  if (query.search.trim()) params.set("search", query.search.trim());
  if (query.status && query.status.length > 0) params.set("status", query.status.join(","));
  if (query.tier && query.tier.length > 0) params.set("tier", query.tier.join(","));
  if (query.owner && query.owner.length > 0) params.set("owner", query.owner.join(","));
  if (query.catalogVendorId?.trim()) params.set("catalogVendorId", query.catalogVendorId.trim().toLowerCase());
  if (before) params.set("before", before);
  const suffix = params.size > 0 ? `?${params}` : "";
  return readJson(await fetch(`/api/vendors${suffix}`, { cache: "no-store", signal: timed(signal) }));
}

/** The starter catalog of common vendors that ships with the server: one response, never paged. */
export async function readVendorCatalog(signal: AbortSignal): Promise<VendorCatalog> {
  const catalog = await readJson<VendorCatalog>(await fetch("/api/vendors/catalog", { cache: "no-store", signal: timed(signal) }));
  // An answer without its list of vendors is a failed read, which the picker offers to read again.
  if (!Array.isArray((catalog as Partial<VendorCatalog> | null)?.vendors)) throw new Error("The vendor catalog has no list of vendors.");
  return catalog;
}

export async function loadVendor(id: string, signal: AbortSignal): Promise<VendorDetail> {
  return readJson(await fetch(`/api/vendors/${encodeURIComponent(id)}`, { cache: "no-store", signal: timed(signal) }));
}

/** One page of older revisions; `before` is the vendor's `revisionsNextBefore` or the previous page's `nextBefore`. */
export async function listRevisions(id: string, before: string, signal: AbortSignal): Promise<VendorRevisionPage> {
  const params = new URLSearchParams({ before });
  return readJson(await fetch(`/api/vendors/${encodeURIComponent(id)}/revisions?${params}`, { cache: "no-store", signal: timed(signal) }));
}

/** The write actions on one vendor, each a new revision. */
export type VendorAction = "revisions" | "tier" | "approval" | "use" | "offboarding" | "reviews";

async function post<T>(path: string, body: Record<string, unknown>, signal: AbortSignal): Promise<T> {
  return readJson(await fetch(path, {
    method: "POST",
    cache: "no-store",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(body),
    signal: timed(signal),
  }));
}

export function createVendor(
  access: WorkspaceAccess,
  requestId: string,
  fields: VendorFields & { catalogVendorId?: string | null },
  signal: AbortSignal,
) {
  return post<components["schemas"]["VendorResponse"]>("/api/vendors", {
    workspaceId: access.workspaceId, memberId: access.memberId, requestId, ...fields,
  }, signal);
}

export function changeVendor(
  access: WorkspaceAccess,
  vendor: Vendor,
  action: VendorAction,
  requestId: string,
  body: Record<string, unknown>,
  signal: AbortSignal,
) {
  return post<{ vendor: Vendor }>(`/api/vendors/${encodeURIComponent(vendor.id)}/${action}`, {
    workspaceId: access.workspaceId, memberId: access.memberId, requestId, expectedRevision: vendor.revision, ...body,
  }, signal);
}

/** Refusal reasons the review drawer shows on the field they belong to instead of in the banner. */
export const reviewFieldReasons: readonly string[] = ["review_date_in_future", "review_evidence_required"];

/** Words for the server's refusal reasons that a person can act on. */
export const reasonMessages: Record<string, string> = {
  dpa_reference_required: "This vendor receives personal data. Add the data processing agreement reference, or record why there is none.",
  revision_changed: "The vendor changed since you opened it. Reload it and try again.",
  vendor_ended: "This vendor has been offboarded and can no longer change.",
  vendor_not_proposed: "This vendor already has an approval decision.",
  approval_required: "Approve the vendor before marking it in use.",
  tier_required: "Answer the tier questions before recording a review.",
  role_not_allowed: "Your role cannot change vendors.",
  review_date_in_future: "The review date cannot be after today.",
  review_evidence_required: "The review must examine what this vendor's tier requires.",
};
