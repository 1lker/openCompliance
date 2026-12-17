import { ApiError, decodeWorkspaceAccess, type WorkspaceAccess } from "../api";
import { isControlDate } from "../controls/transport";
import type { operations } from "../generated/schema";
import { sameAccess } from "../shared/access";
import { readApiError } from "../shared/apiError";
import { isNonEmptyString, isNonNegativeSafeInteger, isOneOf, isPositiveSafeInteger, isRecord, isValidId } from "../shared/decoders";
import { withRequestTimeout } from "../shared/timeouts";
import { dataSharedLabels, type Vendor } from "./transport";

export const sectionNames = ["agreements", "services", "subprocessors", "stakeholders"] as const;
export type SectionName = typeof sectionNames[number];
export type Section = operations[`listVendor${Capitalize<SectionName>}`]["responses"][200]["content"]["application/json"];
export type Item = Section["items"][number];
export type Agreement = Extract<Item, { kind: string }>;
export const stakeholderRoles = ["business_owner", "technical_owner", "security_contact"] as const;
export const agreementKinds = ["dpa", "msa", "nda", "other"] as const;

export function isSection(value: string): value is SectionName {
  return isOneOf(sectionNames, value);
}

function validItem(section: SectionName, row: unknown): row is Item {
  if (!isRecord(row)) return false;
  switch (section) {
    case "services":
      return isNonEmptyString(row.name) && isNonEmptyString(row.description)
        && isOneOf(Object.keys(dataSharedLabels), row.dataShared);
    case "subprocessors":
      return isNonEmptyString(row.name) && isNonEmptyString(row.purpose) && isNonEmptyString(row.country);
    case "stakeholders":
      return isOneOf(stakeholderRoles, row.role) && isValidId(row.memberId);
    case "agreements":
      return isNonEmptyString(row.title) && isOneOf(agreementKinds, row.kind)
        && [row.signedOn, row.renewalOn].every(date => date == null || isControlDate(date))
        && (row.file == null || (isRecord(row.file) && isNonEmptyString(row.file.documentId)
          && isPositiveSafeInteger(row.file.version)));
  }
}

export async function vendorSection(
  access: WorkspaceAccess, id: string, section: SectionName, signal: AbortSignal,
  write?: { expectedRevision: number; requestId: string; items: Item[] },
): Promise<Section> {
  const response = await fetch(`/api/vendors/${encodeURIComponent(id)}/${section}`, {
    cache: "no-store", signal: withRequestTimeout(signal),
    ...(write && {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ ...write, workspaceId: access.workspaceId, memberId: access.memberId }),
    }),
  });
  if (!response.ok) throw await readApiError(response);
  const data: unknown = await response.json();
  if (!isRecord(data) || data.vendorId !== id || !isNonNegativeSafeInteger(data.revision)
    || !Array.isArray(data.items) || !data.items.every(row => validItem(section, row))) throw new ApiError(500);
  if (!sameAccess(access, decodeWorkspaceAccess(data.access))) throw new ApiError(403);
  return data as Section;
}

export const memberRoles = ["operator", "reviewer", "tester", "participant"] as const;

// Program management alone does not grant access to the assignment directory.
export function knownMembers(access: WorkspaceAccess, vendor: Vendor) {
  const people = [vendor.owner];
  if (vendor.owner.id !== access.memberId) people.push({ id: access.memberId, displayName: access.displayName ?? "" });
  return people;
}
