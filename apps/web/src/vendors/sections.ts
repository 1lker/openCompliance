import { ApiError, decodeWorkspaceAccess, type WorkspaceAccess } from "../api";
import { isControlDate } from "../controls/transport";
import type { operations } from "../generated/schema";
import { sameAccess } from "../shared/access";
import { readApiError } from "../shared/apiError";
import { isNonEmptyString, isNonNegativeSafeInteger, isOneOf, isPositiveSafeInteger, isRecord, isValidId } from "../shared/decoders";
import { withRequestTimeout } from "../shared/timeouts";
import { dataSharedLabels, type Vendor } from "./transport";

export const sectionNames = ["agreements", "services", "subprocessors", "stakeholders"] as const;
/** What the register of information of DORA needs; shown only where the workspace keeps one. */
export const ictSectionNames = ["ictContracts", "ictProvider", "ictSubcontractors"] as const;
export type IctSectionName = typeof ictSectionNames[number];
export type PlainSectionName = typeof sectionNames[number];
export type SectionName = PlainSectionName | IctSectionName;
type SectionOf<Name extends SectionName> = operations[`listVendor${Capitalize<Name>}`]["responses"][200]["content"]["application/json"];
export type Section = SectionOf<SectionName>;
export type Item = Section["items"][number];
/** A row of the sections every vendor has. */
export type PlainItem = SectionOf<PlainSectionName>["items"][number];
export type Agreement = Extract<Item, { kind: string }>;
export const stakeholderRoles = ["business_owner", "technical_owner", "security_contact"] as const;
export const agreementKinds = ["dpa", "msa", "nda", "other"] as const;

export function isSection(value: string): value is SectionName {
  return isOneOf(sectionNames, value) || isIctSection(value);
}

export function isIctSection(value: string): value is IctSectionName {
  return isOneOf(ictSectionNames, value);
}

/** The section's part of its API address. */
const sectionPaths: Partial<Record<SectionName, string>> = {
  ictContracts: "ict-contracts", ictProvider: "ict-provider",
  ictSubcontractors: "ict-subcontractors",
};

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
    case "ictContracts":
      return isNonEmptyString(row.reference)
        && [row.services, row.serviceCountries, row.storageCountries, row.processingCountries].every(Array.isArray)
        && [row.startsOn, row.endsOn].every(date => date == null || isControlDate(date));
    case "ictProvider":
      return true;
    case "ictSubcontractors":
      return isNonEmptyString(row.name) && isRecord(row.provider) && [row.contracts, row.services].every(Array.isArray);
  }
}

export async function vendorSection(
  access: WorkspaceAccess, id: string, section: SectionName, signal: AbortSignal,
  write?: { expectedRevision: number; requestId: string; items: Item[] },
): Promise<Section> {
  const response = await fetch(`/api/vendors/${encodeURIComponent(id)}/${sectionPaths[section] ?? section}`, {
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

/** Two rows hold the same values; rows have no IDs. */
const sameItem = (left: Item, right: Item) => JSON.stringify(left) === JSON.stringify(right);

/**
 * What tells one row of a section from another: a stakeholder's role, an agreement's title, an ICT contract's reference,
 * any other row's name. A vendor is one provider, so its row needs none.
 */
export const itemKey = (item: Item): string => "role" in item ? item.role : "title" in item ? item.title
  : "reference" in item ? item.reference : "name" in item ? item.name : "";

/** The rows of `items` that `other` does not hold, counting equal rows. */
function rowsMissingFrom(items: readonly Item[], other: readonly Item[]): Item[] {
  const left = [...other];
  return items.filter((item) => {
    const match = left.findIndex((candidate) => sameItem(candidate, item));
    if (match >= 0) left.splice(match, 1);
    return match < 0;
  });
}

/**
 * Where the row that a form was opened on stands in the section as it is saved now. A row counts as `changed` only when
 * exactly one replaced row and one new row share its role, title or name; one that was renamed cannot be told from a new
 * one, so it is `gone`. `isRemoved` is false for a `gone` row when the section holds new rows, one of which may be it.
 */
export function findSavedItem(opened: Section, index: number, saved: Section):
  { state: "same" | "changed"; index: number } | { state: "gone"; isRemoved: boolean } {
  const item = opened.items[index];
  if (!item) return { state: "gone", isRemoved: true };
  const rows: readonly Item[] = saved.items;
  const isEqual = (candidate: Item) => sameItem(candidate, item);
  // Equal rows are allowed: with fewer of them left, a colleague took one, and the rest are not this form's row.
  if (rows.filter(isEqual).length >= opened.items.filter(isEqual).length) return { state: "same", index: rows.findIndex(isEqual) };
  const replaced = rowsMissingFrom(opened.items, saved.items);
  const added = rowsMissingFrom(saved.items, opened.items);
  const named = (list: Item[]) => list.filter((row) => itemKey(row) === itemKey(item));
  const [match, ...others] = named(added);
  if (match && others.length === 0 && named(replaced).length === 1) return { state: "changed", index: rows.indexOf(match) };
  return { state: "gone", isRemoved: added.length === 0 };
}
