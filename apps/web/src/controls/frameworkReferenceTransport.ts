import type { WorkspaceAccess } from "../api";
import { isValidMemberId } from "../assignment-members/transport";
import type { paths } from "../generated/schema";
import type { FieldProblem } from "../ui/feedback";
import { ControlScopeError, requestControlResponse } from "./transport";

type Endpoint = paths["/api/controls/{id}/framework-references"];
type AttachReference = Endpoint["post"]["requestBody"]["content"]["application/json"];
type Page = Endpoint["get"]["responses"][200]["content"]["application/json"];
export type FrameworkReference = Page["references"][number];
export type FrameworkCitation = Pick<AttachReference, "framework" | "edition" | "referenceCode">;

export const frameworkLabels: Record<FrameworkCitation["framework"], string> = {
  soc2: "SOC 2",
  iso27001: "ISO/IEC 27001",
  nist_csf: "NIST CSF",
  cis_controls: "CIS Controls",
};

const identifier = /^[A-Za-z0-9]+(?:[._-][A-Za-z0-9]+)*$/;
const identifierRule = "Use letters or numbers separated by single periods, underscores, or hyphens.";

export type FrameworkCitationField = "framework" | "edition" | "referenceCode";

/** Checks a citation as the form holds it and names the field a failed check belongs to. */
export function checkFrameworkCitation(
  framework: unknown, edition: string, referenceCode: string,
): { value: FrameworkCitation } | { error: FieldProblem<FrameworkCitationField> } {
  const editionValue = edition.trim();
  const codeValue = referenceCode.trim();
  if (typeof framework !== "string" || !Object.hasOwn(frameworkLabels, framework)) {
    return { error: { field: "framework", message: "Select a framework." } };
  }
  if (editionValue.length > 32 || !identifier.test(editionValue)) {
    return { error: { field: "edition", message: `Enter an edition of up to 32 characters. ${identifierRule}` } };
  }
  if (codeValue.length > 64 || !identifier.test(codeValue)) {
    return { error: { field: "referenceCode", message: `Enter a code of up to 64 characters. ${identifierRule}` } };
  }
  return {
    value: {
      framework: framework as FrameworkCitation["framework"],
      edition: editionValue.toLowerCase(),
      referenceCode: codeValue.toUpperCase(),
    },
  };
}

export function normalizeFrameworkCitation(framework: unknown, edition: string, referenceCode: string): FrameworkCitation | undefined {
  const checked = checkFrameworkCitation(framework, edition, referenceCode);
  return "value" in checked ? checked.value : undefined;
}

function referenceId(value: unknown): value is string {
  return typeof value === "string" && /^[1-9][0-9]{0,18}$/.test(value) && BigInt(value) <= 9223372036854775807n;
}

function decodeReference(value: unknown): FrameworkReference {
  if (typeof value !== "object" || value === null) throw new ControlScopeError();
  const { id, controlRevision, framework, edition, referenceCode, mappedAt, mappedByMemberId } = value as Record<string, unknown>;
  const citation = typeof edition === "string" && typeof referenceCode === "string"
    ? normalizeFrameworkCitation(framework, edition, referenceCode) : undefined;
  if (!citation || citation.edition !== edition || citation.referenceCode !== referenceCode
    || !referenceId(id) || typeof controlRevision !== "number" || !Number.isInteger(controlRevision)
    || controlRevision < 1 || controlRevision > 2147483647
    || typeof mappedAt !== "string" || !Number.isFinite(Date.parse(mappedAt))
    || !isValidMemberId(mappedByMemberId)) throw new ControlScopeError();
  return { id, controlRevision, ...citation, mappedAt, mappedByMemberId };
}

function referencePath(controlId: string) {
  return `/api/controls/${encodeURIComponent(controlId)}/framework-references`;
}

export async function listFrameworkReferences(
  access: WorkspaceAccess, controlId: string, before: string | null, signal: AbortSignal,
): Promise<Page> {
  const query = before === null ? "" : `?${new URLSearchParams({ before })}`;
  const { payload, status } = await requestControlResponse(referencePath(controlId) + query, access, { signal });
  const { references, nextBefore } = payload;
  if (status !== 200 || !Array.isArray(references) || references.length > 30) throw new ControlScopeError();
  const records = references.map(decodeReference);
  let upperBound = before === null ? null : BigInt(before);
  for (const record of records) {
    const id = BigInt(record.id);
    if (upperBound !== null && id >= upperBound) throw new ControlScopeError();
    upperBound = id;
  }
  if (nextBefore !== null && (!referenceId(nextBefore) || nextBefore !== records.at(-1)?.id)) throw new ControlScopeError();
  return { access, references: records, nextBefore };
}

export async function attachFrameworkReference(
  access: WorkspaceAccess, controlId: string, expectedRevision: number, citation: FrameworkCitation, signal: AbortSignal,
): Promise<{ status: 200 | 201; reference: FrameworkReference }> {
  const body: AttachReference = { ...citation, workspaceId: access.workspaceId, memberId: access.memberId, expectedRevision };
  const { payload, status } = await requestControlResponse(referencePath(controlId), access, {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body), signal,
  });
  const reference = decodeReference(payload.reference);
  if ((status !== 200 && status !== 201) || reference.controlRevision !== expectedRevision
    || reference.framework !== citation.framework || reference.edition !== citation.edition
    || reference.referenceCode !== citation.referenceCode
    || (status === 201 && reference.mappedByMemberId !== access.memberId)) throw new ControlScopeError();
  return { status, reference };
}
