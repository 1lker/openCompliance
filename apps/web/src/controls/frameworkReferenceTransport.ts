import { translate } from "../i18n/controlsFrameworks";
import type { WorkspaceAccess } from "../api";
import { isValidMemberId } from "../assignment-members/transport";
import type { paths } from "../generated/schema";
import { isProgramRecordId } from "../program-scope/transport";
import { isRecord, isTimestamp } from "../shared/decoders";
import { EXTERNAL_CODE_MAX, FRAMEWORK_EDITION_MAX, REGISTER_PAGE_SIZE } from "../shared/limits";
import type { FieldProblem } from "../ui/feedback";
import { isRevisionNumber } from "./controlChoices";
import { ControlScopeError, requestControlResponse } from "./transport";

type Endpoint = paths["/api/controls/{id}/framework-references"];
type AttachReference = Endpoint["post"]["requestBody"]["content"]["application/json"];
type Page = Endpoint["get"]["responses"][200]["content"]["application/json"];
export type FrameworkReference = Page["references"][number];
export type FrameworkCitation = Pick<AttachReference, "framework" | "edition" | "referenceCode">;

export const frameworkLabels: Record<FrameworkCitation["framework"], string> = {
  get soc2() { return translate("soc2"); },
  get iso27001() { return translate("isoIEC27001"); },
  get nist_csf() { return translate("nistCSF"); },
  get cis_controls() { return translate("cisControls"); },
};

const identifier = /^[A-Za-z0-9]+(?:[._-][A-Za-z0-9]+)*$/;

export type FrameworkCitationField = "framework" | "edition" | "referenceCode";

/** Checks a citation as the form holds it and names the field a failed check belongs to. */
export function checkFrameworkCitation(
  framework: unknown, edition: string, referenceCode: string,
): { value: FrameworkCitation } | { error: FieldProblem<FrameworkCitationField> } {
  const editionValue = edition.trim();
  const codeValue = referenceCode.trim();
  if (typeof framework !== "string" || !Object.hasOwn(frameworkLabels, framework)) {
    return { error: { field: "framework", message: translate("selectAFrameworkText") } };
  }
  if (editionValue.length > FRAMEWORK_EDITION_MAX || !identifier.test(editionValue)) {
    return { error: { field: "edition", message: translate("enterAnEditionOfUpTo1Characters", { value: FRAMEWORK_EDITION_MAX, second: translate("useLettersOrNumbersSeparatedBySinglePeriods") }) } };
  }
  if (codeValue.length > EXTERNAL_CODE_MAX || !identifier.test(codeValue)) {
    return { error: { field: "referenceCode", message: translate("enterACodeOfUpTo1Characters", { value: EXTERNAL_CODE_MAX, second: translate("useLettersOrNumbersSeparatedBySinglePeriods") }) } };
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

function decodeReference(value: unknown): FrameworkReference {
  if (!isRecord(value)) throw new ControlScopeError();
  const { id, controlRevision, framework, edition, referenceCode, mappedAt, mappedByMemberId } = value;
  const citation = typeof edition === "string" && typeof referenceCode === "string"
    ? normalizeFrameworkCitation(framework, edition, referenceCode) : undefined;
  if (!citation || citation.edition !== edition || citation.referenceCode !== referenceCode
    || !isProgramRecordId(id) || !isRevisionNumber(controlRevision)
    || !isTimestamp(mappedAt)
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
  if (status !== 200 || !Array.isArray(references) || references.length > REGISTER_PAGE_SIZE) throw new ControlScopeError();
  const records = references.map(decodeReference);
  let upperBound = before === null ? null : BigInt(before);
  for (const record of records) {
    const id = BigInt(record.id);
    if (upperBound !== null && id >= upperBound) throw new ControlScopeError();
    upperBound = id;
  }
  if (nextBefore !== null && (!isProgramRecordId(nextBefore) || nextBefore !== records.at(-1)?.id)) throw new ControlScopeError();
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

export async function removeFrameworkReference(
  access: WorkspaceAccess, controlId: string, referenceId: string, signal: AbortSignal,
): Promise<void> {
  const { status } = await requestControlResponse(
    `${referencePath(controlId)}/${encodeURIComponent(referenceId)}`,
    access,
    { method: "DELETE", signal },
  );
  if (status !== 200) throw new ControlScopeError();
}
