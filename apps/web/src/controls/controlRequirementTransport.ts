import type { WorkspaceAccess } from "../api";
import { isValidMemberId } from "../assignment-members/transport";
import type { paths } from "../generated/schema";
import { isProgramRecordId } from "../program-scope/transport";
import { isNonEmptyString, isRecord, isTimestamp } from "../shared/decoders";
import { isRevisionNumber } from "./controlChoices";
import { frameworkLabels } from "./frameworkReferenceTransport";
import { ControlScopeError, requestControlResponse } from "./transport";

type Page = paths["/api/framework-packs/controls/{id}/requirements"]["get"]["responses"][200]["content"]["application/json"];
export type ControlRequirement = Page["requirements"][number];

function decodeRequirement(value: unknown): ControlRequirement {
  if (!isRecord(value)) throw new ControlScopeError();
  const {
    origin, framework, edition, packName, packActive, legacyFramework, requirementIdentifier, requirementTitle,
    controlRevision, mappedByMemberId, mappedAt,
  } = value;
  if ((origin !== "shipped" && origin !== "custom") || !isNonEmptyString(framework) || !isNonEmptyString(edition) || !isNonEmptyString(packName)
    || (value.superseded !== undefined && typeof value.superseded !== "boolean")
    || typeof packActive !== "boolean"
    || (legacyFramework !== null && (typeof legacyFramework !== "string" || !Object.hasOwn(frameworkLabels, legacyFramework)))
    || !isNonEmptyString(requirementIdentifier) || typeof requirementTitle !== "string"
    || !isRevisionNumber(controlRevision)
    || !isValidMemberId(mappedByMemberId)
    || !isTimestamp(mappedAt)) throw new ControlScopeError();
  return {
    origin, framework, edition, packName, packActive, superseded: value.superseded === true,
    legacyFramework: legacyFramework as ControlRequirement["legacyFramework"],
    requirementIdentifier, requirementTitle, controlRevision, mappedByMemberId, mappedAt,
  };
}

export function requirementKey({
  origin, framework, edition, requirementIdentifier,
}: Pick<ControlRequirement, "origin" | "framework" | "edition" | "requirementIdentifier">) {
  return `${origin}/${framework}/${edition}/${requirementIdentifier}`;
}

async function readPage(access: WorkspaceAccess, controlId: string, before: string | null, signal: AbortSignal) {
  const query = before === null ? "" : `?${new URLSearchParams({ before })}`;
  const path = `/api/framework-packs/controls/${encodeURIComponent(controlId)}/requirements${query}`;
  const { payload, status } = await requestControlResponse(path, access, { signal });
  const { requirements, nextBefore } = payload;
  if (status !== 200 || !Array.isArray(requirements)) throw new ControlScopeError();
  // A cursor that does not move strictly back would never end the read.
  if (nextBefore !== null && (!isProgramRecordId(nextBefore) || (before !== null && BigInt(nextBefore) >= BigInt(before))
    || requirements.length === 0)) throw new ControlScopeError();
  return { requirements: requirements.map(decodeRequirement), nextBefore };
}

/** Every requirement the control is mapped to, in every pack including packs that are no longer active. */
export async function listControlRequirements(
  access: WorkspaceAccess, controlId: string, signal: AbortSignal,
): Promise<ControlRequirement[]> {
  const requirements = new Map<string, ControlRequirement>();
  let before: string | null = null;
  do {
    const page = await readPage(access, controlId, before, signal);
    for (const requirement of page.requirements) {
      const key = requirementKey(requirement);
      if (requirements.has(key)) throw new ControlScopeError();
      requirements.set(key, requirement);
    }
    before = page.nextBefore;
  } while (before !== null);
  return [...requirements.values()];
}
