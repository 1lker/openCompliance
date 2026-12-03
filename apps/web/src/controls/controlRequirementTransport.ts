import type { WorkspaceAccess } from "../api";
import { isValidMemberId } from "../assignment-members/transport";
import type { paths } from "../generated/schema";
import { frameworkLabels } from "./frameworkReferenceTransport";
import { ControlScopeError, requestControlResponse } from "./transport";

type Page = paths["/api/framework-packs/controls/{id}/requirements"]["get"]["responses"][200]["content"]["application/json"];
export type ControlRequirement = Page["requirements"][number];

function isCursor(value: unknown): value is string {
  return typeof value === "string" && /^[1-9][0-9]{0,18}$/.test(value) && BigInt(value) <= 9223372036854775807n;
}

function isText(value: unknown): value is string {
  return typeof value === "string" && value.length > 0;
}

function decodeRequirement(value: unknown): ControlRequirement {
  if (typeof value !== "object" || value === null) throw new ControlScopeError();
  const {
    origin, framework, edition, packName, packActive, legacyFramework, requirementIdentifier, requirementTitle,
    controlRevision, mappedByMemberId, mappedAt,
  } = value as Record<string, unknown>;
  if ((origin !== "shipped" && origin !== "custom") || !isText(framework) || !isText(edition) || !isText(packName)
    || typeof packActive !== "boolean"
    || (legacyFramework !== null && (typeof legacyFramework !== "string" || !Object.hasOwn(frameworkLabels, legacyFramework)))
    || !isText(requirementIdentifier) || typeof requirementTitle !== "string"
    || typeof controlRevision !== "number" || !Number.isInteger(controlRevision)
    || controlRevision < 1 || controlRevision > 2147483647
    || !isValidMemberId(mappedByMemberId)
    || typeof mappedAt !== "string" || !Number.isFinite(Date.parse(mappedAt))) throw new ControlScopeError();
  return {
    origin, framework, edition, packName, packActive,
    legacyFramework: legacyFramework as ControlRequirement["legacyFramework"],
    requirementIdentifier, requirementTitle, controlRevision, mappedByMemberId, mappedAt,
  };
}

export function requirementKey({ origin, framework, edition, requirementIdentifier }: ControlRequirement) {
  return `${origin}/${framework}/${edition}/${requirementIdentifier}`;
}

async function readPage(access: WorkspaceAccess, controlId: string, before: string | null, signal: AbortSignal) {
  const query = before === null ? "" : `?${new URLSearchParams({ before })}`;
  const path = `/api/framework-packs/controls/${encodeURIComponent(controlId)}/requirements${query}`;
  const { payload, status } = await requestControlResponse(path, access, { signal });
  const { requirements, nextBefore } = payload;
  if (status !== 200 || !Array.isArray(requirements)) throw new ControlScopeError();
  // A cursor that does not move strictly back would never end the read.
  if (nextBefore !== null && (!isCursor(nextBefore) || (before !== null && BigInt(nextBefore) >= BigInt(before))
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
