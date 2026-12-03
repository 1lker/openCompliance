import type { ControlRequirement } from "./controlRequirementTransport";
import type { FrameworkReference } from "./frameworkReferenceTransport";

/**
 * A recorded citation is already listed when a mapped requirement of a pack that keeps citations
 * under the same framework has the same code. This is the rule the Frameworks view applies when
 * it lists citations without a mapping, so both screens agree.
 */
export function citationsWithoutRequirement(
  citations: readonly FrameworkReference[], requirements: readonly ControlRequirement[],
): FrameworkReference[] {
  return citations.filter((citation) => !requirements.some((requirement) =>
    requirement.legacyFramework === citation.framework
    && requirement.requirementIdentifier.toUpperCase() === citation.referenceCode));
}
