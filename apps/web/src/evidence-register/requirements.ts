import { familyOfFramework } from "../framework-packs/frameworkFamilies";
import type { RegisterRequest } from "./transport";

/**
 * Groups mapped framework requirements by framework, so its name shows once: "SOC 2 CC5.2, A1.2". A framework shipped
 * in parts (SOC 2) is one group; any other framework is grouped by its pack.
 */
export function groupRequirements(requirements: RegisterRequest["requirements"]): string[] {
  const grouped: Array<{ key: string; framework: string; identifiers: string[] }> = [];
  for (const requirement of requirements) {
    const family = requirement.origin === "shipped" ? familyOfFramework(requirement.slug) : undefined;
    const key = family ? `family:${family.family.id}` : requirement.packId;
    const existing = grouped.find((entry) => entry.key === key);
    if (existing) existing.identifiers.push(requirement.identifier);
    else grouped.push({ key, framework: family?.family.name ?? requirement.framework, identifiers: [requirement.identifier] });
  }
  return grouped.map((entry) => `${entry.framework} ${entry.identifiers.join(", ")}`);
}

/**
 * The requirement codes short, as the control register shows them: the first two, then "+N" for the rest
 * ("CC6.1, CC6.3 +2"). The request's peek lists every code under its framework's name.
 */
export function shortRequirements(requirements: RegisterRequest["requirements"]): string | undefined {
  if (requirements.length === 0) return undefined;
  const shown = requirements.slice(0, 2).map((requirement) => requirement.identifier).join(", ");
  return requirements.length > 2 ? `${shown} +${requirements.length - 2}` : shown;
}
