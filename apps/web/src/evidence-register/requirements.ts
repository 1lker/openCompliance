import type { RegisterRequest } from "./transport";

/** Groups mapped framework requirements by pack, so the framework name shows once per pack: "SOC 2 … CC5.2, CC8.1". */
export function groupRequirements(requirements: RegisterRequest["requirements"]): string[] {
  const grouped: Array<{ packId: string; framework: string; identifiers: string[] }> = [];
  for (const requirement of requirements) {
    const existing = grouped.find((entry) => entry.packId === requirement.packId);
    if (existing) existing.identifiers.push(requirement.identifier);
    else grouped.push({ packId: requirement.packId, framework: requirement.framework, identifiers: [requirement.identifier] });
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
