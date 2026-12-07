import { Text } from "@astryxdesign/core/Text";
import { Facts } from "../ui/layout";
import type { Requirement } from "./transport";

/** The non-empty texts of a value the source gives as one text or a list; anything else gives none. */
function texts(value: unknown): string[] {
  const items = typeof value === "string" ? value.split(",") : Array.isArray(value) ? value : [];
  return items.filter((item): item is string => typeof item === "string").map((item) => item.trim()).filter(Boolean);
}

/**
 * The level facts a pack's source gives a requirement, in the source's own words: a guide's criticality
 * level and a maturity model's levels. A requirement whose source gives none, or gives a value of another
 * shape, has no entries.
 */
function levelFacts(requirement: Requirement): { label: string; value: string }[] {
  const details: Record<string, unknown> = requirement.details ?? {};
  const criticality = typeof details.criticalityLevel === "string" ? texts(details.criticalityLevel) : [];
  const maturity = Array.isArray(details.maturityLevels) ? texts(details.maturityLevels) : [];
  const facts: { label: string; value: string }[] = [];
  if (criticality.length) facts.push({ label: "Criticality level", value: criticality.join(", ") });
  if (maturity.length) facts.push({ label: "Maturity levels", value: maturity.join(", ") });
  return facts;
}

export default function RequirementLevels({ requirement }: { requirement: Requirement }) {
  const facts = levelFacts(requirement);
  if (facts.length === 0) return null;
  return (
    <Facts
      placement="peek"
      aria-label="Requirement levels"
      items={facts.map((fact) => ({ label: fact.label, value: <Text>{fact.value}</Text> }))}
    />
  );
}
