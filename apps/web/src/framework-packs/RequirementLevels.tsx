import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import type { Requirement } from "./transport";

/**
 * The level facts a pack's source gives a requirement, in the source's own words: a guide's criticality
 * level and a maturity model's levels. A requirement whose source gives none has no entries.
 */
export function levelFacts(requirement: Requirement): { label: string; value: string }[] {
  const { criticalityLevel, maturityLevels } = requirement.details ?? {};
  const facts: { label: string; value: string }[] = [];
  if (criticalityLevel) facts.push({ label: "Criticality level", value: criticalityLevel.replace(/\s*,\s*/g, ", ") });
  if (maturityLevels?.length) facts.push({ label: "Maturity levels", value: maturityLevels.join(", ") });
  return facts;
}

export default function RequirementLevels({ requirement }: { requirement: Requirement }) {
  const facts = levelFacts(requirement);
  if (facts.length === 0) return null;
  return (
    <MetadataList orientation="horizontal" aria-label="Requirement levels">
      {facts.map((fact) => (
        <MetadataListItem key={fact.label} label={fact.label}><Text>{fact.value}</Text></MetadataListItem>
      ))}
    </MetadataList>
  );
}
