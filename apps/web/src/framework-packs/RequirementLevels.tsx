import { Text } from "@astryxdesign/core/Text";
import { DateText } from "../ui/DateText";
import { Facts, type FactItem } from "../ui/layout";
import {
  formatAmendedBy,
  formatDetailValue,
  requirementAmendedBy,
  requirementAmendedFrom,
  requirementAppliesFrom,
  requirementAppliesFromAnnexI,
  requirementBaselines,
  requirementCriticalityLevels,
  requirementEffectiveMandatoryFrom,
  requirementEntityScope,
  requirementLevel,
  requirementMaturityLevels,
  requirementRiskClass,
  requirementRole,
  requirementSpecificationType,
} from "./requirementDetails";
import type { Requirement } from "./transport";

/**
 * The classification, applicability, and amendment facts a pack's source gives a requirement:
 * baselines, level, criticality or maturity levels, specification type, risk class, role, entity
 * scope, effective dates, and amendment metadata. A requirement whose source gives none, or gives
 * values of another shape, renders nothing.
 */
function requirementDetailFacts(requirement: Requirement): FactItem[] {
  const baselines = requirementBaselines(requirement);
  const level = requirementLevel(requirement);
  const criticality = requirementCriticalityLevels(requirement);
  const maturity = requirementMaturityLevels(requirement);
  const specificationType = requirementSpecificationType(requirement);
  const riskClass = requirementRiskClass(requirement);
  const role = requirementRole(requirement);
  const entityScope = requirementEntityScope(requirement);
  const appliesFrom = requirementAppliesFrom(requirement);
  const appliesFromAnnexI = requirementAppliesFromAnnexI(requirement);
  const effectiveMandatoryFrom = requirementEffectiveMandatoryFrom(requirement);
  const amendedBy = requirementAmendedBy(requirement);
  const amendedFrom = requirementAmendedFrom(requirement);

  const facts: FactItem[] = [];
  if (baselines.length > 0) {
    facts.push({ label: "Baselines", value: <Text>{baselines.map(formatDetailValue).join(", ")}</Text> });
  }
  if (level) {
    facts.push({ label: "Level", value: <Text>{formatDetailValue(level)}</Text> });
  }
  if (criticality.length > 0) {
    facts.push({ label: "Criticality level", value: <Text>{criticality.join(", ")}</Text> });
  }
  if (maturity.length > 0) {
    facts.push({ label: "Maturity levels", value: <Text>{maturity.join(", ")}</Text> });
  }
  if (specificationType) {
    facts.push({ label: "Specification type", value: <Text>{formatDetailValue(specificationType)}</Text> });
  }
  if (riskClass) {
    facts.push({ label: "Risk class", value: <Text>{formatDetailValue(riskClass)}</Text> });
  }
  if (role) {
    facts.push({ label: "Role", value: <Text>{formatDetailValue(role)}</Text> });
  }
  if (entityScope) {
    facts.push({ label: "Entity scope", value: <Text>{formatDetailValue(entityScope)}</Text> });
  }
  if (appliesFrom) {
    facts.push({ label: "Applies from", value: <Text><DateText value={appliesFrom} /></Text> });
  }
  if (appliesFromAnnexI) {
    facts.push({ label: "Annex I applies from", value: <Text><DateText value={appliesFromAnnexI} /></Text> });
  }
  if (effectiveMandatoryFrom) {
    facts.push({ label: "Mandatory from", value: <Text><DateText value={effectiveMandatoryFrom} /></Text> });
  }
  if (amendedBy) {
    facts.push({ label: "Amended by", value: <Text>{formatAmendedBy(amendedBy)}</Text> });
  }
  if (amendedFrom) {
    facts.push({ label: "Amended from", value: <Text><DateText value={amendedFrom} /></Text> });
  }
  return facts;
}

export default function RequirementLevels({ requirement }: { requirement: Requirement }) {
  const facts = requirementDetailFacts(requirement);
  if (facts.length === 0) return null;
  return (
    <Facts
      placement="pane"
      aria-label="Requirement levels"
      items={facts}
    />
  );
}
