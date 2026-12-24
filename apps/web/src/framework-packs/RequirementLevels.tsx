import { useTranslation } from "react-i18next";
import { translate } from "../i18n/controlsFrameworks";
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
  requirementAppliesFromRev5,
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
  const appliesFromRev5 = requirementAppliesFromRev5(requirement);
  const effectiveMandatoryFrom = requirementEffectiveMandatoryFrom(requirement);
  const amendedBy = requirementAmendedBy(requirement);
  const amendedFrom = requirementAmendedFrom(requirement);

  const facts: FactItem[] = [];
  if (baselines.length > 0) {
    facts.push({ label: translate("baselines"), value: <Text>{baselines.map(formatDetailValue).join(", ")}</Text> });
  }
  if (level) {
    facts.push({ label: translate("level"), value: <Text>{formatDetailValue(level)}</Text> });
  }
  if (criticality.length > 0) {
    facts.push({ label: translate("criticalityLevel"), value: <Text>{criticality.join(", ")}</Text> });
  }
  if (maturity.length > 0) {
    facts.push({ label: translate("maturityLevels"), value: <Text>{maturity.join(", ")}</Text> });
  }
  if (specificationType) {
    facts.push({ label: translate("specificationType"), value: <Text>{formatDetailValue(specificationType)}</Text> });
  }
  if (riskClass) {
    facts.push({ label: translate("riskClass"), value: <Text>{formatDetailValue(riskClass)}</Text> });
  }
  if (role) {
    facts.push({ label: translate("role"), value: <Text>{formatDetailValue(role)}</Text> });
  }
  if (entityScope) {
    facts.push({ label: translate("entityScope"), value: <Text>{formatDetailValue(entityScope)}</Text> });
  }
  if (appliesFrom) {
    facts.push({ label: translate(appliesFromRev5 ? "applies20xFrom" : "appliesFrom"), value: <Text><DateText value={appliesFrom} /></Text> });
  }
  if (appliesFromAnnexI) {
    facts.push({ label: translate("annexIAppliesFrom"), value: <Text><DateText value={appliesFromAnnexI} /></Text> });
  }
  if (appliesFromRev5) {
    facts.push({ label: translate("rev5AppliesFrom"), value: <Text><DateText value={appliesFromRev5} /></Text> });
  }
  if (effectiveMandatoryFrom) {
    facts.push({ label: translate("mandatoryFrom"), value: <Text><DateText value={effectiveMandatoryFrom} /></Text> });
  }
  if (amendedBy) {
    facts.push({ label: translate("amendedBy"), value: <Text>{formatAmendedBy(amendedBy)}</Text> });
  }
  if (amendedFrom) {
    facts.push({ label: translate("amendedFrom"), value: <Text><DateText value={amendedFrom} /></Text> });
  }
  return facts;
}

export default function RequirementLevels({ requirement }: { requirement: Requirement }) {
  const { t } = useTranslation("controls-frameworks");
  const facts = requirementDetailFacts(requirement);
  if (facts.length === 0) return null;
  return (
    <Facts
      placement="pane"
      aria-label={t("requirementLevels")}
      items={facts}
    />
  );
}
