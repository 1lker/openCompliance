import type { OcIconName } from "../ui/icons";
import { translate } from "../i18n/incidents-actions-registers";
import type {
  Art34ExemptionBasis,
  BreachCiaType,
  BreachProcessingRole,
  BreachRiskLevel,
  ChecklistItemDefinition,
  CsfFunction,
  IncidentKind,
  IncidentSettings,
  IncidentSeverity,
  IncidentState,
  NotificationDecision,
  SeverityTierSetting,
  TimelineEntryKind,
} from "./types";

export const INCIDENT_KIND_LABELS: Record<IncidentKind, string> = {
  get security() { return translate("securityIncident"); },
  get personal_data_breach() { return translate("personalDataBreach"); },
  get both() { return translate("securityPersonalDataBreach"); },
};

export const INCIDENT_STATE_LABELS: Record<IncidentState, string> = {
  get open() { return translate("open"); },
  get investigating() { return translate("investigating"); },
  get contained() { return translate("contained"); },
  get resolved() { return translate("resolved"); },
  get closed() { return translate("closed"); },
};

export const INCIDENT_SEVERITY_LABELS: Record<IncidentSeverity, string> = {
  get critical() { return translate("critical"); },
  get high() { return translate("high"); },
  get medium() { return translate("medium"); },
  get low() { return translate("lowSecurityEvent"); },
};

export const CSF_FUNCTION_LABELS: Record<CsfFunction, string> = {
  get govern() { return translate("govern"); },
  get identify() { return translate("identify"); },
  get protect() { return translate("protect"); },
  get detect() { return translate("detect"); },
  get respond() { return translate("respond"); },
  get recover() { return translate("recover"); },
};

export const TIMELINE_KIND_LABELS: Record<TimelineEntryKind, string> = {
  get detection() { return translate("detection"); },
  get triage() { return translate("triage"); },
  get containment() { return translate("containment"); },
  get investigation() { return translate("investigation"); },
  get breach_assessment() { return translate("breachAssessment"); },
  get notification() { return translate("notification"); },
  get eradication() { return translate("eradication"); },
  get recovery() { return translate("recovery"); },
  get communication() { return translate("communication"); },
  get correction() { return translate("correction"); },
  get state_change() { return translate("statusChange"); },
  get closure() { return translate("closure"); },
  get note() { return translate("note"); },
};

/** The sign of a timeline entry's kind on the incident's timeline. */
export const TIMELINE_KIND_ICONS: Record<TimelineEntryKind, OcIconName> = {
  detection: "oc:findings",
  triage: "oc:factSeverity",
  containment: "oc:controls",
  investigation: "oc:inReview",
  breach_assessment: "oc:risks",
  notification: "oc:sent",
  eradication: "oc:evidenceRetention",
  recovery: "oc:factHealth",
  communication: "oc:markChat",
  correction: "oc:draft",
  state_change: "oc:active",
  closure: "oc:statusOn",
  note: "oc:document",
};

export const PROCESSING_ROLE_LABELS: Record<BreachProcessingRole, string> = {
  get controller() { return translate("controller"); },
  get processor() { return translate("processor"); },
  get both() { return translate("controllerAndProcessor"); },
};

export const BREACH_CIA_LABELS: Record<BreachCiaType, string> = {
  get confidentiality() { return translate("confidentiality"); },
  get integrity() { return translate("integrity"); },
  get availability() { return translate("availability"); },
};

export const BREACH_RISK_LABELS: Record<BreachRiskLevel, string> = {
  get unlikely() { return translate("unlikelyToRiskRightsAndFreedoms"); },
  get likely() { return translate("likelyToResultInRisk"); },
  get high_risk() { return translate("likelyToResultInHighRisk"); },
};

export const NOTIFICATION_DECISION_LABELS: Record<NotificationDecision, string> = {
  get pending() { return translate("decisionPending"); },
  get notify() { return translate("notify"); },
  get not_required() { return translate("notRequired"); },
};

export const ART34_EXEMPTION_LABELS: Record<Art34ExemptionBasis, string> = {
  get encryption_unintelligible() { return translate("dataEncryptedOrOtherwiseUnintelligibleGDPRArt"); },
  get risk_mitigated() { return translate("subsequentMeasuresEliminatedHighRiskGDPRArt"); },
  get disproportionate_effort_public_notice() { return translate("disproportionateEffortPublicCommunicationUsedGDPRArt"); },
};

export const DEFAULT_SEVERITY_TIERS: readonly SeverityTierSetting[] = [
  {
    severity: "critical",
    code: "sev-1",
    get label() { return translate("critical"); },
    get criteria() { return translate("confirmedProductionCompromiseUnauthorizedAccessToCustomer"); },
    initialResponseSlaMinutes: null,
  },
  {
    severity: "high",
    code: "sev-2",
    get label() { return translate("high"); },
    get criteria() { return translate("singleNonRootAccountCompromiseLostOr"); },
    initialResponseSlaMinutes: null,
  },
  {
    severity: "medium",
    code: "sev-3",
    get label() { return translate("medium"); },
    get criteria() { return translate("isolatedPolicyViolationContainedMalwareOnA"); },
    initialResponseSlaMinutes: null,
  },
  {
    severity: "low",
    code: "sev-4",
    get label() { return translate("lowSecurityEvent"); },
    get criteria() { return translate("blockedPhishingNoisyScanningFalsePositiveOr"); },
    initialResponseSlaMinutes: null,
  },
];

export const DEFAULT_ART33_CHECKLIST: readonly ChecklistItemDefinition[] = [
  {
    id: "art33_nature_and_counts",
    get label() { return translate("natureOfBreachCategoriesAndApproximateCounts"); },
    get citation() { return translate("gdprArt333A"); },
  },
  {
    id: "art33_dpo_contact",
    get label() { return translate("nameAndContactDetailsOfTheData"); },
    get citation() { return translate("gdprArt333B"); },
  },
  {
    id: "art33_likely_consequences",
    get label() { return translate("likelyConsequencesOfThePersonalDataBreach"); },
    get citation() { return translate("gdprArt333C"); },
  },
  {
    id: "art33_measures_taken",
    get label() { return translate("measuresTakenOrProposedToAddressThe"); },
    get citation() { return translate("gdprArt333D"); },
  },
  {
    id: "art33_delay_reasons",
    get label() { return translate("explicitWrittenReasonsForDelayWhenSubmitted"); },
    get citation() { return translate("gdprArt331"); },
  },
  {
    id: "art33_phased_scope",
    get label() { return translate("initialVersusFollowUpScopeWhenProviding"); },
    get citation() { return translate("gdprArt334"); },
  },
];

export const DEFAULT_ART34_CHECKLIST: readonly ChecklistItemDefinition[] = [
  {
    id: "art34_plain_language_nature",
    get label() { return translate("clearAndPlainLanguageDescriptionOfThe"); },
    get citation() { return translate("gdprArt342"); },
  },
  {
    id: "art34_dpo_contact",
    get label() { return translate("nameAndContactDetailsOfTheDPO"); },
    get citation() { return translate("gdprArt342"); },
  },
  {
    id: "art34_likely_consequences",
    get label() { return translate("likelyConsequencesOfTheBreachForThe"); },
    get citation() { return translate("gdprArt342"); },
  },
  {
    id: "art34_measures_and_advice",
    get label() { return translate("measuresTakenOrProposedAndPracticalSteps"); },
    get citation() { return translate("gdprArt342"); },
  },
];

export function severityLabel(severity: IncidentSeverity, settings?: IncidentSettings): string {
  const configured = settings?.severityTiers.find((tier) => tier.severity === severity);
  const key = { critical: "critical", high: "high", medium: "medium", low: "lowSecurityEvent" }[severity];
  return configured && configured.label !== translate(key, { lng: "en" })
    ? configured.label
    : INCIDENT_SEVERITY_LABELS[severity];
}

const ACTIVITY_KIND_LABELS: Record<string, string> = {
  get incident_created() { return translate("recordedTheIncident"); },
  get incident_updated() { return translate("updatedIncidentDetails"); },
  get incident_state_changed() { return translate("changedIncidentStatus"); },
  get incident_owner_changed() { return translate("changedIncidentOwner"); },
  get incident_severity_changed() { return translate("changedIncidentSeverity"); },
  get incident_timeline_recorded() { return translate("recordedATimelineEntry"); },
  get incident_timeline_appended() { return translate("recordedATimelineEntry"); },
  get incident_breach_updated() { return translate("updatedTheBreachAssessment"); },
  get incident_closed() { return translate("closedTheIncident"); },
  get incident_reopened() { return translate("reopenedTheIncident"); },
  get incident_follow_up_completed() { return translate("completedAFollowUpItem"); },
  get incident_engagement_pinned() { return translate("pinnedIncidentToAnAuditEngagement"); },
  get incident_engagement_unpinned() { return translate("removedIncidentFromAnAuditEngagement"); },
  get audit_incident_read() { return translate("readTheIncidentInAnAuditEngagement"); },
};

export function activityKindLabel(kind: string): string {
  return ACTIVITY_KIND_LABELS[kind] ?? kind.replaceAll("_", " ");
}


export function checklistItems(items: readonly ChecklistItemDefinition[] | undefined, defaults: readonly ChecklistItemDefinition[]) {
  if (!items?.length) return defaults;
  return items.map(item => ({
    ...item,
    label: translate(item.id, { defaultValue: item.label }),
    citation: translate(`${item.id}Citation`, { defaultValue: item.citation }),
  }));
}
