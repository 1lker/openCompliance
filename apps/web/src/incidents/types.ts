import { decodeWorkspaceAccess } from "../api";
import type { components, paths } from "../generated/schema";
import { personOf } from "../people/personRecord";
import { isNonNegativeSafeInteger, isRecord, isStringArray, isTimestamp } from "../shared/decoders";

type Schemas = components["schemas"];
type WriteEnvelopeKeys = "workspaceId" | "memberId" | "requestId";

export type IncidentKind = Schemas["IncidentKind"];
export const INCIDENT_KINDS = ["security", "personal_data_breach", "both"] as const satisfies readonly IncidentKind[];

export type IncidentSeverity = Schemas["IncidentSeverity"];
export const INCIDENT_SEVERITIES = ["critical", "high", "medium", "low"] as const satisfies readonly IncidentSeverity[];

export type IncidentState = Schemas["IncidentState"];
export const INCIDENT_STATES = ["open", "investigating", "contained", "resolved", "closed"] as const satisfies readonly IncidentState[];

export type CsfFunction = Schemas["CsfFunction"];
export const CSF_FUNCTIONS = ["govern", "identify", "protect", "detect", "respond", "recover"] as const satisfies readonly CsfFunction[];

export type ExerciseFilter = Schemas["ExerciseFilter"];
export const EXERCISE_FILTERS = ["exclude", "only", "include"] as const satisfies readonly ExerciseFilter[];

export type BreachProcessingRole = Schemas["BreachProcessingRole"];
export const BREACH_PROCESSING_ROLES = ["controller", "processor", "both"] as const satisfies readonly BreachProcessingRole[];

export type BreachCiaType = Schemas["BreachCiaType"];
export const BREACH_CIA_TYPES = ["confidentiality", "integrity", "availability"] as const satisfies readonly BreachCiaType[];

export type BreachRiskLevel = Schemas["BreachRiskLevel"];
export const BREACH_RISK_LEVELS = ["unlikely", "likely", "high_risk"] as const satisfies readonly BreachRiskLevel[];

export type NotificationDecision = Schemas["NotificationDecision"];
export const NOTIFICATION_DECISIONS = ["pending", "notify", "not_required"] as const satisfies readonly NotificationDecision[];

export type Art34ExemptionBasis = Schemas["Art34ExemptionBasis"];
export const ART34_EXEMPTION_BASES = [
  "encryption_unintelligible",
  "risk_mitigated",
  "disproportionate_effort_public_notice",
] as const satisfies readonly Art34ExemptionBasis[];

export type BreachClockState = Schemas["BreachClockState"];
export const BREACH_CLOCK_STATES = [
  "unstarted",
  "pending",
  "due_soon",
  "past_deadline",
  "notified_on_time",
  "notified_late",
  "not_required",
] as const satisfies readonly BreachClockState[];

export const BREACH_STATUS_FILTERS = [
  "open_breach",
  "decision_pending",
  "due_soon",
  "past_deadline",
  "notified_on_time",
  "notified_late",
  "not_required",
] as const;
export type BreachStatusFilter = (typeof BREACH_STATUS_FILTERS)[number];

export type TimelineEntryKind = Schemas["TimelineEntryKind"];
export const TIMELINE_ENTRY_KINDS = [
  "detection",
  "triage",
  "containment",
  "investigation",
  "breach_assessment",
  "notification",
  "eradication",
  "recovery",
  "communication",
  "correction",
  "state_change",
  "closure",
  "note",
] as const satisfies readonly TimelineEntryKind[];

export type IncidentFollowUpStatus = Schemas["IncidentFollowUpStatus"];
export type FollowUpStatus = IncidentFollowUpStatus;
export const FOLLOW_UP_STATUSES = ["open", "completed"] as const satisfies readonly IncidentFollowUpStatus[];

type Classification = Schemas["Classification"];
const CLASSIFICATIONS = ["internal", "confidential", "restricted"] as const satisfies readonly Classification[];

export type ExerciseType = Schemas["ExerciseType"];
export const EXERCISE_TYPES = ["tabletop", "technical_restore", "failover"] as const satisfies readonly ExerciseType[];
export type ExerciseRecord = Schemas["ExerciseRecord"];
export type RecoveryResult = Schemas["RecoveryResult"];
export type ExerciseScheduleSetting = Schemas["ExerciseScheduleSetting"];
export type ExerciseScheduleStatus = Schemas["ExerciseScheduleStatus"];
export type ExerciseScheduleState = Schemas["ExerciseScheduleState"];
const EXERCISE_SCHEDULE_STATES = ["not_scheduled", "never_held", "on_track", "due_soon", "overdue"] as const satisfies readonly ExerciseScheduleState[];
export type UpsertExerciseInput = Omit<Schemas["UpsertExercise"], WriteEnvelopeKeys>;

export type PersonRef = Schemas["PersonRef"];
export type SeverityTierSetting = Schemas["SeverityTierSetting"];
export type ChecklistStep = Schemas["ChecklistStep"];
export type ChecklistItemDefinition = ChecklistStep;
export type IncidentWorkspaceSettings = Schemas["IncidentWorkspaceSettings"];
export type IncidentSettings = IncidentWorkspaceSettings;
export type IncidentRegisterSummary = Schemas["IncidentRegisterSummary"];
export type IncidentBreachSummary = Schemas["IncidentBreachSummary"];
export type IncidentScopeEntry = Schemas["IncidentScopeEntry"];
export type IncidentAffectedSystem = IncidentScopeEntry;
export type IncidentControlRef = Schemas["IncidentControlRef"];
export type IncidentLinkedControl = IncidentControlRef;
export type IncidentRiskRef = Schemas["IncidentRiskRef"];
export type IncidentLinkedRisk = IncidentRiskRef;
export type IncidentDocumentRef = Schemas["IncidentDocumentRef"];
export type IncidentLinkedDocument = IncidentDocumentRef;
export type IncidentEngagementPin = Schemas["IncidentEngagementPin"];
export type IncidentFollowUp = Schemas["IncidentFollowUp"];
export type IncidentTimelineEntry = Schemas["IncidentTimelineEntry"];
export type BreachAssessment = Schemas["BreachAssessment"];
export type IncidentSummary = Schemas["IncidentSummary"];
export type IncidentDetail = Schemas["IncidentDetail"];
export type IncidentPage = Omit<Schemas["IncidentPage"], "hasMore"> & {
  /** Whether another page follows; a payload without the field reads it from `nextBefore`. */
  hasMore?: boolean;
};
/** The register's order; every order but `newest` pages by page number instead of the cursor. */
export type IncidentSort = NonNullable<NonNullable<paths["/api/incidents"]["get"]["parameters"]["query"]>["sort"]>;
export type IncidentDetailResponse = Schemas["IncidentDetailResponse"];
export type IncidentTimelinePage = Schemas["IncidentTimelinePage"];
export type IncidentTimelineEntryResponse = Schemas["IncidentTimelineEntryResponse"];
export type IncidentFollowUpPage = Schemas["IncidentFollowUpPage"];
export type IncidentFollowUpResponse = Schemas["IncidentFollowUpResponse"];
export type IncidentActivityEvent = Schemas["IncidentActivityEvent"];
export type IncidentActivityPage = Schemas["IncidentActivityPage"];
export type IncidentSettingsResponse = Schemas["IncidentSettingsResponse"];

export type CreateIncidentInput = Omit<Schemas["CreateIncident"], WriteEnvelopeKeys>;
export type UpdateIncidentInput = Omit<Schemas["UpdateIncident"], WriteEnvelopeKeys>;
export type UpdateIncidentSettingsInput = Omit<Schemas["UpdateIncidentSettings"], WriteEnvelopeKeys>;
export type UpdateSeverityTierInput = Schemas["UpdateSeverityTierInput"];
export type ChangeIncidentOwnerInput = Omit<Schemas["ChangeIncidentOwner"], WriteEnvelopeKeys>;
export type ChangeIncidentSeverityInput = Omit<Schemas["ChangeIncidentSeverity"], WriteEnvelopeKeys>;
export type ChangeIncidentStateInput = Omit<Schemas["ChangeIncidentState"], WriteEnvelopeKeys>;
export type AppendTimelineEntryInput = Omit<Schemas["AppendTimelineEntry"], WriteEnvelopeKeys>;
export type UpdateBreachAssessmentInput = Omit<Schemas["UpsertBreachAssessment"], WriteEnvelopeKeys>;
export type CloseIncidentFollowUpInput = Schemas["CloseIncidentFollowUpInput"];
export type CloseIncidentInput = Omit<Schemas["CloseIncident"], WriteEnvelopeKeys>;
export type CompleteFollowUpInput = Omit<Schemas["CompleteFollowUp"], WriteEnvelopeKeys>;
export type PinIncidentEngagementInput = Omit<Schemas["PinIncidentEngagement"], WriteEnvelopeKeys>;

export interface IncidentListQuery {
  before?: string | null;
  search?: string;
  kinds?: readonly IncidentKind[];
  severities?: readonly IncidentSeverity[];
  states?: readonly IncidentState[];
  exercises?: ExerciseFilter;
  breachStatuses?: readonly BreachStatusFilter[];
  owner?: string;
  engagementId?: string;
  sort?: IncidentSort;
  /** Page number (from 1) of every order but newest. */
  page?: number;
}

export function isBreachKind(kind: IncidentKind): boolean {
  return kind === "personal_data_breach" || kind === "both";
}

function asOneOf<const T extends readonly string[]>(value: unknown, allowed: T, field: string): T[number] {
  if (typeof value !== "string" || !(allowed as readonly string[]).includes(value)) {
    throw new Error(`Invalid incident ${field}`);
  }
  return value as T[number];
}

function asOptionalOneOf<const T extends readonly string[]>(value: unknown, allowed: T, field: string): T[number] | null {
  if (value === undefined || value === null) return null;
  return asOneOf(value, allowed, field);
}

function asString(value: unknown, field: string): string {
  if (typeof value !== "string") throw new Error(`Invalid incident ${field}`);
  return value;
}

function asNonEmptyString(value: unknown, field: string): string {
  if (typeof value !== "string" || value.length === 0) throw new Error(`Invalid incident ${field}`);
  return value;
}

function asOptionalString(value: unknown, field: string): string | null {
  if (value === undefined || value === null) return null;
  if (typeof value !== "string") throw new Error(`Invalid incident ${field}`);
  return value;
}

function asTimestamp(value: unknown, field: string): string {
  if (!isTimestamp(value)) {
    throw new Error(`Invalid incident ${field}`);
  }
  return value;
}

function asOptionalTimestamp(value: unknown, field: string): string | null {
  if (value === undefined || value === null) return null;
  return asTimestamp(value, field);
}

function asBoolean(value: unknown, field: string): boolean {
  if (typeof value !== "boolean") throw new Error(`Invalid incident ${field}`);
  return value;
}

function asCount(value: unknown, field: string): number {
  if (!isNonNegativeSafeInteger(value)) throw new Error(`Invalid incident ${field}`);
  return value;
}

function asOptionalCount(value: unknown, field: string): number | null {
  if (value === undefined || value === null) return null;
  return asCount(value, field);
}

function asStringArray(value: unknown, field: string): string[] {
  if (value === undefined || value === null) return [];
  if (!isStringArray(value)) {
    throw new Error(`Invalid incident ${field}`);
  }
  return value;
}

function decodeOptionalPerson(value: unknown, field: string): PersonRef | null {
  if (value === undefined || value === null) return null;
  if (!isRecord(value) || typeof value.id !== "string" || typeof value.displayName !== "string") {
    throw new Error(`Invalid incident ${field}`);
  }
  if (value.active !== undefined && typeof value.active !== "boolean") {
    throw new Error(`Invalid incident ${field}`);
  }
  return value.active === undefined
    ? { id: value.id, displayName: value.displayName }
    : { id: value.id, displayName: value.displayName, active: value.active };
}

function decodeRequiredPerson(value: unknown, field: string): PersonRef {
  const decoded = decodeOptionalPerson(value, field);
  if (!decoded) throw new Error(`Invalid incident ${field}`);
  return decoded;
}

function decodeRequiredPersonMatchingId(value: unknown, memberId: string, field: string): PersonRef {
  const decoded = personOf(value, memberId);
  if (!decoded) throw new Error(`Invalid incident ${field}`);
  return decoded;
}

export function decodeSeverityTierSetting(value: unknown): SeverityTierSetting {
  if (!isRecord(value)) throw new Error("Invalid severity tier setting");
  return {
    severity: asOneOf(value.severity, INCIDENT_SEVERITIES, "severity"),
    code: asNonEmptyString(value.code, "tier code"),
    label: asNonEmptyString(value.label, "tier label"),
    criteria: asString(value.criteria, "tier criteria"),
    initialResponseSlaMinutes: asOptionalCount(value.initialResponseSlaMinutes, "initialResponseSlaMinutes"),
  };
}

export function decodeChecklistItem(value: unknown): ChecklistStep {
  if (!isRecord(value)) throw new Error("Invalid checklist item");
  return {
    id: asNonEmptyString(value.id, "checklist id"),
    label: asNonEmptyString(value.label, "checklist label"),
    citation: asString(value.citation, "checklist citation"),
  };
}

export function decodeIncidentSettings(value: unknown): IncidentWorkspaceSettings {
  if (!isRecord(value) || !Array.isArray(value.severityTiers) || !Array.isArray(value.art33Checklist) || !Array.isArray(value.art34Checklist)) {
    throw new Error("Invalid incident settings payload");
  }
  return {
    breachDueSoonHours: asOptionalCount(value.breachDueSoonHours, "breachDueSoonHours"),
    severityTiers: value.severityTiers.map(decodeSeverityTierSetting),
    art33Checklist: value.art33Checklist.map(decodeChecklistItem),
    art34Checklist: value.art34Checklist.map(decodeChecklistItem),
    exerciseSchedule: decodeExerciseSchedule(value.exerciseSchedule),
  };
}

/** Every exercise type with its interval; a payload without a schedule reads as no type scheduled. */
function decodeExerciseSchedule(value: unknown): ExerciseScheduleSetting[] {
  const items = Array.isArray(value) ? value : [];
  return EXERCISE_TYPES.map((exerciseType) => {
    const item = items.find((candidate) => isRecord(candidate) && candidate.exerciseType === exerciseType);
    return {
      exerciseType,
      intervalMonths: isRecord(item) ? asOptionalCount(item.intervalMonths, "intervalMonths") : null,
    };
  });
}

function decodeExerciseScheduleStatus(value: unknown): ExerciseScheduleStatus[] {
  if (!Array.isArray(value)) return [];
  return value.map((item) => {
    if (!isRecord(item)) throw new Error("Invalid exercise schedule status");
    return {
      exerciseType: asOneOf(item.exerciseType, EXERCISE_TYPES, "exerciseType"),
      intervalMonths: asOptionalCount(item.intervalMonths, "intervalMonths"),
      lastHeldAt: asOptionalTimestamp(item.lastHeldAt, "lastHeldAt"),
      dueOn: asOptionalString(item.dueOn, "dueOn"),
      state: asOneOf(item.state, EXERCISE_SCHEDULE_STATES, "schedule state"),
    };
  });
}

function decodeRecoveryResult(value: unknown, field: string): RecoveryResult {
  if (!isRecord(value)) throw new Error(`Invalid ${field}`);
  return {
    targetMinutes: asOptionalCount(value.targetMinutes, `${field} targetMinutes`),
    measuredMinutes: asOptionalCount(value.measuredMinutes, `${field} measuredMinutes`),
    notMeasuredReason: asOptionalString(value.notMeasuredReason, `${field} notMeasuredReason`),
    met: value.met === null || value.met === undefined ? null : asBoolean(value.met, `${field} met`),
  };
}

export function decodeExerciseRecord(value: unknown): ExerciseRecord | null {
  if (value === undefined || value === null) return null;
  if (!isRecord(value)) throw new Error("Invalid exercise record payload");
  const approval = value.approval;
  return {
    exerciseType: asOneOf(value.exerciseType, EXERCISE_TYPES, "exerciseType"),
    scenario: asNonEmptyString(value.scenario, "scenario"),
    participants: asStringArray(value.participants, "participants"),
    startedAt: asTimestamp(value.startedAt, "startedAt"),
    endedAt: asOptionalTimestamp(value.endedAt, "endedAt"),
    recoveryTime: decodeRecoveryResult(value.recoveryTime, "recoveryTime"),
    recoveryPoint: decodeRecoveryResult(value.recoveryPoint, "recoveryPoint"),
    restoredSummary: asOptionalString(value.restoredSummary, "restoredSummary"),
    restoreVerificationOutput: asOptionalString(value.restoreVerificationOutput, "restoreVerificationOutput"),
    approval: isRecord(approval)
      ? {
        approvedBy: decodeRequiredPerson(approval.approvedBy, "approvedBy"),
        approvedAt: asTimestamp(approval.approvedAt, "approvedAt"),
        note: asOptionalString(approval.note, "approval note"),
      }
      : null,
  };
}

export function decodeIncidentRegisterSummary(value: unknown): IncidentRegisterSummary {
  if (!isRecord(value)) throw new Error("Invalid incident summary payload");
  return {
    totalIncidents: asCount(value.totalIncidents, "totalIncidents"),
    openIncidents: asCount(value.openIncidents, "openIncidents"),
    criticalOrHighOpen: asCount(value.criticalOrHighOpen, "criticalOrHighOpen"),
    openBreaches: asCount(value.openBreaches, "openBreaches"),
    breachDecisionPending: asCount(value.breachDecisionPending, "breachDecisionPending"),
    breachesPastDeadline: asCount(value.breachesPastDeadline, "breachesPastDeadline"),
    breachesDueSoon: asCount(value.breachesDueSoon, "breachesDueSoon"),
    exerciseCount: asCount(value.exerciseCount, "exerciseCount"),
  };
}

export function decodeBreachSummary(value: unknown): IncidentBreachSummary | null {
  if (value === undefined || value === null) return null;
  if (!isRecord(value)) throw new Error("Invalid breach summary payload");
  return {
    processingRole: asOneOf(value.processingRole, BREACH_PROCESSING_ROLES, "processingRole"),
    awareAt: asOptionalTimestamp(value.awareAt, "awareAt"),
    notificationDeadlineAt: asOptionalTimestamp(value.notificationDeadlineAt, "notificationDeadlineAt"),
    clockState: asOneOf(value.clockState, BREACH_CLOCK_STATES, "clockState"),
    isLate: asBoolean(value.isLate, "isLate"),
    authorityNotificationDecision: asOneOf(value.authorityNotificationDecision, NOTIFICATION_DECISIONS, "authorityNotificationDecision"),
    dataSubjectsNotificationDecision: asOneOf(value.dataSubjectsNotificationDecision, NOTIFICATION_DECISIONS, "dataSubjectsNotificationDecision"),
    authorityNotifiedAt: asOptionalTimestamp(value.authorityNotifiedAt, "authorityNotifiedAt"),
    dataSubjectsNotifiedAt: asOptionalTimestamp(value.dataSubjectsNotifiedAt, "dataSubjectsNotifiedAt"),
    processorControllerInformedAt: asOptionalTimestamp(value.processorControllerInformedAt, "processorControllerInformedAt"),
    restrictedFieldsRedacted: asBoolean(value.restrictedFieldsRedacted, "restrictedFieldsRedacted"),
  };
}

export function decodeIncidentSummary(value: unknown): IncidentSummary {
  if (!isRecord(value)) throw new Error("Invalid incident summary payload");
  const ownerMemberId = asNonEmptyString(value.ownerMemberId, "ownerMemberId");
  const reporterMemberId = asNonEmptyString(value.reporterMemberId, "reporterMemberId");
  return {
    id: asNonEmptyString(value.id, "id"),
    reference: asNonEmptyString(value.reference, "reference"),
    kind: asOneOf(value.kind, INCIDENT_KINDS, "kind"),
    isExercise: asBoolean(value.isExercise, "isExercise"),
    title: asNonEmptyString(value.title, "title"),
    description: asString(value.description, "description"),
    severity: asOneOf(value.severity, INCIDENT_SEVERITIES, "severity"),
    state: asOneOf(value.state, INCIDENT_STATES, "state"),
    csfFunction: asOptionalOneOf(value.csfFunction, CSF_FUNCTIONS, "csfFunction"),
    detectedAt: asTimestamp(value.detectedAt, "detectedAt"),
    reportedAt: asTimestamp(value.reportedAt, "reportedAt"),
    containedAt: asOptionalTimestamp(value.containedAt, "containedAt"),
    resolvedAt: asOptionalTimestamp(value.resolvedAt, "resolvedAt"),
    closedAt: asOptionalTimestamp(value.closedAt, "closedAt"),
    ownerMemberId,
    owner: decodeRequiredPersonMatchingId(value.owner, ownerMemberId, "owner"),
    ownerActive: asBoolean(value.ownerActive, "ownerActive"),
    reporterMemberId,
    reporter: decodeRequiredPersonMatchingId(value.reporter, reporterMemberId, "reporter"),
    affectedSystemsCount: asCount(value.affectedSystemsCount, "affectedSystemsCount"),
    timelineCount: asCount(value.timelineCount, "timelineCount"),
    openFollowUpCount: asCount(value.openFollowUpCount, "openFollowUpCount"),
    engagementCount: asCount(value.engagementCount, "engagementCount"),
    breach: decodeBreachSummary(value.breach),
    exerciseType: asOptionalOneOf(value.exerciseType, EXERCISE_TYPES, "exerciseType"),
    exerciseApproved: value.exerciseApproved === true,
    createdAt: asTimestamp(value.createdAt, "createdAt"),
    updatedAt: asTimestamp(value.updatedAt, "updatedAt"),
  };
}

export function decodeTimelineEntry(value: unknown): IncidentTimelineEntry {
  if (!isRecord(value)) throw new Error("Invalid timeline entry payload");
  const authorMemberId = asNonEmptyString(value.authorMemberId, "authorMemberId");
  return {
    id: asNonEmptyString(value.id, "timeline id"),
    incidentId: asNonEmptyString(value.incidentId, "timeline incidentId"),
    occurredAt: asTimestamp(value.occurredAt, "occurredAt"),
    entryKind: asOneOf(value.entryKind, TIMELINE_ENTRY_KINDS, "entryKind"),
    csfFunction: asOptionalOneOf(value.csfFunction, CSF_FUNCTIONS, "csfFunction"),
    summary: asNonEmptyString(value.summary, "summary"),
    body: asOptionalString(value.body, "body"),
    redacted: asBoolean(value.redacted, "redacted"),
    correctionOfEntryId: asOptionalString(value.correctionOfEntryId, "correctionOfEntryId"),
    authorMemberId,
    author: decodeRequiredPersonMatchingId(value.author, authorMemberId, "author"),
    recordedAt: asTimestamp(value.recordedAt, "recordedAt"),
  };
}

export function decodeFollowUp(value: unknown): IncidentFollowUp {
  if (!isRecord(value)) throw new Error("Invalid follow-up payload");
  const ownerMemberId = asNonEmptyString(value.ownerMemberId, "followUp ownerMemberId");
  return {
    id: asNonEmptyString(value.id, "followUp id"),
    incidentId: asNonEmptyString(value.incidentId, "followUp incidentId"),
    incidentReference: asString(value.incidentReference, "incidentReference"),
    incidentTitle: asString(value.incidentTitle, "incidentTitle"),
    title: asNonEmptyString(value.title, "followUp title"),
    ownerMemberId,
    owner: decodeRequiredPersonMatchingId(value.owner, ownerMemberId, "followUp owner"),
    ownerActive: asBoolean(value.ownerActive, "followUp ownerActive"),
    dueOn: asOptionalString(value.dueOn, "dueOn"),
    overdue: asBoolean(value.overdue, "overdue"),
    status: asOneOf(value.status, FOLLOW_UP_STATUSES, "followUp status"),
    completedAt: asOptionalTimestamp(value.completedAt, "completedAt"),
    completedBy: decodeOptionalPerson(value.completedBy, "completedBy"),
    completionNote: asOptionalString(value.completionNote, "completionNote"),
    createdAt: asTimestamp(value.createdAt, "followUp createdAt"),
    createdBy: decodeRequiredPerson(value.createdBy, "followUp createdBy"),
  };
}

export function decodeBreachAssessment(value: unknown): BreachAssessment | null {
  if (value === undefined || value === null) return null;
  if (!isRecord(value)) throw new Error("Invalid breach assessment payload");
  const rawBreachTypes = value.breachTypes === undefined || value.breachTypes === null ? [] : value.breachTypes;
  if (!Array.isArray(rawBreachTypes)) throw new Error("Invalid breachTypes");
  return {
    processingRole: asOneOf(value.processingRole, BREACH_PROCESSING_ROLES, "processingRole"),
    awareAt: asOptionalTimestamp(value.awareAt, "awareAt"),
    notificationDeadlineAt: asOptionalTimestamp(value.notificationDeadlineAt, "notificationDeadlineAt"),
    clockState: asOneOf(value.clockState, BREACH_CLOCK_STATES, "clockState"),
    isLate: asBoolean(value.isLate, "isLate"),
    breachTypes: rawBreachTypes.map((entry) => asOneOf(entry, BREACH_CIA_TYPES, "breachType")),
    riskToIndividuals: asOptionalOneOf(value.riskToIndividuals, BREACH_RISK_LEVELS, "riskToIndividuals"),
    dataSubjectCategories: asStringArray(value.dataSubjectCategories, "dataSubjectCategories"),
    approximateDataSubjects: asOptionalCount(value.approximateDataSubjects, "approximateDataSubjects"),
    personalDataCategories: asStringArray(value.personalDataCategories, "personalDataCategories"),
    approximateRecords: asOptionalCount(value.approximateRecords, "approximateRecords"),
    likelyConsequences: asOptionalString(value.likelyConsequences, "likelyConsequences"),
    measuresTaken: asOptionalString(value.measuresTaken, "measuresTaken"),
    dpoContact: asOptionalString(value.dpoContact, "dpoContact"),
    processorControllerInformedAt: asOptionalTimestamp(value.processorControllerInformedAt, "processorControllerInformedAt"),
    authorityNotificationDecision: asOneOf(value.authorityNotificationDecision, NOTIFICATION_DECISIONS, "authorityNotificationDecision"),
    authorityDecisionReasoning: asOptionalString(value.authorityDecisionReasoning, "authorityDecisionReasoning"),
    authorityDecidedBy: decodeOptionalPerson(value.authorityDecidedBy, "authorityDecidedBy"),
    authorityDecidedAt: asOptionalTimestamp(value.authorityDecidedAt, "authorityDecidedAt"),
    authorityNotifiedAt: asOptionalTimestamp(value.authorityNotifiedAt, "authorityNotifiedAt"),
    authorityNotificationRef: asOptionalString(value.authorityNotificationRef, "authorityNotificationRef"),
    phasedUpdateRefs: asStringArray(value.phasedUpdateRefs, "phasedUpdateRefs"),
    delayReason: asOptionalString(value.delayReason, "delayReason"),
    dataSubjectsNotificationDecision: asOneOf(value.dataSubjectsNotificationDecision, NOTIFICATION_DECISIONS, "dataSubjectsNotificationDecision"),
    dataSubjectsDecisionReasoning: asOptionalString(value.dataSubjectsDecisionReasoning, "dataSubjectsDecisionReasoning"),
    dataSubjectsDecidedBy: decodeOptionalPerson(value.dataSubjectsDecidedBy, "dataSubjectsDecidedBy"),
    dataSubjectsDecidedAt: asOptionalTimestamp(value.dataSubjectsDecidedAt, "dataSubjectsDecidedAt"),
    dataSubjectsNotifiedAt: asOptionalTimestamp(value.dataSubjectsNotifiedAt, "dataSubjectsNotifiedAt"),
    dataSubjectsExemptionBasis: asOptionalOneOf(value.dataSubjectsExemptionBasis, ART34_EXEMPTION_BASES, "dataSubjectsExemptionBasis"),
    art33Checklist: asStringArray(value.art33Checklist, "art33Checklist"),
    art34Checklist: asStringArray(value.art34Checklist, "art34Checklist"),
    restrictedFieldsRedacted: asBoolean(value.restrictedFieldsRedacted, "restrictedFieldsRedacted"),
  };
}

export function decodeIncidentDetail(value: unknown): IncidentDetail {
  if (!isRecord(value)) throw new Error("Invalid incident detail payload");
  const base = decodeIncidentSummary(value);
  if (!Array.isArray(value.affectedSystems) || !Array.isArray(value.linkedControls)
    || !Array.isArray(value.linkedRisks) || !Array.isArray(value.linkedDocuments)
    || !Array.isArray(value.followUpItems) || !Array.isArray(value.engagements)
    || !Array.isArray(value.timeline)) {
    throw new Error("Invalid incident detail collections");
  }
  return {
    ...base,
    affectedSystems: value.affectedSystems.map((item) => {
      if (!isRecord(item)) throw new Error("Invalid affected system");
      return { id: asNonEmptyString(item.id, "system id"), kind: asString(item.kind, "system kind"), name: asNonEmptyString(item.name, "system name") };
    }),
    linkedControls: value.linkedControls.map((item) => {
      if (!isRecord(item)) throw new Error("Invalid linked control");
      return { id: asNonEmptyString(item.id, "control id"), title: asNonEmptyString(item.title, "control title") };
    }),
    linkedRisks: value.linkedRisks.map((item) => {
      if (!isRecord(item)) throw new Error("Invalid linked risk");
      return { id: asNonEmptyString(item.id, "risk id"), title: asNonEmptyString(item.title, "risk title") };
    }),
    linkedDocuments: value.linkedDocuments.map((item) => {
      if (!isRecord(item)) throw new Error("Invalid linked document");
      return {
        id: asNonEmptyString(item.id, "document id"),
        title: asNonEmptyString(item.title, "document title"),
        classification: asOneOf(item.classification, CLASSIFICATIONS, "document classification"),
      };
    }),
    rootCause: asOptionalString(value.rootCause, "rootCause"),
    correctiveActions: asOptionalString(value.correctiveActions, "correctiveActions"),
    lessonsLearned: asOptionalString(value.lessonsLearned, "lessonsLearned"),
    followUpItems: value.followUpItems.map(decodeFollowUp),
    engagements: value.engagements.map((item) => {
      if (!isRecord(item)) throw new Error("Invalid engagement pin");
      return {
        engagementId: asNonEmptyString(item.engagementId, "engagementId"),
        title: asNonEmptyString(item.title, "engagement title"),
        redactRestrictedFields: asBoolean(item.redactRestrictedFields, "redactRestrictedFields"),
        pinnedAt: asTimestamp(item.pinnedAt, "pinnedAt"),
        pinnedBy: decodeRequiredPerson(item.pinnedBy, "pinnedBy"),
      };
    }),
    breachAssessment: decodeBreachAssessment(value.breachAssessment),
    exercise: decodeExerciseRecord(value.exercise),
    timeline: value.timeline.map(decodeTimelineEntry),
    timelineNextBefore: asOptionalString(value.timelineNextBefore, "timelineNextBefore"),
    createdBy: decodeRequiredPerson(value.createdBy, "createdBy"),
    updatedBy: decodeRequiredPerson(value.updatedBy, "updatedBy"),
  };
}

export function decodeIncidentPage(value: unknown): IncidentPage {
  if (!isRecord(value) || !Array.isArray(value.incidents)) throw new Error("Invalid incident page payload");
  const nextBefore = asOptionalString(value.nextBefore, "nextBefore");
  return {
    access: decodeWorkspaceAccess(value.access),
    asOf: asTimestamp(value.asOf, "asOf"),
    total: asCount(value.total, "total"),
    nextBefore,
    hasMore: value.hasMore === undefined ? nextBefore !== null : asBoolean(value.hasMore, "hasMore"),
    summary: decodeIncidentRegisterSummary(value.summary),
    settings: decodeIncidentSettings(value.settings),
    exerciseSchedule: decodeExerciseScheduleStatus(value.exerciseSchedule),
    incidents: value.incidents.map(decodeIncidentSummary),
  };
}

export function decodeIncidentDetailResponse(value: unknown): IncidentDetailResponse {
  if (!isRecord(value)) throw new Error("Invalid incident detail response");
  return {
    access: decodeWorkspaceAccess(value.access),
    asOf: asTimestamp(value.asOf, "asOf"),
    settings: decodeIncidentSettings(value.settings),
    incident: decodeIncidentDetail(value.incident),
  };
}

export function decodeTimelinePage(value: unknown): IncidentTimelinePage {
  if (!isRecord(value) || !Array.isArray(value.entries)) throw new Error("Invalid timeline page payload");
  return {
    access: decodeWorkspaceAccess(value.access),
    entries: value.entries.map(decodeTimelineEntry),
    nextBefore: asOptionalString(value.nextBefore, "nextBefore"),
  };
}

export function decodeTimelineEntryResponse(value: unknown): IncidentTimelineEntryResponse {
  if (!isRecord(value)) throw new Error("Invalid timeline entry response");
  return {
    access: decodeWorkspaceAccess(value.access),
    entry: decodeTimelineEntry(value.entry),
  };
}

export function decodeFollowUpPage(value: unknown): IncidentFollowUpPage {
  if (!isRecord(value) || !Array.isArray(value.followUps)) throw new Error("Invalid follow-up page payload");
  return {
    access: decodeWorkspaceAccess(value.access),
    followUps: value.followUps.map(decodeFollowUp),
    total: asCount(value.total, "followUp total"),
    nextBefore: asOptionalString(value.nextBefore, "nextBefore"),
  };
}

export function decodeFollowUpResponse(value: unknown): IncidentFollowUpResponse {
  if (!isRecord(value)) throw new Error("Invalid follow-up response");
  return {
    access: decodeWorkspaceAccess(value.access),
    followUp: decodeFollowUp(value.followUp),
  };
}

export function decodeActivityEvent(value: unknown): IncidentActivityEvent {
  if (!isRecord(value)) throw new Error("Invalid activity event payload");
  const memberId = asNonEmptyString(value.memberId, "activity memberId");
  return {
    id: asNonEmptyString(value.id, "activity id"),
    kind: asNonEmptyString(value.kind, "activity kind"),
    recordedAt: asTimestamp(value.recordedAt, "activity recordedAt"),
    memberId,
    member: decodeRequiredPersonMatchingId(value.member, memberId, "activity member"),
    auditEngagementId: asOptionalString(value.auditEngagementId, "auditEngagementId"),
    auditEngagementTitle: asOptionalString(value.auditEngagementTitle, "auditEngagementTitle"),
  };
}

export function decodeActivityPage(value: unknown): IncidentActivityPage {
  if (!isRecord(value) || !Array.isArray(value.events)) throw new Error("Invalid activity page payload");
  return {
    access: decodeWorkspaceAccess(value.access),
    events: value.events.map(decodeActivityEvent),
    nextBefore: asOptionalString(value.nextBefore, "nextBefore"),
  };
}

export function decodeSettingsResponse(value: unknown): IncidentSettingsResponse {
  if (!isRecord(value)) throw new Error("Invalid settings response");
  return {
    access: decodeWorkspaceAccess(value.access),
    settings: decodeIncidentSettings(value.settings),
  };
}
