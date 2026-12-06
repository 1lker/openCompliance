import { decodeWorkspaceAccess, isNonNegativeSafeInteger, isRecord, type WorkspaceAccess } from "../api";
import { personOf } from "../people/personRecord";
import type { PersonRecord } from "../ui/Person";

export const INCIDENT_KINDS = ["security", "personal_data_breach", "both"] as const;
export type IncidentKind = (typeof INCIDENT_KINDS)[number];

export const INCIDENT_SEVERITIES = ["critical", "high", "medium", "low"] as const;
export type IncidentSeverity = (typeof INCIDENT_SEVERITIES)[number];

export const INCIDENT_STATES = ["open", "investigating", "contained", "resolved", "closed"] as const;
export type IncidentState = (typeof INCIDENT_STATES)[number];

export const CSF_FUNCTIONS = ["govern", "identify", "protect", "detect", "respond", "recover"] as const;
export type CsfFunction = (typeof CSF_FUNCTIONS)[number];

export const EXERCISE_FILTERS = ["exclude", "only", "include"] as const;
export type ExerciseFilter = (typeof EXERCISE_FILTERS)[number];

export const BREACH_PROCESSING_ROLES = ["controller", "processor", "both"] as const;
export type BreachProcessingRole = (typeof BREACH_PROCESSING_ROLES)[number];

export const BREACH_CIA_TYPES = ["confidentiality", "integrity", "availability"] as const;
export type BreachCiaType = (typeof BREACH_CIA_TYPES)[number];

export const BREACH_RISK_LEVELS = ["unlikely", "likely", "high_risk"] as const;
export type BreachRiskLevel = (typeof BREACH_RISK_LEVELS)[number];

export const NOTIFICATION_DECISIONS = ["pending", "notify", "not_required"] as const;
export type NotificationDecision = (typeof NOTIFICATION_DECISIONS)[number];

export const ART34_EXEMPTION_BASES = [
  "encryption_unintelligible",
  "risk_mitigated",
  "disproportionate_effort_public_notice",
] as const;
export type Art34ExemptionBasis = (typeof ART34_EXEMPTION_BASES)[number];

export const BREACH_CLOCK_STATES = [
  "unstarted",
  "pending",
  "due_soon",
  "past_deadline",
  "notified_on_time",
  "notified_late",
  "not_required",
] as const;
export type BreachClockState = (typeof BREACH_CLOCK_STATES)[number];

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
] as const;
export type TimelineEntryKind = (typeof TIMELINE_ENTRY_KINDS)[number];

export const FOLLOW_UP_STATUSES = ["open", "completed"] as const;
export type FollowUpStatus = (typeof FOLLOW_UP_STATUSES)[number];

export interface SeverityTierSetting {
  severity: IncidentSeverity;
  code: string;
  label: string;
  criteria: string;
  initialResponseSlaMinutes: number | null;
}

export interface ChecklistItemDefinition {
  id: string;
  label: string;
  citation: string;
}

export interface IncidentSettings {
  breachDueSoonHours: number | null;
  severityTiers: SeverityTierSetting[];
  art33Checklist: ChecklistItemDefinition[];
  art34Checklist: ChecklistItemDefinition[];
}

export interface IncidentRegisterSummary {
  totalIncidents: number;
  openIncidents: number;
  criticalOrHighOpen: number;
  openBreaches: number;
  breachDecisionPending: number;
  breachesPastDeadline: number;
  breachesDueSoon: number;
  exerciseCount: number;
}

export interface IncidentBreachSummary {
  processingRole: BreachProcessingRole;
  awareAt: string | null;
  notificationDeadlineAt: string | null;
  clockState: BreachClockState;
  isLate: boolean;
  authorityNotificationDecision: NotificationDecision;
  dataSubjectsNotificationDecision: NotificationDecision;
  authorityNotifiedAt: string | null;
  dataSubjectsNotifiedAt: string | null;
  processorControllerInformedAt: string | null;
  restrictedFieldsRedacted: boolean;
}

export interface IncidentSummary {
  id: string;
  reference: string;
  kind: IncidentKind;
  isExercise: boolean;
  title: string;
  description: string;
  severity: IncidentSeverity;
  state: IncidentState;
  csfFunction: CsfFunction | null;
  detectedAt: string;
  reportedAt: string | null;
  containedAt: string | null;
  resolvedAt: string | null;
  closedAt: string | null;
  ownerMemberId: string;
  owner: PersonRecord | null;
  ownerActive: boolean;
  reporterMemberId: string | null;
  reporter: PersonRecord | null;
  affectedSystemsCount: number;
  timelineCount: number;
  openFollowUpCount: number;
  engagementCount: number;
  breach: IncidentBreachSummary | null;
  createdAt: string;
  updatedAt: string;
}

export interface IncidentAffectedSystem {
  id: string;
  kind: string;
  name: string;
}

export interface IncidentLinkedControl {
  id: string;
  title: string;
}

export interface IncidentLinkedRisk {
  id: string;
  title: string;
}

export interface IncidentLinkedDocument {
  id: string;
  title: string;
  classification: string;
}

export interface IncidentEngagementPin {
  engagementId: string;
  title: string;
  redactRestrictedFields: boolean;
  pinnedAt: string;
  pinnedBy: PersonRecord | null;
}

export interface IncidentFollowUp {
  id: string;
  incidentId: string;
  incidentReference: string;
  incidentTitle: string;
  title: string;
  ownerMemberId: string;
  owner: PersonRecord | null;
  ownerActive: boolean;
  dueOn: string | null;
  overdue: boolean;
  status: FollowUpStatus;
  completedAt: string | null;
  completedBy: PersonRecord | null;
  completionNote: string | null;
  createdAt: string;
  createdBy: PersonRecord | null;
}

export interface IncidentTimelineEntry {
  id: string;
  incidentId: string;
  occurredAt: string;
  entryKind: TimelineEntryKind;
  csfFunction: CsfFunction | null;
  summary: string;
  body: string | null;
  redacted: boolean;
  correctionOfEntryId: string | null;
  authorMemberId: string;
  author: PersonRecord | null;
  recordedAt: string;
}

export interface BreachAssessment {
  processingRole: BreachProcessingRole;
  awareAt: string | null;
  notificationDeadlineAt: string | null;
  clockState: BreachClockState;
  isLate: boolean;
  breachTypes: BreachCiaType[];
  riskToIndividuals: BreachRiskLevel | null;
  dataSubjectCategories: string[];
  approximateDataSubjects: number | null;
  personalDataCategories: string[];
  approximateRecords: number | null;
  likelyConsequences: string | null;
  measuresTaken: string | null;
  dpoContact: string | null;
  processorControllerInformedAt: string | null;
  authorityNotificationDecision: NotificationDecision;
  authorityDecisionReasoning: string | null;
  authorityDecidedBy: PersonRecord | null;
  authorityDecidedAt: string | null;
  authorityNotifiedAt: string | null;
  authorityNotificationRef: string | null;
  phasedUpdateRefs: string[];
  delayReason: string | null;
  dataSubjectsNotificationDecision: NotificationDecision;
  dataSubjectsDecisionReasoning: string | null;
  dataSubjectsDecidedBy: PersonRecord | null;
  dataSubjectsDecidedAt: string | null;
  dataSubjectsNotifiedAt: string | null;
  dataSubjectsExemptionBasis: Art34ExemptionBasis | null;
  art33Checklist: string[];
  art34Checklist: string[];
  restrictedFieldsRedacted: boolean;
}

export interface IncidentDetail extends IncidentSummary {
  affectedSystems: IncidentAffectedSystem[];
  linkedControls: IncidentLinkedControl[];
  linkedRisks: IncidentLinkedRisk[];
  linkedDocuments: IncidentLinkedDocument[];
  rootCause: string | null;
  correctiveActions: string | null;
  lessonsLearned: string | null;
  followUpItems: IncidentFollowUp[];
  engagements: IncidentEngagementPin[];
  breachAssessment: BreachAssessment | null;
  timeline: IncidentTimelineEntry[];
  timelineNextBefore: string | null;
  createdBy: PersonRecord | null;
  updatedBy: PersonRecord | null;
}

export interface IncidentPage {
  access: WorkspaceAccess;
  asOf: string;
  total: number;
  nextBefore: string | null;
  summary: IncidentRegisterSummary;
  settings: IncidentSettings;
  incidents: IncidentSummary[];
}

export interface IncidentDetailResponse {
  access: WorkspaceAccess;
  asOf: string;
  settings: IncidentSettings;
  incident: IncidentDetail;
}

export interface IncidentTimelinePage {
  access: WorkspaceAccess;
  entries: IncidentTimelineEntry[];
  nextBefore: string | null;
}

export interface IncidentTimelineEntryResponse {
  access: WorkspaceAccess;
  entry: IncidentTimelineEntry;
}

export interface IncidentFollowUpPage {
  access: WorkspaceAccess;
  followUps: IncidentFollowUp[];
  total: number;
  nextBefore: string | null;
}

export interface IncidentFollowUpResponse {
  access: WorkspaceAccess;
  followUp: IncidentFollowUp;
}

export interface IncidentActivityEvent {
  id: string;
  kind: string;
  recordedAt: string;
  memberId: string;
  member: PersonRecord | null;
  auditEngagementId: string | null;
  auditEngagementTitle: string | null;
}

export interface IncidentActivityPage {
  access: WorkspaceAccess;
  events: IncidentActivityEvent[];
  nextBefore: string | null;
}

export interface IncidentSettingsResponse {
  access: WorkspaceAccess;
  settings: IncidentSettings;
}

export interface CreateIncidentInput {
  title: string;
  description: string;
  kind: IncidentKind;
  isExercise?: boolean;
  severity: IncidentSeverity;
  detectedAt: string;
  reportedAt?: string | null;
  ownerMemberId: string;
  reporterMemberId?: string | null;
  csfFunction?: CsfFunction | null;
  affectedSystemIds?: string[];
  linkedControlIds?: string[];
  linkedRiskIds?: string[];
  linkedDocumentIds?: string[];
  awareAt?: string | null;
  processingRole?: BreachProcessingRole | null;
}

export interface UpdateIncidentInput {
  title: string;
  description: string;
  kind: IncidentKind;
  isExercise?: boolean;
  severity: IncidentSeverity;
  detectedAt: string;
  reportedAt?: string | null;
  ownerMemberId: string;
  reporterMemberId?: string | null;
  csfFunction?: CsfFunction | null;
  affectedSystemIds?: string[];
  linkedControlIds?: string[];
  linkedRiskIds?: string[];
  linkedDocumentIds?: string[];
}

export interface AppendTimelineEntryInput {
  entryKind: TimelineEntryKind;
  occurredAt?: string | null;
  csfFunction?: CsfFunction | null;
  summary: string;
  body: string;
  correctionOfEntryId?: string | null;
}

export interface UpdateBreachAssessmentInput {
  flagAsBreach?: boolean;
  processingRole: BreachProcessingRole;
  awareAt?: string | null;
  breachTypes?: BreachCiaType[];
  riskToIndividuals?: BreachRiskLevel | null;
  dataSubjectCategories?: string[];
  approximateDataSubjects?: number | null;
  personalDataCategories?: string[];
  approximateRecords?: number | null;
  likelyConsequences?: string | null;
  measuresTaken?: string | null;
  dpoContact?: string | null;
  processorControllerInformedAt?: string | null;
  authorityNotificationDecision: NotificationDecision;
  authorityDecisionReasoning?: string | null;
  authorityNotifiedAt?: string | null;
  authorityNotificationRef?: string | null;
  phasedUpdateRefs?: string[];
  delayReason?: string | null;
  dataSubjectsNotificationDecision: NotificationDecision;
  dataSubjectsDecisionReasoning?: string | null;
  dataSubjectsNotifiedAt?: string | null;
  dataSubjectsExemptionBasis?: Art34ExemptionBasis | null;
  art33Checklist?: string[];
  art34Checklist?: string[];
}

export interface CloseIncidentFollowUpInput {
  title: string;
  ownerMemberId: string;
  dueOn?: string | null;
}

export interface CloseIncidentInput {
  rootCause: string;
  correctiveActions: string;
  lessonsLearned?: string | null;
  resolvedAt?: string | null;
  followUpItems?: CloseIncidentFollowUpInput[];
}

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
  if (typeof value !== "string" || !Number.isFinite(Date.parse(value))) {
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
  if (!Array.isArray(value) || !value.every((entry) => typeof entry === "string")) {
    throw new Error(`Invalid incident ${field}`);
  }
  return value;
}

function decodePerson(value: unknown, field: string): PersonRecord | null {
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

function decodePersonMatchingId(value: unknown, memberId: string | null, field: string): PersonRecord | null {
  if (value === undefined || value === null) return null;
  const decoded = personOf(value, memberId);
  if (decoded === undefined) throw new Error(`Invalid incident ${field}`);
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

export function decodeChecklistItem(value: unknown): ChecklistItemDefinition {
  if (!isRecord(value)) throw new Error("Invalid checklist item");
  return {
    id: asNonEmptyString(value.id, "checklist id"),
    label: asNonEmptyString(value.label, "checklist label"),
    citation: asString(value.citation, "checklist citation"),
  };
}

export function decodeIncidentSettings(value: unknown): IncidentSettings {
  if (!isRecord(value) || !Array.isArray(value.severityTiers) || !Array.isArray(value.art33Checklist) || !Array.isArray(value.art34Checklist)) {
    throw new Error("Invalid incident settings payload");
  }
  return {
    breachDueSoonHours: asOptionalCount(value.breachDueSoonHours, "breachDueSoonHours"),
    severityTiers: value.severityTiers.map(decodeSeverityTierSetting),
    art33Checklist: value.art33Checklist.map(decodeChecklistItem),
    art34Checklist: value.art34Checklist.map(decodeChecklistItem),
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
  const reporterMemberId = asOptionalString(value.reporterMemberId, "reporterMemberId");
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
    reportedAt: asOptionalTimestamp(value.reportedAt, "reportedAt"),
    containedAt: asOptionalTimestamp(value.containedAt, "containedAt"),
    resolvedAt: asOptionalTimestamp(value.resolvedAt, "resolvedAt"),
    closedAt: asOptionalTimestamp(value.closedAt, "closedAt"),
    ownerMemberId,
    owner: decodePersonMatchingId(value.owner, ownerMemberId, "owner"),
    ownerActive: asBoolean(value.ownerActive, "ownerActive"),
    reporterMemberId,
    reporter: decodePersonMatchingId(value.reporter, reporterMemberId, "reporter"),
    affectedSystemsCount: asCount(value.affectedSystemsCount, "affectedSystemsCount"),
    timelineCount: asCount(value.timelineCount, "timelineCount"),
    openFollowUpCount: asCount(value.openFollowUpCount, "openFollowUpCount"),
    engagementCount: asCount(value.engagementCount, "engagementCount"),
    breach: decodeBreachSummary(value.breach),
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
    author: decodePersonMatchingId(value.author, authorMemberId, "author"),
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
    owner: decodePersonMatchingId(value.owner, ownerMemberId, "followUp owner"),
    ownerActive: asBoolean(value.ownerActive, "followUp ownerActive"),
    dueOn: asOptionalString(value.dueOn, "dueOn"),
    overdue: asBoolean(value.overdue, "overdue"),
    status: asOneOf(value.status, FOLLOW_UP_STATUSES, "followUp status"),
    completedAt: asOptionalTimestamp(value.completedAt, "completedAt"),
    completedBy: decodePerson(value.completedBy, "completedBy"),
    completionNote: asOptionalString(value.completionNote, "completionNote"),
    createdAt: asTimestamp(value.createdAt, "followUp createdAt"),
    createdBy: decodePerson(value.createdBy, "followUp createdBy"),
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
    authorityDecidedBy: decodePerson(value.authorityDecidedBy, "authorityDecidedBy"),
    authorityDecidedAt: asOptionalTimestamp(value.authorityDecidedAt, "authorityDecidedAt"),
    authorityNotifiedAt: asOptionalTimestamp(value.authorityNotifiedAt, "authorityNotifiedAt"),
    authorityNotificationRef: asOptionalString(value.authorityNotificationRef, "authorityNotificationRef"),
    phasedUpdateRefs: asStringArray(value.phasedUpdateRefs, "phasedUpdateRefs"),
    delayReason: asOptionalString(value.delayReason, "delayReason"),
    dataSubjectsNotificationDecision: asOneOf(value.dataSubjectsNotificationDecision, NOTIFICATION_DECISIONS, "dataSubjectsNotificationDecision"),
    dataSubjectsDecisionReasoning: asOptionalString(value.dataSubjectsDecisionReasoning, "dataSubjectsDecisionReasoning"),
    dataSubjectsDecidedBy: decodePerson(value.dataSubjectsDecidedBy, "dataSubjectsDecidedBy"),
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
        classification: asString(item.classification, "document classification"),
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
        pinnedBy: decodePerson(item.pinnedBy, "pinnedBy"),
      };
    }),
    breachAssessment: decodeBreachAssessment(value.breachAssessment),
    timeline: value.timeline.map(decodeTimelineEntry),
    timelineNextBefore: asOptionalString(value.timelineNextBefore, "timelineNextBefore"),
    createdBy: decodePerson(value.createdBy, "createdBy"),
    updatedBy: decodePerson(value.updatedBy, "updatedBy"),
  };
}

export function decodeIncidentPage(value: unknown): IncidentPage {
  if (!isRecord(value) || !Array.isArray(value.incidents)) throw new Error("Invalid incident page payload");
  return {
    access: decodeWorkspaceAccess(value.access),
    asOf: asTimestamp(value.asOf, "asOf"),
    total: asCount(value.total, "total"),
    nextBefore: asOptionalString(value.nextBefore, "nextBefore"),
    summary: decodeIncidentRegisterSummary(value.summary),
    settings: decodeIncidentSettings(value.settings),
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
    member: decodePersonMatchingId(value.member, memberId, "activity member"),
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
