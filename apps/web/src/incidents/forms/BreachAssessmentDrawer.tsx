import { formatCount, translate } from "../../i18n/incidents-actions-registers";
import { checklistItems } from "../constants";
import { useTranslation } from "react-i18next";
import { Banner } from "@astryxdesign/core/Banner";
import { CheckboxList, CheckboxListItem } from "@astryxdesign/core/CheckboxList";
import { NumberInput } from "@astryxdesign/core/NumberInput";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { Selector } from "@astryxdesign/core/Selector";
import { Step, Stepper } from "@astryxdesign/core/Stepper";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { ApiError, type WorkspaceAccess } from "../../api";
import { hasSavedChanges, mergeSavedChanges, RecordChangedError, type SavedChange, type SavedField } from "../../shared/savedChanges";
import { DateText } from "../../ui/DateText";
import { clearFieldProblem, fieldStatus, hasFieldProblems, type FieldProblem, type FieldProblems } from "../../ui/feedback";
import { ContentStack, Facts, InlineFacts, InlineRow } from "../../ui/layout";
import { FormSection } from "../../ui/forms/FormSection";
import { SavedChangesNotice } from "../../ui/forms/SavedChangesNotice";
import { FormDrawer, FormDrawerHeaderContent, useFormDrawerRefusalHeld } from "../../ui/overlay/FormDrawer";
import { OverlayPresence, useOverlayPresence } from "../../ui/overlay/OverlayPresence";
import { scrollDrawerToTop } from "../../ui/overlay/scrollDrawerToTop";
import { Person } from "../../ui/Person";
import {
  ART34_EXEMPTION_LABELS,
  BREACH_CIA_LABELS,
  BREACH_RISK_LABELS,
  BreachClockText,
  DEFAULT_ART33_CHECKLIST,
  DEFAULT_ART34_CHECKLIST,
  NOTIFICATION_DECISION_LABELS,
  PROCESSING_ROLE_LABELS,
} from "../display";
import { useIncidentCacheSync } from "../queries";
import { updateBreachAssessment } from "../transport";
import {
  ART34_EXEMPTION_BASES,
  BREACH_CIA_TYPES,
  BREACH_PROCESSING_ROLES,
  BREACH_RISK_LEVELS,
  NOTIFICATION_DECISIONS,
  type Art34ExemptionBasis,
  type BreachAssessment,
  type BreachCiaType,
  type BreachProcessingRole,
  type BreachRiskLevel,
  type IncidentDetail,
  type IncidentSettings,
  type NotificationDecision,
} from "../types";
import {
  charCount,
  focusFirstInvalid,
  formatTagList,
  incidentErrorMessage,
  isValidOptionalText,
  isValidIncidentText,
  MAX_LINKED_SELECTIONS,
  MAX_TEXT_CHARS,
  MAX_TITLE_CHARS,
  parseTagList,
  saveOverIncident,
  trimText,
  useIncidentWrite,
  withProblems,
} from "./formHelpers";
import { dateValue } from "./savedValues";
import {
  addHoursUtc,
  compareIsoInstants,
  isoToDraft,
  parseUtcDateTime,
  sameDateTimeDraft,
  DateTimeField,
  type UtcDateTimeDraft,
} from "../../ui/DateTimeField";

export interface BreachAssessmentDrawerProps {
  access: WorkspaceAccess;
  isOpen: boolean;
  incident: IncidentDetail;
  settings?: IncidentSettings;
  onClose: () => void;
  onSaved: (incident: IncidentDetail, message: string) => void;
  onAccessChange: (error?: ApiError) => void;
}

type BreachField =
  | "dataSubjectCategories"
  | "approximateDataSubjects"
  | "personalDataCategories"
  | "approximateRecords"
  | "likelyConsequences"
  | "measuresTaken"
  | "dpoContact"
  | "authorityDecisionReasoning"
  | "authorityNotificationRef"
  | "phasedUpdateRefs"
  | "delayReason"
  | "dataSubjectsDecisionReasoning";

type DateFieldError = { part: "date" | "time"; message: string };

type BreachDraft = {
  processingRole: BreachProcessingRole;
  awareAt: UtcDateTimeDraft;
  breachTypes: BreachCiaType[];
  riskToIndividuals: BreachRiskLevel | null;
  dataSubjectCategoriesText: string;
  approximateDataSubjects: number | undefined;
  personalDataCategoriesText: string;
  approximateRecords: number | undefined;
  likelyConsequences: string;
  measuresTaken: string;
  dpoContact: string;
  processorControllerInformedAt: UtcDateTimeDraft;
  authorityNotificationDecision: NotificationDecision;
  authorityDecisionReasoning: string;
  authorityNotifiedAt: UtcDateTimeDraft;
  authorityNotificationRef: string;
  phasedUpdateRefsText: string;
  delayReason: string;
  dataSubjectsNotificationDecision: NotificationDecision;
  dataSubjectsDecisionReasoning: string;
  dataSubjectsNotifiedAt: UtcDateTimeDraft;
  dataSubjectsExemptionBasis: Art34ExemptionBasis | null;
  art33Checklist: string[];
  art34Checklist: string[];
};

const riskOptions = BREACH_RISK_LEVELS.map((value) => ({
  value,
  get label() { return BREACH_RISK_LABELS[value]; },
}));

const exemptionOptions = ART34_EXEMPTION_BASES.map((value) => ({
  value,
  label: ART34_EXEMPTION_LABELS[value],
}));

const BREACH_DRAFT_KEYS = Object.keys(buildBreachDraft(null)) as (keyof BreachDraft)[];

function buildBreachDraft(assessment: BreachAssessment | null): BreachDraft {
  return {
    processingRole: assessment?.processingRole ?? "controller",
    awareAt: isoToDraft(assessment?.awareAt),
    breachTypes: assessment ? [...assessment.breachTypes] : [],
    riskToIndividuals: assessment?.riskToIndividuals ?? null,
    dataSubjectCategoriesText: assessment ? formatTagList(assessment.dataSubjectCategories) : "",
    approximateDataSubjects: assessment?.approximateDataSubjects ?? undefined,
    personalDataCategoriesText: assessment ? formatTagList(assessment.personalDataCategories) : "",
    approximateRecords: assessment?.approximateRecords ?? undefined,
    likelyConsequences: assessment?.likelyConsequences ?? "",
    measuresTaken: assessment?.measuresTaken ?? "",
    dpoContact: assessment?.dpoContact ?? "",
    processorControllerInformedAt: isoToDraft(assessment?.processorControllerInformedAt),
    authorityNotificationDecision: assessment?.authorityNotificationDecision ?? "pending",
    authorityDecisionReasoning: assessment?.authorityDecisionReasoning ?? "",
    authorityNotifiedAt: isoToDraft(assessment?.authorityNotifiedAt),
    authorityNotificationRef: assessment?.authorityNotificationRef ?? "",
    phasedUpdateRefsText: assessment ? formatTagList(assessment.phasedUpdateRefs) : "",
    delayReason: assessment?.delayReason ?? "",
    dataSubjectsNotificationDecision: assessment?.dataSubjectsNotificationDecision ?? "pending",
    dataSubjectsDecisionReasoning: assessment?.dataSubjectsDecisionReasoning ?? "",
    dataSubjectsNotifiedAt: isoToDraft(assessment?.dataSubjectsNotifiedAt),
    dataSubjectsExemptionBasis: assessment?.dataSubjectsExemptionBasis ?? null,
    art33Checklist: assessment ? [...assessment.art33Checklist] : [],
    art34Checklist: assessment ? [...assessment.art34Checklist] : [],
  };
}

function sameStringList(left: readonly string[], right: readonly string[]): boolean {
  if (left.length !== right.length) return false;
  const a = [...left].sort();
  const b = [...right].sort();
  return a.every((value, index) => value === b[index]);
}

function isRiskLevel(value: string | null | undefined): value is BreachRiskLevel {
  return typeof value === "string" && (BREACH_RISK_LEVELS as readonly string[]).includes(value);
}

function isExemptionBasis(value: string | null | undefined): value is Art34ExemptionBasis {
  return typeof value === "string" && (ART34_EXEMPTION_BASES as readonly string[]).includes(value);
}

function isCiaType(value: string): value is BreachCiaType {
  return (BREACH_CIA_TYPES as readonly string[]).includes(value);
}

function countProblem(
  field: "approximateDataSubjects" | "approximateRecords",
  value: number | undefined,
  rejected: boolean,
): FieldProblem<BreachField> | null {
  if (rejected) {
    return { field, message: translate("enterANonNegativeWholeNumber") };
  }
  if (value === undefined) return null;
  if (!Number.isSafeInteger(value) || value < 0) {
    return { field, message: translate("enterANonNegativeWholeNumber") };
  }
  return null;
}

function tagListProblem(
  field: "dataSubjectCategories" | "personalDataCategories" | "phasedUpdateRefs",
  raw: string,
  noun: string,
): FieldProblem<BreachField> | null {
  if (raw.includes("\0")) {
    return { field, message: translate("enterValid", { noun }) };
  }
  const items = parseTagList(raw);
  if (items.length > MAX_LINKED_SELECTIONS) {
    return { field, message: translate("enterAtMost", { limit: formatCount(MAX_LINKED_SELECTIONS), noun }) };
  }
  if (items.some((item) => charCount(item) > MAX_TITLE_CHARS)) {
    return { field, message: translate("keepEachEntryToCharactersOrFewer", { limit: formatCount(MAX_TITLE_CHARS) }) };
  }
  return null;
}

/**
 * The three steps of the assessment: the breach and who and what it affects, the supervisory authority decision
 * (GDPR Art. 33), and the data subject decision (GDPR Art. 34). Nothing is saved until the last step.
 */
type BreachStep = "breach" | "authority" | "subjects";

const BREACH_STEPS: readonly BreachStep[] = ["breach", "authority", "subjects"];

const BREACH_STEP_LABELS: Record<BreachStep, string> = {
  get breach() { return translate("breachAndImpact"); },
  get authority() { return translate("authority"); },
  get subjects() { return translate("dataSubjects"); },
};

type BreachDateField = "awareAt" | "processorControllerInformedAt" | "authorityNotifiedAt" | "dataSubjectsNotifiedAt";

type DateProblems = Partial<Record<BreachDateField, DateFieldError>>;

type StepCheck = { problems: FieldProblems<BreachField>; dates: DateProblems };

/**
 * A refused save that names a field: the step the field is on and the field. The server answers with a code, never a
 * field, so the code decides; a code that names no field has no refusal here and shows in the drawer's banner.
 */
type Refusal = {
  step: BreachStep;
  message: string;
  field?: BreachField;
  date?: { field: BreachDateField; part: "date" | "time" };
};

/** What a refusal shows on `target`: the field problems of its own step, none on any other. */
function refusalChecks(refusal: Refusal | null, target: BreachStep): StepCheck {
  if (!refusal || refusal.step !== target) return { problems: {}, dates: {} };
  return {
    problems: refusal.field ? { [refusal.field]: refusal.message } : {},
    dates: refusal.date ? { [refusal.date.field]: { part: refusal.date.part, message: refusal.message } } : {},
  };
}

/** Whether a notification is dated after now: nobody has been told yet. */
function isInFuture(iso: string): boolean {
  return Date.parse(iso) > Date.now();
}

/** The refusal of a failed save, or null when it names no field the drawer shows. */
function refusalOf(failure: unknown, draft: BreachDraft, delayReasonShown: boolean): Refusal | null {
  if (!(failure instanceof ApiError)) return null;
  const message = incidentErrorMessage(failure);
  switch (failure.code) {
    case "aware_at_required":
      return { step: "breach", message, date: { field: "awareAt", part: "date" } };
    case "invalid_timestamp_order":
      return { step: "authority", message, date: { field: "authorityNotifiedAt", part: "time" } };
    case "delay_reason_required":
      return delayReasonShown ? { step: "authority", message, field: "delayReason" } : null;
    case "decision_reasoning_required":
      if (draft.authorityNotificationDecision !== "pending" && trimText(draft.authorityDecisionReasoning) === "") {
        return { step: "authority", message, field: "authorityDecisionReasoning" };
      }
      if (draft.dataSubjectsNotificationDecision !== "pending" && trimText(draft.dataSubjectsDecisionReasoning) === "") {
        return { step: "subjects", message, field: "dataSubjectsDecisionReasoning" };
      }
      return null;
    default:
      return null;
  }
}

/**
 * The steps, in the drawer's body. A step already passed can be reopened from here; a later one is reached with
 * Continue, which checks the step shown, so no step is announced as completed that was not.
 */
function BreachStepper({ step, isBusy, onStep }: { step: BreachStep; isBusy: boolean; onStep: (next: BreachStep) => void }) {
  const { t } = useTranslation("incidents-actions-registers");
  const refusalHeld = useFormDrawerRefusalHeld();
  const active = BREACH_STEPS.indexOf(step);
  const locked = isBusy || refusalHeld;
  return (
    <Stepper
      activeStep={active}
      label={t("breachAssessment")}
      orientation="horizontal"
      onStepClick={(index) => {
        const next = BREACH_STEPS[index];
        if (!locked && next && index < active) onStep(next);
      }}
    >
      {BREACH_STEPS.map((name, index) => (
        <Step key={name} step={index} label={BREACH_STEP_LABELS[name]} isDisabled={index > active || (locked && index !== active)} />
      ))}
    </Stepper>
  );
}

/** Who last recorded a notification decision, and when. */
function LastDecided({ by, at }: { by: BreachAssessment["authorityDecidedBy"]; at: string | null }) {
  const { t } = useTranslation("incidents-actions-registers");
  if (!by) return null;
  return (
    <InlineFacts
      items={[
        <InlineRow key="by" as="span">
          <Text type="supporting" color="secondary">{t("lastDecidedBy")}</Text>
          <Person person={by} inline />
        </InlineRow>,
        at ? <DateText key="at" value={at} withTime /> : null,
      ]}
    />
  );
}

/**
 * Stepped wide FormDrawer (DESIGN.md 1.7) for flagging a security incident as a personal data breach and recording
 * the GDPR Art. 33 / Art. 34 assessment: the breach, its 72-hour deadline and impact; the authority decision; the
 * data subject decision.
 */
export function BreachAssessmentDrawer(props: BreachAssessmentDrawerProps) {
  const { presence } = useOverlayPresence();
  if (presence) {
    return <BreachAssessmentDrawerBody {...props} />;
  }
  return (
    <OverlayPresence value={props.isOpen}>
      <BreachAssessmentDrawerBody {...props} />
    </OverlayPresence>
  );
}

function BreachAssessmentDrawerBody({
  access,
  isOpen,
  incident: current,
  settings,
  onClose,
  onSaved,
  onAccessChange,
}: BreachAssessmentDrawerProps) {
  const { t } = useTranslation("incidents-actions-registers");
  const { isOpen: effectiveOpen } = useOverlayPresence(isOpen);
  // The incident as the form opened it, not as a background refresh has it: a save must not write over a change unseen.
  const [incident, setIncident] = useState(current);
  const [savedChanges, setSavedChanges] = useState<SavedChange[]>([]);
  const [opened, setOpened] = useState<BreachDraft>(() => buildBreachDraft(incident.breachAssessment));
  const [draft, setDraft] = useState<BreachDraft>(opened);
  const [step, setStep] = useState<BreachStep>("breach");
  const stepContainer = useRef<HTMLDivElement>(null);
  const stepHeading = useRef<HTMLElement>(null);
  const previousStep = useRef<BreachStep>(step);
  const [subjectsRejected, setSubjectsRejected] = useState(false);
  const [recordsRejected, setRecordsRejected] = useState(false);
  const committedSubjects = useRef<{ value: number | undefined; rejected: boolean }>({ value: undefined, rejected: false });
  const committedRecords = useRef<{ value: number | undefined; rejected: boolean }>({ value: undefined, rejected: false });
  const [problems, setProblems] = useState<FieldProblems<BreachField>>({});
  const [dateProblems, setDateProblems] = useState<DateProblems>({});
  const [refusal, setRefusal] = useState<Refusal | null>(null);
  const [focusCount, setFocusCount] = useState(0);
  const formRef = useRef<HTMLFormElement>(null);
  const write = useIncidentWrite(onAccessChange);
  const { syncSavedIncident } = useIncidentCacheSync(access);

  const latestIncidentRef = useRef(current);
  latestIncidentRef.current = current;

  useEffect(() => {
    if (!effectiveOpen) return;
    const next = buildBreachDraft(latestIncidentRef.current.breachAssessment);
    setIncident(latestIncidentRef.current);
    setSavedChanges([]);
    setOpened(next);
    setDraft(next);
    previousStep.current = "breach";
    setStep("breach");
    setSubjectsRejected(false);
    setRecordsRejected(false);
    committedSubjects.current = { value: next.approximateDataSubjects, rejected: false };
    committedRecords.current = { value: next.approximateRecords, rejected: false };
    setProblems({});
    setDateProblems({});
    setRefusal(null);
    write.clearError();
  }, [current.id, effectiveOpen]);

  // A step opens at its top with focus on its heading, so a screen reader announces where the person is.
  useLayoutEffect(() => {
    if (previousStep.current === step) return;
    previousStep.current = step;
    scrollDrawerToTop(stepContainer.current);
    stepHeading.current?.focus();
  }, [step]);

  useEffect(() => {
    if (focusCount > 0) focusFirstInvalid(formRef);
  }, [focusCount]);

  const art33Items = checklistItems(settings?.art33Checklist, DEFAULT_ART33_CHECKLIST);
  const art34Items = checklistItems(settings?.art34Checklist, DEFAULT_ART34_CHECKLIST);
  const isProcessor = draft.processingRole === "processor" || draft.processingRole === "both";
  const upgradingFromSecurity = incident.kind === "security";
  const submitLabel = upgradingFromSecurity ? t("flagBreach") : t("saveAssessment");
  const lastStep = step === "subjects";

  const parsedAware = useMemo(
    () => parseUtcDateTime(draft.awareAt, t("awarenessTime"), false),
    [draft.awareAt],
  );
  const parsedAuthorityNotified = useMemo(
    () => (draft.authorityNotificationDecision === "notify"
      ? parseUtcDateTime(draft.authorityNotifiedAt, t("authorityNotifiedTime"), false)
      : { kind: "empty" as const }),
    [draft.authorityNotificationDecision, draft.authorityNotifiedAt],
  );

  // Use server deadline when awareness is unchanged; otherwise preview awareAt + 72h UTC.
  const effectiveDeadline = useMemo(() => {
    if (parsedAware.kind === "valid") {
      if (
        incident.breachAssessment?.awareAt
        && incident.breachAssessment.notificationDeadlineAt
        && compareIsoInstants(parsedAware.iso, incident.breachAssessment.awareAt) === 0
      ) {
        return incident.breachAssessment.notificationDeadlineAt;
      }
      return addHoursUtc(parsedAware.iso, 72);
    }
    return null;
  }, [incident.breachAssessment, parsedAware]);

  const isNotifiedLate = useMemo(() => {
    if (effectiveDeadline && parsedAuthorityNotified.kind === "valid") {
      return compareIsoInstants(parsedAuthorityNotified.iso, effectiveDeadline) > 0;
    }
    return Boolean(
      draft.authorityNotificationDecision === "notify"
      && incident.breachAssessment?.isLate
      && parsedAuthorityNotified.kind === "empty"
      && incident.breachAssessment.authorityNotifiedAt !== null,
    );
  }, [draft.authorityNotificationDecision, effectiveDeadline, incident.breachAssessment, parsedAuthorityNotified]);

  const showDelayReason = isNotifiedLate || trimText(draft.delayReason) !== "";
  const isDirty =
    draft.processingRole !== opened.processingRole
    || !sameDateTimeDraft(draft.awareAt, opened.awareAt)
    || !sameStringList(draft.breachTypes, opened.breachTypes)
    || draft.riskToIndividuals !== opened.riskToIndividuals
    || draft.dataSubjectCategoriesText !== opened.dataSubjectCategoriesText
    || draft.approximateDataSubjects !== opened.approximateDataSubjects
    || subjectsRejected
    || draft.personalDataCategoriesText !== opened.personalDataCategoriesText
    || draft.approximateRecords !== opened.approximateRecords
    || recordsRejected
    || draft.likelyConsequences !== opened.likelyConsequences
    || draft.measuresTaken !== opened.measuresTaken
    || draft.dpoContact !== opened.dpoContact
    || !sameDateTimeDraft(draft.processorControllerInformedAt, opened.processorControllerInformedAt)
    || draft.authorityNotificationDecision !== opened.authorityNotificationDecision
    || draft.authorityDecisionReasoning !== opened.authorityDecisionReasoning
    || !sameDateTimeDraft(draft.authorityNotifiedAt, opened.authorityNotifiedAt)
    || draft.authorityNotificationRef !== opened.authorityNotificationRef
    || draft.phasedUpdateRefsText !== opened.phasedUpdateRefsText
    || draft.delayReason !== opened.delayReason
    || draft.dataSubjectsNotificationDecision !== opened.dataSubjectsNotificationDecision
    || draft.dataSubjectsDecisionReasoning !== opened.dataSubjectsDecisionReasoning
    || !sameDateTimeDraft(draft.dataSubjectsNotifiedAt, opened.dataSubjectsNotifiedAt)
    || draft.dataSubjectsExemptionBasis !== opened.dataSubjectsExemptionBasis
    || !sameStringList(draft.art33Checklist, opened.art33Checklist)
    || !sameStringList(draft.art34Checklist, opened.art34Checklist);

  function clearField(field: BreachField) {
    setProblems((current) => clearFieldProblem(current, field));
    if (refusal?.field === field) setRefusal(null);
  }

  function clearDate(field: keyof typeof dateProblems) {
    if (refusal?.date?.field === field) setRefusal(null);
    setDateProblems((current) => {
      if (!current[field]) return current;
      const next = { ...current };
      delete next[field];
      return next;
    });
  }

  function validateAuthorityReasoning(): FieldProblem<BreachField> | null {
    if (draft.authorityNotificationDecision === "pending") return null;
    return isValidIncidentText(draft.authorityDecisionReasoning, MAX_TEXT_CHARS)
      ? null
      : {
        field: "authorityDecisionReasoning",
        message: t("enterWrittenReasoningForTheSupervisoryAuthority"),
      };
  }

  function validateDelayReason(): FieldProblem<BreachField> | null {
    if (isNotifiedLate) {
      return isValidIncidentText(draft.delayReason, MAX_TEXT_CHARS)
        ? null
        : {
          field: "delayReason",
          message: t("enterWrittenReasonsForTheDelayWhen"),
        };
    }
    return isValidOptionalText(draft.delayReason, MAX_TEXT_CHARS)
      ? null
      : {
        field: "delayReason",
        message: t("useUpToCharacters", { limit: formatCount(MAX_TEXT_CHARS) }),
      };
  }

  function validateDataSubjectsReasoning(): FieldProblem<BreachField> | null {
    if (draft.dataSubjectsNotificationDecision === "pending") return null;
    return isValidIncidentText(draft.dataSubjectsDecisionReasoning, MAX_TEXT_CHARS)
      ? null
      : {
        field: "dataSubjectsDecisionReasoning",
        message: t("enterWrittenReasoningForTheDataSubject"),
      };
  }

  function validateOptionalLong(
    field: "likelyConsequences" | "measuresTaken" | "dpoContact",
    value: string,
  ): FieldProblem<BreachField> | null {
    return isValidOptionalText(value, MAX_TEXT_CHARS)
      ? null
      : { field, message: t("useUpToCharacters", { limit: formatCount(MAX_TEXT_CHARS) }) };
  }

  function validateNotificationRef(value: string): FieldProblem<BreachField> | null {
    return isValidOptionalText(value, MAX_TITLE_CHARS)
      ? null
      : { field: "authorityNotificationRef", message: t("useUpToCharacters", { limit: formatCount(MAX_TITLE_CHARS) }) };
  }

  function blurDate(
    field: "awareAt" | "processorControllerInformedAt" | "authorityNotifiedAt" | "dataSubjectsNotifiedAt",
    label: string,
    value: UtcDateTimeDraft,
  ) {
    if (!value.date.trim() && !value.time.trim()) return;
    const parsed = parseUtcDateTime(value, label, false);
    if (parsed.kind === "invalid") {
      setDateProblems((current) => ({ ...current, [field]: { part: parsed.part, message: parsed.message } }));
    }
  }

  function parsedDates() {
    return {
      aware: parseUtcDateTime(draft.awareAt, t("awarenessTime"), false),
      controllerInformed: isProcessor
        ? parseUtcDateTime(draft.processorControllerInformedAt, t("controllerInformedTime"), false)
        : { kind: "empty" as const },
      authorityNotified: draft.authorityNotificationDecision === "notify"
        ? parseUtcDateTime(draft.authorityNotifiedAt, t("authorityNotifiedTime"), false)
        : { kind: "empty" as const },
      subjectsNotified: draft.dataSubjectsNotificationDecision === "notify"
        ? parseUtcDateTime(draft.dataSubjectsNotifiedAt, t("dataSubjectsNotifiedTime"), false)
        : { kind: "empty" as const },
    };
  }

  const futureProblem = () => ({ part: "time" as const, message: t("notificationTimeCannotBeInTheFuture") });

  /** Every field problem and date problem of one step. */
  function checkStep(target: BreachStep): StepCheck {
    const { aware, controllerInformed, authorityNotified, subjectsNotified } = parsedDates();
    const dates: DateProblems = {};
    if (target === "breach") {
      if (aware.kind === "invalid") dates.awareAt = { part: aware.part, message: aware.message };
      if (controllerInformed.kind === "invalid") {
        dates.processorControllerInformedAt = { part: controllerInformed.part, message: controllerInformed.message };
      }
      return {
        dates,
        problems: withProblems(
          {},
          tagListProblem("dataSubjectCategories", draft.dataSubjectCategoriesText, t("dataSubjectCategories")),
          countProblem("approximateDataSubjects", draft.approximateDataSubjects, subjectsRejected),
          tagListProblem("personalDataCategories", draft.personalDataCategoriesText, t("personalDataCategories")),
          countProblem("approximateRecords", draft.approximateRecords, recordsRejected),
          validateOptionalLong("likelyConsequences", draft.likelyConsequences),
          validateOptionalLong("measuresTaken", draft.measuresTaken),
          validateOptionalLong("dpoContact", draft.dpoContact),
        ),
      };
    }
    if (target === "authority") {
      if (authorityNotified.kind === "invalid") {
        dates.authorityNotifiedAt = { part: authorityNotified.part, message: authorityNotified.message };
      } else if (authorityNotified.kind === "valid") {
        if (aware.kind !== "valid") {
          dates.authorityNotifiedAt = {
            part: "date",
            message: t("enterAwarenessTimeBeforeRecordingWhenThe"),
          };
        } else if (compareIsoInstants(authorityNotified.iso, aware.iso) < 0) {
          dates.authorityNotifiedAt = {
            part: "time",
            message: t("authorityNotificationTimeCannotBeEarlierThan"),
          };
        } else if (isInFuture(authorityNotified.iso)) {
          dates.authorityNotifiedAt = futureProblem();
        }
      }
      return {
        dates,
        problems: withProblems(
          {},
          validateAuthorityReasoning(),
          ...(draft.authorityNotificationDecision === "notify"
            ? [
              validateNotificationRef(draft.authorityNotificationRef),
              tagListProblem("phasedUpdateRefs", draft.phasedUpdateRefsText, t("phasedReferencesNoun")),
            ]
            : []),
          validateDelayReason(),
        ),
      };
    }
    if (subjectsNotified.kind === "invalid") {
      dates.dataSubjectsNotifiedAt = { part: subjectsNotified.part, message: subjectsNotified.message };
    } else if (subjectsNotified.kind === "valid" && isInFuture(subjectsNotified.iso)) {
      dates.dataSubjectsNotifiedAt = futureProblem();
    }
    return { dates, problems: withProblems({}, validateDataSubjectsReasoning()) };
  }

  const hasProblem = (check: StepCheck) => hasFieldProblems(check.problems) || Object.keys(check.dates).length > 0;

  /** Shows a step's problems on its fields and moves focus to the first. */
  function showProblems(check: StepCheck) {
    setProblems(check.problems);
    setDateProblems(check.dates);
    setFocusCount((count) => count + 1);
  }

  /**
   * Opens another step. Going forward first checks the step shown, as Continue does. A refusal of the last save stays
   * until the next save or an edit: its banner stays on every step, and the field it names shows it whenever its step
   * opens.
   */
  function goToStep(next: BreachStep) {
    if (write.busy || next === step) return;
    if (BREACH_STEPS.indexOf(next) > BREACH_STEPS.indexOf(step)) {
      const check = checkStep(step);
      if (hasProblem(check)) {
        showProblems(check);
        return;
      }
    }
    const held = refusalChecks(refusal, next);
    setProblems(held.problems);
    setDateProblems(held.dates);
    setStep(next);
  }

  function continueToNextStep() {
    const next = BREACH_STEPS[BREACH_STEPS.indexOf(step) + 1];
    if (next) goToStep(next);
  }

  /** Brings the form up to date after a refused save: what the person entered stays, and the changes are named. */
  function showSavedChanges(saved: IncidentDetail) {
    const next = buildBreachDraft(saved.breachAssessment);
    const count = (value: number | undefined) => (value === undefined ? t("notSet") : formatCount(value));
    const checked = (ids: readonly string[], items: typeof art33Items) => (
      items.filter((item) => ids.includes(item.id)).map((item) => item.label).join(", ") || t("none")
    );
    const fields: SavedField<BreachDraft>[] = [
      { key: "processingRole", label: t("processingRole"), show: (values) => PROCESSING_ROLE_LABELS[values.processingRole] },
      { key: "awareAt", label: t("awareness"), show: (values) => dateValue(values.awareAt) },
      { key: "processorControllerInformedAt", label: t("controllerInformed"), show: (values) => dateValue(values.processorControllerInformedAt) },
      { key: "breachTypes", label: t("affectedSecurityArea"), show: (values) => values.breachTypes.map((type) => BREACH_CIA_LABELS[type]).join(", ") || t("none") },
      { key: "riskToIndividuals", label: t("riskToPeople"), show: (values) => (values.riskToIndividuals ? BREACH_RISK_LABELS[values.riskToIndividuals] : t("notSet")) },
      { key: "dataSubjectCategoriesText", label: t("categoriesOfDataSubjects"), show: (values) => values.dataSubjectCategoriesText || t("notSet") },
      { key: "approximateDataSubjects", label: t("approximateDataSubjects"), show: (values) => count(values.approximateDataSubjects) },
      { key: "personalDataCategoriesText", label: t("categoriesOfPersonalDataRecords"), show: (values) => values.personalDataCategoriesText || t("notSet") },
      { key: "approximateRecords", label: t("approximatePersonalDataRecords"), show: (values) => count(values.approximateRecords) },
      { key: "likelyConsequences", label: t("likelyConsequences"), show: (values) => values.likelyConsequences || t("notSet") },
      { key: "measuresTaken", label: t("measuresTakenOrProposed"), show: (values) => values.measuresTaken || t("notSet") },
      { key: "dpoContact", label: t("dpoOrContactPoint"), show: (values) => values.dpoContact || t("notSet") },
      { key: "authorityNotificationDecision", label: t("authorityNotificationDecision"), show: (values) => NOTIFICATION_DECISION_LABELS[values.authorityNotificationDecision] },
      { key: "authorityDecisionReasoning", label: t("authorityDecisionReasoning"), show: (values) => values.authorityDecisionReasoning || t("notSet") },
      { key: "authorityNotifiedAt", label: t("authorityNotified"), show: (values) => dateValue(values.authorityNotifiedAt) },
      { key: "authorityNotificationRef", label: t("authorityNotificationReference"), show: (values) => values.authorityNotificationRef || t("notSet") },
      { key: "phasedUpdateRefsText", label: t("phasedUpdateReferences"), show: (values) => values.phasedUpdateRefsText || t("notSet") },
      { key: "delayReason", label: t("reasonForDelay"), show: (values) => values.delayReason || t("notSet") },
      { key: "art33Checklist", label: t("authorityNotificationChecklist"), show: (values) => checked(values.art33Checklist, art33Items) },
      { key: "dataSubjectsNotificationDecision", label: t("dataSubjectsNotificationDecision"), show: (values) => NOTIFICATION_DECISION_LABELS[values.dataSubjectsNotificationDecision] },
      { key: "dataSubjectsDecisionReasoning", label: t("dataSubjectsDecisionReasoning"), show: (values) => values.dataSubjectsDecisionReasoning || t("notSet") },
      { key: "dataSubjectsExemptionBasis", label: t("notificationExemption"), show: (values) => (values.dataSubjectsExemptionBasis ? ART34_EXEMPTION_LABELS[values.dataSubjectsExemptionBasis] : t("notSet")) },
      { key: "dataSubjectsNotifiedAt", label: t("dataSubjectsNotified"), show: (values) => dateValue(values.dataSubjectsNotifiedAt) },
      { key: "art34Checklist", label: t("dataSubjectNoticeChecklist"), show: (values) => checked(values.art34Checklist, art34Items) },
    ];
    const merged = mergeSavedChanges(opened, next, draft, fields);
    syncSavedIncident(saved);
    setIncident(saved);
    setOpened(next);
    setDraft(merged.draft);
    committedSubjects.current = { value: merged.draft.approximateDataSubjects, rejected: false };
    committedRecords.current = { value: merged.draft.approximateRecords, rejected: false };
    setSavedChanges(merged.changes);
  }

  function submit() {
    if (write.busy) return;
    setSavedChanges([]);
    // Every step is checked again: the first step with a problem opens with focus on the field.
    for (const target of BREACH_STEPS) {
      const check = checkStep(target);
      if (hasProblem(check)) {
        if (target !== step) setStep(target);
        showProblems(check);
        return;
      }
    }
    setProblems({});
    setDateProblems({});
    setRefusal(null);
    const { aware, controllerInformed, authorityNotified, subjectsNotified } = parsedDates();

    void write.run(
      (requestId, signal) => saveOverIncident(access, incident, (read) => updateBreachAssessment(
        access,
        read.id,
        requestId,
        {
          expectedUpdatedAt: read.breachAssessment?.updatedAt ?? null,
          ...(read.kind === "security" ? { flagAsBreach: true } : {}),
          processingRole: draft.processingRole,
          awareAt: aware.kind === "valid" ? aware.iso : null,
          breachTypes: [...draft.breachTypes],
          riskToIndividuals: draft.riskToIndividuals,
          dataSubjectCategories: parseTagList(draft.dataSubjectCategoriesText),
          approximateDataSubjects: draft.approximateDataSubjects ?? null,
          personalDataCategories: parseTagList(draft.personalDataCategoriesText),
          approximateRecords: draft.approximateRecords ?? null,
          likelyConsequences: trimText(draft.likelyConsequences) || null,
          measuresTaken: trimText(draft.measuresTaken) || null,
          dpoContact: trimText(draft.dpoContact) || null,
          processorControllerInformedAt: controllerInformed.kind === "valid" ? controllerInformed.iso : null,
          authorityNotificationDecision: draft.authorityNotificationDecision,
          authorityDecisionReasoning:
            draft.authorityNotificationDecision === "pending"
              ? null
              : trimText(draft.authorityDecisionReasoning) || null,
          authorityNotifiedAt: authorityNotified.kind === "valid" ? authorityNotified.iso : null,
          authorityNotificationRef:
            draft.authorityNotificationDecision === "notify"
              ? trimText(draft.authorityNotificationRef) || null
              : null,
          phasedUpdateRefs:
            draft.authorityNotificationDecision === "notify"
              ? parseTagList(draft.phasedUpdateRefsText)
              : [],
          delayReason: showDelayReason ? trimText(draft.delayReason) || null : null,
          dataSubjectsNotificationDecision: draft.dataSubjectsNotificationDecision,
          dataSubjectsDecisionReasoning:
            draft.dataSubjectsNotificationDecision === "pending"
              ? null
              : trimText(draft.dataSubjectsDecisionReasoning) || null,
          dataSubjectsNotifiedAt: subjectsNotified.kind === "valid" ? subjectsNotified.iso : null,
          dataSubjectsExemptionBasis:
            draft.dataSubjectsNotificationDecision === "not_required"
              ? draft.dataSubjectsExemptionBasis
              : null,
          art33Checklist: [...draft.art33Checklist],
          art34Checklist: [...draft.art34Checklist],
        },
        signal,
      ), (saved) => hasSavedChanges(opened, buildBreachDraft(saved.breachAssessment), BREACH_DRAFT_KEYS), signal),
      (response) => {
        syncSavedIncident(response.incident);
        onSaved(
          response.incident,
          upgradingFromSecurity ? t("personalDataBreachFlagged") : t("breachAssessmentSaved"),
        );
      },
      undefined,
      (failure) => {
        if (failure instanceof RecordChangedError) {
          showSavedChanges(failure.saved);
          return true;
        }
        // A refusal that names a field opens that field's step with the message on it; any other stays in the banner.
        const refused = refusalOf(failure, draft, showDelayReason);
        if (!refused) return false;
        setRefusal(refused);
        setStep(refused.step);
        showProblems(refusalChecks(refused, refused.step));
        return true;
      },
    );
  }

  const breachStep = (
    <>
      <FormSection title={t("awarenessClockAndRole")}>
      <RadioList
        label={t("processingRole")}
        labelTooltip={t("controllersNotifyAuthoritiesWithin72HoursProcessors")}
        value={draft.processingRole}
        onChange={(value) => {
          if ((BREACH_PROCESSING_ROLES as readonly string[]).includes(value)) {
            setDraft((current) => ({ ...current, processingRole: value as BreachProcessingRole }));
            clearDate("processorControllerInformedAt");
          }
        }}
        isDisabled={write.busy}
      >
        {BREACH_PROCESSING_ROLES.map((role) => (
          <RadioListItem key={role} value={role} label={PROCESSING_ROLE_LABELS[role]} />
        ))}
      </RadioList>

      <DateTimeField
        label={t("awareness")}
        description={t("breachConfirmed")}
        value={draft.awareAt}
        onChange={(value) => { setDraft((current) => ({ ...current, awareAt: value })); clearDate("awareAt"); clearDate("authorityNotifiedAt"); }}
        onBlur={() => blurDate("awareAt", t("awarenessTime"), draft.awareAt)}
        isOptional
        isDisabled={write.busy}
        error={dateProblems.awareAt ?? null}
      />

      <Facts
        placement="stack"
        items={[
          {
            label: t("label72HourDeadline"),
            value: effectiveDeadline ? (
              <Text><DateText value={effectiveDeadline} withTime /></Text>
            ) : (
              <Text color="secondary">{t("notSet")}</Text>
            ),
          },
          ...(incident.breachAssessment ? [{
            label: t("currentNotificationClock"),
            value: <BreachClockText breach={incident.breachAssessment} />,
          }] : []),
        ]}
      />

      {isProcessor && (
        <DateTimeField
          label={t("controllerInformed")}
          description={t("controllerNotified")}
          value={draft.processorControllerInformedAt}
          onChange={(value) => {
            setDraft((current) => ({ ...current, processorControllerInformedAt: value }));
            clearDate("processorControllerInformedAt");
          }}
          onBlur={() => blurDate("processorControllerInformedAt", t("controllerInformedTime"), draft.processorControllerInformedAt)}
          isOptional
          isDisabled={write.busy}
          error={dateProblems.processorControllerInformedAt ?? null}
        />
      )}

      <CheckboxList
        label={t("affectedSecurityArea")}
        value={draft.breachTypes}
        onChange={(values) => setDraft((current) => ({ ...current, breachTypes: values.filter(isCiaType) }))}
        isOptional
        isDisabled={write.busy}
      >
        {BREACH_CIA_TYPES.map((cia) => (
          <CheckboxListItem key={cia} value={cia} label={BREACH_CIA_LABELS[cia]} />
        ))}
      </CheckboxList>

      <Selector
        label={t("riskToPeople")}
        labelTooltip={t("riskToRightsAndFreedomsGDPRArt")}
        options={riskOptions}
        value={draft.riskToIndividuals}
        onChange={(value) => setDraft((current) => ({ ...current, riskToIndividuals: isRiskLevel(value) ? value : null }))}
        hasClear
        isOptional
        isDisabled={write.busy}
      />

      </FormSection>

      <FormSection title={t("affectedPeopleDataAndMitigation")}>
      <TextInput
        label={t("categoriesOfDataSubjects")}
        labelTooltip={t("commaSeparatedCategoriesSuchAsCustomersEmployees")}
        value={draft.dataSubjectCategoriesText}
        onChange={(value) => {
          setDraft((current) => ({ ...current, dataSubjectCategoriesText: value }));
          clearField("dataSubjectCategories");
        }}
        onBlur={() => {
          if (draft.dataSubjectCategoriesText.trim()) {
            const next = tagListProblem("dataSubjectCategories", draft.dataSubjectCategoriesText, t("dataSubjectCategories"));
            setProblems((current) => withProblems(current, next));
          }
        }}
        isOptional
        isDisabled={write.busy}
        status={fieldStatus(problems, "dataSubjectCategories")}
      />

      <NumberInput
        label={t("approximateDataSubjects")}
        value={draft.approximateDataSubjects}
        min={0}
        isIntegerOnly
        isOptional
        isDisabled={write.busy}
        onChange={(value) => {
          committedSubjects.current.value = value ?? undefined;
          setDraft((current) => ({ ...current, approximateDataSubjects: value ?? undefined }));
          clearField("approximateDataSubjects");
        }}
        onEntryErrorChange={(entry) => {
          committedSubjects.current.rejected = entry !== null;
          setSubjectsRejected(entry !== null);
          if (entry === null) clearField("approximateDataSubjects");
        }}
        onBlur={() => {
          const { value, rejected } = committedSubjects.current;
          if (value !== undefined || rejected) {
            const next = countProblem("approximateDataSubjects", value, rejected);
            setProblems((current) => withProblems(current, next));
          }
        }}
        status={fieldStatus(problems, "approximateDataSubjects")}
      />

      <TextInput
        label={t("categoriesOfPersonalDataRecords")}
        labelTooltip={t("commaSeparatedCategoriesSuchAsNamesEmail")}
        value={draft.personalDataCategoriesText}
        onChange={(value) => {
          setDraft((current) => ({ ...current, personalDataCategoriesText: value }));
          clearField("personalDataCategories");
        }}
        onBlur={() => {
          if (draft.personalDataCategoriesText.trim()) {
            const next = tagListProblem("personalDataCategories", draft.personalDataCategoriesText, t("personalDataCategories"));
            setProblems((current) => withProblems(current, next));
          }
        }}
        isOptional
        isDisabled={write.busy}
        status={fieldStatus(problems, "personalDataCategories")}
      />

      <NumberInput
        label={t("approximatePersonalDataRecords")}
        value={draft.approximateRecords}
        min={0}
        isIntegerOnly
        isOptional
        isDisabled={write.busy}
        onChange={(value) => {
          committedRecords.current.value = value ?? undefined;
          setDraft((current) => ({ ...current, approximateRecords: value ?? undefined }));
          clearField("approximateRecords");
        }}
        onEntryErrorChange={(entry) => {
          committedRecords.current.rejected = entry !== null;
          setRecordsRejected(entry !== null);
          if (entry === null) clearField("approximateRecords");
        }}
        onBlur={() => {
          const { value, rejected } = committedRecords.current;
          if (value !== undefined || rejected) {
            const next = countProblem("approximateRecords", value, rejected);
            setProblems((current) => withProblems(current, next));
          }
        }}
        status={fieldStatus(problems, "approximateRecords")}
      />

      <TextArea
        label={t("likelyConsequences")}
        labelTooltip={t("anticipatedEffectsOnAffectedPeopleGDPRArt")}
        value={draft.likelyConsequences}
        onChange={(value) => { setDraft((current) => ({ ...current, likelyConsequences: value })); clearField("likelyConsequences"); }}
        onBlur={() => {
          if (draft.likelyConsequences.trim()) {
            const next = validateOptionalLong("likelyConsequences", draft.likelyConsequences);
            setProblems((current) => withProblems(current, next));
          }
        }}
        rows={3}
        maxLength={MAX_TEXT_CHARS}
        isOptional
        isDisabled={write.busy}
        status={fieldStatus(problems, "likelyConsequences")}
      />

      <TextArea
        label={t("measuresTakenOrProposed")}
        labelTooltip={t("stepsTakenToAddressTheBreachAnd")}
        value={draft.measuresTaken}
        onChange={(value) => { setDraft((current) => ({ ...current, measuresTaken: value })); clearField("measuresTaken"); }}
        onBlur={() => {
          if (draft.measuresTaken.trim()) {
            const next = validateOptionalLong("measuresTaken", draft.measuresTaken);
            setProblems((current) => withProblems(current, next));
          }
        }}
        rows={3}
        maxLength={MAX_TEXT_CHARS}
        isOptional
        isDisabled={write.busy}
        status={fieldStatus(problems, "measuresTaken")}
      />

      <TextInput
        label={t("dpoOrContactPoint")}
        labelTooltip={t("contactNameAndDetailsForQuestionsGDPR")}
        value={draft.dpoContact}
        onChange={(value) => { setDraft((current) => ({ ...current, dpoContact: value })); clearField("dpoContact"); }}
        onBlur={() => {
          if (draft.dpoContact.trim()) {
            const next = validateOptionalLong("dpoContact", draft.dpoContact);
            setProblems((current) => withProblems(current, next));
          }
        }}
        isOptional
        isDisabled={write.busy}
        status={fieldStatus(problems, "dpoContact")}
      />
      </FormSection>
    </>
  );

  const authorityStep = (
    <>
      <FormSection title={t("decision")}>
      <RadioList
        label={t("authorityNotificationDecision")}
        labelTooltip={t("requiredBeforeClosingReasoningIsRecordedEven")}
        value={draft.authorityNotificationDecision}
        onChange={(value) => {
          if ((NOTIFICATION_DECISIONS as readonly string[]).includes(value)) {
            setDraft((current) => ({ ...current, authorityNotificationDecision: value as NotificationDecision }));
            clearField("authorityDecisionReasoning");
            clearField("delayReason");
            clearDate("authorityNotifiedAt");
          }
        }}
        isDisabled={write.busy}
      >
        {NOTIFICATION_DECISIONS.map((decision) => (
          <RadioListItem key={decision} value={decision} label={NOTIFICATION_DECISION_LABELS[decision]} />
        ))}
      </RadioList>

      <LastDecided
        by={incident.breachAssessment?.authorityDecidedBy ?? null}
        at={incident.breachAssessment?.authorityDecidedAt ?? null}
      />

      {draft.authorityNotificationDecision !== "pending" && (
        <TextArea
          label={t("authorityDecisionReasoning")}
          labelTooltip={t("whyNotificationIsRequiredOrWhyRisk")}
          value={draft.authorityDecisionReasoning}
          onChange={(value) => {
            setDraft((current) => ({ ...current, authorityDecisionReasoning: value }));
            clearField("authorityDecisionReasoning");
          }}
          onBlur={() => {
            const next = validateAuthorityReasoning();
            setProblems((current) => withProblems(current, next));
          }}
          rows={3}
          maxLength={MAX_TEXT_CHARS}
          isDisabled={write.busy}
          status={fieldStatus(problems, "authorityDecisionReasoning")}
        />
      )}

      {draft.authorityNotificationDecision === "notify" && (
        <>
          <DateTimeField
            label={t("authorityNotified")}
            description={t("authoritySubmitted")}
            value={draft.authorityNotifiedAt}
            onChange={(value) => {
              setDraft((current) => ({ ...current, authorityNotifiedAt: value }));
              clearDate("authorityNotifiedAt");
              clearField("delayReason");
            }}
            onBlur={() => blurDate("authorityNotifiedAt", t("authorityNotifiedTime"), draft.authorityNotifiedAt)}
            isOptional
            isDisabled={write.busy}
            error={dateProblems.authorityNotifiedAt ?? null}
          />

          <TextInput
            label={t("authorityNotificationReference")}
            labelTooltip={t("caseOrSubmissionReferenceReturnedByThe")}
            value={draft.authorityNotificationRef}
            onChange={(value) => {
              setDraft((current) => ({ ...current, authorityNotificationRef: value }));
              clearField("authorityNotificationRef");
            }}
            onBlur={() => {
              if (draft.authorityNotificationRef.trim()) {
                const next = validateNotificationRef(draft.authorityNotificationRef);
                setProblems((current) => withProblems(current, next));
              }
            }}
            isOptional
            isDisabled={write.busy}
            status={fieldStatus(problems, "authorityNotificationRef")}
          />

          <TextInput
            label={t("phasedUpdateReferences")}
            labelTooltip={t("commaSeparatedReferencesForFollowUpFilings")}
            value={draft.phasedUpdateRefsText}
            onChange={(value) => {
              setDraft((current) => ({ ...current, phasedUpdateRefsText: value }));
              clearField("phasedUpdateRefs");
            }}
            onBlur={() => {
              if (draft.phasedUpdateRefsText.trim()) {
                const next = tagListProblem("phasedUpdateRefs", draft.phasedUpdateRefsText, t("phasedReferencesNoun"));
                setProblems((current) => withProblems(current, next));
              }
            }}
            isOptional
            isDisabled={write.busy}
            status={fieldStatus(problems, "phasedUpdateRefs")}
          />
        </>
      )}

      {isNotifiedLate && (
        <Banner
          status="warning"
          title={t("authorityNotificationIsPastThe72Hour")}
          description={t("writtenReasonsForTheDelayAreRequired")}
        />
      )}

      {showDelayReason && (
        <TextArea
          label={t("reasonForDelay")}
          labelTooltip={t("requiredWhenAuthorityNotificationIsMoreThan")}
          value={draft.delayReason}
          onChange={(value) => { setDraft((current) => ({ ...current, delayReason: value })); clearField("delayReason"); }}
          onBlur={() => {
            const next = validateDelayReason();
            setProblems((current) => withProblems(current, next));
          }}
          rows={3}
          maxLength={MAX_TEXT_CHARS}
          isOptional={!isNotifiedLate}
          isDisabled={write.busy}
          status={fieldStatus(problems, "delayReason")}
        />
      )}

      </FormSection>

      <FormSection title={t("checklist")}>
      <CheckboxList
        label={t("authorityNotificationChecklist")}
        description={t("gdprArt33")}
        value={draft.art33Checklist}
        onChange={(values) => setDraft((current) => ({ ...current, art33Checklist: values }))}
        isOptional
        isDisabled={write.busy}
      >
        {art33Items.map((item) => (
          <CheckboxListItem
            key={item.id}
            value={item.id}
            align="first-line"
            label={<Text as="span">{item.label}</Text>}
            description={<Text type="supporting">{item.citation}</Text>}
          />
        ))}
      </CheckboxList>
      </FormSection>
    </>
  );

  const subjectsStep = (
    <>
      <FormSection title={t("decision")}>
      <RadioList
        label={t("dataSubjectsNotificationDecision")}
        labelTooltip={t("requiredBeforeClosingNotifyWithoutUndueDelay")}
        value={draft.dataSubjectsNotificationDecision}
        onChange={(value) => {
          if ((NOTIFICATION_DECISIONS as readonly string[]).includes(value)) {
            setDraft((current) => ({ ...current, dataSubjectsNotificationDecision: value as NotificationDecision }));
            clearField("dataSubjectsDecisionReasoning");
            clearDate("dataSubjectsNotifiedAt");
          }
        }}
        isDisabled={write.busy}
      >
        {NOTIFICATION_DECISIONS.map((decision) => (
          <RadioListItem key={decision} value={decision} label={NOTIFICATION_DECISION_LABELS[decision]} />
        ))}
      </RadioList>

      <LastDecided
        by={incident.breachAssessment?.dataSubjectsDecidedBy ?? null}
        at={incident.breachAssessment?.dataSubjectsDecidedAt ?? null}
      />

      {draft.dataSubjectsNotificationDecision !== "pending" && (
        <TextArea
          label={t("dataSubjectsDecisionReasoning")}
          labelTooltip={t("whyPeopleMustBeNotifiedOrWhy")}
          value={draft.dataSubjectsDecisionReasoning}
          onChange={(value) => {
            setDraft((current) => ({ ...current, dataSubjectsDecisionReasoning: value }));
            clearField("dataSubjectsDecisionReasoning");
          }}
          onBlur={() => {
            const next = validateDataSubjectsReasoning();
            setProblems((current) => withProblems(current, next));
          }}
          rows={3}
          maxLength={MAX_TEXT_CHARS}
          isDisabled={write.busy}
          status={fieldStatus(problems, "dataSubjectsDecisionReasoning")}
        />
      )}

      {draft.dataSubjectsNotificationDecision === "not_required" && (
        <Selector
          label={t("notificationExemption")}
          labelTooltip={t("basisForNotNotifyingAffectedPeopleDespite")}
          options={exemptionOptions}
          value={draft.dataSubjectsExemptionBasis}
          onChange={(value) => setDraft((current) => ({
            ...current,
            dataSubjectsExemptionBasis: isExemptionBasis(value) ? value : null,
          }))}
          hasClear
          isOptional
          isDisabled={write.busy}
        />
      )}

      {draft.dataSubjectsNotificationDecision === "notify" && (
        <DateTimeField
          label={t("dataSubjectsNotified")}
          description={t("peopleInformed")}
          value={draft.dataSubjectsNotifiedAt}
          onChange={(value) => {
            setDraft((current) => ({ ...current, dataSubjectsNotifiedAt: value }));
            clearDate("dataSubjectsNotifiedAt");
          }}
          onBlur={() => blurDate("dataSubjectsNotifiedAt", t("dataSubjectsNotifiedTime"), draft.dataSubjectsNotifiedAt)}
          isOptional
          isDisabled={write.busy}
          error={dateProblems.dataSubjectsNotifiedAt ?? null}
        />
      )}

      </FormSection>

      <FormSection title={t("checklist")}>
      <CheckboxList
        label={t("dataSubjectNoticeChecklist")}
        description={t("gdprArt34")}
        value={draft.art34Checklist}
        onChange={(values) => setDraft((current) => ({ ...current, art34Checklist: values }))}
        isOptional
        isDisabled={write.busy}
      >
        {art34Items.map((item) => (
          <CheckboxListItem
            key={item.id}
            value={item.id}
            align="first-line"
            label={<Text as="span">{item.label}</Text>}
            description={<Text type="supporting">{item.citation}</Text>}
          />
        ))}
      </CheckboxList>
      </FormSection>
    </>
  );

  return (
    <FormDrawer
      cancelLabel={t("cancel")}
      isOpen={isOpen}
      title={upgradingFromSecurity ? t("flagPersonalDataBreach") : t("breachAssessment")}
      subtitle={incident.reference}
      size="wide"
      backLabel={t("back")}
      stepKey={step}
      onClose={onClose}
      onSubmit={lastStep ? submit : continueToNextStep}
      submitLabel={lastStep ? submitLabel : t("continue")}
      isSubmitting={write.busy}
      isDirty={isDirty}
      error={write.error || undefined}
      onFormChange={write.clearError}
      formRef={formRef}
      onBack={step !== "breach" ? () => goToStep(BREACH_STEPS[BREACH_STEPS.indexOf(step) - 1] ?? "breach") : undefined}
    >
      <FormDrawerHeaderContent>
        <BreachStepper step={step} isBusy={write.busy} onStep={goToStep} />
      </FormDrawerHeaderContent>
      {savedChanges.length > 0 && (
        <SavedChangesNotice
          changes={savedChanges}
          // The incident names its last editor; that is the assessment's too only when both were written together.
          lastChange={incident.breachAssessment?.updatedAt === incident.updatedAt
            ? { by: incident.updatedBy, at: incident.updatedAt }
            : undefined}
        />
      )}
      <ContentStack containerRef={stepContainer}>
        <VisuallyHidden as="h3" ref={stepHeading} tabIndex={-1}>
          {BREACH_STEP_LABELS[step]}
        </VisuallyHidden>
        {step === "breach" ? breachStep : step === "authority" ? authorityStep : subjectsStep}
      </ContentStack>
    </FormDrawer>
  );
}
