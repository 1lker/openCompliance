import { Banner } from "@astryxdesign/core/Banner";
import { CheckboxList, CheckboxListItem } from "@astryxdesign/core/CheckboxList";
import { Divider } from "@astryxdesign/core/Divider";
import { Heading } from "@astryxdesign/core/Heading";
import { NumberInput } from "@astryxdesign/core/NumberInput";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { Selector } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useEffect, useId, useMemo, useRef, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../../api";
import { DateText } from "../../ui/DateText";
import { fieldStatus, type FieldProblem } from "../../ui/feedback";
import { Facts, InlineRow } from "../../ui/layout";
import { FormDrawer } from "../../ui/overlay/FormDrawer";
import { OverlayPresence, useOverlayPresence } from "../../ui/overlay/OverlayPresence";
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
  isValidOptionalText,
  isValidIncidentText,
  MAX_LINKED_SELECTIONS,
  MAX_TEXT_CHARS,
  MAX_TITLE_CHARS,
  parseTagList,
  trimText,
  useIncidentWrite,
} from "./formHelpers";
import {
  addHoursUtc,
  compareIsoInstants,
  isoToDraft,
  parseUtcDateTime,
  sameDateTimeDraft,
  UtcDateTimeField,
  type UtcDateTimeDraft,
} from "./UtcDateTimeField";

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
  label: BREACH_RISK_LABELS[value],
}));

const exemptionOptions = ART34_EXEMPTION_BASES.map((value) => ({
  value,
  label: ART34_EXEMPTION_LABELS[value],
}));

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
    return { field, message: "Enter a non-negative whole number." };
  }
  if (value === undefined) return null;
  if (!Number.isSafeInteger(value) || value < 0) {
    return { field, message: "Enter a non-negative whole number." };
  }
  return null;
}

function tagListProblem(
  field: "dataSubjectCategories" | "personalDataCategories" | "phasedUpdateRefs",
  raw: string,
  noun: string,
): FieldProblem<BreachField> | null {
  if (raw.includes("\0")) {
    return { field, message: `Enter valid ${noun}.` };
  }
  const items = parseTagList(raw);
  if (items.length > MAX_LINKED_SELECTIONS) {
    return { field, message: `Enter at most ${MAX_LINKED_SELECTIONS} ${noun}.` };
  }
  if (items.some((item) => charCount(item) > MAX_TITLE_CHARS)) {
    return { field, message: `Keep each entry to ${MAX_TITLE_CHARS} characters or fewer.` };
  }
  return null;
}

/**
 * Wide FormDrawer for flagging a security incident as a personal data breach and recording
 * the full GDPR Art. 33 / Art. 34 assessment, 72-hour deadline, decisions, and delay justification.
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
  incident,
  settings,
  onClose,
  onSaved,
  onAccessChange,
}: BreachAssessmentDrawerProps) {
  const { isOpen: effectiveOpen } = useOverlayPresence(isOpen);
  const [opened, setOpened] = useState<BreachDraft>(() => buildBreachDraft(incident.breachAssessment));
  const [draft, setDraft] = useState<BreachDraft>(opened);
  const [subjectsRejected, setSubjectsRejected] = useState(false);
  const [recordsRejected, setRecordsRejected] = useState(false);
  const committedSubjects = useRef<{ value: number | undefined; rejected: boolean }>({ value: undefined, rejected: false });
  const committedRecords = useRef<{ value: number | undefined; rejected: boolean }>({ value: undefined, rejected: false });
  const [problem, setProblem] = useState<FieldProblem<BreachField> | null>(null);
  const [dateProblems, setDateProblems] = useState<{
    awareAt?: DateFieldError;
    processorControllerInformedAt?: DateFieldError;
    authorityNotifiedAt?: DateFieldError;
    dataSubjectsNotifiedAt?: DateFieldError;
  }>({});
  const [focusCount, setFocusCount] = useState(0);
  const formRef = useRef<HTMLFormElement>(null);
  const scopeHeadingId = useId();
  const impactHeadingId = useId();
  const authorityHeadingId = useId();
  const subjectsHeadingId = useId();
  const checklistHeadingId = useId();
  const write = useIncidentWrite(onAccessChange);
  const { syncSavedIncident } = useIncidentCacheSync(access);

  useEffect(() => {
    if (!effectiveOpen) return;
    const next = buildBreachDraft(incident.breachAssessment);
    setOpened(next);
    setDraft(next);
    setSubjectsRejected(false);
    setRecordsRejected(false);
    committedSubjects.current = { value: next.approximateDataSubjects, rejected: false };
    committedRecords.current = { value: next.approximateRecords, rejected: false };
    setProblem(null);
    setDateProblems({});
    write.clearError();
  }, [incident.breachAssessment, incident.id, effectiveOpen]);

  useEffect(() => {
    if (focusCount > 0) focusFirstInvalid(formRef);
  }, [focusCount]);

  const art33Items = settings?.art33Checklist.length ? settings.art33Checklist : DEFAULT_ART33_CHECKLIST;
  const art34Items = settings?.art34Checklist.length ? settings.art34Checklist : DEFAULT_ART34_CHECKLIST;
  const isProcessor = draft.processingRole === "processor" || draft.processingRole === "both";
  const upgradingFromSecurity = incident.kind === "security";

  const parsedAware = useMemo(
    () => parseUtcDateTime(draft.awareAt, "Awareness time", false),
    [draft.awareAt],
  );
  const parsedAuthorityNotified = useMemo(
    () => (draft.authorityNotificationDecision === "notify"
      ? parseUtcDateTime(draft.authorityNotifiedAt, "Authority notified time", false)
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
    if (problem?.field === field) setProblem(null);
  }

  function clearDate(field: keyof typeof dateProblems) {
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
        message: "Enter written reasoning for the supervisory authority notification decision.",
      };
  }

  function validateDelayReason(): FieldProblem<BreachField> | null {
    if (isNotifiedLate) {
      return isValidIncidentText(draft.delayReason, MAX_TEXT_CHARS)
        ? null
        : {
          field: "delayReason",
          message: "Enter written reasons for the delay when notification is past the 72-hour deadline.",
        };
    }
    return isValidOptionalText(draft.delayReason, MAX_TEXT_CHARS)
      ? null
      : {
        field: "delayReason",
        message: `Use up to ${MAX_TEXT_CHARS.toLocaleString("en")} characters.`,
      };
  }

  function validateDataSubjectsReasoning(): FieldProblem<BreachField> | null {
    if (draft.dataSubjectsNotificationDecision === "pending") return null;
    return isValidIncidentText(draft.dataSubjectsDecisionReasoning, MAX_TEXT_CHARS)
      ? null
      : {
        field: "dataSubjectsDecisionReasoning",
        message: "Enter written reasoning for the data subject notification decision.",
      };
  }

  function validateOptionalLong(
    field: "likelyConsequences" | "measuresTaken" | "dpoContact",
    value: string,
  ): FieldProblem<BreachField> | null {
    return isValidOptionalText(value, MAX_TEXT_CHARS)
      ? null
      : { field, message: `Use up to ${MAX_TEXT_CHARS.toLocaleString("en")} characters.` };
  }

  function validateNotificationRef(value: string): FieldProblem<BreachField> | null {
    return isValidOptionalText(value, MAX_TITLE_CHARS)
      ? null
      : { field: "authorityNotificationRef", message: `Use up to ${MAX_TITLE_CHARS} characters.` };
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

  function submit() {
    if (write.busy) return;
    const aware = parseUtcDateTime(draft.awareAt, "Awareness time", false);
    const controllerInformed = isProcessor
      ? parseUtcDateTime(draft.processorControllerInformedAt, "Controller informed time", false)
      : { kind: "empty" as const };
    const authorityNotified = draft.authorityNotificationDecision === "notify"
      ? parseUtcDateTime(draft.authorityNotifiedAt, "Authority notified time", false)
      : { kind: "empty" as const };
    const subjectsNotified = draft.dataSubjectsNotificationDecision === "notify"
      ? parseUtcDateTime(draft.dataSubjectsNotifiedAt, "Data subjects notified time", false)
      : { kind: "empty" as const };

    const nextDates: {
      awareAt?: DateFieldError;
      processorControllerInformedAt?: DateFieldError;
      authorityNotifiedAt?: DateFieldError;
      dataSubjectsNotifiedAt?: DateFieldError;
    } = {};

    if (aware.kind === "invalid") nextDates.awareAt = { part: aware.part, message: aware.message };
    if (controllerInformed.kind === "invalid") {
      nextDates.processorControllerInformedAt = { part: controllerInformed.part, message: controllerInformed.message };
    }
    if (authorityNotified.kind === "invalid") {
      nextDates.authorityNotifiedAt = { part: authorityNotified.part, message: authorityNotified.message };
    } else if (authorityNotified.kind === "valid") {
      if (aware.kind !== "valid") {
        nextDates.authorityNotifiedAt = {
          part: "date",
          message: "Enter awareness time before recording when the authority was notified.",
        };
      } else if (compareIsoInstants(authorityNotified.iso, aware.iso) < 0) {
        nextDates.authorityNotifiedAt = {
          part: "time",
          message: "Authority notification time cannot be earlier than awareness time.",
        };
      }
    }
    if (subjectsNotified.kind === "invalid") {
      nextDates.dataSubjectsNotifiedAt = { part: subjectsNotified.part, message: subjectsNotified.message };
    }

    const firstProblem =
      tagListProblem("dataSubjectCategories", draft.dataSubjectCategoriesText, "data subject categories")
      ?? countProblem("approximateDataSubjects", draft.approximateDataSubjects, subjectsRejected)
      ?? tagListProblem("personalDataCategories", draft.personalDataCategoriesText, "personal data categories")
      ?? countProblem("approximateRecords", draft.approximateRecords, recordsRejected)
      ?? validateOptionalLong("likelyConsequences", draft.likelyConsequences)
      ?? validateOptionalLong("measuresTaken", draft.measuresTaken)
      ?? validateOptionalLong("dpoContact", draft.dpoContact)
      ?? validateAuthorityReasoning()
      ?? (draft.authorityNotificationDecision === "notify"
        ? (
          validateNotificationRef(draft.authorityNotificationRef)
          ?? tagListProblem("phasedUpdateRefs", draft.phasedUpdateRefsText, "phased update references")
        )
        : null)
      ?? validateDelayReason()
      ?? validateDataSubjectsReasoning();

    setProblem(firstProblem);
    setDateProblems(nextDates);

    if (firstProblem || Object.keys(nextDates).length > 0) {
      setFocusCount((count) => count + 1);
      return;
    }

    void write.run(
      (requestId, signal) => updateBreachAssessment(
        access,
        incident.id,
        requestId,
        {
          ...(upgradingFromSecurity ? { flagAsBreach: true } : {}),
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
      ),
      (response) => {
        syncSavedIncident(response.incident);
        onSaved(
          response.incident,
          upgradingFromSecurity ? "Personal data breach flagged." : "Breach assessment saved.",
        );
      },
    );
  }

  return (
    <FormDrawer
      isOpen={isOpen}
      title={upgradingFromSecurity ? "Flag personal data breach" : "Breach assessment"}
      subtitle={
        upgradingFromSecurity
          ? `${incident.reference} · Flags personal data impact and starts GDPR Art. 33 / Art. 34 tracking.`
          : `${incident.reference} · GDPR Art. 33 and Art. 34 assessment and notification record.`
      }
      size="wide"
      onClose={onClose}
      onSubmit={submit}
      submitLabel={upgradingFromSecurity ? "Flag breach" : "Save assessment"}
      isSubmitting={write.busy}
      isDirty={isDirty}
      error={write.error || undefined}
      onFormChange={write.clearError}
      formRef={formRef}
    >
      <Heading id={scopeHeadingId} level={3} accessibilityLevel={2}>
        Awareness clock and role
      </Heading>

      <RadioList
        label="Processing role"
        description="Controllers notify supervisory authorities within 72 hours (Art. 33(1)); processors notify controllers without undue delay (Art. 33(2))."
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

      <UtcDateTimeField
        label="Awareness"
        description="UTC time the organisation had reasonable certainty a personal data breach occurred. Sets the 72-hour GDPR Art. 33(1) deadline."
        value={draft.awareAt}
        onChange={(value) => { setDraft((current) => ({ ...current, awareAt: value })); clearDate("awareAt"); clearDate("authorityNotifiedAt"); }}
        onBlur={() => blurDate("awareAt", "Awareness time", draft.awareAt)}
        isOptional
        isDisabled={write.busy}
        error={dateProblems.awareAt ?? null}
      />

      <Facts
        placement="stack"
        items={[
          {
            label: "72-hour statutory deadline (GDPR Art. 33(1))",
            value: effectiveDeadline ? (
              <Text><DateText value={effectiveDeadline} withTime /></Text>
            ) : (
              <Text color="secondary">Enter awareness time to compute the 72-hour deadline</Text>
            ),
          },
          ...(incident.breachAssessment ? [{
            label: "Current notification clock",
            value: <BreachClockText breach={incident.breachAssessment} />,
          }] : []),
        ]}
      />

      {isProcessor && (
        <UtcDateTimeField
          label="Controller informed"
          description="UTC time the controller was notified without undue delay (GDPR Art. 33(2))."
          value={draft.processorControllerInformedAt}
          onChange={(value) => {
            setDraft((current) => ({ ...current, processorControllerInformedAt: value }));
            clearDate("processorControllerInformedAt");
          }}
          onBlur={() => blurDate("processorControllerInformedAt", "Controller informed time", draft.processorControllerInformedAt)}
          isOptional
          isDisabled={write.busy}
          error={dateProblems.processorControllerInformedAt ?? null}
        />
      )}

      <CheckboxList
        label="Breach classification (CIA)"
        description="Select every security property affected."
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
        label="Risk to natural persons"
        description="Assessment of risk to rights and freedoms of affected individuals."
        options={riskOptions}
        value={draft.riskToIndividuals}
        onChange={(value) => setDraft((current) => ({ ...current, riskToIndividuals: isRiskLevel(value) ? value : null }))}
        hasClear
        isOptional
        isDisabled={write.busy}
      />

      <Divider />
      <Heading id={impactHeadingId} level={3} accessibilityLevel={2}>
        Affected data and mitigation (GDPR Art. 33(3) and Art. 33(5))
      </Heading>

      <TextInput
        label="Categories of data subjects"
        description="Comma-separated categories, such as Customers, Employees, Contractors."
        value={draft.dataSubjectCategoriesText}
        onChange={(value) => {
          setDraft((current) => ({ ...current, dataSubjectCategoriesText: value }));
          clearField("dataSubjectCategories");
        }}
        onBlur={() => {
          if (draft.dataSubjectCategoriesText.trim()) {
            const next = tagListProblem("dataSubjectCategories", draft.dataSubjectCategoriesText, "data subject categories");
            if (next) setProblem((current) => current ?? next);
          }
        }}
        isOptional
        isDisabled={write.busy}
        status={fieldStatus(problem, "dataSubjectCategories")}
      />

      <NumberInput
        label="Approximate data subjects"
        description="Approximate number of affected individuals."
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
            if (next) setProblem((current) => current ?? next);
          }
        }}
        status={fieldStatus(problem, "approximateDataSubjects")}
      />

      <TextInput
        label="Categories of personal data records"
        description="Comma-separated categories, such as Names, Email addresses, Billing records."
        value={draft.personalDataCategoriesText}
        onChange={(value) => {
          setDraft((current) => ({ ...current, personalDataCategoriesText: value }));
          clearField("personalDataCategories");
        }}
        onBlur={() => {
          if (draft.personalDataCategoriesText.trim()) {
            const next = tagListProblem("personalDataCategories", draft.personalDataCategoriesText, "personal data categories");
            if (next) setProblem((current) => current ?? next);
          }
        }}
        isOptional
        isDisabled={write.busy}
        status={fieldStatus(problem, "personalDataCategories")}
      />

      <NumberInput
        label="Approximate personal data records"
        description="Approximate number of personal data records concerned."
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
            if (next) setProblem((current) => current ?? next);
          }
        }}
        status={fieldStatus(problem, "approximateRecords")}
      />

      <TextArea
        label="Likely consequences"
        description="Anticipated effects on affected individuals (GDPR Art. 33(3)(c))."
        value={draft.likelyConsequences}
        onChange={(value) => { setDraft((current) => ({ ...current, likelyConsequences: value })); clearField("likelyConsequences"); }}
        onBlur={() => {
          if (draft.likelyConsequences.trim()) {
            const next = validateOptionalLong("likelyConsequences", draft.likelyConsequences);
            if (next) setProblem((current) => current ?? next);
          }
        }}
        rows={3}
        maxLength={MAX_TEXT_CHARS}
        isOptional
        isDisabled={write.busy}
        status={fieldStatus(problem, "likelyConsequences")}
      />

      <TextArea
        label="Measures taken or proposed"
        description="Steps taken to address the breach and mitigate adverse effects (GDPR Art. 33(3)(d))."
        value={draft.measuresTaken}
        onChange={(value) => { setDraft((current) => ({ ...current, measuresTaken: value })); clearField("measuresTaken"); }}
        onBlur={() => {
          if (draft.measuresTaken.trim()) {
            const next = validateOptionalLong("measuresTaken", draft.measuresTaken);
            if (next) setProblem((current) => current ?? next);
          }
        }}
        rows={3}
        maxLength={MAX_TEXT_CHARS}
        isOptional
        isDisabled={write.busy}
        status={fieldStatus(problem, "measuresTaken")}
      />

      <TextInput
        label="DPO or contact point"
        description="Name and contact details where more information can be obtained (GDPR Art. 33(3)(b))."
        value={draft.dpoContact}
        onChange={(value) => { setDraft((current) => ({ ...current, dpoContact: value })); clearField("dpoContact"); }}
        onBlur={() => {
          if (draft.dpoContact.trim()) {
            const next = validateOptionalLong("dpoContact", draft.dpoContact);
            if (next) setProblem((current) => current ?? next);
          }
        }}
        isOptional
        isDisabled={write.busy}
        status={fieldStatus(problem, "dpoContact")}
      />

      <Divider />
      <Heading id={authorityHeadingId} level={3} accessibilityLevel={2}>
        Supervisory authority notification (GDPR Art. 33)
      </Heading>

      <RadioList
        label="Authority notification decision"
        description="Required before closing this personal data breach. Written reasoning is logged under GDPR Art. 33(5) even when not notifying."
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

      {incident.breachAssessment?.authorityDecidedBy && (
        <InlineRow>
          <Text type="supporting" color="secondary">Last decided by</Text>
          <Person person={incident.breachAssessment.authorityDecidedBy} inline />
          {incident.breachAssessment.authorityDecidedAt && (
            <Text type="supporting" color="secondary">
              · <DateText value={incident.breachAssessment.authorityDecidedAt} withTime />
            </Text>
          )}
        </InlineRow>
      )}

      {draft.authorityNotificationDecision !== "pending" && (
        <TextArea
          label="Authority decision reasoning"
          description="Explain why authority notification is required or why risk to individuals is unlikely (GDPR Art. 33(5))."
          value={draft.authorityDecisionReasoning}
          onChange={(value) => {
            setDraft((current) => ({ ...current, authorityDecisionReasoning: value }));
            clearField("authorityDecisionReasoning");
          }}
          onBlur={() => {
            const next = validateAuthorityReasoning();
            if (next) setProblem((current) => current ?? next);
          }}
          rows={3}
          maxLength={MAX_TEXT_CHARS}
          isDisabled={write.busy}
          status={fieldStatus(problem, "authorityDecisionReasoning")}
        />
      )}

      {draft.authorityNotificationDecision === "notify" && (
        <>
          <UtcDateTimeField
            label="Authority notified"
            description="UTC timestamp when the supervisory authority filing was submitted."
            value={draft.authorityNotifiedAt}
            onChange={(value) => {
              setDraft((current) => ({ ...current, authorityNotifiedAt: value }));
              clearDate("authorityNotifiedAt");
              clearField("delayReason");
            }}
            onBlur={() => blurDate("authorityNotifiedAt", "Authority notified time", draft.authorityNotifiedAt)}
            isOptional
            isDisabled={write.busy}
            error={dateProblems.authorityNotifiedAt ?? null}
          />

          <TextInput
            label="Authority notification reference"
            description="Case or submission reference returned by the supervisory authority."
            value={draft.authorityNotificationRef}
            onChange={(value) => {
              setDraft((current) => ({ ...current, authorityNotificationRef: value }));
              clearField("authorityNotificationRef");
            }}
            onBlur={() => {
              if (draft.authorityNotificationRef.trim()) {
                const next = validateNotificationRef(draft.authorityNotificationRef);
                if (next) setProblem((current) => current ?? next);
              }
            }}
            isOptional
            isDisabled={write.busy}
            status={fieldStatus(problem, "authorityNotificationRef")}
          />

          <TextInput
            label="Phased update references"
            description="Comma-separated references for phased follow-up filings (GDPR Art. 33(4))."
            value={draft.phasedUpdateRefsText}
            onChange={(value) => {
              setDraft((current) => ({ ...current, phasedUpdateRefsText: value }));
              clearField("phasedUpdateRefs");
            }}
            onBlur={() => {
              if (draft.phasedUpdateRefsText.trim()) {
                const next = tagListProblem("phasedUpdateRefs", draft.phasedUpdateRefsText, "phased update references");
                if (next) setProblem((current) => current ?? next);
              }
            }}
            isOptional
            isDisabled={write.busy}
            status={fieldStatus(problem, "phasedUpdateRefs")}
          />
        </>
      )}

      {isNotifiedLate && (
        <Banner
          status="warning"
          title="Authority notification is past the 72-hour statutory deadline"
          description="GDPR Art. 33(1) requires written reasons for the delay. The breach remains marked notified late."
        />
      )}

      {showDelayReason && (
        <TextArea
          label="Reason for delay"
          description="Required under GDPR Art. 33(1) whenever authority notification occurs more than 72 hours after awareness."
          value={draft.delayReason}
          onChange={(value) => { setDraft((current) => ({ ...current, delayReason: value })); clearField("delayReason"); }}
          onBlur={() => {
            const next = validateDelayReason();
            if (next) setProblem((current) => current ?? next);
          }}
          rows={3}
          maxLength={MAX_TEXT_CHARS}
          isOptional={!isNotifiedLate}
          isDisabled={write.busy}
          status={fieldStatus(problem, "delayReason")}
        />
      )}

      <Divider />
      <Heading id={subjectsHeadingId} level={3} accessibilityLevel={2}>
        Data subject notification (GDPR Art. 34)
      </Heading>

      <RadioList
        label="Data subjects notification decision"
        description="Required before closing this personal data breach. Notify without undue delay when high risk is likely."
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

      {incident.breachAssessment?.dataSubjectsDecidedBy && (
        <InlineRow>
          <Text type="supporting" color="secondary">Last decided by</Text>
          <Person person={incident.breachAssessment.dataSubjectsDecidedBy} inline />
          {incident.breachAssessment.dataSubjectsDecidedAt && (
            <Text type="supporting" color="secondary">
              · <DateText value={incident.breachAssessment.dataSubjectsDecidedAt} withTime />
            </Text>
          )}
        </InlineRow>
      )}

      {draft.dataSubjectsNotificationDecision !== "pending" && (
        <TextArea
          label="Data subjects decision reasoning"
          description="Explain why individuals must be notified or why high risk is unlikely or exempt under Art. 34(3)."
          value={draft.dataSubjectsDecisionReasoning}
          onChange={(value) => {
            setDraft((current) => ({ ...current, dataSubjectsDecisionReasoning: value }));
            clearField("dataSubjectsDecisionReasoning");
          }}
          onBlur={() => {
            const next = validateDataSubjectsReasoning();
            if (next) setProblem((current) => current ?? next);
          }}
          rows={3}
          maxLength={MAX_TEXT_CHARS}
          isDisabled={write.busy}
          status={fieldStatus(problem, "dataSubjectsDecisionReasoning")}
        />
      )}

      {draft.dataSubjectsNotificationDecision === "not_required" && (
        <Selector
          label="Art. 34(3) exemption basis"
          description="Select an exemption if high risk existed but an Art. 34(3) condition applied."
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
        <UtcDateTimeField
          label="Data subjects notified"
          description="UTC timestamp when affected individuals were informed."
          value={draft.dataSubjectsNotifiedAt}
          onChange={(value) => {
            setDraft((current) => ({ ...current, dataSubjectsNotifiedAt: value }));
            clearDate("dataSubjectsNotifiedAt");
          }}
          onBlur={() => blurDate("dataSubjectsNotifiedAt", "Data subjects notified time", draft.dataSubjectsNotifiedAt)}
          isOptional
          isDisabled={write.busy}
          error={dateProblems.dataSubjectsNotifiedAt ?? null}
        />
      )}

      <Divider />
      <Heading id={checklistHeadingId} level={3} accessibilityLevel={2}>
        GDPR notification checklists
      </Heading>

      <CheckboxList
        label="GDPR Art. 33 authority notification checklist"
        value={draft.art33Checklist}
        onChange={(values) => setDraft((current) => ({ ...current, art33Checklist: values }))}
        hasDividers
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

      <CheckboxList
        label="GDPR Art. 34 data subject notice checklist"
        value={draft.art34Checklist}
        onChange={(values) => setDraft((current) => ({ ...current, art34Checklist: values }))}
        hasDividers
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
    </FormDrawer>
  );
}
