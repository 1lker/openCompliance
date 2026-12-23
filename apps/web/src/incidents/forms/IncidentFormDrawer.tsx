import { formatCount } from "../../i18n/incidents-actions-registers";
import { Trans, useTranslation } from "react-i18next";
import { CheckboxInput } from "@astryxdesign/core/CheckboxInput";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { Selector } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useEffect, useMemo, useRef, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../../api";
import { hasSavedChanges, mergeSavedChanges, RecordChangedError, type SavedChange, type SavedField } from "../../shared/savedChanges";
import { DateText } from "../../ui/DateText";
import { fieldStatus, type FieldProblem } from "../../ui/feedback";
import { FieldPair, FormSection } from "../../ui/forms/FormSection";
import { SavedChangesNotice } from "../../ui/forms/SavedChangesNotice";
import { FormDrawer } from "../../ui/overlay/FormDrawer";
import { OverlayPresence, useOverlayPresence } from "../../ui/overlay/OverlayPresence";
import { PersonPicker } from "../../ui/pickers/PersonPicker";
import {
  CSF_FUNCTION_LABELS,
  INCIDENT_KIND_LABELS,
  PROCESSING_ROLE_LABELS,
  severityLabel,
} from "../display";
import { useIncidentCacheSync } from "../queries";
import { createIncident, updateIncident } from "../transport";
import {
  BREACH_PROCESSING_ROLES,
  CSF_FUNCTIONS,
  INCIDENT_KINDS,
  INCIDENT_SEVERITIES,
  isBreachKind,
  type BreachProcessingRole,
  type CsfFunction,
  type IncidentDetail,
  type IncidentKind,
  type IncidentSettings,
  type IncidentSeverity,
} from "../types";
import {
  focusFirstInvalid,
  isValidIncidentText,
  MAX_LINKED_SELECTIONS,
  MAX_TEXT_CHARS,
  MAX_TITLE_CHARS,
  refusesOwner,
  saveOverIncident,
  severityOptions,
  trimText,
  useIncidentWrite,
} from "./formHelpers";
import {
  AffectedSystemsField,
  LinkedControlsField,
  LinkedDocumentsField,
  LinkedRisksField,
  sameLinkedIds,
  type LinkedOption,
} from "./LinkedRecordsField";
import { dateValue, linkedValue, personValue } from "./savedValues";
import {
  addHoursUtc,
  emptyDateTimeDraft,
  isoToDraft,
  nowUtcDraft,
  parseUtcDateTime,
  sameDateTimeDraft,
  DateTimeField,
  type UtcDateTimeDraft,
} from "../../ui/DateTimeField";
import { INCIDENT_OWNER } from "../../shared/ownerEligibility";
import { ownerRefusedLabel, shutOutOwnerNote } from "../../ui/Person";

export interface IncidentFormDrawerProps {
  access: WorkspaceAccess;
  isOpen: boolean;
  incident: IncidentDetail | null;
  defaultExercise?: boolean;
  settings?: IncidentSettings;
  onClose: () => void;
  onSaved: (incident: IncidentDetail, message: string) => void;
  onAccessChange: (error?: ApiError) => void;
}

type IncidentField =
  | "title"
  | "description"
  | "owner"
  | "reporter"
  | "detectedAt"
  | "reportedAt"
  | "awareAt"
  | "affectedSystems"
  | "linkedControls"
  | "linkedRisks"
  | "linkedDocuments";

type DateFieldError = { part: "date" | "time"; message: string };

type IncidentFormSnapshot = {
  title: string;
  description: string;
  kind: IncidentKind;
  isExercise: boolean;
  severity: IncidentSeverity;
  ownerMemberId: string;
  reporterMemberId: string;
  csfFunction: CsfFunction | null;
  detectedAt: UtcDateTimeDraft;
  reportedAt: UtcDateTimeDraft;
  processingRole: BreachProcessingRole;
  awareAt: UtcDateTimeDraft;
  affectedSystems: LinkedOption[];
  linkedControls: LinkedOption[];
  linkedRisks: LinkedOption[];
  linkedDocuments: LinkedOption[];
};

/** The fields an edit shows; the awareness fields belong to a new incident and to the breach assessment. */
const EDIT_FIELDS: readonly (keyof IncidentFormSnapshot)[] = [
  "title", "description", "kind", "severity", "csfFunction", "ownerMemberId", "reporterMemberId", "detectedAt",
  "reportedAt", "affectedSystems", "linkedControls", "linkedRisks", "linkedDocuments",
];

const csfOptions = CSF_FUNCTIONS.map((value) => ({ value, get label() { return CSF_FUNCTION_LABELS[value]; } }));
const processingRoleOptions = BREACH_PROCESSING_ROLES.map((value) => ({
  value,
  get label() { return PROCESSING_ROLE_LABELS[value]; },
}));

function buildInitialState(
  access: WorkspaceAccess,
  incident: IncidentDetail | null,
  defaultExercise: boolean,
): IncidentFormSnapshot {
  if (!incident) {
    const now = nowUtcDraft();
    return {
      title: "",
      description: "",
      kind: "security",
      isExercise: defaultExercise,
      severity: "medium",
      ownerMemberId: access.memberId,
      reporterMemberId: access.memberId,
      csfFunction: "detect",
      detectedAt: now,
      reportedAt: now,
      processingRole: "controller",
      awareAt: emptyDateTimeDraft(),
      affectedSystems: [],
      linkedControls: [],
      linkedRisks: [],
      linkedDocuments: [],
    };
  }
  return {
    title: incident.title,
    description: incident.description,
    kind: incident.kind,
    isExercise: incident.isExercise,
    severity: incident.severity,
    ownerMemberId: incident.ownerActive ? incident.ownerMemberId : "",
    reporterMemberId: incident.reporterMemberId,
    csfFunction: incident.csfFunction,
    detectedAt: isoToDraft(incident.detectedAt),
    reportedAt: isoToDraft(incident.reportedAt),
    processingRole: incident.breachAssessment?.processingRole ?? "controller",
    awareAt: isoToDraft(incident.breachAssessment?.awareAt),
    affectedSystems: incident.affectedSystems.map((item) => ({
      id: item.id,
      label: item.name,
      detail: item.kind,
    })),
    linkedControls: incident.linkedControls.map((item) => ({
      id: item.id,
      label: item.title,
    })),
    linkedRisks: incident.linkedRisks.map((item) => ({
      id: item.id,
      label: item.title,
    })),
    linkedDocuments: incident.linkedDocuments.map((item) => ({
      id: item.id,
      label: item.title,
      detail: item.classification,
    })),
  };
}

function isSeverity(value: string | null | undefined): value is IncidentSeverity {
  return typeof value === "string" && (INCIDENT_SEVERITIES as readonly string[]).includes(value);
}

function isCsfFunction(value: string | null | undefined): value is CsfFunction {
  return typeof value === "string" && (CSF_FUNCTIONS as readonly string[]).includes(value);
}

function isProcessingRole(value: string | null | undefined): value is BreachProcessingRole {
  return typeof value === "string" && (BREACH_PROCESSING_ROLES as readonly string[]).includes(value);
}

/**
 * Create and edit drawer for security incidents and personal data breaches (DESIGN.md 1.6, pattern 2).
 * Breach-specific awareness fields appear only when the selected kind involves personal data.
 */
export function IncidentFormDrawer(props: IncidentFormDrawerProps) {
  const { presence } = useOverlayPresence();
  if (presence) {
    return <IncidentFormDrawerBody {...props} />;
  }
  return (
    <OverlayPresence value={props.isOpen}>
      <IncidentFormDrawerBody {...props} />
    </OverlayPresence>
  );
}

function IncidentFormDrawerBody({
  access,
  isOpen,
  incident: current,
  defaultExercise = false,
  settings,
  onClose,
  onSaved,
  onAccessChange,
}: IncidentFormDrawerProps) {
  const { t } = useTranslation("incidents-actions-registers");
  const { isOpen: effectiveOpen } = useOverlayPresence(isOpen);
  // The incident as the form opened it, not as a background refresh has it: a save must not write over a change unseen.
  const [incident, setIncident] = useState(current);
  const [savedChanges, setSavedChanges] = useState<SavedChange[]>([]);
  const [opened, setOpened] = useState<IncidentFormSnapshot>(() =>
    buildInitialState(access, incident, defaultExercise),
  );
  const [draft, setDraft] = useState<IncidentFormSnapshot>(opened);
  const [problem, setProblem] = useState<FieldProblem<IncidentField> | null>(null);
  const [dateProblems, setDateProblems] = useState<{
    detectedAt?: DateFieldError;
    reportedAt?: DateFieldError;
    awareAt?: DateFieldError;
  }>({});
  const [focusCount, setFocusCount] = useState(0);
  const formRef = useRef<HTMLFormElement>(null);
  const write = useIncidentWrite(onAccessChange);
  const { syncSavedIncident } = useIncidentCacheSync(access);

  const isExercise = incident ? incident.isExercise : draft.isExercise;

  const latestRef = useRef({ access, incident: current });
  latestRef.current = { access, incident: current };

  useEffect(() => {
    if (!effectiveOpen) return;
    const latest = latestRef.current;
    const next = buildInitialState(latest.access, latest.incident, defaultExercise);
    setIncident(latest.incident);
    setSavedChanges([]);
    setOpened(next);
    setDraft(next);
    setProblem(null);
    setDateProblems({});
    write.clearError();
  }, [access.workspaceId, access.memberId, defaultExercise, current?.id, effectiveOpen]);

  useEffect(() => {
    if (focusCount > 0) focusFirstInvalid(formRef);
  }, [focusCount]);

  const severities = useMemo(() => severityOptions(settings), [settings]);
  const showInitialBreach = !incident && isBreachKind(draft.kind);

  const awarePreview = useMemo(() => {
    if (!showInitialBreach) return null;
    const parsed = parseUtcDateTime(draft.awareAt, t("awarenessTime"), false);
    if (parsed.kind !== "valid") return null;
    return addHoursUtc(parsed.iso, 72);
  }, [draft.awareAt, showInitialBreach]);

  const knownOwners = incident ? [incident.owner] : undefined;
  const knownReporters = incident ? [incident.reporter] : undefined;

  const isDirty =
    draft.title !== opened.title
    || draft.description !== opened.description
    || draft.kind !== opened.kind
    || draft.isExercise !== opened.isExercise
    || draft.severity !== opened.severity
    || draft.ownerMemberId !== opened.ownerMemberId
    || draft.reporterMemberId !== opened.reporterMemberId
    || draft.csfFunction !== opened.csfFunction
    || !sameDateTimeDraft(draft.detectedAt, opened.detectedAt)
    || !sameDateTimeDraft(draft.reportedAt, opened.reportedAt)
    || (showInitialBreach && (
      draft.processingRole !== opened.processingRole
      || !sameDateTimeDraft(draft.awareAt, opened.awareAt)
    ))
    || !sameLinkedIds(draft.affectedSystems, opened.affectedSystems)
    || !sameLinkedIds(draft.linkedControls, opened.linkedControls)
    || !sameLinkedIds(draft.linkedRisks, opened.linkedRisks)
    || !sameLinkedIds(draft.linkedDocuments, opened.linkedDocuments);

  function clearField(field: IncidentField) {
    if (problem?.field === field) setProblem(null);
    if (field === "detectedAt" || field === "reportedAt" || field === "awareAt") {
      setDateProblems((current) => {
        if (!current[field]) return current;
        const next = { ...current };
        delete next[field];
        return next;
      });
    }
  }

  function validateTitle(): FieldProblem<IncidentField> | null {
    return isValidIncidentText(draft.title, MAX_TITLE_CHARS)
      ? null
      : { field: "title", message: t("enterATitleOfUpToCharacters", { limit: formatCount(MAX_TITLE_CHARS) }) };
  }

  function validateDescription(): FieldProblem<IncidentField> | null {
    return isValidIncidentText(draft.description, MAX_TEXT_CHARS)
      ? null
      : { field: "description", message: t("describeTheIncidentInUpToCharacters", { limit: formatCount(MAX_TEXT_CHARS) }) };
  }

  function validateOwner(): FieldProblem<IncidentField> | null {
    return draft.ownerMemberId.trim() !== ""
      ? null
      : { field: "owner", message: t("chooseAnIncidentOwner") };
  }

  function validateReporter(): FieldProblem<IncidentField> | null {
    return draft.reporterMemberId.trim() !== ""
      ? null
      : { field: "reporter", message: t("chooseAnIncidentReporter") };
  }

  function validateLinkedCounts(): FieldProblem<IncidentField> | null {
    if (draft.affectedSystems.length > MAX_LINKED_SELECTIONS) {
      return { field: "affectedSystems", message: t("selectAtMostScopeEntries", { limit: formatCount(MAX_LINKED_SELECTIONS) }) };
    }
    if (draft.linkedControls.length > MAX_LINKED_SELECTIONS) {
      return { field: "linkedControls", message: t("selectAtMostControls", { limit: formatCount(MAX_LINKED_SELECTIONS) }) };
    }
    if (draft.linkedRisks.length > MAX_LINKED_SELECTIONS) {
      return { field: "linkedRisks", message: t("selectAtMostRisks", { limit: formatCount(MAX_LINKED_SELECTIONS) }) };
    }
    if (draft.linkedDocuments.length > MAX_LINKED_SELECTIONS) {
      return { field: "linkedDocuments", message: t("selectAtMostEvidenceDocuments", { limit: formatCount(MAX_LINKED_SELECTIONS) }) };
    }
    return null;
  }

  function blurText(field: "title" | "description") {
    const filled = field === "title" ? draft.title.trim() !== "" : draft.description.trim() !== "";
    if (!filled) return;
    const next = field === "title" ? validateTitle() : validateDescription();
    if (next) setProblem((current) => current ?? next);
  }

  function blurDateTime(field: "detectedAt" | "reportedAt" | "awareAt", label: string, required: boolean) {
    const value = draft[field];
    if (!value.date.trim() && !value.time.trim()) return;
    const parsed = parseUtcDateTime(value, label, required);
    if (parsed.kind === "invalid") {
      setDateProblems((current) => ({ ...current, [field]: { part: parsed.part, message: parsed.message } }));
    }
  }

  /** Brings the form up to date after a refused save: what the person entered stays, and the changes are named. */
  function showSavedChanges(saved: IncidentDetail) {
    const next = buildInitialState(access, saved, defaultExercise);
    const fields: SavedField<IncidentFormSnapshot>[] = [
      { key: "title", label: t("title"), show: (values) => values.title },
      { key: "description", label: t("description"), show: (values) => values.description },
      { key: "kind", label: t("incidentKind"), show: (values) => INCIDENT_KIND_LABELS[values.kind] },
      { key: "severity", label: t("severity"), show: (values) => severityLabel(values.severity, settings) },
      { key: "csfFunction", label: t("responsePhase"), show: (values) => (values.csfFunction ? CSF_FUNCTION_LABELS[values.csfFunction] : t("notSet")) },
      { key: "ownerMemberId", label: t("owner"), show: (values) => personValue(values.ownerMemberId, saved.owner) },
      { key: "reporterMemberId", label: t("reporter"), show: (values) => personValue(values.reporterMemberId, saved.reporter) },
      { key: "detectedAt", label: t("detected"), show: (values) => dateValue(values.detectedAt) },
      { key: "reportedAt", label: t("reported"), show: (values) => dateValue(values.reportedAt) },
      { key: "affectedSystems", label: t("affectedSystems"), show: (values) => linkedValue(values.affectedSystems) },
      { key: "linkedControls", label: t("linkedControls"), show: (values) => linkedValue(values.linkedControls) },
      { key: "linkedRisks", label: t("linkedRisks"), show: (values) => linkedValue(values.linkedRisks) },
      { key: "linkedDocuments", label: t("linkedEvidenceDocuments"), show: (values) => linkedValue(values.linkedDocuments) },
    ];
    const merged = mergeSavedChanges(opened, next, draft, fields);
    syncSavedIncident(saved);
    setIncident(saved);
    setOpened(next);
    setDraft(merged.draft);
    setSavedChanges(merged.changes);
  }

  function submit() {
    if (write.busy) return;
    const titleError = validateTitle();
    const ownerError = validateOwner();
    const reporterError = validateReporter();
    const detected = parseUtcDateTime(draft.detectedAt, t("detectedTime"), true);
    const reported = parseUtcDateTime(draft.reportedAt, t("reportedTime"), true);
    const aware = showInitialBreach
      ? parseUtcDateTime(draft.awareAt, t("awarenessTime"), false)
      : { kind: "empty" as const };
    const descriptionError = validateDescription();
    const linkedError = validateLinkedCounts();

    const nextDateProblems: {
      detectedAt?: DateFieldError;
      reportedAt?: DateFieldError;
      awareAt?: DateFieldError;
    } = {};
    if (detected.kind === "invalid") nextDateProblems.detectedAt = { part: detected.part, message: detected.message };
    if (reported.kind === "invalid") nextDateProblems.reportedAt = { part: reported.part, message: reported.message };
    if (aware.kind === "invalid") nextDateProblems.awareAt = { part: aware.part, message: aware.message };

    const firstFieldProblem = titleError ?? ownerError ?? reporterError ?? descriptionError ?? linkedError;
    setProblem(firstFieldProblem);
    setDateProblems(nextDateProblems);
    setSavedChanges([]);

    if (
      firstFieldProblem
      || detected.kind !== "valid"
      || reported.kind !== "valid"
      || aware.kind === "invalid"
    ) {
      setFocusCount((count) => count + 1);
      return;
    }

    const basePayload = {
      title: trimText(draft.title),
      description: trimText(draft.description),
      kind: draft.kind,
      severity: draft.severity,
      detectedAt: detected.iso,
      ownerMemberId: draft.ownerMemberId,
      csfFunction: draft.csfFunction,
      affectedSystemIds: draft.affectedSystems.map((item) => item.id),
      linkedControlIds: draft.linkedControls.map((item) => item.id),
      linkedRiskIds: draft.linkedRisks.map((item) => item.id),
      linkedDocumentIds: draft.linkedDocuments.map((item) => item.id),
    };

    void write.run(
      (requestId, signal) => {
        if (incident && reported.kind === "valid") {
          return saveOverIncident(access, incident, (read) => updateIncident(
            access,
            read.id,
            requestId,
            {
              ...basePayload,
              expectedUpdatedAt: read.updatedAt,
              isExercise: incident.isExercise,
              reportedAt: reported.iso,
              reporterMemberId: draft.reporterMemberId,
            },
            signal,
          ), (saved) => hasSavedChanges(opened, buildInitialState(access, saved, defaultExercise), EDIT_FIELDS), signal);
        }
        return createIncident(
          access,
          requestId,
          {
            ...basePayload,
            isExercise: draft.isExercise,
            reportedAt: reported.iso,
            reporterMemberId: draft.reporterMemberId,
            ...(showInitialBreach ? {
              processingRole: draft.processingRole,
              awareAt: aware.kind === "valid" ? aware.iso : null,
            } : {}),
          },
          signal,
        );
      },
      (response) => {
        syncSavedIncident(response.incident);
        onSaved(
          response.incident,
          incident
            ? t("incidentUpdated", { reference: response.incident.reference })
            : t("incidentRecorded", { reference: response.incident.reference }),
        );
      },
      undefined,
      (failure) => {
        if (refusesOwner(failure, incident, draft.ownerMemberId)) {
          setProblem({ field: "owner", message: ownerRefusedLabel() });
          setFocusCount((count) => count + 1);
          return true;
        }
        if (!(failure instanceof RecordChangedError)) return false;
        showSavedChanges(failure.saved);
        return true;
      },
    );
  }

  return (
    <FormDrawer
      cancelLabel={t("cancel")}
      isOpen={isOpen}
      title={incident ? (isExercise ? t("editExercise") : t("editIncident")) : (isExercise ? t("recordExercise") : t("recordIncident"))}
      subtitle={incident ? incident.reference : undefined}
      size="wide"
      onClose={onClose}
      onSubmit={submit}
      submitLabel={incident ? t("saveChanges") : (isExercise ? t("recordExercise") : t("recordIncident"))}
      isSubmitting={write.busy}
      isDirty={isDirty}
      error={write.error || undefined}
      onFormChange={write.clearError}
      formRef={formRef}
    >
      {incident && savedChanges.length > 0 && (
        <SavedChangesNotice changes={savedChanges} lastChange={{ by: incident.updatedBy }} />
      )}
      <FormSection title={t("basics")}>
      <TextInput
        label={t("title")}
        value={draft.title}
        onChange={(value) => { setDraft((current) => ({ ...current, title: value })); clearField("title"); }}
        onBlur={() => blurText("title")}
        hasAutoFocus
        isDisabled={write.busy}
        status={fieldStatus(problem, "title")}
      />
      <TextArea
        label={t("description")}
        labelTooltip={t("initialIndicatorsScopeAndSummaryOfWhat")}
        value={draft.description}
        onChange={(value) => { setDraft((current) => ({ ...current, description: value })); clearField("description"); }}
        onBlur={() => blurText("description")}
        rows={4}
        maxLength={MAX_TEXT_CHARS}
        isDisabled={write.busy}
        status={fieldStatus(problem, "description")}
      />
      </FormSection>
      <FormSection title={t("classification")}>
      <RadioList
        label={t("incidentKind")}
        labelTooltip={t("personalDataBreachesIncludeABreachAssessment")}
        value={draft.kind}
        onChange={(value) => {
          if ((INCIDENT_KINDS as readonly string[]).includes(value)) {
            setDraft((current) => ({ ...current, kind: value as IncidentKind }));
            clearField("awareAt");
          }
        }}
        isDisabled={write.busy}
      >
        {INCIDENT_KINDS.map((kind) => (
          <RadioListItem key={kind} value={kind} label={INCIDENT_KIND_LABELS[kind]} />
        ))}
      </RadioList>
      {!incident && (
        <CheckboxInput
          label={t("markAsAnIncidentOrRecoveryExercise")}
          description={t("exercisesAreExcludedFromRealIncidentTotals")}
          value={draft.isExercise}
          onChange={(value) => {
            setDraft((current) => ({ ...current, isExercise: value }));
          }}
          isDisabled={write.busy}
        />
      )}
      <FieldPair>
      <Selector
        label={t("severity")}
        options={severities}
        value={draft.severity}
        onChange={(value) => {
          if (isSeverity(value)) setDraft((current) => ({ ...current, severity: value }));
        }}
        isDisabled={write.busy}
      />
      <Selector
        label={t("responsePhase")}
        options={csfOptions}
        value={draft.csfFunction}
        onChange={(value) => setDraft((current) => ({ ...current, csfFunction: isCsfFunction(value) ? value : null }))}
        hasClear
        isOptional
        isDisabled={write.busy}
      />
      </FieldPair>
      {incident && isBreachKind(draft.kind) && !isBreachKind(incident.kind) && (
        <Text color="secondary">
          {t("afterSavingUseTheBreachAssessmentTab")}</Text>
      )}
      </FormSection>
      <FormSection title={t("peopleAndTiming")}>
      <FieldPair>
      <PersonPicker
        access={access}
        role="operator"
        {...INCIDENT_OWNER}
        label={t("owner")}
        description={shutOutOwnerNote(incident?.owner, draft.ownerMemberId)}
        value={draft.ownerMemberId}
        onChange={(value) => { setDraft((current) => ({ ...current, ownerMemberId: value })); clearField("owner"); }}
        onAuthFailure={onAccessChange}
        isRequired
        isDisabled={write.busy}
        knownPeople={knownOwners}
        status={fieldStatus(problem, "owner")}
      />
      <PersonPicker
        access={access}
        role="operator"
        label={t("reporter")}
        value={draft.reporterMemberId}
        onChange={(value) => { setDraft((current) => ({ ...current, reporterMemberId: value })); clearField("reporter"); }}
        onAuthFailure={onAccessChange}
        isRequired
        isDisabled={write.busy}
        knownPeople={knownReporters}
        status={fieldStatus(problem, "reporter")}
      />
      </FieldPair>
      <DateTimeField
        label={t("detected")}
        description={t("whenTheIncidentWasFirstDetectedUTC")}
        value={draft.detectedAt}
        onChange={(value) => { setDraft((current) => ({ ...current, detectedAt: value })); clearField("detectedAt"); }}
        onBlur={() => blurDateTime("detectedAt", t("detectedTime"), true)}
        isDisabled={write.busy}
        error={dateProblems.detectedAt ?? null}
      />
      <DateTimeField
        label={t("reported")}
        description={t("whenTheIncidentWasReportedInternallyUTC")}
        value={draft.reportedAt}
        onChange={(value) => { setDraft((current) => ({ ...current, reportedAt: value })); clearField("reportedAt"); }}
        onBlur={() => blurDateTime("reportedAt", t("reportedTime"), true)}
        isDisabled={write.busy}
        error={dateProblems.reportedAt ?? null}
      />
      </FormSection>
      {showInitialBreach && (
        <FormSection title={t("personalDataBreachClock")}>
          <Selector
            label={t("processingRole")}
            labelTooltip={t("controllersNotifyAuthoritiesWithin72HoursProcessors")}
            options={processingRoleOptions}
            value={draft.processingRole}
            onChange={(value) => {
              if (isProcessingRole(value)) setDraft((current) => ({ ...current, processingRole: value }));
            }}
            isDisabled={write.busy}
          />
          <DateTimeField
            label={t("awareness")}
            description={t("breachConfirmed")}
            value={draft.awareAt}
            onChange={(value) => { setDraft((current) => ({ ...current, awareAt: value })); clearField("awareAt"); }}
            onBlur={() => blurDateTime("awareAt", t("awarenessTime"), false)}
            isOptional
            isDisabled={write.busy}
            error={dateProblems.awareAt ?? null}
          />
          {awarePreview && (
            <Text type="supporting" color="secondary"><Trans ns="incidents-actions-registers" i18nKey="label72HourDeadlineGDPRArt331" components={{ date: <DateText value={awarePreview} withTime /> }} /></Text>
          )}
        </FormSection>
      )}
      <FormSection title={t("scopeAndLinkedRecords")}>
      <AffectedSystemsField
        access={access}
        selected={draft.affectedSystems}
        onChange={(affectedSystems) => {
          setDraft((current) => ({ ...current, affectedSystems }));
          clearField("affectedSystems");
        }}
        onAccessChange={onAccessChange}
        isDisabled={write.busy}
        error={problem?.field === "affectedSystems" ? problem.message : undefined}
      />

      <LinkedControlsField
        access={access}
        selected={draft.linkedControls}
        onChange={(linkedControls) => {
          setDraft((current) => ({ ...current, linkedControls }));
          clearField("linkedControls");
        }}
        onAccessChange={onAccessChange}
        isDisabled={write.busy}
        error={problem?.field === "linkedControls" ? problem.message : undefined}
      />

      <LinkedRisksField
        access={access}
        selected={draft.linkedRisks}
        onChange={(linkedRisks) => {
          setDraft((current) => ({ ...current, linkedRisks }));
          clearField("linkedRisks");
        }}
        onAccessChange={onAccessChange}
        isDisabled={write.busy}
        error={problem?.field === "linkedRisks" ? problem.message : undefined}
      />

      <LinkedDocumentsField
        selected={draft.linkedDocuments}
        onChange={(linkedDocuments) => {
          setDraft((current) => ({ ...current, linkedDocuments }));
          clearField("linkedDocuments");
        }}
        onAccessChange={onAccessChange}
        isDisabled={write.busy}
        error={problem?.field === "linkedDocuments" ? problem.message : undefined}
      />
      </FormSection>
    </FormDrawer>
  );
}
