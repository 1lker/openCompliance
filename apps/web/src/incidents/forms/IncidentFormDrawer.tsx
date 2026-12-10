import { CheckboxInput } from "@astryxdesign/core/CheckboxInput";
import { Divider } from "@astryxdesign/core/Divider";
import { Heading } from "@astryxdesign/core/Heading";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { Selector } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useEffect, useId, useMemo, useRef, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../../api";
import { DateText } from "../../ui/DateText";
import { fieldStatus, type FieldProblem } from "../../ui/feedback";
import { FormDrawer } from "../../ui/overlay/FormDrawer";
import { OverlayPresence, useOverlayPresence } from "../../ui/overlay/OverlayPresence";
import { PersonPicker } from "../../ui/pickers/PersonPicker";
import {
  CSF_FUNCTION_LABELS,
  INCIDENT_KIND_LABELS,
  PROCESSING_ROLE_LABELS,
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
import {
  addHoursUtc,
  emptyDateTimeDraft,
  isoToDraft,
  nowUtcDraft,
  parseUtcDateTime,
  sameDateTimeDraft,
  UtcDateTimeField,
  type UtcDateTimeDraft,
} from "./UtcDateTimeField";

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

const csfOptions = CSF_FUNCTIONS.map((value) => ({ value, label: CSF_FUNCTION_LABELS[value] }));
const processingRoleOptions = BREACH_PROCESSING_ROLES.map((value) => ({
  value,
  label: PROCESSING_ROLE_LABELS[value],
}));

function buildInitialState(
  access: WorkspaceAccess,
  incident: IncidentDetail | null,
  defaultExercise: boolean,
): IncidentFormSnapshot {
  if (!incident) {
    return {
      title: "",
      description: "",
      kind: "security",
      isExercise: defaultExercise,
      severity: "medium",
      ownerMemberId: access.memberId,
      reporterMemberId: access.memberId,
      csfFunction: "detect",
      detectedAt: nowUtcDraft(),
      reportedAt: emptyDateTimeDraft(),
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
  incident,
  defaultExercise = false,
  settings,
  onClose,
  onSaved,
  onAccessChange,
}: IncidentFormDrawerProps) {
  const { isOpen: effectiveOpen } = useOverlayPresence(isOpen);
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
  const breachHeadingId = useId();
  const scopeHeadingId = useId();
  const write = useIncidentWrite(onAccessChange);
  const { syncSavedIncident } = useIncidentCacheSync(access);

  const isEditing = incident !== null;

  useEffect(() => {
    if (!effectiveOpen) return;
    const next = buildInitialState(access, incident, defaultExercise);
    setOpened(next);
    setDraft(next);
    setProblem(null);
    setDateProblems({});
    write.clearError();
  }, [access, defaultExercise, incident, effectiveOpen]);

  useEffect(() => {
    if (focusCount > 0) focusFirstInvalid(formRef);
  }, [focusCount]);

  const severities = useMemo(() => severityOptions(settings), [settings]);
  const showInitialBreach = !incident && isBreachKind(draft.kind);

  const awarePreview = useMemo(() => {
    if (!showInitialBreach) return null;
    const parsed = parseUtcDateTime(draft.awareAt, "Awareness time", false);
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
      : { field: "title", message: `Enter a title of up to ${MAX_TITLE_CHARS} characters.` };
  }

  function validateDescription(): FieldProblem<IncidentField> | null {
    return isValidIncidentText(draft.description, MAX_TEXT_CHARS)
      ? null
      : { field: "description", message: `Describe the incident in up to ${MAX_TEXT_CHARS.toLocaleString("en")} characters.` };
  }

  function validateOwner(): FieldProblem<IncidentField> | null {
    return draft.ownerMemberId.trim() !== ""
      ? null
      : { field: "owner", message: "Choose an incident owner." };
  }

  function validateReporter(): FieldProblem<IncidentField> | null {
    if (!isEditing) return null;
    return draft.reporterMemberId.trim() !== ""
      ? null
      : { field: "reporter", message: "Choose an incident reporter." };
  }

  function validateLinkedCounts(): FieldProblem<IncidentField> | null {
    if (draft.affectedSystems.length > MAX_LINKED_SELECTIONS) {
      return { field: "affectedSystems", message: `Select at most ${MAX_LINKED_SELECTIONS} scope entries.` };
    }
    if (draft.linkedControls.length > MAX_LINKED_SELECTIONS) {
      return { field: "linkedControls", message: `Select at most ${MAX_LINKED_SELECTIONS} controls.` };
    }
    if (draft.linkedRisks.length > MAX_LINKED_SELECTIONS) {
      return { field: "linkedRisks", message: `Select at most ${MAX_LINKED_SELECTIONS} risks.` };
    }
    if (draft.linkedDocuments.length > MAX_LINKED_SELECTIONS) {
      return { field: "linkedDocuments", message: `Select at most ${MAX_LINKED_SELECTIONS} evidence documents.` };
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

  function submit() {
    if (write.busy) return;
    const titleError = validateTitle();
    const ownerError = validateOwner();
    const reporterError = validateReporter();
    const detected = parseUtcDateTime(draft.detectedAt, "Detected time", true);
    const reported = parseUtcDateTime(draft.reportedAt, "Reported time", isEditing);
    const aware = showInitialBreach
      ? parseUtcDateTime(draft.awareAt, "Awareness time", false)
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

    if (
      firstFieldProblem
      || detected.kind !== "valid"
      || reported.kind === "invalid"
      || (isEditing && reported.kind !== "valid")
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
          return updateIncident(
            access,
            incident.id,
            requestId,
            {
              ...basePayload,
              isExercise: incident.isExercise,
              reportedAt: reported.iso,
              reporterMemberId: draft.reporterMemberId,
            },
            signal,
          );
        }
        return createIncident(
          access,
          requestId,
          {
            ...basePayload,
            isExercise: draft.isExercise,
            reportedAt: reported.kind === "valid" ? reported.iso : null,
            reporterMemberId: draft.reporterMemberId || null,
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
            ? `${response.incident.reference} updated.`
            : `${response.incident.reference} recorded.`,
        );
      },
    );
  }

  return (
    <FormDrawer
      isOpen={isOpen}
      title={incident ? "Edit incident" : "Record incident"}
      subtitle={
        incident
          ? `${incident.reference} · Updates core details and linked records.`
          : "Record detection details, severity, owner, and affected systems."
      }
      size="wide"
      onClose={onClose}
      onSubmit={submit}
      submitLabel={incident ? "Save changes" : "Record incident"}
      isSubmitting={write.busy}
      isDirty={isDirty}
      error={write.error || undefined}
      onFormChange={write.clearError}
      formRef={formRef}
    >
      <TextInput
        label="Title"
        value={draft.title}
        onChange={(value) => { setDraft((current) => ({ ...current, title: value })); clearField("title"); }}
        onBlur={() => blurText("title")}
        hasAutoFocus
        isDisabled={write.busy}
        status={fieldStatus(problem, "title")}
      />

      <RadioList
        label="Incident kind"
        description="Breach assessment and GDPR 72-hour clock fields apply only when personal data is involved."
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

      <CheckboxInput
        label="Mark as an incident or recovery exercise"
        description={
          incident
            ? "Whether a record is an exercise is fixed when created so references and totals stay consistent."
            : "Exercises are excluded from real incident totals and default register lists."
        }
        value={draft.isExercise}
        onChange={(value) => {
          if (!incident) setDraft((current) => ({ ...current, isExercise: value }));
        }}
        isDisabled={write.busy || incident !== null}
      />

      <Selector
        label="Severity"
        description="Workspace severity tiers are editable defaults; internal response SLAs are set by the operator."
        options={severities}
        value={draft.severity}
        onChange={(value) => {
          if (isSeverity(value)) setDraft((current) => ({ ...current, severity: value }));
        }}
        isDisabled={write.busy}
      />

      <PersonPicker
        access={access}
        role="operator"
        label="Owner"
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
        label="Reporter"
        value={draft.reporterMemberId}
        onChange={(value) => { setDraft((current) => ({ ...current, reporterMemberId: value })); clearField("reporter"); }}
        onAuthFailure={onAccessChange}
        isRequired={isEditing}
        isOptional={!isEditing}
        isDisabled={write.busy}
        knownPeople={knownReporters}
        status={fieldStatus(problem, "reporter")}
      />

      <UtcDateTimeField
        label="Detected"
        description="When the incident was first detected (UTC, 24-hour clock)."
        value={draft.detectedAt}
        onChange={(value) => { setDraft((current) => ({ ...current, detectedAt: value })); clearField("detectedAt"); }}
        onBlur={() => blurDateTime("detectedAt", "Detected time", true)}
        isDisabled={write.busy}
        error={dateProblems.detectedAt ?? null}
      />

      <UtcDateTimeField
        label="Reported"
        description="When the incident was reported internally (UTC, 24-hour clock)."
        value={draft.reportedAt}
        onChange={(value) => { setDraft((current) => ({ ...current, reportedAt: value })); clearField("reportedAt"); }}
        onBlur={() => blurDateTime("reportedAt", "Reported time", isEditing)}
        isOptional={!isEditing}
        isDisabled={write.busy}
        error={dateProblems.reportedAt ?? null}
      />

      <Selector
        label="NIST CSF 2.0 function"
        description="Operational lifecycle function per NIST SP 800-61 Rev. 3."
        options={csfOptions}
        value={draft.csfFunction}
        onChange={(value) => setDraft((current) => ({ ...current, csfFunction: isCsfFunction(value) ? value : null }))}
        hasClear
        isOptional
        isDisabled={write.busy}
      />

      {showInitialBreach && (
        <>
          <Divider />
          <Heading id={breachHeadingId} level={3} accessibilityLevel={2}>
            Personal data breach clock
          </Heading>
          <Selector
            label="Processing role"
            description="Determines whether GDPR Art. 33(1) authority notification or Art. 33(2) controller notice applies."
            options={processingRoleOptions}
            value={draft.processingRole}
            onChange={(value) => {
              if (isProcessingRole(value)) setDraft((current) => ({ ...current, processingRole: value }));
            }}
            isDisabled={write.busy}
          />
          <UtcDateTimeField
            label="Awareness"
            description="UTC time the organisation had reasonable certainty a personal data breach occurred. Starts the 72-hour GDPR Art. 33(1) deadline."
            value={draft.awareAt}
            onChange={(value) => { setDraft((current) => ({ ...current, awareAt: value })); clearField("awareAt"); }}
            onBlur={() => blurDateTime("awareAt", "Awareness time", false)}
            isOptional
            isDisabled={write.busy}
            error={dateProblems.awareAt ?? null}
          />
          {awarePreview && (
            <Text type="supporting" color="secondary">
              72-hour statutory deadline (GDPR Art. 33(1)): <DateText value={awarePreview} withTime />
            </Text>
          )}
        </>
      )}

      {incident && isBreachKind(draft.kind) && !isBreachKind(incident.kind) && (
        <Text color="secondary">
          After saving, use the Breach assessment tab to record awareness time, affected data, and notification decisions.
        </Text>
      )}

      <TextArea
        label="Description"
        description="Initial indicators, scope, and summary of what happened."
        value={draft.description}
        onChange={(value) => { setDraft((current) => ({ ...current, description: value })); clearField("description"); }}
        onBlur={() => blurText("description")}
        rows={4}
        maxLength={MAX_TEXT_CHARS}
        isDisabled={write.busy}
        status={fieldStatus(problem, "description")}
      />

      <Divider />
      <Heading id={scopeHeadingId} level={3} accessibilityLevel={2}>
        Scope and linked records
      </Heading>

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
    </FormDrawer>
  );
}
