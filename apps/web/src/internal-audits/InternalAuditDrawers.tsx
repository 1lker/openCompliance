import { Banner } from "@astryxdesign/core/Banner";
import type { DateInputProps } from "@astryxdesign/core/DateInput";
import { MultiSelector } from "@astryxdesign/core/MultiSelector";
import { Selector } from "@astryxdesign/core/Selector";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { listControls } from "../controls/transport";
import { listScopeEntries } from "../program-scope/transport";
import { ApiError } from "../shared/apiError";
import { createRequestId } from "../shared/requestId";
import { withRequestTimeout } from "../shared/timeouts";
import { DateField } from "../ui/DateField";
import { ContentStack } from "../ui/layout";
import { formatMultiFilterValue } from "../ui/layout/FilterBar";
import { FieldPair, FormSection } from "../ui/forms/FormSection";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { PersonPicker } from "../ui/pickers/PersonPicker";
import type { PersonRecord } from "../ui/Person";
import { personName } from "../ui/personName";
import {
  AUDIT_STATUS_LABELS,
  FINDING_GRADE_LABELS,
  GOVERNANCE_CLAUSE_REF_MAX,
  GOVERNANCE_MAX_SELECTIONS,
  GOVERNANCE_TEXT_MAX,
  GOVERNANCE_TITLE_MAX,
  todayUtcDate,
} from "./constants";
import { buildFrameworkOptions, useFrameworkReferenceLabels } from "./frameworks";
import { governanceKeys, useEveryGovernanceRecord } from "./queries";
import { createInternalAudit, recordInternalAuditFinding, reviseInternalAudit } from "./transport";
import {
  GovernanceApiError,
  type FindingGrade,
  type IndependenceConflictControl,
  type InternalAuditDetail,
  type InternalAuditStatus,
  type SaveInternalAuditInput,
} from "./types";

const ISO_DATE = /^\d{4}-\d{2}-\d{2}$/;

function toDateValue(value: string): DateInputProps["value"] {
  return ISO_DATE.test(value) ? (value as DateInputProps["value"]) : undefined;
}

const AUDIT_STATUS_OPTIONS = (Object.keys(AUDIT_STATUS_LABELS) as InternalAuditStatus[]).map((value) => ({
  value,
  label: AUDIT_STATUS_LABELS[value],
}));

const FINDING_GRADE_OPTIONS = (Object.keys(FINDING_GRADE_LABELS) as FindingGrade[]).map((value) => ({
  value,
  label: FINDING_GRADE_LABELS[value],
}));

function sameIdSet(left: readonly string[], right: readonly string[]): boolean {
  if (left.length !== right.length) return false;
  const a = [...left].sort();
  const b = [...right].sort();
  return a.every((value, index) => value === b[index]);
}

/**
 * Plan, update, or complete an internal audit (DESIGN.md pattern 2).
 * Enforces Acc 2: if the chosen workspace auditor owns any audited control, immediately warns and
 * requires a written independence acknowledgement reason.
 */
export function InternalAuditFormDrawer({
  access,
  existing,
  onSaved,
  onClose,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  existing: InternalAuditDetail | null;
  onSaved: (detail: InternalAuditDetail, message: string) => void;
  onClose: () => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const initialAudit = existing?.audit;
  const initialRef = useRef({
    title: initialAudit?.title ?? "",
    scope: initialAudit?.scope ?? "",
    criteria: initialAudit?.criteria ?? "",
    frameworkCodes: initialAudit?.frameworkCodes ?? [],
    plannedDate: initialAudit?.plannedDate ?? todayUtcDate(),
    status: (initialAudit?.status ?? "planned") as InternalAuditStatus,
    auditorMemberId: initialAudit?.auditorMemberId ?? "",
    auditorName: initialAudit?.auditorName ?? "",
    auditorAffiliation: initialAudit?.auditorAffiliation ?? "",
    auditedControlIds: existing?.auditedControls.map((control) => control.id) ?? [],
    scopeEntryIds: existing?.scopeEntries.map((entry) => entry.id) ?? [],
    independenceNote: initialAudit?.independenceNote ?? "",
    conflictReason: initialAudit?.independenceConflictReason ?? "",
    testingGuardrails: initialAudit?.testingGuardrails ?? "",
    auditDate: initialAudit?.auditDate ?? "",
    areasCovered: initialAudit?.areasCovered ?? "",
    evidenceReviewed: initialAudit?.evidenceReviewed ?? "",
    summary: initialAudit?.summary ?? "",
  });

  const [title, setTitle] = useState(initialRef.current.title);
  const [scope, setScope] = useState(initialRef.current.scope);
  const [criteria, setCriteria] = useState(initialRef.current.criteria);
  const [frameworkCodes, setFrameworkCodes] = useState<string[]>(initialRef.current.frameworkCodes);
  const [plannedDate, setPlannedDate] = useState(initialRef.current.plannedDate);
  const [status, setStatus] = useState<InternalAuditStatus>(initialRef.current.status);
  const [auditorMemberId, setAuditorMemberId] = useState(initialRef.current.auditorMemberId);
  const [auditorName, setAuditorName] = useState(initialRef.current.auditorName);
  const [auditorAffiliation, setAuditorAffiliation] = useState(initialRef.current.auditorAffiliation);
  const [auditedControlIds, setAuditedControlIds] = useState<string[]>(initialRef.current.auditedControlIds);
  const [scopeEntryIds, setScopeEntryIds] = useState<string[]>(initialRef.current.scopeEntryIds);
  const [independenceNote, setIndependenceNote] = useState(initialRef.current.independenceNote);
  const [conflictReason, setConflictReason] = useState(initialRef.current.conflictReason);
  const [testingGuardrails, setTestingGuardrails] = useState(initialRef.current.testingGuardrails);
  const [auditDate, setAuditDate] = useState(initialRef.current.auditDate);
  const [areasCovered, setAreasCovered] = useState(initialRef.current.areasCovered);
  const [evidenceReviewed, setEvidenceReviewed] = useState(initialRef.current.evidenceReviewed);
  const [summary, setSummary] = useState(initialRef.current.summary);

  const [serverConflicts, setServerConflicts] = useState<readonly IndependenceConflictControl[]>([]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const requestIdRef = useRef(createRequestId("audit"));
  const submitControllerRef = useRef<AbortController | null>(null);
  useEffect(() => () => submitControllerRef.current?.abort(), []);

  const readControls = useCallback(
    (before: string | null, signal: AbortSignal) =>
      listControls(access, before, signal).then((page) => ({ items: page.controls, nextBefore: page.nextBefore })),
    [access],
  );
  const readScopeEntries = useCallback(
    (before: string | null, signal: AbortSignal) => listScopeEntries(access, before, signal),
    [access],
  );
  const controlsQuery = useEveryGovernanceRecord(
    governanceKeys.selectorControls(access),
    readControls,
  );
  const scopeEntriesQuery = useEveryGovernanceRecord(
    governanceKeys.selectorScopeEntries(access),
    readScopeEntries,
  );
  const frameworks = useFrameworkReferenceLabels(access, true);
  const frameworkOptions = useMemo(
    () => buildFrameworkOptions(frameworks.packs, frameworkCodes),
    [frameworkCodes, frameworks.packs],
  );
  const loadingOptions = controlsQuery.status === "loading" || scopeEntriesQuery.status === "loading";

  const knownPeople = useMemo<PersonRecord[]>(() => {
    const map = new Map<string, PersonRecord>();
    if (initialAudit?.auditor) map.set(initialAudit.auditor.id, initialAudit.auditor);
    for (const control of controlsQuery.items) {
      if (control.owner) map.set(control.owner.id, control.owner);
    }
    for (const control of existing?.auditedControls ?? []) {
      if (control.owner) map.set(control.owner.id, control.owner);
    }
    return [...map.values()];
  }, [controlsQuery.items, existing?.auditedControls, initialAudit?.auditor]);

  const controlOptions = useMemo(() => {
    const map = new Map<string, { value: string; label: string; ownerMemberId: string }>();
    for (const control of existing?.auditedControls ?? []) {
      map.set(control.id, { value: control.id, label: control.title, ownerMemberId: control.ownerMemberId });
    }
    for (const control of controlsQuery.items) {
      map.set(control.id, { value: control.id, label: control.title, ownerMemberId: control.ownerMemberId });
    }
    return [...map.values()];
  }, [controlsQuery.items, existing?.auditedControls]);

  const scopeOptions = useMemo(() => {
    const map = new Map<string, { value: string; label: string }>();
    for (const entry of existing?.scopeEntries ?? []) {
      map.set(entry.id, { value: entry.id, label: entry.name });
    }
    for (const entry of scopeEntriesQuery.items) {
      map.set(entry.id, { value: entry.id, label: entry.name });
    }
    return [...map.values()];
  }, [existing?.scopeEntries, scopeEntriesQuery.items]);

  const liveConflicts = useMemo<IndependenceConflictControl[]>(() => {
    if (!auditorMemberId || auditedControlIds.length === 0) return [];
    const selected = new Set(auditedControlIds);
    const matches: IndependenceConflictControl[] = [];
    for (const option of controlOptions) {
      if (selected.has(option.value) && option.ownerMemberId === auditorMemberId) {
        const owner = knownPeople.find((person) => person.id === option.ownerMemberId) ?? null;
        matches.push({ controlId: option.value, title: option.label, owner });
      }
    }
    return matches;
  }, [auditedControlIds, auditorMemberId, controlOptions, knownPeople]);

  const activeConflicts = liveConflicts.length > 0 ? liveConflicts : serverConflicts;
  const hasConflict = activeConflicts.length > 0;

  function handleSelectAuditorMember(memberId: string) {
    setAuditorMemberId(memberId);
    setServerConflicts([]);
    if (memberId) {
      const person = knownPeople.find((entry) => entry.id === memberId);
      if (person && auditorName.trim() === "") {
        setAuditorName(personName(person));
      }
    }
  }

  const normalizedFrameworkCodes = useMemo(
    () => [...new Set(frameworkCodes.map((code) => code.trim()).filter(Boolean))],
    [frameworkCodes],
  );
  const titleTooLong = title.trim().length > GOVERNANCE_TITLE_MAX;
  const frameworkCodesError = normalizedFrameworkCodes.length > GOVERNANCE_MAX_SELECTIONS
    ? `Select ${GOVERNANCE_MAX_SELECTIONS} or fewer framework references.`
    : normalizedFrameworkCodes.some((code) => code.length > GOVERNANCE_CLAUSE_REF_MAX)
      ? `Keep each framework reference within ${GOVERNANCE_CLAUSE_REF_MAX} characters.`
      : null;
  const auditedControlsError = auditedControlIds.length > GOVERNANCE_MAX_SELECTIONS
    ? `Select ${GOVERNANCE_MAX_SELECTIONS} or fewer audited controls.`
    : null;
  const scopeEntriesError = scopeEntryIds.length > GOVERNANCE_MAX_SELECTIONS
    ? `Select ${GOVERNANCE_MAX_SELECTIONS} or fewer program scope entries.`
    : null;
  const auditorNameTooLong = auditorName.trim().length > GOVERNANCE_TITLE_MAX;
  const auditorAffiliationTooLong = auditorAffiliation.trim().length > GOVERNANCE_TITLE_MAX;

  const missing = (() => {
    if (!title.trim()) return "Enter an audit title.";
    if (titleTooLong) return `Keep the audit title within ${GOVERNANCE_TITLE_MAX} characters.`;
    if (!scope.trim()) return "Describe the audit scope.";
    if (!criteria.trim()) return "Describe the audit criteria.";
    if (frameworkCodesError) return frameworkCodesError;
    if (auditedControlsError) return auditedControlsError;
    if (scopeEntriesError) return scopeEntriesError;
    if (!ISO_DATE.test(plannedDate)) return "Choose the planned date.";
    if (!auditorName.trim()) return "Enter the auditor's name.";
    if (auditorNameTooLong) return `Keep the auditor's name within ${GOVERNANCE_TITLE_MAX} characters.`;
    if (auditorAffiliationTooLong) return `Keep the auditor affiliation within ${GOVERNANCE_TITLE_MAX} characters.`;
    if (!independenceNote.trim()) return "Enter the independence note.";
    if (hasConflict && !conflictReason.trim()) {
      return "Acknowledge the auditor independence conflict with a reason.";
    }
    if (status === "completed") {
      if (!ISO_DATE.test(auditDate)) return "Choose the audit date before marking completed.";
      if (!areasCovered.trim()) return "Record the areas covered before marking completed.";
      if (!evidenceReviewed.trim()) return "Record the evidence reviewed before marking completed.";
    }
    return null;
  })();

  const initial = initialRef.current;
  const isDirty = title !== initial.title
    || scope !== initial.scope
    || criteria !== initial.criteria
    || !sameIdSet(normalizedFrameworkCodes, initial.frameworkCodes)
    || plannedDate !== initial.plannedDate
    || status !== initial.status
    || auditorMemberId !== initial.auditorMemberId
    || auditorName !== initial.auditorName
    || auditorAffiliation !== initial.auditorAffiliation
    || !sameIdSet(auditedControlIds, initial.auditedControlIds)
    || !sameIdSet(scopeEntryIds, initial.scopeEntryIds)
    || independenceNote !== initial.independenceNote
    || conflictReason !== initial.conflictReason
    || testingGuardrails !== initial.testingGuardrails
    || auditDate !== initial.auditDate
    || areasCovered !== initial.areasCovered
    || evidenceReviewed !== initial.evidenceReviewed
    || summary !== initial.summary;

  async function submit() {
    if (missing || busy) return;
    const controller = new AbortController();
    submitControllerRef.current = controller;
    setBusy(true);
    setError("");
    const input: SaveInternalAuditInput = {
      title: title.trim(),
      scope: scope.trim(),
      criteria: criteria.trim(),
      frameworkCodes: normalizedFrameworkCodes,
      scopeEntryIds,
      plannedDate,
      status,
      auditorMemberId: auditorMemberId || null,
      auditorName: auditorName.trim(),
      auditorAffiliation: auditorAffiliation.trim() || null,
      auditedControlIds,
      independenceNote: independenceNote.trim(),
      independenceConflictReason: hasConflict ? conflictReason.trim() : null,
      testingGuardrails: testingGuardrails.trim() || null,
      auditDate: ISO_DATE.test(auditDate) ? auditDate : null,
      areasCovered: areasCovered.trim() || null,
      evidenceReviewed: evidenceReviewed.trim() || null,
      summary: summary.trim() || null,
    };
    try {
      const signal = withRequestTimeout(controller.signal);
      const saved = existing
        ? await reviseInternalAudit(access, existing.audit.id, existing.audit.revision, input, requestIdRef.current, signal)
        : await createInternalAudit(access, input, requestIdRef.current, signal);
      if (controller.signal.aborted) return;
      requestIdRef.current = createRequestId("audit");
      onSaved(saved, existing ? "Internal audit revised." : "Internal audit planned.");
    } catch (failure: unknown) {
      if (controller.signal.aborted) return;
      if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) {
        onAccessChange(failure);
        return;
      }
      if (failure instanceof GovernanceApiError) {
        if (failure.code === "independence_warning_acknowledgement_required") {
          setServerConflicts(failure.conflictedControls);
          setError("The selected auditor owns one or more audited controls. Record a reason to acknowledge this independence warning.");
          return;
        }
        if (failure.code === "stale_revision") {
          setError("This audit changed since you opened it. Close this panel and refresh.");
          return;
        }
        if (failure.code === "internal_audit_completed") {
          setError("This internal audit is already completed and cannot be revised.");
          return;
        }
      }
      setError("Could not save the internal audit. Try again.");
    } finally {
      if (!controller.signal.aborted) setBusy(false);
    }
  }

  const showFieldwork = status !== "planned"
    || Boolean(auditDate || areasCovered.trim() || evidenceReviewed.trim() || summary.trim());

  return (
    <FormDrawer
      title={existing ? "Revise internal audit" : "Plan internal audit"}
      subtitle={existing ? `Saves revision ${existing.audit.revision + 1} of ${existing.audit.title}` : undefined}
      size="wide"
      isOpen
      onClose={onClose}
      onSubmit={() => void submit()}
      submitLabel={existing ? "Save revision" : "Plan internal audit"}
      isSubmitting={busy}
      isDirty={isDirty}
      disabledReason={missing ?? undefined}
      error={error || undefined}
    >
      <FormSection title="Basics" description={existing ? undefined : "Record scope, criteria, and auditor independence."}>
        <TextInput
          label="Audit title"
          value={title}
          onChange={setTitle}
          status={titleTooLong ? { type: "error", message: `Keep the audit title within ${GOVERNANCE_TITLE_MAX} characters.` } : undefined}
          isDisabled={busy}
        />
        <FieldPair>
          <Selector
            label="Status"
            options={AUDIT_STATUS_OPTIONS}
            value={status}
            onChange={(value) => {
              if (value === "planned" || value === "in_progress" || value === "completed") setStatus(value);
            }}
            isDisabled={busy}
          />
          <DateField
            label="Planned date (UTC)"
            value={toDateValue(plannedDate)}
            onChange={(value) => setPlannedDate(value ?? "")}
            isDisabled={busy}
          />
        </FieldPair>
      </FormSection>
      <FormSection title="Scope">
        <TextArea
          label="Audit scope"
          description="Systems, teams, processes, or locations covered."
          value={scope}
          onChange={setScope}
          rows={3}
          maxLength={GOVERNANCE_TEXT_MAX}
          isDisabled={busy}
        />
        <TextArea
          label="Audit criteria"
          description="Policies, standards, or control requirements evaluated against."
          value={criteria}
          onChange={setCriteria}
          rows={3}
          maxLength={GOVERNANCE_TEXT_MAX}
          isDisabled={busy}
        />
        <MultiSelector
          triggerDisplay="labels"
          label="Framework references"
          placeholder={frameworks.isLoading ? "Loading frameworks" : "Choose frameworks"}
          hasSearch
          hasCreate
          searchPlaceholder="Search or add framework"
          formatValue={formatMultiFilterValue}
          options={frameworkOptions}
          value={frameworkCodes}
          onChange={setFrameworkCodes}
          status={frameworkCodesError ? { type: "error", message: frameworkCodesError } : undefined}
          isOptional
          isLoading={frameworks.isLoading}
          isDisabled={busy}
        />
        <MultiSelector
          triggerDisplay="labels"
          label="Audited controls"
          description="Checked against the auditor for independence."
          placeholder={loadingOptions ? "Loading controls" : "Choose audited controls"}
          formatValue={formatMultiFilterValue}
          options={controlOptions.map(({ value, label }) => ({ value, label }))}
          value={auditedControlIds}
          onChange={(next) => {
            setAuditedControlIds(next);
            setServerConflicts([]);
          }}
          status={auditedControlsError ? { type: "error", message: auditedControlsError } : undefined}
          isOptional
          isLoading={loadingOptions}
          isDisabled={busy}
        />
        <MultiSelector
          triggerDisplay="labels"
          label="Program scope entries"
          placeholder={loadingOptions ? "Loading scope entries" : "Choose scope entries"}
          formatValue={formatMultiFilterValue}
          options={scopeOptions}
          value={scopeEntryIds}
          onChange={setScopeEntryIds}
          status={scopeEntriesError ? { type: "error", message: scopeEntriesError } : undefined}
          isOptional
          isLoading={loadingOptions}
          isDisabled={busy}
        />
      </FormSection>
      <FormSection title="Auditor and independence">
        <ContentStack>
        <PersonPicker
          access={access}
          role="operator"
          label="Workspace member as auditor"
          description="Pick a workspace member if the auditor is internal, so control ownership conflicts are checked."
          value={auditorMemberId}
          onChange={handleSelectAuditorMember}
          knownPeople={knownPeople}
          onAuthFailure={onAccessChange}
          isOptional
          isDisabled={busy}
        />
        <TextInput
          label="Auditor name"
          description="Full name of the internal or external auditor."
          value={auditorName}
          onChange={setAuditorName}
          status={auditorNameTooLong ? { type: "error", message: `Keep the auditor's name within ${GOVERNANCE_TITLE_MAX} characters.` } : undefined}
          isDisabled={busy}
        />
        <TextInput
          label="Auditor affiliation"
          description="Team or external firm."
          value={auditorAffiliation}
          onChange={setAuditorAffiliation}
          status={auditorAffiliationTooLong ? { type: "error", message: `Keep the auditor affiliation within ${GOVERNANCE_TITLE_MAX} characters.` } : undefined}
          isOptional
          isDisabled={busy}
        />
        <TextArea
          label="Independence note"
          description="Confirm that the auditor does not audit their own work and note any safeguards."
          value={independenceNote}
          onChange={setIndependenceNote}
          rows={3}
          maxLength={GOVERNANCE_TEXT_MAX}
          isDisabled={busy}
        />
        {hasConflict && (
          <ContentStack>
            <Banner
              status="warning"
              role="alert"
              title="Auditor owns audited controls"
              description={`Independence warning: the selected auditor owns ${activeConflicts.map((item) => item.title).join(", ")}. Acknowledge with a reason before saving.`}
            />
            <TextArea
              label="Reason for acknowledging independence conflict"
              description="Required when the auditor is the owner of an audited control. Recorded with your name and timestamp."
              value={conflictReason}
              onChange={setConflictReason}
              rows={3}
              maxLength={GOVERNANCE_TEXT_MAX}
              isDisabled={busy}
            />
          </ContentStack>
        )}
        <TextArea
          label="Safe testing boundaries"
          description="Read-only windows, system protections, and approvals for audit testing."
          value={testingGuardrails}
          onChange={setTestingGuardrails}
          rows={2}
          maxLength={GOVERNANCE_TEXT_MAX}
          isOptional
          isDisabled={busy}
        />
        </ContentStack>
      </FormSection>
      {showFieldwork && (
          <FormSection title="Audit fieldwork record" description="Required when marking the audit completed.">
            <ContentStack>
            <DateField
              label="Audit date (UTC)"
              value={toDateValue(auditDate)}
              onChange={(value) => setAuditDate(value ?? "")}
              isOptional={status !== "completed"}
              isDisabled={busy}
            />
            <TextArea
              label="Areas covered"
              value={areasCovered}
              onChange={setAreasCovered}
              rows={3}
              maxLength={GOVERNANCE_TEXT_MAX}
              isOptional={status !== "completed"}
              isDisabled={busy}
            />
            <TextArea
              label="Evidence reviewed"
              value={evidenceReviewed}
              onChange={setEvidenceReviewed}
              rows={3}
              maxLength={GOVERNANCE_TEXT_MAX}
              isOptional={status !== "completed"}
              isDisabled={busy}
            />
            <TextArea
              label="Summary"
              value={summary}
              onChange={setSummary}
              rows={3}
              maxLength={GOVERNANCE_TEXT_MAX}
              isOptional
              isDisabled={busy}
            />
            </ContentStack>
          </FormSection>
      )}
    </FormDrawer>
  );
}

/** Records a dated, graded finding on an internal audit. */
export function RecordFindingDrawer({
  access,
  audit,
  onSaved,
  onClose,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  audit: InternalAuditDetail;
  onSaved: (updated: InternalAuditDetail) => void;
  onClose: () => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const [grade, setGrade] = useState<FindingGrade>("minor_nonconformity");
  const [title, setTitle] = useState("");
  const [description, setDescription] = useState("");
  const [controlId, setControlId] = useState("");
  const [clauseRef, setClauseRef] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const requestIdRef = useRef(createRequestId("finding"));
  const controllerRef = useRef<AbortController | null>(null);
  useEffect(() => () => controllerRef.current?.abort(), []);

  const controlOptions = [
    { value: "", label: "No specific control" },
    ...audit.auditedControls.map((control) => ({ value: control.id, label: control.title })),
  ];

  const titleTooLong = title.trim().length > GOVERNANCE_TITLE_MAX;
  const clauseRefTooLong = clauseRef.trim().length > GOVERNANCE_CLAUSE_REF_MAX;
  const missing = !title.trim()
    ? "Enter a finding title."
    : titleTooLong
      ? `Keep the finding title within ${GOVERNANCE_TITLE_MAX} characters.`
      : clauseRefTooLong
        ? `Keep the clause reference within ${GOVERNANCE_CLAUSE_REF_MAX} characters.`
        : !description.trim()
          ? "Describe the finding."
          : null;

  const isDirty = grade !== "minor_nonconformity"
    || title !== ""
    || description !== ""
    || controlId !== ""
    || clauseRef !== "";

  async function submit() {
    if (missing || busy) return;
    const controller = new AbortController();
    controllerRef.current = controller;
    setBusy(true);
    setError("");
    try {
      const finding = await recordInternalAuditFinding(
        access,
        audit.audit.id,
        {
          grade,
          title: title.trim(),
          description: description.trim(),
          controlId: controlId || null,
          clauseRef: clauseRef.trim() || null,
        },
        requestIdRef.current,
        withRequestTimeout(controller.signal),
      );
      if (controller.signal.aborted) return;
      requestIdRef.current = createRequestId("finding");
      onSaved(finding);
    } catch (failure: unknown) {
      if (controller.signal.aborted) return;
      if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) {
        onAccessChange(failure);
        return;
      }
      setError("Could not record the finding. Try again.");
    } finally {
      if (!controller.signal.aborted) setBusy(false);
    }
  }

  return (
    <FormDrawer
      title="Record audit finding"
      subtitle={`Records revision ${audit.audit.revision + 1} of ${audit.audit.title}`}
      size="wide"
      isOpen
      onClose={onClose}
      onSubmit={() => void submit()}
      submitLabel="Record finding"
      isSubmitting={busy}
      isDirty={isDirty}
      disabledReason={missing ?? undefined}
      error={error || undefined}
    >
      <Selector
        label="Grade"
        options={FINDING_GRADE_OPTIONS}
        value={grade}
        onChange={(value) => {
          if (
            value === "major_nonconformity"
            || value === "minor_nonconformity"
            || value === "observation"
            || value === "opportunity"
          ) {
            setGrade(value);
          }
        }}
        isDisabled={busy}
      />
      <TextInput
        label="Finding title"
        value={title}
        onChange={setTitle}
        status={titleTooLong ? { type: "error", message: `Keep the finding title within ${GOVERNANCE_TITLE_MAX} characters.` } : undefined}
        isDisabled={busy}
      />
      <TextArea
        label="Description"
        value={description}
        onChange={setDescription}
        rows={4}
        maxLength={GOVERNANCE_TEXT_MAX}
        isDisabled={busy}
      />
      {audit.auditedControls.length > 0 && (
        <Selector
          label="Related control"
          options={controlOptions}
          value={controlId}
          onChange={(value) => setControlId(value ?? "")}
          isOptional
          isDisabled={busy}
        />
      )}
      <TextInput
        label="Clause or requirement reference"
        description="For example 9.2 or A.5.35."
        value={clauseRef}
        onChange={setClauseRef}
        status={clauseRefTooLong ? { type: "error", message: `Keep the clause reference within ${GOVERNANCE_CLAUSE_REF_MAX} characters.` } : undefined}
        isOptional
        isDisabled={busy}
      />
    </FormDrawer>
  );
}
