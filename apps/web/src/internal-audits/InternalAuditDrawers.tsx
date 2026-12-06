import { Banner } from "@astryxdesign/core/Banner";
import type { DateInputProps } from "@astryxdesign/core/DateInput";
import { Divider } from "@astryxdesign/core/Divider";
import { Heading } from "@astryxdesign/core/Heading";
import { MultiSelector } from "@astryxdesign/core/MultiSelector";
import { Selector } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VStack } from "@astryxdesign/core/VStack";
import { useEffect, useMemo, useRef, useState } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { createRequestId } from "../audit-engagements/helpers";
import { listControls, type Control } from "../controls/transport";
import { listScopeEntries, type ScopeEntry } from "../program-scope/transport";
import { DateField } from "../ui/DateField";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { PersonPicker } from "../ui/pickers/PersonPicker";
import type { PersonRecord } from "../ui/Person";
import { AUDIT_STATUS_LABELS, FINDING_GRADE_LABELS, todayUtcDate } from "./constants";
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

function parseFrameworkCodes(raw: string): string[] {
  return [...new Set(raw.split(",").map((part) => part.trim()).filter(Boolean))];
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
  const [title, setTitle] = useState(initialAudit?.title ?? "");
  const [scope, setScope] = useState(initialAudit?.scope ?? "");
  const [criteria, setCriteria] = useState(initialAudit?.criteria ?? "");
  const [frameworkCodesText, setFrameworkCodesText] = useState(initialAudit?.frameworkCodes.join(", ") ?? "");
  const [plannedDate, setPlannedDate] = useState(initialAudit?.plannedDate ?? todayUtcDate());
  const [status, setStatus] = useState<InternalAuditStatus>(initialAudit?.status ?? "planned");
  const [auditorMemberId, setAuditorMemberId] = useState(initialAudit?.auditorMemberId ?? "");
  const [auditorName, setAuditorName] = useState(initialAudit?.auditorName ?? "");
  const [auditorAffiliation, setAuditorAffiliation] = useState(initialAudit?.auditorAffiliation ?? "");
  const [auditedControlIds, setAuditedControlIds] = useState<string[]>(
    () => existing?.auditedControls.map((control) => control.id) ?? [],
  );
  const [scopeEntryIds, setScopeEntryIds] = useState<string[]>(
    () => existing?.scopeEntries.map((entry) => entry.id) ?? [],
  );
  const [independenceNote, setIndependenceNote] = useState(initialAudit?.independenceNote ?? "");
  const [conflictReason, setConflictReason] = useState(initialAudit?.independenceConflictReason ?? "");
  const [testingGuardrails, setTestingGuardrails] = useState(initialAudit?.testingGuardrails ?? "");
  const [auditDate, setAuditDate] = useState(initialAudit?.auditDate ?? "");
  const [areasCovered, setAreasCovered] = useState(initialAudit?.areasCovered ?? "");
  const [evidenceReviewed, setEvidenceReviewed] = useState(initialAudit?.evidenceReviewed ?? "");
  const [summary, setSummary] = useState(initialAudit?.summary ?? "");

  const [controls, setControls] = useState<Control[]>([]);
  const [scopeEntries, setScopeEntries] = useState<ScopeEntry[]>([]);
  const [loadingOptions, setLoadingOptions] = useState(true);
  const [serverConflicts, setServerConflicts] = useState<readonly IndependenceConflictControl[]>([]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const requestIdRef = useRef(createRequestId("audit"));
  const submitControllerRef = useRef<AbortController | null>(null);
  useEffect(() => () => submitControllerRef.current?.abort(), []);

  // Load workspace controls and scope entries so the operator can pick audited controls and see live Acc 2 conflicts.
  useEffect(() => {
    const controller = new AbortController();
    setLoadingOptions(true);
    void Promise.all([
      listControls(access, null, AbortSignal.any([controller.signal, AbortSignal.timeout(10_000)])).catch(() => null),
      listScopeEntries(access, null, AbortSignal.any([controller.signal, AbortSignal.timeout(10_000)])).catch(() => null),
    ]).then(([controlPage, scopePage]) => {
      if (controller.signal.aborted) return;
      if (controlPage) setControls(controlPage.controls);
      if (scopePage) setScopeEntries(scopePage.items);
      setLoadingOptions(false);
    });
    return () => controller.abort();
  }, [access]);

  const knownPeople = useMemo<PersonRecord[]>(() => {
    const map = new Map<string, PersonRecord>();
    if (initialAudit?.auditor) map.set(initialAudit.auditor.id, initialAudit.auditor);
    for (const control of controls) {
      if (control.owner) map.set(control.owner.id, control.owner);
    }
    for (const control of existing?.auditedControls ?? []) {
      if (control.owner) map.set(control.owner.id, control.owner);
    }
    return [...map.values()];
  }, [controls, existing?.auditedControls, initialAudit?.auditor]);

  const controlOptions = useMemo(() => {
    const map = new Map<string, { value: string; label: string; ownerMemberId: string }>();
    for (const control of existing?.auditedControls ?? []) {
      map.set(control.id, { value: control.id, label: control.title, ownerMemberId: control.ownerMemberId });
    }
    for (const control of controls) {
      map.set(control.id, { value: control.id, label: control.title, ownerMemberId: control.ownerMemberId });
    }
    return [...map.values()];
  }, [controls, existing?.auditedControls]);

  const scopeOptions = useMemo(() => {
    const map = new Map<string, { value: string; label: string }>();
    for (const entry of existing?.scopeEntries ?? []) {
      map.set(entry.id, { value: entry.id, label: entry.name });
    }
    for (const entry of scopeEntries) {
      map.set(entry.id, { value: entry.id, label: entry.name });
    }
    return [...map.values()];
  }, [existing?.scopeEntries, scopeEntries]);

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
        setAuditorName(person.displayName);
      }
    }
  }

  const missing = (() => {
    if (!title.trim()) return "Enter an audit title.";
    if (!scope.trim()) return "Describe the audit scope.";
    if (!criteria.trim()) return "Describe the audit criteria.";
    if (!ISO_DATE.test(plannedDate)) return "Choose the planned date.";
    if (!auditorName.trim()) return "Enter the auditor's name.";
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

  const isDirty = existing
    ? title !== initialAudit?.title
      || scope !== initialAudit?.scope
      || criteria !== initialAudit?.criteria
      || plannedDate !== initialAudit?.plannedDate
      || status !== initialAudit?.status
      || auditorMemberId !== (initialAudit?.auditorMemberId ?? "")
      || auditorName !== initialAudit?.auditorName
      || independenceNote !== initialAudit?.independenceNote
      || conflictReason !== (initialAudit?.independenceConflictReason ?? "")
      || auditDate !== (initialAudit?.auditDate ?? "")
      || areasCovered !== (initialAudit?.areasCovered ?? "")
      || evidenceReviewed !== (initialAudit?.evidenceReviewed ?? "")
      || summary !== (initialAudit?.summary ?? "")
    : Boolean(title || scope || criteria || auditorName || independenceNote || areasCovered || evidenceReviewed);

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
      frameworkCodes: parseFrameworkCodes(frameworkCodesText),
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
      const signal = AbortSignal.any([controller.signal, AbortSignal.timeout(10_000)]);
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
      }
      setError("Could not save the internal audit. Try again.");
    } finally {
      if (!controller.signal.aborted) setBusy(false);
    }
  }

  return (
    <FormDrawer
      title={existing ? "Revise internal audit" : "Plan internal audit"}
      subtitle={existing
        ? `Saves revision ${existing.audit.revision + 1} of ${existing.audit.title}`
        : "Record scope, criteria, independent auditor, and fieldwork details."}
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
      <TextInput label="Audit title" value={title} onChange={setTitle} isDisabled={busy} width="100%" maxLength={160} />
      <Selector
        label="Status"
        options={AUDIT_STATUS_OPTIONS}
        value={status}
        onChange={(value) => {
          if (value === "planned" || value === "in_progress" || value === "completed") setStatus(value);
        }}
        isDisabled={busy}
        width="100%"
      />
      <DateField
        label="Planned date (UTC)"
        value={toDateValue(plannedDate)}
        onChange={(value) => setPlannedDate(value ?? "")}
        isDisabled={busy}
        width="100%"
      />
      <TextArea
        label="Audit scope"
        description="Systems, teams, processes, or locations covered."
        value={scope}
        onChange={setScope}
        rows={3}
        maxLength={2000}
        isDisabled={busy}
      />
      <TextArea
        label="Audit criteria"
        description="Policies, standards, or control requirements evaluated against."
        value={criteria}
        onChange={setCriteria}
        rows={3}
        maxLength={2000}
        isDisabled={busy}
      />
      <TextInput
        label="Framework references"
        description="Comma-separated codes, for example iso-iec-27001:2022, aicpa-soc2-security:2017."
        value={frameworkCodesText}
        onChange={setFrameworkCodesText}
        isOptional
        isDisabled={busy}
        width="100%"
      />
      <MultiSelector
        label="Audited controls"
        description="Controls in scope for this audit. Checked against the auditor for independence."
        placeholder={loadingOptions ? "Loading controls" : "Choose audited controls"}
        options={controlOptions.map(({ value, label }) => ({ value, label }))}
        value={auditedControlIds}
        onChange={(next) => {
          setAuditedControlIds(next);
          setServerConflicts([]);
        }}
        isOptional
        isLoading={loadingOptions}
        isDisabled={busy}
        width="100%"
      />
      <MultiSelector
        label="Program scope entries"
        placeholder={loadingOptions ? "Loading scope entries" : "Choose scope entries"}
        options={scopeOptions}
        value={scopeEntryIds}
        onChange={setScopeEntryIds}
        isOptional
        isLoading={loadingOptions}
        isDisabled={busy}
        width="100%"
      />
      <Divider />
      <VStack gap={3}>
        <Heading level={3} accessibilityLevel={2}>Auditor and independence</Heading>
        <PersonPicker
          access={access}
          role="operator"
          label="Workspace member as auditor"
          description="Optional. Pick a workspace member if the auditor is internal, so control ownership conflicts are checked."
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
          isDisabled={busy}
          width="100%"
          maxLength={160}
        />
        <TextInput
          label="Auditor affiliation"
          description="Team or external firm."
          value={auditorAffiliation}
          onChange={setAuditorAffiliation}
          isOptional
          isDisabled={busy}
          width="100%"
          maxLength={160}
        />
        <TextArea
          label="Independence note"
          description="Confirm that the auditor does not audit their own work and note any safeguards."
          value={independenceNote}
          onChange={setIndependenceNote}
          rows={3}
          maxLength={2000}
          isDisabled={busy}
        />
        {hasConflict && (
          <VStack gap={3}>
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
              maxLength={2000}
              isDisabled={busy}
            />
          </VStack>
        )}
        <TextArea
          label="Safe testing boundaries"
          description="Read-only windows, system protections, and approvals for audit testing."
          value={testingGuardrails}
          onChange={setTestingGuardrails}
          rows={2}
          maxLength={2000}
          isOptional
          isDisabled={busy}
        />
      </VStack>
      <Divider />
      <VStack gap={3}>
        <Heading level={3} accessibilityLevel={2}>Audit fieldwork record</Heading>
        <Text type="supporting" color="secondary">
          Required when marking the audit completed.
        </Text>
        <DateField
          label="Audit date (UTC)"
          value={toDateValue(auditDate)}
          onChange={(value) => setAuditDate(value ?? "")}
          isOptional={status !== "completed"}
          isDisabled={busy}
          width="100%"
        />
        <TextArea
          label="Areas covered"
          value={areasCovered}
          onChange={setAreasCovered}
          rows={3}
          maxLength={2000}
          isOptional={status !== "completed"}
          isDisabled={busy}
        />
        <TextArea
          label="Evidence reviewed"
          value={evidenceReviewed}
          onChange={setEvidenceReviewed}
          rows={3}
          maxLength={2000}
          isOptional={status !== "completed"}
          isDisabled={busy}
        />
        <TextArea
          label="Summary"
          value={summary}
          onChange={setSummary}
          rows={3}
          maxLength={2000}
          isOptional
          isDisabled={busy}
        />
      </VStack>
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

  const missing = !title.trim()
    ? "Enter a finding title."
    : !description.trim()
      ? "Describe the finding."
      : null;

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
        AbortSignal.any([controller.signal, AbortSignal.timeout(10_000)]),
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
      subtitle={`Recorded on revision ${audit.audit.revision} of ${audit.audit.title}`}
      isOpen
      onClose={onClose}
      onSubmit={() => void submit()}
      submitLabel="Record finding"
      isSubmitting={busy}
      isDirty={Boolean(title || description || clauseRef)}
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
        width="100%"
      />
      <TextInput label="Finding title" value={title} onChange={setTitle} isDisabled={busy} width="100%" maxLength={160} />
      <TextArea
        label="Description"
        value={description}
        onChange={setDescription}
        rows={4}
        maxLength={2000}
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
          width="100%"
        />
      )}
      <TextInput
        label="Clause or requirement reference"
        description="Optional identifier, for example 9.2 or A.5.35."
        value={clauseRef}
        onChange={setClauseRef}
        isOptional
        isDisabled={busy}
        width="100%"
        maxLength={64}
      />
    </FormDrawer>
  );
}
