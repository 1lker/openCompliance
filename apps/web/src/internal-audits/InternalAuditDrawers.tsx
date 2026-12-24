import { i18n } from "../i18n";
import { formatCount } from "../ui/format";
import { useTranslation } from "react-i18next";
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
import type { SavedField } from "../shared/savedChanges";
import { withRequestTimeout } from "../shared/timeouts";
import { DateField } from "../ui/DateField";
import { DateText } from "../ui/DateText";
import { ContentStack } from "../ui/layout";
import { formatMultiFilterValue } from "../ui/layout/FilterBar";
import { FieldPair, FormSection } from "../ui/forms/FormSection";
import { SavedChangesNotice } from "../ui/forms/SavedChangesNotice";
import { rereadFailure, useNewerRecord } from "../ui/forms/useNewerRecord";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { PersonPicker } from "../ui/pickers/PersonPicker";
import { Person, type PersonRecord } from "../ui/Person";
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
import { createInternalAudit, readInternalAudit, recordInternalAuditFinding, reviseInternalAudit } from "./transport";
import {
  GovernanceApiError,
  type FindingGrade,
  type IndependenceConflictControl,
  type InternalAuditDetail,
  type InternalAuditStatus,
  type SaveInternalAuditInput,
} from "./types";
import { type MissingInput, useMissingInput } from "../ui/forms/useMissingInput";

const ISO_DATE = /^\d{4}-\d{2}-\d{2}$/;

function toDateValue(value: string): DateInputProps["value"] {
  return ISO_DATE.test(value) ? (value as DateInputProps["value"]) : undefined;
}

const AUDIT_STATUS_OPTIONS = (Object.keys(AUDIT_STATUS_LABELS) as InternalAuditStatus[]).map((value) => ({
  value,
  get label() { return AUDIT_STATUS_LABELS[value]; },
}));

const FINDING_GRADE_OPTIONS = (Object.keys(FINDING_GRADE_LABELS) as FindingGrade[]).map((value) => ({
  value,
  get label() { return FINDING_GRADE_LABELS[value]; },
}));

function sameIdSet(left: readonly string[], right: readonly string[]): boolean {
  if (left.length !== right.length) return false;
  const a = [...left].sort();
  const b = [...right].sort();
  return a.every((value, index) => value === b[index]);
}

/** The form's fields as the audit has them, or as a new audit starts. */
function auditValues(record: InternalAuditDetail | null) {
  const audit = record?.audit;
  return {
    title: audit?.title ?? "",
    scope: audit?.scope ?? "",
    criteria: audit?.criteria ?? "",
    frameworkCodes: audit?.frameworkCodes ?? [],
    plannedDate: audit?.plannedDate ?? todayUtcDate(),
    status: (audit?.status ?? "planned") as InternalAuditStatus,
    auditorMemberId: audit?.auditorMemberId ?? "",
    auditorName: audit?.auditorName ?? "",
    auditorAffiliation: audit?.auditorAffiliation ?? "",
    auditedControlIds: record?.auditedControls.map((control) => control.id) ?? [],
    scopeEntryIds: record?.scopeEntries.map((entry) => entry.id) ?? [],
    independenceNote: audit?.independenceNote ?? "",
    conflictReason: audit?.independenceConflictReason ?? "",
    testingGuardrails: audit?.testingGuardrails ?? "",
    auditDate: audit?.auditDate ?? "",
    areasCovered: audit?.areasCovered ?? "",
    evidenceReviewed: audit?.evidenceReviewed ?? "",
    summary: audit?.summary ?? "",
  };
}
type AuditValues = ReturnType<typeof auditValues>;

/**
 * Plan, update, or complete an internal audit (DESIGN.md pattern 2).
 * Enforces Acc 2: if the chosen workspace auditor owns any audited control, immediately warns and
 * requires a written independence acknowledgement reason.
 */
export function InternalAuditFormDrawer({
  access,
  existing: opened,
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
  const { t } = useTranslation("audit-review");
  // The record as the form opened it: a background refresh must not move the revision a save is made on.
  const [existing, setExisting] = useState(opened);
  const initial = auditValues(existing);
  const [title, setTitle] = useState(initial.title);
  const [scope, setScope] = useState(initial.scope);
  const [criteria, setCriteria] = useState(initial.criteria);
  const [frameworkCodes, setFrameworkCodes] = useState<string[]>(initial.frameworkCodes);
  const [plannedDate, setPlannedDate] = useState(initial.plannedDate);
  const [status, setStatus] = useState<InternalAuditStatus>(initial.status);
  const [auditorMemberId, setAuditorMemberId] = useState(initial.auditorMemberId);
  const [auditorName, setAuditorName] = useState(initial.auditorName);
  const [auditorAffiliation, setAuditorAffiliation] = useState(initial.auditorAffiliation);
  const [auditedControlIds, setAuditedControlIds] = useState<string[]>(initial.auditedControlIds);
  const [scopeEntryIds, setScopeEntryIds] = useState<string[]>(initial.scopeEntryIds);
  const [independenceNote, setIndependenceNote] = useState(initial.independenceNote);
  const [conflictReason, setConflictReason] = useState(initial.conflictReason);
  const [testingGuardrails, setTestingGuardrails] = useState(initial.testingGuardrails);
  const [auditDate, setAuditDate] = useState(initial.auditDate);
  const [areasCovered, setAreasCovered] = useState(initial.areasCovered);
  const [evidenceReviewed, setEvidenceReviewed] = useState(initial.evidenceReviewed);
  const [summary, setSummary] = useState(initial.summary);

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
    if (existing?.audit.auditor) map.set(existing.audit.auditor.id, existing.audit.auditor);
    for (const control of controlsQuery.items) {
      if (control.owner) map.set(control.owner.id, control.owner);
    }
    for (const control of existing?.auditedControls ?? []) {
      if (control.owner) map.set(control.owner.id, control.owner);
    }
    return [...map.values()];
  }, [controlsQuery.items, existing?.auditedControls, existing?.audit.auditor]);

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
    ? t("frameworkLimit", { limit: GOVERNANCE_MAX_SELECTIONS })
    : normalizedFrameworkCodes.some((code) => code.length > GOVERNANCE_CLAUSE_REF_MAX)
      ? t("referenceLimit", { limit: GOVERNANCE_CLAUSE_REF_MAX })
      : null;
  const auditedControlsError = auditedControlIds.length > GOVERNANCE_MAX_SELECTIONS
    ? t("auditControlLimit", { limit: GOVERNANCE_MAX_SELECTIONS })
    : null;
  const scopeEntriesError = scopeEntryIds.length > GOVERNANCE_MAX_SELECTIONS
    ? t("scopeLimit", { limit: GOVERNANCE_MAX_SELECTIONS })
    : null;
  const auditorNameTooLong = auditorName.trim().length > GOVERNANCE_TITLE_MAX;
  const auditorAffiliationTooLong = auditorAffiliation.trim().length > GOVERNANCE_TITLE_MAX;

  const missing = ((): MissingInput<string> | null => {
    if (!title.trim()) return ["title", t("enterAnAuditTitle")];
    if (titleTooLong) return ["title", t("auditTitleLimit", { limit: GOVERNANCE_TITLE_MAX })];
    if (!ISO_DATE.test(plannedDate)) return ["plannedDate", t("chooseThePlannedDate")];
    if (!scope.trim()) return ["scope", t("describeTheAuditScope")];
    if (!criteria.trim()) return ["criteria", t("describeTheAuditCriteria")];
    if (frameworkCodesError) return ["frameworks", frameworkCodesError];
    if (auditedControlsError) return ["controls", auditedControlsError];
    if (scopeEntriesError) return ["scopeEntries", scopeEntriesError];
    if (!auditorName.trim()) return ["auditorName", t("enterTheAuditorSName")];
    if (auditorNameTooLong) return ["auditorName", t("auditorLimit", { limit: GOVERNANCE_TITLE_MAX })];
    if (auditorAffiliationTooLong) return ["affiliation", t("affiliationLimit", { limit: GOVERNANCE_TITLE_MAX })];
    if (!independenceNote.trim()) return ["independence", t("enterTheIndependenceNote")];
    if (hasConflict && !conflictReason.trim()) {
      return ["conflict", t("acknowledgeTheAuditorIndependenceConflictWithAReason")];
    }
    if (status === "completed") {
      if (!ISO_DATE.test(auditDate)) return ["auditDate", t("chooseTheAuditDateBeforeMarkingCompleted")];
      if (auditDate > todayUtcDate()) return ["auditDate", t("dateAfterToday")];
      if (!areasCovered.trim()) return ["areas", t("recordTheAreasCoveredBeforeMarkingCompleted")];
      if (!evidenceReviewed.trim()) return ["evidence", t("recordTheEvidenceReviewedBeforeMarkingCompleted")];
    }
    return null;
  })();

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
    newer.onSave();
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
      onSaved(saved, existing ? t("internalAuditRevised") : t("internalAuditPlanned"));
    } catch (failure: unknown) {
      if (controller.signal.aborted) return;
      if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) {
        onAccessChange(failure);
        return;
      }
      if (failure instanceof GovernanceApiError) {
        if (failure.code === "independence_warning_acknowledgement_required") {
          setServerConflicts(failure.conflictedControls);
          setError(t("theSelectedAuditorOwnsOneOrMoreAudited"));
          return;
        }
        if (failure.code === "stale_revision" && existing) {
          const latest = await readInternalAudit(access, existing.audit.id, withRequestTimeout(controller.signal)).catch(rereadFailure(onAccessChange));
          if (controller.signal.aborted || latest === null) return;
          if (latest && latest.audit.revision > existing.audit.revision) setExisting(latest);
          else setError(t("couldNotSaveTheInternalAuditTryAgain"));
          return;
        }
        if (failure.code === "internal_audit_completed") {
          setError(t("thisInternalAuditIsAlreadyCompletedAndCannot"));
          return;
        }
      }
      setError(t("couldNotSaveTheInternalAuditTryAgain"));
    } finally {
      if (!controller.signal.aborted) setBusy(false);
    }
  }

  const showFieldwork = status !== "planned"
    || Boolean(auditDate || areasCovered.trim() || evidenceReviewed.trim() || summary.trim());

  const notSet = (value: string) => value || t("notSet");
  const day = (value: string) => (value ? <DateText value={value} /> : t("notSet"));
  const names = (ids: readonly string[], options: readonly { value: string; label: string }[]) => (ids.length > 0
    ? new Intl.ListFormat(i18n.language).format(ids.map((id) => options.find((option) => option.value === id)?.label ?? id))
    : t("notSet"));
  const changedFields: SavedField<AuditValues>[] = [
    { key: "title", label: t("auditTitle"), show: (shown) => shown.title },
    { key: "status", label: t("status"), show: (shown) => AUDIT_STATUS_LABELS[shown.status] },
    { key: "plannedDate", label: t("plannedDateUTC"), show: (shown) => day(shown.plannedDate) },
    { key: "scope", label: t("auditScope"), show: (shown) => notSet(shown.scope) },
    { key: "criteria", label: t("auditCriteria"), show: (shown) => notSet(shown.criteria) },
    { key: "frameworkCodes", label: t("frameworkReferences"), show: (shown) => names(shown.frameworkCodes, frameworkOptions) },
    { key: "auditedControlIds", label: t("auditedControls"), show: (shown) => names(shown.auditedControlIds, controlOptions) },
    { key: "scopeEntryIds", label: t("programScopeEntries"), show: (shown) => names(shown.scopeEntryIds, scopeOptions) },
    {
      key: "auditorMemberId", label: t("workspaceMemberAsAuditor"), show: (shown) => {
        if (!shown.auditorMemberId) return t("notSet");
        const auditor = knownPeople.find((person) => person.id === shown.auditorMemberId);
        return auditor ? <Person person={auditor} inline /> : null;
      },
    },
    { key: "auditorName", label: t("auditorName"), show: (shown) => notSet(shown.auditorName) },
    { key: "auditorAffiliation", label: t("auditorAffiliation"), show: (shown) => notSet(shown.auditorAffiliation) },
    { key: "independenceNote", label: t("independenceNote"), show: (shown) => notSet(shown.independenceNote) },
    { key: "conflictReason", label: t("reasonForAcknowledgingIndependenceConflict"), show: (shown) => notSet(shown.conflictReason) },
    { key: "testingGuardrails", label: t("safeTestingBoundaries"), show: (shown) => notSet(shown.testingGuardrails) },
    { key: "auditDate", label: t("auditDateUTC"), show: (shown) => day(shown.auditDate) },
    { key: "areasCovered", label: t("areasCovered"), show: (shown) => notSet(shown.areasCovered) },
    { key: "evidenceReviewed", label: t("evidenceReviewed"), show: (shown) => notSet(shown.evidenceReviewed) },
    { key: "summary", label: t("summary"), show: (shown) => notSet(shown.summary) },
  ];
  const newer = useNewerRecord<AuditValues>({
    record: existing?.audit,
    valuesOf: () => initial,
    draft: {
      title, scope, criteria, frameworkCodes, plannedDate, status, auditorMemberId, auditorName, auditorAffiliation,
      auditedControlIds, scopeEntryIds, independenceNote, conflictReason, testingGuardrails, auditDate, areasCovered,
      evidenceReviewed, summary,
    },
    fields: changedFields,
    apply: (merged) => {
      setTitle(merged.title);
      setScope(merged.scope);
      setCriteria(merged.criteria);
      setFrameworkCodes(merged.frameworkCodes);
      setPlannedDate(merged.plannedDate);
      setStatus(merged.status);
      setAuditorMemberId(merged.auditorMemberId);
      setAuditorName(merged.auditorName);
      setAuditorAffiliation(merged.auditorAffiliation);
      setAuditedControlIds(merged.auditedControlIds);
      setScopeEntryIds(merged.scopeEntryIds);
      setIndependenceNote(merged.independenceNote);
      setConflictReason(merged.conflictReason);
      setTestingGuardrails(merged.testingGuardrails);
      setAuditDate(merged.auditDate);
      setAreasCovered(merged.areasCovered);
      setEvidenceReviewed(merged.evidenceReviewed);
      setSummary(merged.summary);
    },
    isBusy: busy,
    hasError: error !== "",
    resend: () => void submit(),
  });

  const { showMissing, missingStatus } = useMissingInput(missing);
  return (
    <FormDrawer
      title={existing ? t("reviseInternalAudit") : t("planInternalAudit")}
      subtitle={existing
        ? t("savesRevision", { revision: formatCount(existing.audit.revision + 1), title: existing.audit.title })
        : undefined}
      size="wide"
      isOpen
      onClose={onClose}
      onSubmit={() => void submit()}
      submitLabel={existing ? t("saveRevision") : t("planInternalAudit")}
      isSubmitting={busy}
      isDirty={isDirty}
      onMissing={showMissing}
      error={error || undefined}
    >
      {newer.changes.length > 0 && <SavedChangesNotice changes={newer.changes} />}
      <FormSection title={t("basics")} description={existing ? undefined : t("recordScopeCriteriaAndAuditorIndependence")}>
        <TextInput
          label={t("auditTitle")}
          value={title}
          onChange={setTitle}
          status={missingStatus("title") ?? (titleTooLong ? { type: "error", message: t("auditTitleLimit", { limit: GOVERNANCE_TITLE_MAX }) } : undefined)}
          isDisabled={busy}
        />
        <FieldPair>
          <Selector
            label={t("status")}
            options={AUDIT_STATUS_OPTIONS}
            value={status}
            onChange={(value) => {
              if (value === "planned" || value === "in_progress" || value === "completed") setStatus(value);
            }}
            isDisabled={busy}
          />
          <DateField
            label={t("plannedDateUTC")} status={missingStatus("plannedDate")}
            value={toDateValue(plannedDate)}
            onChange={(value) => setPlannedDate(value ?? "")}
            isDisabled={busy}
          />
        </FieldPair>
      </FormSection>
      <FormSection title={t("scope")}>
        <TextArea
          label={t("auditScope")} status={missingStatus("scope")}
          labelTooltip={t("systemsTeamsProcessesOrLocationsCovered")}
          value={scope}
          onChange={setScope}
          rows={3}
          maxLength={GOVERNANCE_TEXT_MAX}
          isDisabled={busy}
        />
        <TextArea
          label={t("auditCriteria")} status={missingStatus("criteria")}
          labelTooltip={t("policiesStandardsOrControlRequirementsEvaluatedAgainst")}
          value={criteria}
          onChange={setCriteria}
          rows={3}
          maxLength={GOVERNANCE_TEXT_MAX}
          isDisabled={busy}
        />
        <MultiSelector
          triggerDisplay="labels"
          label={t("frameworkReferences")}
          placeholder={frameworks.isLoading ? t("loadingFrameworks") : t("chooseFrameworks")}
          hasSearch
          hasCreate
          searchPlaceholder={t("searchOrAddFramework")}
          formatValue={formatMultiFilterValue}
          options={frameworkOptions}
          value={frameworkCodes}
          onChange={setFrameworkCodes}
          status={missingStatus("frameworks") ?? (frameworkCodesError ? { type: "error", message: frameworkCodesError } : undefined)}
          isOptional
          isLoading={frameworks.isLoading}
          isDisabled={busy}
        />
        <MultiSelector
          triggerDisplay="labels"
          label={t("auditedControls")}
          labelTooltip={t("checkedAgainstTheAuditorForIndependence")}
          placeholder={loadingOptions ? t("loadingControls") : t("chooseAuditedControls")}
          formatValue={formatMultiFilterValue}
          options={controlOptions.map(({ value, label }) => ({ value, label }))}
          value={auditedControlIds}
          onChange={(next) => {
            setAuditedControlIds(next);
            setServerConflicts([]);
          }}
          status={missingStatus("controls") ?? (auditedControlsError ? { type: "error", message: auditedControlsError } : undefined)}
          isOptional
          isLoading={loadingOptions}
          isDisabled={busy}
        />
        <MultiSelector
          triggerDisplay="labels"
          label={t("programScopeEntries")}
          placeholder={loadingOptions ? t("loadingScopeEntries") : t("chooseScopeEntries")}
          formatValue={formatMultiFilterValue}
          options={scopeOptions}
          value={scopeEntryIds}
          onChange={setScopeEntryIds}
          status={missingStatus("scopeEntries") ?? (scopeEntriesError ? { type: "error", message: scopeEntriesError } : undefined)}
          isOptional
          isLoading={loadingOptions}
          isDisabled={busy}
        />
      </FormSection>
      <FormSection title={t("auditorAndIndependence")}>
        <ContentStack>
        <PersonPicker
          access={access}
          role="operator"
          label={t("workspaceMemberAsAuditor")}
          labelTooltip={t("pickAWorkspaceMemberIfTheAuditorIs")}
          value={auditorMemberId}
          onChange={handleSelectAuditorMember}
          knownPeople={knownPeople}
          onAuthFailure={onAccessChange}
          isOptional
          isDisabled={busy}
        />
        <TextInput
          label={t("auditorName")}
          value={auditorName}
          onChange={setAuditorName}
          status={missingStatus("auditorName") ?? (auditorNameTooLong ? { type: "error", message: t("auditorLimit", { limit: GOVERNANCE_TITLE_MAX }) } : undefined)}
          isDisabled={busy}
        />
        <TextInput
          label={t("auditorAffiliation")}
          labelTooltip={t("teamOrExternalFirm")}
          value={auditorAffiliation}
          onChange={setAuditorAffiliation}
          status={missingStatus("affiliation") ?? (auditorAffiliationTooLong ? { type: "error", message: t("affiliationLimit", { limit: GOVERNANCE_TITLE_MAX }) } : undefined)}
          isOptional
          isDisabled={busy}
        />
        <TextArea
          label={t("independenceNote")} status={missingStatus("independence")}
          labelTooltip={t("confirmThatTheAuditorDoesNotAuditTheir")}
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
              title={t("auditorOwnsAuditedControls")}
              description={t("independenceWarning", { controls: activeConflicts.map((item) => item.title).join(", ") })}
            />
            <TextArea
              label={t("reasonForAcknowledgingIndependenceConflict")} status={missingStatus("conflict")}
              labelTooltip={t("requiredWhenTheAuditorIsTheOwnerOf")}
              value={conflictReason}
              onChange={setConflictReason}
              rows={3}
              maxLength={GOVERNANCE_TEXT_MAX}
              isDisabled={busy}
            />
          </ContentStack>
        )}
        <TextArea
          label={t("safeTestingBoundaries")}
          labelTooltip={t("readOnlyWindowsSystemProtectionsAndApprovalsFor")}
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
          <FormSection title={t("auditFieldworkRecord")} description={t("requiredWhenMarkingTheAuditCompleted")}>
            <ContentStack>
            <DateField
              label={t("auditDateUTC")}
              value={toDateValue(auditDate)}
              onChange={(value) => setAuditDate(value ?? "")}
              status={missingStatus("auditDate") ?? (status === "completed" && auditDate > todayUtcDate() ? { type: "error", message: t("dateAfterToday") } : undefined)}
              isOptional={status !== "completed"}
              isDisabled={busy}
            />
            <TextArea
              label={t("areasCovered")} status={missingStatus("areas")}
              value={areasCovered}
              onChange={setAreasCovered}
              rows={3}
              maxLength={GOVERNANCE_TEXT_MAX}
              isOptional={status !== "completed"}
              isDisabled={busy}
            />
            <TextArea
              label={t("evidenceReviewed")} status={missingStatus("evidence")}
              value={evidenceReviewed}
              onChange={setEvidenceReviewed}
              rows={3}
              maxLength={GOVERNANCE_TEXT_MAX}
              isOptional={status !== "completed"}
              isDisabled={busy}
            />
            <TextArea
              label={t("summary")}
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
  const { t } = useTranslation("audit-review");
  const [grade, setGrade] = useState<FindingGrade | null>(null);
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
    { value: "", label: t("noSpecificControl") },
    ...audit.auditedControls.map((control) => ({ value: control.id, label: control.title })),
  ];

  const titleTooLong = title.trim().length > GOVERNANCE_TITLE_MAX;
  const clauseRefTooLong = clauseRef.trim().length > GOVERNANCE_CLAUSE_REF_MAX;
  const missing: MissingInput<string> | null = !grade
    ? ["grade", t("common:field.fillIn", { name: t("grade") })]
    : !title.trim()
      ? ["title", t("enterAFindingTitle")]
      : titleTooLong
        ? ["title", t("findingTitleLimit", { limit: GOVERNANCE_TITLE_MAX })]
        : clauseRefTooLong
          ? ["clause", t("clauseLimit", { limit: GOVERNANCE_CLAUSE_REF_MAX })]
          : !description.trim()
            ? ["description", t("describeTheFinding")]
            : null;

  const isDirty = grade !== null
    || title !== ""
    || description !== ""
    || controlId !== ""
    || clauseRef !== "";

  async function submit() {
    if (!grade || missing || busy) return;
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
      setError(t("couldNotRecordTheFindingTryAgain"));
    } finally {
      if (!controller.signal.aborted) setBusy(false);
    }
  }

  const { showMissing, missingStatus } = useMissingInput(missing);
  return (
    <FormDrawer
      title={t("recordAuditFinding")}
      subtitle={t("recordsRevision", { revision: formatCount(audit.audit.revision + 1), title: audit.audit.title })}
      size="wide"
      isOpen
      onClose={onClose}
      onSubmit={() => void submit()}
      submitLabel={t("recordFinding")}
      isSubmitting={busy}
      isDirty={isDirty}
      onMissing={showMissing}
      error={error || undefined}
    >
      <Selector
        label={t("grade")}
        options={FINDING_GRADE_OPTIONS}
        value={grade ?? ""}
        status={missingStatus("grade")}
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
        label={t("findingTitle")}
        value={title}
        onChange={setTitle}
        status={missingStatus("title") ?? (titleTooLong ? { type: "error", message: t("findingTitleLimit", { limit: GOVERNANCE_TITLE_MAX }) } : undefined)}
        isDisabled={busy}
      />
      <TextArea
        label={t("description")} status={missingStatus("description")}
        value={description}
        onChange={setDescription}
        rows={4}
        maxLength={GOVERNANCE_TEXT_MAX}
        isDisabled={busy}
      />
      {audit.auditedControls.length > 0 && (
        <Selector
          label={t("relatedControl")}
          options={controlOptions}
          value={controlId}
          onChange={(value) => setControlId(value ?? "")}
          isOptional
          isDisabled={busy}
        />
      )}
      <TextInput
        label={t("clauseOrRequirementReference")}
        labelTooltip={t("forExample92OrA535")}
        value={clauseRef}
        onChange={setClauseRef}
        status={missingStatus("clause") ?? (clauseRefTooLong ? { type: "error", message: t("clauseLimit", { limit: GOVERNANCE_CLAUSE_REF_MAX }) } : undefined)}
        isOptional
        isDisabled={busy}
      />
    </FormDrawer>
  );
}
