import { formatCount, formatDate, translate } from "../i18n/incidents-actions-registers";
import { useTranslation } from "react-i18next";
import { Banner } from "@astryxdesign/core/Banner";
import type { DateInputProps } from "@astryxdesign/core/DateInput";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { Selector } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { listControls } from "../controls/transport";
import { ApiError } from "../shared/apiError";
import { createRequestId } from "../shared/requestId";
import type { SavedField } from "../shared/savedChanges";
import { withRequestTimeout } from "../shared/timeouts";
import { DateField } from "../ui/DateField";
import { DateText } from "../ui/DateText";
import { Facts } from "../ui/layout";
import { FieldPair, FormSection } from "../ui/forms/FormSection";
import { SavedChangesNotice } from "../ui/forms/SavedChangesNotice";
import { rereadFailure, useNewerRecord } from "../ui/forms/useNewerRecord";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { Person, type PersonRecord } from "../ui/Person";
import { personName } from "../ui/personName";
import { PersonPicker } from "../ui/pickers/PersonPicker";
import {
  defaultDueDateForSeverity,
  GOVERNANCE_TEXT_MAX,
  GOVERNANCE_TITLE_MAX,
  NONCONFORMITY_SOURCE_LABELS,
  NONCONFORMITY_STATUS_LABELS,
  SEVERITY_LABELS,
  todayUtcDate,
} from "./constants";
import { severityDays, useWorkspacePeriods, type WorkspacePeriods } from "../shared/workspacePeriods";
import { governanceKeys, useEveryGovernanceRecord } from "./queries";
import { createNonconformity, readNonconformity, recordEffectivenessReview, reviseNonconformity } from "./transport";
import {
  GovernanceApiError,
  type EffectivenessOutcome,
  type InternalAuditDetail,
  type InternalAuditFinding,
  type NonconformityDetail,
  type NonconformitySourceKind,
  type Severity,
} from "./types";
import { TASK_OWNER } from "../shared/ownerEligibility";
import { type MissingInput, useMissingInput } from "../ui/forms/useMissingInput";

const ISO_DATE = /^\d{4}-\d{2}-\d{2}$/;

function toDateValue(value: string): DateInputProps["value"] {
  return ISO_DATE.test(value) ? (value as DateInputProps["value"]) : undefined;
}

const SOURCE_OPTIONS = (Object.keys(NONCONFORMITY_SOURCE_LABELS) as NonconformitySourceKind[]).map((value) => ({
  value,
  get label() { return NONCONFORMITY_SOURCE_LABELS[value]; },
}));

const SEVERITY_OPTIONS = (Object.keys(SEVERITY_LABELS) as Severity[]).map((value) => ({
  value,
  get label() { return SEVERITY_LABELS[value]; },
}));

const EDIT_STATUS_OPTIONS = [
  { value: "open", get label() { return NONCONFORMITY_STATUS_LABELS.open; } },
  { value: "action_completed", get label() { return NONCONFORMITY_STATUS_LABELS.action_completed; } },
];

export type NonconformitySeed = {
  sourceKind: NonconformitySourceKind;
  title: string;
  description: string;
  controlId?: string | null;
  internalAuditId?: string | null;
  internalAuditFindingId?: string | null;
  sourceLabel?: string;
};

export function seedFromAuditFinding(audit: InternalAuditDetail, finding: InternalAuditFinding): NonconformitySeed {
  return {
    sourceKind: "internal_audit",
    title: finding.title,
    description: finding.description,
    controlId: finding.controlId,
    internalAuditId: audit.audit.id,
    internalAuditFindingId: finding.id,
    sourceLabel: translate("ia", { id: audit.audit.id, title: audit.audit.title }),
  };
}

/** The form's fields as the corrective action has them, or as a new one starts. */
function nonconformityValues(
  nc: NonconformityDetail["nonconformity"] | undefined,
  seed: NonconformitySeed | null | undefined,
  periods: WorkspacePeriods,
) {
  const discovered = nc?.discoveredOn ?? todayUtcDate();
  const initialSev: Severity = nc?.severity ?? "medium";
  const defaultDue = nc?.defaultDueOn || defaultDueDateForSeverity(discovered, initialSev, periods);
  return {
    sourceKind: (nc?.sourceKind ?? seed?.sourceKind ?? "internal_audit") as NonconformitySourceKind,
    title: nc?.title ?? seed?.title ?? "",
    description: nc?.description ?? seed?.description ?? "",
    severity: initialSev,
    discoveredOn: discovered,
    ownerMemberId: nc?.ownerMemberId ?? "",
    dueOn: nc?.dueOn ?? defaultDue,
    dueReason: nc?.dueReason ?? "",
    status: (nc?.status === "action_completed" ? "action_completed" : "open") as "open" | "action_completed",
    controlId: nc?.controlId ?? seed?.controlId ?? "",
    correction: nc?.correction ?? "",
    rootCause: nc?.rootCause ?? "",
    correctiveAction: nc?.correctiveAction ?? "",
  };
}
type NonconformityValues = ReturnType<typeof nonconformityValues>;

/**
 * Create or revise a nonconformity and corrective action (DESIGN.md pattern 2).
 * Suggests a due date from the periods the company chose for each severity;
 * cannot close directly (closing requires an independent effectiveness review).
 */
export function NonconformityFormDrawer({
  access,
  existing: opened,
  nextStatus,
  seed,
  canManageProgram = true,
  onSaved,
  onClose,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  existing: NonconformityDetail | null;
  nextStatus?: "open" | "action_completed";
  seed?: NonconformitySeed | null;
  canManageProgram?: boolean;
  onSaved: (detail: NonconformityDetail, message: string) => void;
  onClose: () => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("incidents-actions-registers");
  // The record as the form opened it: a background refresh must not move the revision a save is made on.
  const [existing, setExisting] = useState(opened);
  const nc = existing?.nonconformity;
  const periods = useWorkspacePeriods(access);
  const initial = nonconformityValues(nc, seed, periods);

  const [sourceKind, setSourceKind] = useState<NonconformitySourceKind>(initial.sourceKind);
  const [title, setTitle] = useState(initial.title);
  const [description, setDescription] = useState(initial.description);
  const [severity, setSeverity] = useState<Severity>(initial.severity);
  const [discoveredOn, setDiscoveredOn] = useState(initial.discoveredOn);
  const [ownerMemberId, setOwnerMemberId] = useState(initial.ownerMemberId);
  const [dueOn, setDueOn] = useState(initial.dueOn);
  const [dueCustomized, setDueCustomized] = useState(Boolean(nc && nc.dueReason));
  const [dueReason, setDueReason] = useState(initial.dueReason);
  const [status, setStatus] = useState<"open" | "action_completed">(nextStatus ?? initial.status);
  const [controlId, setControlId] = useState(initial.controlId);
  const [correction, setCorrection] = useState(initial.correction);
  const [rootCause, setRootCause] = useState(initial.rootCause);
  const [correctiveAction, setCorrectiveAction] = useState(initial.correctiveAction);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const requestIdRef = useRef(createRequestId("nc"));
  const controllerRef = useRef<AbortController | null>(null);
  useEffect(() => () => controllerRef.current?.abort(), []);

  const readControls = useCallback(
    (before: string | null, signal: AbortSignal) =>
      listControls(access, before, signal).then((page) => ({ items: page.controls, nextBefore: page.nextBefore })),
    [access],
  );
  const controlsQuery = useEveryGovernanceRecord(
    governanceKeys.selectorControls(access),
    readControls,
    canManageProgram,
  );

  const computedDefaultDue = existing && nc?.defaultDueOn
    ? nc.defaultDueOn
    : defaultDueDateForSeverity(discoveredOn, severity, periods);
  // The periods arrived after the drawer opened: the suggested date follows them until someone picks another.
  const [suggestedFrom, setSuggestedFrom] = useState(periods);
  if (suggestedFrom !== periods) {
    setSuggestedFrom(periods);
    if (!existing && !dueCustomized && ISO_DATE.test(discoveredOn)) setDueOn(computedDefaultDue);
  }
  const needsDueReason = ISO_DATE.test(dueOn) && dueOn !== computedDefaultDue;

  function handleSeverityChange(next: Severity) {
    setSeverity(next);
    if (!existing && !dueCustomized) {
      setDueOn(defaultDueDateForSeverity(discoveredOn, next, periods));
    }
  }

  function handleDiscoveredChange(next: string) {
    setDiscoveredOn(next);
    if (!existing && !dueCustomized && ISO_DATE.test(next)) {
      setDueOn(defaultDueDateForSeverity(next, severity, periods));
    }
  }

  const knownPeople = useMemo<PersonRecord[]>(
    () => (nc?.owner ? [nc.owner] : []),
    [nc?.owner],
  );

  const controlOptions = useMemo(() => {
    const map = new Map<string, { value: string; label: string }>();
    map.set("", { value: "", label: t("noLinkedControl") });
    if (nc?.controlId && nc.controlTitle) {
      map.set(nc.controlId, { value: nc.controlId, label: nc.controlTitle });
    }
    for (const control of controlsQuery.items) {
      map.set(control.id, { value: control.id, label: control.title });
    }
    return [...map.values()];
  }, [controlsQuery.items, nc?.controlId, nc?.controlTitle]);

  const titleTooLong = title.trim().length > GOVERNANCE_TITLE_MAX;
  const missing = ((): MissingInput<string> | null => {
    if (!title.trim()) return ["title", t("enterATitle")];
    if (titleTooLong) return ["title", t("keepTheTitleWithinCharacters", { limit: formatCount(GOVERNANCE_TITLE_MAX) })];
    if (!description.trim()) return ["description", t("describeTheCorrectiveAction")];
    if (!ownerMemberId) return ["owner", t("chooseAnOwner")];
    if (!ISO_DATE.test(dueOn)) return ["due", t("chooseADueDate")];
    if (canManageProgram && needsDueReason && !dueReason.trim()) {
      return ["dueReason", t("enterAReasonForOverridingTheDefault")];
    }
    return null;
  })();

  const isDirty = sourceKind !== initial.sourceKind
    || title !== initial.title
    || description !== initial.description
    || severity !== initial.severity
    || discoveredOn !== initial.discoveredOn
    || ownerMemberId !== initial.ownerMemberId
    || ((existing !== null || dueCustomized) && dueOn !== initial.dueOn)
    || dueReason !== initial.dueReason
    || status !== initial.status
    || controlId !== initial.controlId
    || correction !== initial.correction
    || rootCause !== initial.rootCause
    || correctiveAction !== initial.correctiveAction;

  async function submit() {
    if (missing || busy) return;
    const controller = new AbortController();
    controllerRef.current = controller;
    newer.onSave();
    setBusy(true);
    setError("");
    const signal = withRequestTimeout(controller.signal);
    const resolvedDueReason = needsDueReason ? dueReason.trim() || null : null;
    try {
      const saved = existing && nc
        ? await reviseNonconformity(
            access,
            nc.id,
            {
              expectedRevision: nc.revision,
              title: title.trim(),
              description: description.trim(),
              correction: correction.trim() || null,
              rootCause: rootCause.trim() || null,
              correctiveAction: correctiveAction.trim() || null,
              ownerMemberId: canManageProgram ? ownerMemberId : nc.ownerMemberId,
              dueOn: canManageProgram ? dueOn : nc.dueOn,
              dueReason: canManageProgram ? resolvedDueReason : (nc.dueReason ?? null),
              controlId: canManageProgram ? (controlId || null) : (nc.controlId ?? null),
              status,
            },
            requestIdRef.current,
            signal,
          )
        : await createNonconformity(
            access,
            {
              sourceKind,
              title: title.trim(),
              description: description.trim(),
              correction: correction.trim() || null,
              rootCause: rootCause.trim() || null,
              correctiveAction: correctiveAction.trim() || null,
              severity,
              ownerMemberId,
              discoveredOn,
              ...(needsDueReason ? { dueOn } : {}),
              dueReason: resolvedDueReason,
              controlId: controlId || null,
              ...(seed?.internalAuditId ? { internalAuditId: seed.internalAuditId } : {}),
              ...(seed?.internalAuditFindingId ? { internalAuditFindingId: seed.internalAuditFindingId } : {}),
            },
            requestIdRef.current,
            signal,
          );
      if (controller.signal.aborted) return;
      requestIdRef.current = createRequestId("nc");
      onSaved(saved, existing ? t("correctiveActionUpdated") : t("correctiveActionRecorded"));
    } catch (failure: unknown) {
      if (controller.signal.aborted) return;
      if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) {
        onAccessChange(failure);
        return;
      }
      if (failure instanceof GovernanceApiError) {
        if (failure.code === "due_reason_required") {
          setError(t("enterAReasonForOverridingTheDefault"));
          return;
        }
        if (failure.code === "stale_revision" && nc) {
          const latest = await readNonconformity(access, nc.id, signal).catch(rereadFailure(onAccessChange));
          if (controller.signal.aborted || latest === null) return;
          if (latest && latest.nonconformity.revision > nc.revision) setExisting(latest);
          else setError(t("couldNotSaveTheCorrectiveActionTry"));
          return;
        }
        if (failure.code === "effectiveness_review_required") {
          setError(t("closingACorrectiveActionRequiresAnIndependent"));
          return;
        }
      }
      setError(t("couldNotSaveTheCorrectiveActionTry"));
    } finally {
      if (!controller.signal.aborted) setBusy(false);
    }
  }

  const notSet = (value: string) => value || t("notSet");
  const day = (value: string) => (value ? <DateText value={value} /> : t("notSet"));
  const changedFields: SavedField<NonconformityValues>[] = [
    { key: "title", label: t("title"), show: (shown) => shown.title },
    { key: "description", label: t("description"), show: (shown) => shown.description },
    { key: "status", label: t("status"), show: (shown) => NONCONFORMITY_STATUS_LABELS[shown.status] },
    { key: "severity", label: t("severity"), show: (shown) => SEVERITY_LABELS[shown.severity] },
    {
      key: "ownerMemberId", label: t("owner"),
      show: (shown) => (nc?.owner?.id === shown.ownerMemberId ? <Person person={nc.owner} inline /> : null),
    },
    { key: "dueOn", label: t("dueDateUTC"), show: (shown) => day(shown.dueOn) },
    { key: "dueReason", label: t("reasonForDueDateOverride"), show: (shown) => notSet(shown.dueReason) },
    {
      key: "controlId", label: t("relatedControl"),
      show: (shown) => controlOptions.find((option) => option.value === shown.controlId)?.label ?? null,
    },
    { key: "correction", label: t("immediateCorrectionContainment"), show: (shown) => notSet(shown.correction) },
    { key: "rootCause", label: t("rootCauseAnalysis"), show: (shown) => notSet(shown.rootCause) },
    { key: "correctiveAction", label: t("correctiveActionPlan"), show: (shown) => notSet(shown.correctiveAction) },
  ];
  const newer = useNewerRecord<NonconformityValues>({
    record: nc,
    valuesOf: () => initial,
    draft: {
      sourceKind, title, description, severity, discoveredOn, ownerMemberId, dueOn, dueReason, status, controlId,
      correction, rootCause, correctiveAction,
    },
    fields: changedFields,
    apply: (merged) => {
      setTitle(merged.title);
      setDescription(merged.description);
      setSeverity(merged.severity);
      setOwnerMemberId(merged.ownerMemberId);
      setDueOn(merged.dueOn);
      setDueReason(merged.dueReason);
      setStatus(merged.status);
      setControlId(merged.controlId);
      setCorrection(merged.correction);
      setRootCause(merged.rootCause);
      setCorrectiveAction(merged.correctiveAction);
    },
    isBusy: busy,
    hasError: error !== "",
    resend: () => void submit(),
  });

  const { showMissing, missingStatus } = useMissingInput(missing);
  return (
    <FormDrawer
      cancelLabel={t("cancel")}
      title={existing ? t("editCorrectiveAction") : t("newCorrectiveAction")}
      subtitle={existing && nc ? t("savesRevisionOfNC", { value: formatCount(nc.revision + 1), id: nc.id }) : seed?.sourceLabel ? t("linkedTo", { sourceLabel: seed.sourceLabel }) : undefined}
      size="wide"
      isOpen
      onClose={onClose}
      onSubmit={() => void submit()}
      submitLabel={existing ? t("saveRevision") : t("createCorrectiveAction")}
      isSubmitting={busy}
      isDirty={isDirty}
      onMissing={showMissing}
      error={error || undefined}
    >
      {newer.changes.length > 0 && <SavedChangesNotice changes={newer.changes} />}
      <FormSection title={t("basics")}>
        {!existing && (
          <Selector
            label={t("source")}
            options={SOURCE_OPTIONS}
            value={sourceKind}
            onChange={(value) => {
              if (
                value === "internal_audit"
                || value === "external_audit"
                || value === "incident"
                || value === "failed_check"
                || value === "review"
              ) {
                setSourceKind(value);
              }
            }}
            isDisabled={busy || Boolean(seed?.internalAuditId)}
          />
        )}
        <TextInput
          label={t("title")}
          value={title}
          onChange={setTitle}
          status={missingStatus("title") ?? (titleTooLong ? { type: "error", message: t("keepTheTitleWithinCharacters", { limit: formatCount(GOVERNANCE_TITLE_MAX) }) } : undefined)}
          isDisabled={busy}
        />
        <TextArea
          label={t("description")} status={missingStatus("description")}
          value={description}
          onChange={setDescription}
          rows={3}
          maxLength={GOVERNANCE_TEXT_MAX}
          isDisabled={busy}
        />
        {existing ? (
          <Selector
            label={t("status")}
            options={EDIT_STATUS_OPTIONS}
            value={status}
            onChange={(value) => {
              if (value === "open" || value === "action_completed") setStatus(value);
            }}
            isDisabled={busy}
          />
        ) : (
          <FieldPair>
            <Selector
              label={t("severity")}
              options={SEVERITY_OPTIONS}
              value={severity}
              onChange={(value) => {
                if (value === "critical" || value === "high" || value === "medium" || value === "low") {
                  handleSeverityChange(value);
                }
              }}
              isDisabled={busy}
            />
            <DateField
              label={t("discoveredOnUTC")}
              value={toDateValue(discoveredOn)}
              onChange={(value) => handleDiscoveredChange(value ?? "")}
              isDisabled={busy}
            />
          </FieldPair>
        )}
      </FormSection>
      <FormSection title={t("ownershipAndSchedule")}>
        {canManageProgram ? (
          <>
            <PersonPicker
              access={access}
              role="operator" {...TASK_OWNER}
              label={t("owner")} status={missingStatus("owner")}
              labelTooltip={t("anotherMemberMustReviewEffectiveness")}
              value={ownerMemberId}
              onChange={setOwnerMemberId}
              knownPeople={knownPeople}
              onAuthFailure={onAccessChange}
              isRequired
              isDisabled={busy}
            />
            <DateField
              label={t("dueDateUTC")} status={missingStatus("due")}
              labelTooltip={t("defaultForSeverityDays", { value: SEVERITY_LABELS[severity].toLowerCase(), value2: formatDate(computedDefaultDue), value3: formatCount(severityDays(periods, severity)) })}
              value={toDateValue(dueOn)}
              onChange={(value) => {
                setDueCustomized(true);
                setDueOn(value ?? "");
              }}
              isDisabled={busy}
            />
            {(needsDueReason || dueReason.trim() !== "") && (
              <TextArea
                label={t("reasonForDueDateOverride")} status={missingStatus("dueReason")}
                value={dueReason}
                onChange={setDueReason}
                rows={2}
                maxLength={GOVERNANCE_TEXT_MAX}
                isOptional={!needsDueReason}
                isDisabled={busy}
              />
            )}
            <Selector
              label={t("relatedControl")}
              options={controlOptions}
              value={controlId}
              onChange={(value) => setControlId(value ?? "")}
              isOptional
              isDisabled={busy}
            />
          </>
        ) : nc ? (
          <Facts placement="stack">
            <MetadataListItem label={t("owner")}>
              <Person person={nc.owner} inline />
            </MetadataListItem>
            <MetadataListItem label={t("dueDate")}>
              <DateText value={nc.dueOn} />
            </MetadataListItem>
            {nc.controlId && (
              <MetadataListItem label={t("relatedControl")}>
                <Text>{nc.controlTitle ?? t("controlReference", { controlId: nc.controlId })}</Text>
              </MetadataListItem>
            )}
          </Facts>
        ) : null}
      </FormSection>
      <FormSection title={t("correctiveAction")}>
        <TextArea
          label={t("immediateCorrectionContainment")}
          value={correction}
          onChange={setCorrection}
          rows={2}
          maxLength={GOVERNANCE_TEXT_MAX}
          isOptional
          isDisabled={busy}
        />
        <TextArea
          label={t("rootCauseAnalysis")}
          value={rootCause}
          onChange={setRootCause}
          rows={3}
          maxLength={GOVERNANCE_TEXT_MAX}
          isOptional
          isDisabled={busy}
        />
        <TextArea
          label={t("correctiveActionPlan")}
          labelTooltip={t("permanentActionToPreventRecurrenceRequiredBefore")}
          value={correctiveAction}
          onChange={setCorrectiveAction}
          rows={3}
          maxLength={GOVERNANCE_TEXT_MAX}
          isOptional
          isDisabled={busy}
        />
      </FormSection>
    </FormDrawer>
  );
}

/**
 * Records an effectiveness review on a corrective action (Acc 3).
 * Refuses the current owner, whoever owned the action when it was reported done and whoever reported it, as the server
 * does (409), and says before the form is filled in how a team of two gets on.
 */
export function EffectivenessReviewDrawer({
  access,
  detail,
  onStale,
  onSaved,
  onClose,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  detail: NonconformityDetail;
  /** The corrective action was revised since this opened: reads it again beneath the drawer. */
  onStale: () => void;
  onSaved: (updated: NonconformityDetail, message: string) => void;
  onClose: () => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("incidents-actions-registers");
  const nc = detail.nonconformity;
  const isOwner = access.memberId === nc.ownerMemberId;
  const { reportedDone } = detail;
  const didIt = reportedDone?.owner.id === access.memberId || reportedDone?.by.id === access.memberId;
  const cannotReview = isOwner || didIt;
  const initialReviewedOnRef = useRef(todayUtcDate());
  const [reviewedOn, setReviewedOn] = useState(initialReviewedOnRef.current);
  const [outcome, setOutcome] = useState<EffectivenessOutcome | null>(null);
  const [notes, setNotes] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [stale, setStale] = useState(false);
  const requestIdRef = useRef(createRequestId("eff"));
  const controllerRef = useRef<AbortController | null>(null);
  useEffect(() => () => controllerRef.current?.abort(), []);

  const missingCorrectiveAction = outcome === "effective" && !(nc.correctiveAction ?? "").trim();
  const blocked = cannotReview ? t("anotherMemberMustReviewEffectiveness")
    : missingCorrectiveAction ? t("recordACorrectiveActionPlanBeforeClosing") : undefined;
  const missing: MissingInput<string> | null = !ISO_DATE.test(reviewedOn) ? ["reviewedOn", t("chooseTheReviewDate")]
    : reviewedOn > todayUtcDate() ? ["reviewedOn", t("dateAfterToday")]
      : outcome === null ? ["outcome", t("chooseWhetherTheCorrectiveActionWasEffective")]
        : !notes.trim() ? ["notes", t("describeTheEvidenceVerifiedDuringThisEffectiveness")] : null;

  const isDirty = reviewedOn !== initialReviewedOnRef.current
    || outcome !== null
    || notes !== "";

  async function submit() {
    if (missing || busy || stale || outcome === null) return;
    const controller = new AbortController();
    controllerRef.current = controller;
    setBusy(true);
    setError("");
    try {
      const updated = await recordEffectivenessReview(
        access,
        nc.id,
        { expectedRevision: nc.revision, reviewedOn, outcome, notes: notes.trim() },
        requestIdRef.current,
        withRequestTimeout(controller.signal),
      );
      if (controller.signal.aborted) return;
      requestIdRef.current = createRequestId("eff");
      onSaved(
        updated,
        outcome === "effective"
          ? t("effectivenessVerifiedAndCorrectiveActionClosed")
          : t("effectivenessReviewRecordedCorrectiveActionStaysOpen"),
      );
    } catch (failure: unknown) {
      if (controller.signal.aborted) return;
      if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) {
        onAccessChange(failure);
        return;
      }
      if (failure instanceof GovernanceApiError) {
        if (failure.code === "revision_changed") {
          setStale(true);
          onStale();
          return;
        }
        if (failure.code === "same_person_effectiveness_review") {
          setError(t("anotherMemberMustReviewEffectiveness"));
          return;
        }
        if (failure.code === "corrective_action_required") {
          setError(t("planRequiredToClose"));
          return;
        }
        if (failure.code === "nonconformity_already_closed") {
          setError(t("thisCorrectiveActionIsAlreadyClosed"));
          return;
        }
      }
      setError(t("couldNotRecordTheEffectivenessReviewTry"));
    } finally {
      if (!controller.signal.aborted) setBusy(false);
    }
  }

  const { showMissing, missingStatus } = useMissingInput(missing);
  return (
    <FormDrawer
      cancelLabel={t("cancel")}
      title={t("recordEffectivenessReview")}
      subtitle={t("recordsRevisionOfNC", { value: formatCount(nc.revision + 1), id: nc.id, title: nc.title })}
      size="wide"
      isOpen
      onClose={onClose}
      onSubmit={() => void submit()}
      submitLabel={outcome === "effective" ? t("verifyAndClose") : t("recordReview")}
      isSubmitting={busy}
      isDirty={isDirty}
      onMissing={showMissing} disabledReason={blocked}
      isSubmitDisabled={stale}
      error={stale ? t("shell-home:savedChanges.decideAgain") : error || undefined}
    >
      {cannotReview && (
        <Banner
          status="warning"
          role="alert"
          title={t("independentReviewerRequired")}
          description={reportedDone && reportedDone.by.id !== reportedDone.owner.id
            ? t("independentReviewerReportedForOwner", { reporter: personName(reportedDone.by), owner: personName(reportedDone.owner) })
            : !isOwner ? t("independentReviewerAfterHandover", { name: nc.owner ? personName(nc.owner) : nc.ownerMemberId })
              : reportedDone && reportedDone.owner.active !== false && !didIt ? t("independentReviewerGiveBack", { name: personName(reportedDone.owner) })
                : t("independentReviewerNeeded")}
        />
      )}
      <DateField
        label={t("reviewedOnUTC")}
        value={toDateValue(reviewedOn)}
        onChange={(value) => setReviewedOn(value ?? "")}
        status={missingStatus("reviewedOn") ?? (reviewedOn > todayUtcDate() ? { type: "error", message: t("dateAfterToday") } : undefined)}
        isDisabled={busy || cannotReview}
      />
      <RadioList
        label={t("outcome")} status={missingStatus("outcome")}
        value={outcome ?? ""}
        onChange={(value) => {
          if (value === "effective" || value === "not_effective") setOutcome(value);
        }}
        isDisabled={busy || cannotReview}
        isRequired
      >
        <RadioListItem label={t("effectiveCloseCorrectiveAction")} value="effective" />
        <RadioListItem label={t("notEffectiveKeepOpen")} value="not_effective" />
      </RadioList>
      <TextArea
        label={t("effectivenessReviewNotes")} status={missingStatus("notes")}
        value={notes}
        onChange={setNotes}
        rows={4}
        maxLength={GOVERNANCE_TEXT_MAX}
        isDisabled={busy || cannotReview}
      />
    </FormDrawer>
  );
}
