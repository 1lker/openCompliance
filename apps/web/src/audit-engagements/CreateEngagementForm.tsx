import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import type { ISODateString } from "@astryxdesign/core/Calendar";
import { CheckboxList, CheckboxListItem } from "@astryxdesign/core/CheckboxList";
import { Heading } from "@astryxdesign/core/Heading";
import { MultiSelector } from "@astryxdesign/core/MultiSelector";
import { Selector } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useQueryClient } from "@tanstack/react-query";
import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import { usePagedRecordsQuery } from "../data/usePagedRecordsQuery";
import { parsePackKey } from "../framework-packs/transport";
import { memberLabel, memberOptionDescription } from "../people/personRecord";
import { isAuthError, type ApiError } from "../shared/apiError";
import { TITLE_MAX } from "../shared/limits";
import { withRequestTimeout } from "../shared/timeouts";
import { utcTodayIso } from "../policies/dateHelpers";
import { DateField } from "../ui/DateField";
import { formatDate } from "../ui/format";
import { Actions, ContentStack, FormRow, InlineRow, PageFailure, TightStack } from "../ui/layout";
import { FieldPair, FormSection } from "../ui/forms/FormSection";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { scrollDrawerToTop } from "../ui/overlay/scrollDrawerToTop";
import { PersonPicker, type PickerPerson } from "../ui/pickers/PersonPicker";
import type { TrayItem } from "../ui/pickers/RecordPicker";
import { AsOfDateContext, dayAfter, inScopeText, isPointInTime, type EngagementScopeEntry } from "./assurance";
import CreateEngagementWindow from "./CreateEngagementWindow";
import { EngagementAssuranceFields, type AssuranceInput } from "./EngagementAssuranceFields";
import {
  emptyEvidenceSelectionBundle,
  EngagementEvidencePicker,
  type EvidenceSelectionBundle,
} from "./EngagementEvidencePicker";
import { RefusedMarker } from "./EngagementStates";
import { canonicalWindowSample, windowFits, type WindowSample } from "./githubWindowTransport";
import PolicyRosterPicker, {
  type SelectedPolicyRosterPin,
  type SelectedPolicyVersionPin,
} from "./PolicyRosterPicker";
import { buildPolicyRosterTrayItems } from "./policyTrayItems";
import {
  canonicalizePolicyRosterSelections,
  canonicalizePolicyVersionSelections,
  canonicalizeProwlerSelections,
  canonicalizeSelections,
  isValidIsoDate,
  isValidTitle,
  periodKey,
  policyRosterRecord,
  policyRosterSelectionKey,
  policyVersionRecord,
  policyVersionSelectionKey,
  selectionKey,
  selectionMatches,
  selectionRecord,
  type SelectionTitles,
} from "./helpers";
import {
  listApprovedIso27001SoaVersions,
  listRiskAssessmentSnapshots,
} from "./iso27001Transport";
import { assuranceChoiceKeys, invalidateIso27001ReadinessForEngagement } from "./queries";
import { createAuditEngagement } from "./transport";
import {
  EngagementApiError,
  MAX_ENGAGEMENT_SELECTIONS,
  type AuditEngagement,
  type AuditSelection,
  type PeriodRecord,
  type RecordPeriod,
  type RestrictedExportClass,
} from "./types";
import { CreateEngagementVendors, type ChosenVendor } from "./CreateEngagementVendors";
import { useAssuranceChoices } from "./useAssuranceChoices";
import { useReviewerDirectory } from "./useReviewerDirectory";
import { useStableRequestId } from "./useStableRequestId";

function effectiveSelections(selections: AuditSelection[], samples: WindowSample["samples"] = []) {
  return canonicalizeSelections([...selections, ...samples.map((sample) => ({ kind: "check" as const, ...sample }))]);
}

function countEvidenceSelections(
  pins: EvidenceSelectionBundle,
  windowSample?: WindowSample,
  iso27001SoaVersionId: string | null = null,
  riskSnapshotIds: readonly string[] = [],
): number {
  return effectiveSelections(pins.selections, windowSample?.samples).length
    + pins.manualEvidence.length
    + pins.prowlerEvidence.length
    + pins.documents.length
    + pins.requestUploads.length
    + pins.controls.length
    + pins.policies.length
    + pins.risks.length
    + pins.internalAudits.length
    + pins.managementReviews.length
    + pins.nonconformities.length
    + Number(Boolean(pins.statement))
    + Number(Boolean(windowSample))
    + Number(Boolean(iso27001SoaVersionId))
    + riskSnapshotIds.length;
}

type LabeledSelection = { id: string; label: string };

/**
 * Mounted only once the operator expands ISO 27001 records in the create drawer so opening Create
 * audit engagement never reads ISO 27001 SoA versions or frozen risk snapshots unless requested.
 */
function CreateEngagementIso27001Choices({
  id,
  access,
  selectedIsoSoa,
  selectedRiskSnapshots,
  disabled,
  canAddOne,
  canFitSnapshots,
  onChangeSoa,
  onChangeSnapshots,
}: {
  id?: string;
  access: WorkspaceAccess;
  selectedIsoSoa: LabeledSelection | null;
  selectedRiskSnapshots: readonly LabeledSelection[];
  disabled: boolean;
  canAddOne: boolean;
  canFitSnapshots: (nextCount: number) => boolean;
  onChangeSoa: (next: LabeledSelection | null) => void;
  onChangeSnapshots: (next: LabeledSelection[]) => void;
}) {
  const iso27001SoaVersionId = selectedIsoSoa?.id ?? null;
  const riskSnapshotIds = useMemo(
    () => selectedRiskSnapshots.map((item) => item.id),
    [selectedRiskSnapshots],
  );

  const readSoa = useCallback(
    (before: string | null, signal: AbortSignal) => listApprovedIso27001SoaVersions(access, before, signal),
    [access],
  );
  const readSnapshots = useCallback(
    (before: string | null, signal: AbortSignal) => listRiskAssessmentSnapshots(access, before, signal),
    [access],
  );

  const soaVersions = usePagedRecordsQuery(assuranceChoiceKeys.iso27001SoaVersions(access), readSoa);
  const snapshots = usePagedRecordsQuery(assuranceChoiceKeys.riskSnapshots(access), readSnapshots);

  const soaCursor = soaVersions.page?.nextBefore ?? null;
  const loadSoa = useRef(soaVersions.load);
  loadSoa.current = soaVersions.load;
  useEffect(() => {
    if (soaCursor !== null && soaVersions.status === "ready" && !soaVersions.busy) void loadSoa.current(soaCursor);
  }, [soaCursor, soaVersions.status, soaVersions.busy]);

  const snapCursor = snapshots.page?.nextBefore ?? null;
  const loadSnap = useRef(snapshots.load);
  loadSnap.current = snapshots.load;
  useEffect(() => {
    if (snapCursor !== null && snapshots.status === "ready" && !snapshots.busy) void loadSnap.current(snapCursor);
  }, [snapCursor, snapshots.status, snapshots.busy]);

  const soaItems = soaVersions.page?.items ?? [];
  const snapshotItems = snapshots.page?.items ?? [];
  const soaOptions = soaItems.map((item) => ({
    value: item.id,
    label: `Version ${item.versionNumber} · ${item.title}`,
  }));
  const snapshotOptions = snapshotItems.map((item) => ({
    value: item.id,
    label: `${item.title} (${formatDate(item.capturedOn)}, ${item.riskCount} ${item.riskCount === 1 ? "risk" : "risks"})`,
  }));

  const soaLoading = soaVersions.status === "loading" && !soaVersions.page;
  const snapLoading = snapshots.status === "loading" && !snapshots.page;

  return (
    <ContentStack id={id}>
      {soaVersions.status === "error" && (
        <PageFailure
          kind="load"
          title="Could not load approved ISO 27001 Statements of Applicability."
          onRetry={() => void soaVersions.load(soaCursor)}
        />
      )}
      <Selector
        label="Approved ISO 27001 Statement of Applicability"
        placeholder={soaLoading ? "Loading approved versions…" : soaOptions.length > 0 ? "Choose an approved version" : "No approved versions yet"}
        options={soaOptions}
        value={iso27001SoaVersionId}
        onChange={(nextId) => {
          if (!nextId) {
            onChangeSoa(null);
            return;
          }
          if (!iso27001SoaVersionId && !canAddOne) return;
          const matched = soaItems.find((item) => item.id === nextId);
          const label = matched
            ? `Version ${matched.versionNumber} · ${matched.title}`
            : (selectedIsoSoa?.id === nextId ? selectedIsoSoa.label : `ISO 27001 SoA ${nextId}`);
          onChangeSoa({ id: nextId, label });
        }}
        hasClear
        isOptional
        isDisabled={disabled || soaLoading || (soaOptions.length === 0 && !iso27001SoaVersionId)}
      />
      {snapshots.status === "error" && (
        <PageFailure
          kind="load"
          title="Could not load frozen risk assessment snapshots."
          onRetry={() => void snapshots.load(snapCursor)}
        />
      )}
      <MultiSelector
        triggerDisplay="labels"
        label="Frozen risk assessment snapshots"
        placeholder={snapLoading ? "Loading frozen snapshots…" : snapshotOptions.length > 0 ? "Choose frozen snapshots" : "No frozen snapshots yet"}
        options={snapshotOptions}
        value={riskSnapshotIds}
        onChange={(nextIds) => {
          if (nextIds.length > riskSnapshotIds.length && !canFitSnapshots(nextIds.length)) return;
          const loadedById = new Map(snapshotItems.map((item) => [item.id, item.title]));
          const existingById = new Map(selectedRiskSnapshots.map((item) => [item.id, item.label]));
          onChangeSnapshots(nextIds.map((id) => ({
            id,
            label: loadedById.get(id) ?? existingById.get(id) ?? id,
          })));
        }}
        isOptional
        isLoading={snapLoading}
        isDisabled={disabled || snapLoading || (snapshotOptions.length === 0 && riskSnapshotIds.length === 0)}
      />
    </ContentStack>
  );
}

function refusalSummary(count: number) {
  return count === 1
    ? "1 selected record cannot be included."
    : `${count} selected records cannot be included.`;
}

function joinList(items: readonly string[]): string {
  if (items.length <= 1) return items[0] ?? "";
  if (items.length === 2) return `${items[0]} and ${items[1]}`;
  return `${items.slice(0, -1).join(", ")}, and ${items[items.length - 1]}`;
}

/** The operating period being entered, kept while a point-in-time type is chosen. */
function usePeriodDates() {
  const [from, setFrom] = useState("");
  const [until, setUntil] = useState("");
  return [{ from, until }, setFrom, setUntil] as const;
}

function asDate(value: string) {
  return isValidIsoDate(value) ? (value as ISODateString) : undefined;
}

/** The two steps of the create drawer: what the engagement covers and who may see it, then the evidence it holds. */
type Step = "scope" | "evidence";

/** The create form in its side drawer. The drawer opens from the page header's primary action. */
export function CreateEngagementDrawer({ isOpen, ...props }: {
  isOpen: boolean;
  access: WorkspaceAccess;
  onCreated: (engagement: AuditEngagement) => void;
  onCancel: () => void;
  onAuthFailure: (error?: ApiError) => void;
}) {
  return isOpen ? <CreateEngagementForm {...props} /> : null;
}

function CreateEngagementForm({
  access,
  onCreated,
  onCancel,
  onAuthFailure,
}: {
  access: WorkspaceAccess;
  onCreated: (engagement: AuditEngagement) => void;
  onCancel: () => void;
  onAuthFailure: (error?: ApiError) => void;
}) {
  const queryClient = useQueryClient();
  const [title, setTitle] = useState("");
  const [leadMemberId, setLeadMemberId] = useState<string>();
  const reviewerDirectory = useReviewerDirectory(access, true);
  const [assurance, setAssurance] = useState<AssuranceInput>({ firm: "", scopeEntries: [] });
  const [asOfOn, setAsOfOn] = useState("");
  const [periodDates, setPeriodFrom, setPeriodUntil] = usePeriodDates();
  const [accessStartsOn, setAccessStartsOn] = useState("");
  const [accessEndsOn, setAccessEndsOn] = useState("");
  const [restrictedExportClasses, setRestrictedExportClasses] = useState<RestrictedExportClass[]>([]);
  const [pinned, setPinned] = useState<EvidenceSelectionBundle>(emptyEvidenceSelectionBundle);
  const [policyVersions, setPolicyVersions] = useState<SelectedPolicyVersionPin[]>([]);
  const [policyRosters, setPolicyRosters] = useState<SelectedPolicyRosterPin[]>([]);
  const [windowSample, setWindowSample] = useState<WindowSample>();
  const [pendingCheckCount, setPendingCheckCount] = useState(0);
  const [browsingIso27001, setBrowsingIso27001] = useState(false);
  const [selectedIsoSoa, setSelectedIsoSoa] = useState<LabeledSelection | null>(null);
  const [selectedRiskSnapshots, setSelectedRiskSnapshots] = useState<LabeledSelection[]>([]);
  const [browsingVendors, setBrowsingVendors] = useState(false);
  const [selectedVendors, setSelectedVendors] = useState<ChosenVendor[]>([]);
  const iso27001SoaVersionId = selectedIsoSoa?.id ?? null;
  const riskSnapshotIds = useMemo(
    () => selectedRiskSnapshots.map((item) => item.id),
    [selectedRiskSnapshots],
  );
  const pointInTime = isPointInTime(assurance.type);
  // Evidence of a point-in-time engagement is judged up to and including its as-of date; its
  // stored period is that one day.
  const periodFrom = pointInTime ? asOfOn : periodDates.from;
  const periodUntil = pointInTime
    ? (isValidIsoDate(asOfOn) ? dayAfter(asOfOn) : "")
    : (isValidIsoDate(periodDates.until) ? dayAfter(periodDates.until) : "");

  const [step, setStep] = useState<Step>("scope");
  const stepContainer = useRef<HTMLDivElement>(null);
  const previousStep = useRef<Step>(step);
  const [submitting, setSubmitting] = useState(false);
  const [submitError, setSubmitError] = useState("");
  const [refusal, setRefusal] = useState<{ period: string; records: readonly RecordPeriod[] }>();
  const [scopeRefusal, setScopeRefusal] = useState<{ period: string; entries: readonly EngagementScopeEntry[] }>();
  const formRef = useRef<HTMLFormElement>(null);
  const refusalBannerRef = useRef<HTMLDivElement>(null);
  const lifetimeRef = useRef<AbortController | null>(null);
  const submittingRef = useRef(false);
  const scopeInvalid = useRef(false);

  useEffect(() => {
    const controller = new AbortController();
    lifetimeRef.current = controller;
    return () => controller.abort();
  }, []);

  // A step opens at its top with focus on it, so a screen reader announces where the person is.
  useLayoutEffect(() => {
    if (previousStep.current === step) return;
    previousStep.current = step;
    scrollDrawerToTop(stepContainer.current);
    stepContainer.current?.focus();
  }, [step]);

  const guardAccess = useCallback((failure?: ApiError) => {
    scopeInvalid.current = true;
    onAuthFailure(failure);
  }, [onAuthFailure]);

  const handleScopeAccessError = useCallback((failure: unknown) => {
    if (isAuthError(failure)) guardAccess(failure);
    else if (failure instanceof ControlScopeError) guardAccess();
  }, [guardAccess]);

  const scopeCountRef = useRef(assurance.scopeEntries.length);
  scopeCountRef.current = assurance.scopeEntries.length;
  const frozenPolicyCountRef = useRef(policyVersions.length + policyRosters.length);
  frozenPolicyCountRef.current = policyVersions.length + policyRosters.length;
  const windowSampleRef = useRef(windowSample);
  windowSampleRef.current = windowSample;
  const pendingCheckCountRef = useRef(pendingCheckCount);
  pendingCheckCountRef.current = pendingCheckCount;
  const isoSoaRef = useRef(iso27001SoaVersionId);
  isoSoaRef.current = iso27001SoaVersionId;
  const riskSnapshotIdsRef = useRef(riskSnapshotIds);
  riskSnapshotIdsRef.current = riskSnapshotIds;
  const vendorCountRef = useRef(selectedVendors.length);
  vendorCountRef.current = selectedVendors.length;

  const [selectionLabels, setSelectionLabels] = useState<SelectionTitles>(new Map());
  const rememberSelectionLabel = useCallback((selection: AuditSelection, label: string) => {
    setSelectionLabels((prev) => new Map(prev).set(selectionKey(selection), label));
  }, []);

  const addSelection = useCallback((selection: AuditSelection, label?: string) => {
    if (label) setSelectionLabels((prev) => new Map(prev).set(selectionKey(selection), label));
    setPinned((prev) => {
      const next = { ...prev, selections: [...prev.selections, selection] };
      if (
        prev.selections.some((entry) => selectionMatches(entry, selection))
        || countEvidenceSelections(next, windowSampleRef.current, isoSoaRef.current, riskSnapshotIdsRef.current)
          + vendorCountRef.current
          + frozenPolicyCountRef.current
          + scopeCountRef.current
          > MAX_ENGAGEMENT_SELECTIONS
      ) {
        return prev;
      }
      return next;
    });
  }, []);

  const removeSelection = useCallback((selection: AuditSelection) => {
    setPinned((prev) => ({
      ...prev,
      selections: prev.selections.filter((entry) => !selectionMatches(entry, selection)),
    }));
    setWindowSample((prev) => prev && {
      ...prev,
      samples: prev.samples.filter((sample) => !selectionMatches({ kind: "check", ...sample }, selection)),
    });
  }, []);

  const canonicalSelections = useMemo(
    () => effectiveSelections(pinned.selections, windowSample?.samples),
    [pinned.selections, windowSample],
  );
  const canonicalManualSelections = useMemo(
    () => pinned.manualEvidence
      .map(({ controlId, manualEvidenceId }) => ({ controlId, manualEvidenceId }))
      .sort((a, b) => a.controlId.localeCompare(b.controlId) || a.manualEvidenceId.localeCompare(b.manualEvidenceId)),
    [pinned.manualEvidence],
  );
  const canonicalProwlerSelections = useMemo(
    () => canonicalizeProwlerSelections(
      pinned.prowlerEvidence.map(({ controlId, controlRevision, prowlerEvidenceId }) => ({
        controlId,
        controlRevision,
        prowlerEvidenceId,
      })),
    ),
    [pinned.prowlerEvidence],
  );
  const canonicalDocumentSelections = useMemo(
    () => pinned.documents
      .map(({ controlId, pinId }) => ({ controlId, pinId }))
      .sort((a, b) => a.controlId.localeCompare(b.controlId) || a.pinId.localeCompare(b.pinId)),
    [pinned.documents],
  );
  const canonicalRequestUploadSelections = useMemo(
    () => pinned.requestUploads
      .map(({ controlId, evidenceRequestId, attempt }) => ({ controlId, evidenceRequestId, attempt }))
      .sort((a, b) =>
        a.controlId.localeCompare(b.controlId)
        || a.evidenceRequestId.localeCompare(b.evidenceRequestId)
        || (a.attempt - b.attempt)),
    [pinned.requestUploads],
  );
  const sortedControlIds = useMemo(
    () => pinned.controls.map(({ id }) => id).sort(),
    [pinned.controls],
  );
  const sortedRiskIds = useMemo(
    () => pinned.risks.map(({ id }) => id).sort(),
    [pinned.risks],
  );
  const canonicalPolicyVersionSelections = useMemo(
    () => canonicalizePolicyVersionSelections(
      policyVersions.map(({ policyId, revision }) => ({ policyId, revision })),
    ),
    [policyVersions],
  );
  const canonicalPolicyRosterSelections = useMemo(
    () => canonicalizePolicyRosterSelections(
      policyRosters.map(({ policyId, revision, asOfOn, roundId }) => ({
        policyId,
        revision,
        asOfOn,
        ...(roundId ? { roundId } : {}),
      })),
    ),
    [policyRosters],
  );
  const sortedScopeIds = useMemo(
    () => assurance.scopeEntries.map(({ id }) => id).sort(),
    [assurance.scopeEntries],
  );
  const sortedPolicyIds = useMemo(
    () => pinned.policies.map(({ id }) => id).sort(),
    [pinned.policies],
  );
  const sortedInternalAuditIds = useMemo(
    () => pinned.internalAudits.map(({ id }) => id).sort(),
    [pinned.internalAudits],
  );
  const sortedManagementReviewIds = useMemo(
    () => pinned.managementReviews.map(({ id }) => id).sort(),
    [pinned.managementReviews],
  );
  const sortedNonconformityIds = useMemo(
    () => pinned.nonconformities.map(({ id }) => id).sort(),
    [pinned.nonconformities],
  );
  const sortedRiskSnapshotIds = useMemo(
    () => [...riskSnapshotIds].sort(),
    [riskSnapshotIds],
  );
  const sortedVendorIds = useMemo(
    () => selectedVendors.map(({ id }) => id).sort(),
    [selectedVendors],
  );
  const normalizedTitle = title.trim();
  const normalizedReviewer = leadMemberId ?? "";
  const periodValid = isValidIsoDate(periodFrom) && isValidIsoDate(periodUntil) && periodFrom < periodUntil;
  const validPeriod = useMemo(
    () => (periodValid ? { from: periodFrom, until: periodUntil } : undefined),
    [periodFrom, periodUntil, periodValid],
  );
  const choices = useAssuranceChoices(access);
  const firm = assurance.firm.trim();
  const assuranceValid = assurance.type !== undefined && firm.length <= TITLE_MAX;
  const pack = parsePackKey(assurance.pack ?? null);
  // The server refuses an access window that already ended (UTC); say so before submit.
  const accessEndsInPast = isValidIsoDate(accessEndsOn) && accessEndsOn < utcTodayIso();
  const accessValid = isValidIsoDate(accessStartsOn) && isValidIsoDate(accessEndsOn) && accessStartsOn <= accessEndsOn
    && !accessEndsInPast;
  const reviewerOptions = reviewerDirectory.status === "ready"
    ? reviewerDirectory.reviewers.filter((member) => member.memberId !== access.memberId)
      .map((member): PickerPerson => ({
        memberId: member.memberId,
        displayName: memberLabel(member),
        detail: memberOptionDescription(member, member.contactEmail),
      }))
    : [];
  const titleValid = isValidTitle(normalizedTitle);
  const evidenceCount = countEvidenceSelections(pinned, windowSample, iso27001SoaVersionId, riskSnapshotIds)
    + selectedVendors.length
    + policyVersions.length
    + policyRosters.length;
  const committedCount = evidenceCount + assurance.scopeEntries.length;
  const effectiveCount = committedCount + pendingCheckCount;

  // A refusal answers the period that was submitted and applies to the records still selected: once the
  // period changes the rows show the new answers, and a removed record no longer counts as refused.
  const selectedRecordKeys = useMemo(
    () => new Set([
      ...canonicalSelections.map(selectionRecord),
      ...pinned.manualEvidence.map((item): PeriodRecord => ({
        kind: "manual_evidence",
        controlId: item.controlId,
        manualEvidenceId: item.manualEvidenceId,
      })),
      ...pinned.prowlerEvidence.map((item): PeriodRecord => ({
        kind: "prowler",
        controlId: item.controlId,
        controlRevision: item.controlRevision,
        prowlerEvidenceId: item.prowlerEvidenceId,
      })),
      ...pinned.documents.map((doc): PeriodRecord => ({
        kind: "document_version",
        controlId: doc.controlId,
        pinId: doc.pinId,
      })),
      ...pinned.requestUploads.map((upload): PeriodRecord => ({
        kind: "evidence_request_upload",
        controlId: upload.controlId,
        evidenceRequestId: upload.evidenceRequestId,
        attempt: upload.attempt,
      })),
      ...pinned.policies.map((policy): PeriodRecord => ({ kind: "policy", policyId: policy.id })),
      ...canonicalPolicyVersionSelections.map(policyVersionRecord),
      ...canonicalPolicyRosterSelections.map(policyRosterRecord),
    ].map(periodKey)),
    [
      canonicalPolicyRosterSelections,
      canonicalPolicyVersionSelections,
      canonicalSelections,
      pinned.documents,
      pinned.manualEvidence,
      pinned.policies,
      pinned.prowlerEvidence,
      pinned.requestUploads,
    ],
  );
  const refused = useMemo(
    () => refusal?.period === `${periodFrom}/${periodUntil}`
      ? refusal.records.filter((entry) => selectedRecordKeys.has(periodKey(entry.record)))
      : [],
    [periodFrom, periodUntil, refusal, selectedRecordKeys],
  );
  // A scope refusal answers the submitted dates and applies to the entries still chosen.
  const refusedScopeEntries = useMemo(
    () => scopeRefusal?.period === `${periodFrom}/${periodUntil}`
      ? scopeRefusal.entries.filter((entry) => sortedScopeIds.includes(entry.id))
      : [],
    [periodFrom, periodUntil, scopeRefusal, sortedScopeIds],
  );
  const refusedScopeById = useMemo(
    () => new Map(refusedScopeEntries.map((entry) => [entry.id, entry])),
    [refusedScopeEntries],
  );
  const refusals = useMemo(
    () => new Map(refused.map((entry) => [periodKey(entry.record), entry])),
    [refused],
  );

  const scopeTrayItems: TrayItem[] = useMemo(() => assurance.scopeEntries.map((entry) => {
    const refusedEntry = refusedScopeById.get(entry.id);
    const datesText = refusedEntry ? inScopeText(refusedEntry) : undefined;
    return {
      key: `scope:${entry.id}`,
      label: entry.name,
      detail: <Text type="supporting" color="secondary">Program scope</Text>,
      warning: refusedEntry ? (
        <InlineRow>
          <RefusedMarker />
          <Text type="supporting" color="secondary">
            {datesText ? `In scope ${datesText}` : "Not in scope on any day"}
          </Text>
        </InlineRow>
      ) : undefined,
      isRefused: refusedEntry !== undefined,
      onRemove: () => setAssurance((prev) => ({
        ...prev,
        scopeEntries: prev.scopeEntries.filter(({ id }) => id !== entry.id),
      })),
    };
  }), [assurance.scopeEntries, refusedScopeById]);

  const activeAsOfDate = pointInTime && isValidIsoDate(asOfOn) ? asOfOn : undefined;

  const policyTrayItems = useMemo(
    () => buildPolicyRosterTrayItems({
      policyVersions,
      policyRosters,
      refusals,
      window: { asOfDate: activeAsOfDate, periodFrom, periodUntil },
      onRemoveVersion: (item) => setPolicyVersions((prev) =>
        prev.filter((entry) => policyVersionSelectionKey(entry) !== policyVersionSelectionKey(item))),
      onRemoveRoster: (item) => setPolicyRosters((prev) =>
        prev.filter((entry) => policyRosterSelectionKey(entry) !== policyRosterSelectionKey(item))),
    }),
    [activeAsOfDate, periodFrom, periodUntil, policyRosters, policyVersions, refusals],
  );

  const isoTrayItems: TrayItem[] = useMemo(() => [
    ...(selectedIsoSoa
      ? [{
        key: `iso27001_soa:${selectedIsoSoa.id}`,
        label: selectedIsoSoa.label,
        detail: <Text type="supporting" color="secondary">ISO 27001 SoA</Text>,
        onRemove: () => setSelectedIsoSoa(null),
      } satisfies TrayItem]
      : []),
    ...selectedRiskSnapshots.map((snap): TrayItem => ({
      key: `risk_snapshot:${snap.id}`,
      label: snap.label,
      detail: <Text type="supporting" color="secondary">Risk assessment snapshot</Text>,
      onRemove: () => setSelectedRiskSnapshots((prev) => prev.filter((item) => item.id !== snap.id)),
    })),
    ...selectedVendors.map((vendor): TrayItem => ({
      key: `vendor:${vendor.id}`,
      label: vendor.label,
      detail: <Text type="supporting" color="secondary">Vendor</Text>,
      onRemove: () => setSelectedVendors((prev) => prev.filter((item) => item.id !== vendor.id)),
    })),
  ], [selectedIsoSoa, selectedRiskSnapshots, selectedVendors]);

  const windowSampleTrayItems: TrayItem[] = useMemo(
    () => (windowSample
      ? [{
        key: "github_window_sample",
        label: "GitHub collection window",
        detail: <Text type="supporting" color="secondary">Window sample</Text>,
        onRemove: () => setWindowSample(undefined),
      }]
      : []),
    [windowSample],
  );

  const extraTrayItems = useMemo(
    () => [...scopeTrayItems, ...policyTrayItems, ...isoTrayItems, ...windowSampleTrayItems],
    [isoTrayItems, policyTrayItems, scopeTrayItems, windowSampleTrayItems],
  );

  const windowFrom = pointInTime ? undefined : periodFrom;
  const windowValid = !windowSample || (windowFits(windowSample.window, windowFrom, periodUntil)
    && (windowSample.window.populationCount === 0 || windowSample.samples.length > 0));
  const canonicalWindow = useMemo(() => (windowSample ? canonicalWindowSample(windowSample) : undefined), [windowSample]);
  const canSubmit = titleValid
    && assuranceValid
    && periodValid
    && accessValid
    && evidenceCount >= 1
    && pendingCheckCount === 0
    && effectiveCount <= MAX_ENGAGEMENT_SELECTIONS
    && windowValid;
  const canonicalRestrictedClasses = useMemo(
    () => [...restrictedExportClasses].sort(),
    [restrictedExportClasses],
  );
  const isDirty = title !== "" || leadMemberId !== undefined || firm !== "" || assurance.type !== undefined
    || assurance.pack !== undefined || assurance.scopeEntries.length > 0 || asOfOn !== "" || periodDates.from !== ""
    || periodDates.until !== "" || accessStartsOn !== "" || accessEndsOn !== "" || restrictedExportClasses.length > 0
    || effectiveCount > 0;
  const scopeMissing = [
    !titleValid && "a title",
    !assuranceValid && "the audit type",
    !periodValid && (pointInTime ? "the as-of date" : "a valid UTC period"),
    !accessValid && "the audit team's access dates",
  ].filter((entry): entry is string => Boolean(entry));
  const missing = [
    ...scopeMissing,
    evidenceCount < 1 && pendingCheckCount === 0 && "at least one evidence selection",
    !windowValid && "a collection window that fits the period with its sample",
  ].filter((entry): entry is string => Boolean(entry));
  const submitDisabledReason = !canSubmit
    ? (effectiveCount > MAX_ENGAGEMENT_SELECTIONS
      ? `Choose at most ${MAX_ENGAGEMENT_SELECTIONS} selections.`
      : missing.length > 0
        ? `Add ${joinList(missing)} to create the engagement.`
        : pendingCheckCount > 0
          ? "Waiting for selected checks to finish loading."
          : undefined)
    : undefined;
  const disabledReason = step === "scope"
    ? (scopeMissing.length > 0 ? `Add ${joinList(scopeMissing)} to continue.` : undefined)
    : submitDisabledReason;

  const normalizedKey = useMemo(
    () =>
      JSON.stringify({
        workspaceId: access.workspaceId,
        memberId: access.memberId,
        title: normalizedTitle,
        reviewerMemberId: normalizedReviewer,
        assuranceType: assurance.type,
        asOfOn: pointInTime ? asOfOn : undefined,
        periodFrom: pointInTime ? undefined : periodFrom,
        periodUntil: pointInTime ? undefined : periodUntil,
        auditorFirm: firm,
        frameworkPack: pack,
        scopeEntryIds: sortedScopeIds,
        controlIds: sortedControlIds,
        riskIds: sortedRiskIds,
        policyIds: sortedPolicyIds,
        policyVersionSelections: canonicalPolicyVersionSelections,
        policyRosterSelections: canonicalPolicyRosterSelections,
        internalAuditIds: sortedInternalAuditIds,
        managementReviewIds: sortedManagementReviewIds,
        nonconformityIds: sortedNonconformityIds,
        accessStartsOn,
        accessEndsOn,
        selections: canonicalSelections,
        manualEvidenceSelections: canonicalManualSelections,
        prowlerEvidenceSelections: canonicalProwlerSelections,
        applicabilityStatementId: pinned.statement?.id,
        ...(iso27001SoaVersionId ? { iso27001SoaVersionId } : {}),
        ...(sortedRiskSnapshotIds.length ? { riskSnapshotIds: sortedRiskSnapshotIds } : {}),
        ...(sortedVendorIds.length ? { vendorIds: sortedVendorIds } : {}),
        githubWindowSample: canonicalWindow,
        documentVersionSelections: canonicalDocumentSelections,
        evidenceRequestUploadSelections: canonicalRequestUploadSelections,
        restrictedExportClasses: canonicalRestrictedClasses,
      }),
    [
      access.memberId,
      access.workspaceId,
      accessEndsOn,
      accessStartsOn,
      asOfOn,
      assurance.type,
      canonicalDocumentSelections,
      canonicalManualSelections,
      canonicalPolicyRosterSelections,
      canonicalPolicyVersionSelections,
      canonicalProwlerSelections,
      canonicalRequestUploadSelections,
      canonicalRestrictedClasses,
      canonicalSelections,
      canonicalWindow,
      firm,
      iso27001SoaVersionId,
      normalizedReviewer,
      normalizedTitle,
      pack,
      periodFrom,
      periodUntil,
      pinned.statement?.id,
      pointInTime,
      sortedControlIds,
      sortedInternalAuditIds,
      sortedManagementReviewIds,
      sortedNonconformityIds,
      sortedPolicyIds,
      sortedRiskIds,
      sortedRiskSnapshotIds,
      sortedScopeIds,
      sortedVendorIds,
    ],
  );
  const { getRequestId, rotateRequestId } = useStableRequestId(normalizedKey);

  async function handleSubmit() {
    const signal = lifetimeRef.current?.signal;
    if (!signal || signal.aborted || submittingRef.current || !canSubmit) return;
    // A scope lookup refused while this drawer stays open (it holds what was typed) does not block the next save: the
    // server judges the create again, and a refusal reaches the session as before.
    scopeInvalid.current = false;

    submittingRef.current = true;
    setSubmitting(true);
    setSubmitError("");
    setRefusal(undefined);
    setScopeRefusal(undefined);
    const requestId = getRequestId("eng");
    try {
      const created = await createAuditEngagement(
        {
          workspaceId: access.workspaceId,
          memberId: access.memberId,
          requestId,
          title: normalizedTitle,
          ...(normalizedReviewer ? { reviewerMemberId: normalizedReviewer } : {}),
          ...(pointInTime ? { asOfOn } : { periodFrom, periodUntil }),
          ...(assurance.type ? { assuranceType: assurance.type } : {}),
          ...(firm ? { auditorFirm: firm } : {}),
          ...(pack ? { frameworkPack: pack } : {}),
          ...(sortedScopeIds.length ? { scopeEntryIds: sortedScopeIds } : {}),
          ...(sortedControlIds.length ? { controlIds: sortedControlIds } : {}),
          ...(sortedRiskIds.length ? { riskIds: sortedRiskIds } : {}),
          ...(sortedPolicyIds.length ? { policyIds: sortedPolicyIds } : {}),
          ...(canonicalPolicyVersionSelections.length ? { policyVersionSelections: canonicalPolicyVersionSelections } : {}),
          ...(canonicalPolicyRosterSelections.length ? { policyRosterSelections: canonicalPolicyRosterSelections } : {}),
          ...(sortedInternalAuditIds.length ? { internalAuditIds: sortedInternalAuditIds } : {}),
          ...(sortedManagementReviewIds.length ? { managementReviewIds: sortedManagementReviewIds } : {}),
          ...(sortedNonconformityIds.length ? { nonconformityIds: sortedNonconformityIds } : {}),
          accessStartsOn,
          accessEndsOn,
          selections: canonicalSelections,
          ...(canonicalManualSelections.length ? { manualEvidenceSelections: canonicalManualSelections } : {}),
          ...(canonicalProwlerSelections.length ? { prowlerEvidenceSelections: canonicalProwlerSelections } : {}),
          ...(pinned.statement ? { applicabilityStatementId: pinned.statement.id } : {}),
          ...(iso27001SoaVersionId ? { iso27001SoaVersionId } : {}),
          ...(sortedRiskSnapshotIds.length ? { riskSnapshotIds: sortedRiskSnapshotIds } : {}),
          ...(sortedVendorIds.length ? { vendorIds: sortedVendorIds } : {}),
          ...(canonicalWindow ? { githubWindowSample: canonicalWindow } : {}),
          ...(canonicalDocumentSelections.length ? { documentVersionSelections: canonicalDocumentSelections } : {}),
          ...(canonicalRequestUploadSelections.length
            ? { evidenceRequestUploadSelections: canonicalRequestUploadSelections }
            : {}),
          ...(canonicalRestrictedClasses.length ? { restrictedExportClasses: canonicalRestrictedClasses } : {}),
        },
        withRequestTimeout(signal),
      );
      if (signal.aborted || scopeInvalid.current) return;
      // Retire committed request token and close form immediately before awaiting GET refresh.
      rotateRequestId();
      if (iso27001SoaVersionId || riskSnapshotIds.length > 0) {
        void invalidateIso27001ReadinessForEngagement(queryClient, access);
      }
      onCreated(created);
    } catch (error: unknown) {
      if (signal.aborted || scopeInvalid.current) return;
      // The server refused this create; a retry after the member signs in again or gains the role reaches it again.
      if (isAuthError(error)) {
        onAuthFailure(error);
        return;
      }
      if (error instanceof ControlScopeError) {
        guardAccess();
        return;
      }
      if (error instanceof EngagementApiError) {
        if (error.code === "request_id_reused") {
          rotateRequestId();
          setSubmitError("This request ID was already used for different parameters. Submit again to retry with a new request ID.");
        } else if (error.code === "selection_unavailable") {
          if (error.refused.length > 0) {
            setRefusal({ period: `${periodFrom}/${periodUntil}`, records: error.refused });
            requestAnimationFrame(() => refusalBannerRef.current?.focus());
          } else {
            setSubmitError("The reviewer or a selected evidence record is unavailable in this workspace.");
          }
        } else if (error.code === "scope_entry_not_in_scope" && error.refusedScopeEntries.length > 0) {
          setScopeRefusal({ period: `${periodFrom}/${periodUntil}`, entries: error.refusedScopeEntries });
          setSubmitError("A program scope entry is not in scope on the engagement's dates. Remove it or change the dates.");
          setStep("scope");
        } else if (error.code === "iso27001_soa_not_approved") {
          setSubmitError("Only an approved ISO 27001 Statement of Applicability version can be selected.");
          setStep("scope");
        } else if (error.code === "github_window_outside_engagement_period") {
          setSubmitError("The complete collection window must fit within the engagement’s UTC dates.");
        } else if (error.code === "invalid_github_window_sample" || error.code === "invalid_github_population"
          || error.code === "github_window_incomplete") {
          setSubmitError("This collection window or its exact sample is unavailable. Choose the window and sample again.");
        } else if (error.code === "invalid_access_window") {
          setSubmitError("The access window must start on or before its last day, and the last day cannot be in the past.");
          setStep("scope");
        } else if (error.code === "access_window_too_long") {
          setSubmitError("This access window is longer than this server allows. Choose an earlier last day.");
          setStep("scope");
        } else if (error.status === 404) {
          setSubmitError("The reviewer, framework pack, a scope entry or a selected record is unavailable in this workspace.");
          setStep("scope");
        } else if (error.status === 400) {
          setSubmitError("Check the title, the lead reviewer, the dates and the selected items.");
          setStep("scope");
        } else {
          setSubmitError("Could not create the audit engagement. Try again.");
        }
      } else {
        setSubmitError("Could not create the audit engagement. Try again.");
      }
    } finally {
      submittingRef.current = false;
      if (!signal.aborted) setSubmitting(false);
    }
  }

  function continueToEvidence() {
    if (submitting || scopeMissing.length > 0) return;
    setSubmitError("");
    setStep("evidence");
  }

  function backToScope() {
    if (submitting) return;
    setSubmitError("");
    setStep("scope");
  }

  const onEvidenceStep = step === "evidence";

  return (
    <FormDrawer title="Create audit engagement" size="wide"
      subtitle={onEvidenceStep ? "Step 2 of 2 · Evidence" : "Step 1 of 2 · Scope and access"}
      stepKey={step}
      onClose={onCancel}
      onSubmit={() => void (onEvidenceStep ? handleSubmit() : continueToEvidence())}
      submitLabel={onEvidenceStep ? "Create engagement" : "Continue"}
      isSubmitting={onEvidenceStep && submitting}
      isDirty={isDirty} isSubmitDisabled={onEvidenceStep && !canSubmit}
      disabledReason={disabledReason}
      onBack={onEvidenceStep ? backToScope : undefined}
      isBackDisabled={onEvidenceStep ? pendingCheckCount > 0 : undefined}
      error={submitError || undefined} formRef={formRef}>
      {onEvidenceStep ? (
        <ContentStack containerRef={stepContainer} tabIndex={-1} role="group" aria-label="Evidence">
          {refused.length > 0 && (
            <ContentStack containerRef={refusalBannerRef} tabIndex={-1}>
              <Banner
                status="warning"
                role="alert"
                title={refusalSummary(refused.length)}
                description="Each refused row is marked with the date that put it outside the period, or as unavailable. Your other input is kept."
                endContent={(
                  <Button
                    label="Go to first refused row"
                    variant="secondary"
                    onClick={() => formRef.current?.querySelector<HTMLElement>("[data-refused-row]")?.focus()}
                  />
                )}
              />
            </ContentStack>
          )}
          <AsOfDateContext.Provider value={activeAsOfDate}>
            <FormSection>
              <EngagementEvidencePicker
                access={access}
                mode="create"
                periodFrom={periodFrom}
                periodUntil={periodUntil}
                bundle={pinned}
                canonicalSelections={canonicalSelections}
                selectionLabels={selectionLabels}
                committedCount={committedCount}
                refusals={refusals}
                extraTrayItems={extraTrayItems}
                policyVersionsSlot={(
                  <PolicyRosterPicker
                    access={access}
                    periodFrom={periodFrom}
                    periodUntil={periodUntil}
                    selectedVersions={policyVersions}
                    selectedRosters={policyRosters}
                    remainingCapacity={Math.max(0, MAX_ENGAGEMENT_SELECTIONS - effectiveCount)}
                    atLimit={effectiveCount >= MAX_ENGAGEMENT_SELECTIONS}
                    disabled={submitting}
                    inDrawer
                    embedded
                    refusals={refusals}
                    onSelectVersion={(item) => setPolicyVersions((prev) => {
                      const key = policyVersionSelectionKey(item);
                      const count = effectiveCount - policyVersions.length + prev.length;
                      if (count >= MAX_ENGAGEMENT_SELECTIONS
                        || prev.some((entry) => policyVersionSelectionKey(entry) === key)) return prev;
                      return [...prev, item];
                    })}
                    onSelectVersions={(items) => setPolicyVersions((prev) => {
                      const existing = new Set(prev.map(policyVersionSelectionKey));
                      const next = [...prev];
                      let count = effectiveCount - policyVersions.length + prev.length;
                      for (const item of items) {
                        const key = policyVersionSelectionKey(item);
                        if (count >= MAX_ENGAGEMENT_SELECTIONS || existing.has(key)) continue;
                        existing.add(key);
                        next.push(item);
                        count += 1;
                      }
                      return next.length === prev.length ? prev : next;
                    })}
                    onRemoveVersion={(item) => setPolicyVersions((prev) =>
                      prev.filter((entry) => policyVersionSelectionKey(entry) !== policyVersionSelectionKey(item)))}
                    onSelectRoster={(item) => setPolicyRosters((prev) => {
                      const key = policyRosterSelectionKey(item);
                      const count = effectiveCount - policyRosters.length + prev.length;
                      if (count >= MAX_ENGAGEMENT_SELECTIONS
                        || prev.some((entry) => policyRosterSelectionKey(entry) === key)) return prev;
                      return [...prev, item];
                    })}
                    onRemoveRoster={(item) => setPolicyRosters((prev) =>
                      prev.filter((entry) => policyRosterSelectionKey(entry) !== policyRosterSelectionKey(item)))}
                    onAuthFailure={guardAccess}
                  />
                )}
                submitting={submitting}
                onChangeBundle={setPinned}
                onAddSelection={addSelection}
                onRemoveSelection={removeSelection}
                onPendingCountChange={setPendingCheckCount}
                onAuthFailure={guardAccess}
              />
            </FormSection>


            <FormSection>
              <CreateEngagementWindow
                access={access}
                pinned={windowSample}
                disabled={submitting}
                atLimit={effectiveCount >= MAX_ENGAGEMENT_SELECTIONS}
                periodFrom={windowFrom}
                periodUntil={periodUntil}
                onAuthFailure={guardAccess}
                onResolveCheckTitle={rememberSelectionLabel}
                canPin={(samples) =>
                  effectiveSelections(pinned.selections, samples).length
                  + pinned.manualEvidence.length
                  + pinned.prowlerEvidence.length
                  + pinned.documents.length
                  + pinned.policies.length
                  + policyVersions.length
                  + policyRosters.length
                  + pinned.internalAudits.length
                  + pinned.managementReviews.length
                  + pinned.nonconformities.length
                  + Number(Boolean(pinned.statement))
                  + Number(Boolean(iso27001SoaVersionId))
                  + riskSnapshotIds.length
                  + selectedVendors.length
                  + assurance.scopeEntries.length
                  + pendingCheckCount
                  < MAX_ENGAGEMENT_SELECTIONS}
                onPin={(sample) => {
                  if (windowSample) return;
                  if (
                    countEvidenceSelections(pinned, sample, iso27001SoaVersionId, riskSnapshotIds)
                    + vendorCountRef.current
                    + frozenPolicyCountRef.current
                    + assurance.scopeEntries.length
                    + pendingCheckCountRef.current
                    > MAX_ENGAGEMENT_SELECTIONS
                  ) {
                    return;
                  }
                  setWindowSample(sample);
                }}
                onRemove={() => setWindowSample(undefined)}
              />
            </FormSection>
          </AsOfDateContext.Provider>
        </ContentStack>
      ) : (
        <ContentStack containerRef={stepContainer} tabIndex={-1} role="group" aria-label="Scope and access">
          <FormSection title="Basics" description="The audit team sees it after you release it, during its access window.">
            <TextInput
              label="Engagement title"
              value={title}
              onChange={setTitle}
              isDisabled={submitting}
              status={
                title.trim().length > 0 && !titleValid
                  ? { type: "error", message: "Title must be 1 to 160 printable characters." }
                  : undefined
              }
            />

            <EngagementAssuranceFields
              access={access}
              value={assurance}
              onChange={setAssurance}
              choices={choices}
              period={validPeriod}
              effectiveCount={effectiveCount}
              disabled={submitting}
              refusedScopeEntries={refusedScopeEntries}
              onScopeAccessError={handleScopeAccessError}
              dates={(
                pointInTime ? (
                  <DateField
                    label="As of"
                    description="UTC. Evidence dated up to and including this day is taken."
                    value={asDate(asOfOn)}
                    onChange={(next) => setAsOfOn(next ?? "")}
                    isDisabled={submitting}
                  />
                ) : (
                  <FormRow>
                    <DateField
                      label="Audit period start"
                      description="UTC, first included day."
                      value={asDate(periodDates.from)}
                      onChange={(next) => setPeriodFrom(next ?? "")}
                      isDisabled={submitting}
                    />
                    <DateField
                      label="Audit period end"
                      description="UTC, last day included."
                      value={asDate(periodDates.until)}
                      onChange={(next) => setPeriodUntil(next ?? "")}
                      isDisabled={submitting}
                      status={
                        isValidIsoDate(periodDates.from) && isValidIsoDate(periodDates.until) && periodDates.from > periodDates.until
                          ? { type: "error", message: "Period end must be on or after period start." }
                          : undefined
                      }
                    />
                  </FormRow>
                )
              )}
            />
          </FormSection>


          <FormSection title="Audit team access" description="When the audit team can open this engagement, and what they can export.">
            <FieldPair>
              <DateField
                label="Access starts"
                description="UTC, first day of access."
                value={asDate(accessStartsOn)}
                onChange={(next) => setAccessStartsOn(next ?? "")}
                isDisabled={submitting}
              />
              <DateField
                label="Access ends"
                description="UTC, last day included. It cannot be in the past."
                value={asDate(accessEndsOn)}
                onChange={(next) => setAccessEndsOn(next ?? "")}
                isDisabled={submitting}
                status={
                  accessEndsInPast
                    ? { type: "error", message: "Access cannot end before today (UTC)." }
                    : isValidIsoDate(accessStartsOn) && isValidIsoDate(accessEndsOn) && accessStartsOn > accessEndsOn
                      ? { type: "error", message: "Access must end on or after the day it starts." }
                      : undefined
                }
              />
            </FieldPair>

            <PersonPicker
              label="Lead reviewer"
              description={reviewerDirectory.status === "error"
                ? "Reviewers could not be loaded. Invite the audit team after creating the engagement."
                : "Can complete the engagement."}
              placeholder={reviewerOptions.length > 0 ? "Search by name" : "No reviewers in this workspace yet"}
              people={reviewerOptions}
              value={leadMemberId ?? ""}
              onChange={(value) => setLeadMemberId(value || undefined)}
              isOptional
              isDisabled={submitting || reviewerOptions.length === 0}
            />

            <CheckboxList
              label="Restrict export to redacted copies"
              description="Optional. For the chosen record types, reviewers and handoff packages receive redacted copies only."
              value={restrictedExportClasses}
              onChange={(values) => setRestrictedExportClasses(values as RestrictedExportClass[])}
              isDisabled={submitting}
            >
              <CheckboxListItem value="document_versions" label="Uploaded documents" />
              <CheckboxListItem value="check_receipts" label="Connector check receipts" />
            </CheckboxList>
          </FormSection>


          <FormSection>
            <ContentStack as="section" aria-labelledby="engagement-iso27001-heading">
              <InlineRow justify="between">
                <TightStack>
                  <Heading id="engagement-iso27001-heading" level={3} accessibilityLevel={2}>
                    ISO 27001 Statement of Applicability and risk snapshots
                  </Heading>
                  <Text as="p" color="secondary">
                    Optional. Reviewers see the versions you pick here, even if they change later.
                  </Text>
                </TightStack>
                <Actions stretchBelow="narrow">
                  <Button
                    type="button"
                    label={browsingIso27001 ? "Hide ISO 27001 records" : "Choose ISO 27001 records"}
                    variant="secondary"
                    aria-expanded={browsingIso27001}
                    aria-controls={browsingIso27001 ? "create-engagement-iso27001-choices" : undefined}
                    isDisabled={submitting || (!browsingIso27001 && effectiveCount >= MAX_ENGAGEMENT_SELECTIONS)}
                    onClick={() => setBrowsingIso27001((open) => !open)}
                  />
                </Actions>
              </InlineRow>
              {browsingIso27001 && (
                <CreateEngagementIso27001Choices
                  id="create-engagement-iso27001-choices"
                  access={access}
                  selectedIsoSoa={selectedIsoSoa}
                  selectedRiskSnapshots={selectedRiskSnapshots}
                  disabled={submitting}
                  canAddOne={effectiveCount < MAX_ENGAGEMENT_SELECTIONS}
                  canFitSnapshots={(nextCount) => effectiveCount - riskSnapshotIds.length + nextCount <= MAX_ENGAGEMENT_SELECTIONS}
                  onChangeSoa={setSelectedIsoSoa}
                  onChangeSnapshots={setSelectedRiskSnapshots}
                />
              )}
            </ContentStack>
          </FormSection>


          <FormSection>
            <ContentStack as="section" aria-labelledby="engagement-vendors-heading">
              <InlineRow justify="between">
                <TightStack>
                  <Heading id="engagement-vendors-heading" level={3} accessibilityLevel={2}>Vendors</Heading>
                  <Text as="p" color="secondary">
                    {selectedVendors.length > 0
                      ? `Optional. ${selectedVendors.length} selected.`
                      : "Optional. Vendors whose records the audit team can read."}
                  </Text>
                </TightStack>
                <Actions stretchBelow="narrow">
                  <Button
                    type="button"
                    label={browsingVendors ? "Hide vendors" : "Choose vendors"}
                    variant="secondary"
                    aria-expanded={browsingVendors}
                    aria-controls={browsingVendors ? "create-engagement-vendor-choices" : undefined}
                    isDisabled={submitting || (!browsingVendors && effectiveCount >= MAX_ENGAGEMENT_SELECTIONS)}
                    onClick={() => setBrowsingVendors((open) => !open)}
                  />
                </Actions>
              </InlineRow>
              {browsingVendors && (
                <CreateEngagementVendors
                  id="create-engagement-vendor-choices"
                  access={access}
                  selected={selectedVendors}
                  disabled={submitting}
                  canFit={(nextCount) => effectiveCount - selectedVendors.length + nextCount <= MAX_ENGAGEMENT_SELECTIONS}
                  onChange={setSelectedVendors}
                />
              )}
            </ContentStack>
          </FormSection>
        </ContentStack>
      )}
    </FormDrawer>
  );
}
