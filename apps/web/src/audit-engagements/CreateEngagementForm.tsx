import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import type { ISODateString } from "@astryxdesign/core/Calendar";
import { Divider } from "@astryxdesign/core/Divider";
import { Heading } from "@astryxdesign/core/Heading";
import { MultiSelector } from "@astryxdesign/core/MultiSelector";
import { Selector } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useQueryClient } from "@tanstack/react-query";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import type { Statement } from "../applicability-statements/transport";
import { ControlScopeError } from "../controls/transport";
import { usePagedRecordsQuery } from "../data/usePagedRecordsQuery";
import { memberLabel, memberOptionDescription } from "../people/personRecord";
import { isAuthError, type ApiError } from "../shared/apiError";
import { TITLE_MAX } from "../shared/limits";
import { withRequestTimeout } from "../shared/timeouts";
import { DateField } from "../ui/DateField";
import { formatDate } from "../ui/format";
import { Actions, ContentStack, FormRow, InlineRow, TightStack } from "../ui/layout";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { PersonPicker, type PickerPerson } from "../ui/pickers/PersonPicker";
import CreateEngagementWindow from "./CreateEngagementWindow";
import { CreateEngagementSelectionPicker } from "./CreateEngagementSelectionPicker";
import EngagementStatementPicker from "./EngagementStatementPicker";
import { canonicalWindowSample, windowFits, type WindowSample } from "./githubWindowTransport";
import DocumentVersionPicker, { documentRecord, type SelectedDocumentPin } from "./DocumentVersionPicker";
import ManualEvidencePicker from "./ManualEvidencePicker";
import CreateEngagementProwler from "./ProwlerEvidencePicker";
import {
  canonicalizeProwlerSelections,
  canonicalizeSelections,
  isValidIsoDate,
  isValidTitle,
  manualRecord,
  periodKey,
  prowlerRecord,
  prowlerRecordKey,
  selectionMatches,
  selectionRecord,
  selectionKey,
  type SelectionTitles,
} from "./helpers";
import {
  listApprovedIso27001SoaVersions,
  listRiskAssessmentSnapshots,
} from "./iso27001Transport";
import { assuranceChoiceKeys, invalidateIso27001ReadinessForEngagement } from "./queries";
import { createAuditEngagement } from "./transport";
import { AsOfDateContext, dayAfter, isPointInTime, type EngagementScopeEntry } from "./assurance";
import { EngagementAssuranceFields, type AssuranceInput } from "./EngagementAssuranceFields";
import { parsePackKey } from "../framework-packs/transport";
import { useAssuranceChoices } from "./useAssuranceChoices";
import {
  EngagementApiError,
  MAX_ENGAGEMENT_SELECTIONS,
  type AuditEngagement,
  type AuditSelection,
  type PinnedProwlerCandidate,
  type RecordPeriod,
  type SelectedManualEvidence,
} from "./types";
import { useCreateEngagementCandidates } from "./useCreateEngagementCandidates";
import { useReviewerDirectory } from "./useReviewerDirectory";
import { useStableRequestId } from "./useStableRequestId";

type EngagementPins = {
  policyIds: string[];
  selections: AuditSelection[];
  manualEvidence: SelectedManualEvidence[];
  prowlerEvidence: PinnedProwlerCandidate[];
  documents: SelectedDocumentPin[];
  statement?: Statement;
  windowSample?: WindowSample;
  iso27001SoaVersionId: string | null;
  riskSnapshotIds: string[];
};

function effectiveSelections(selections: AuditSelection[], samples: WindowSample["samples"] = []) {
  return canonicalizeSelections([...selections, ...samples.map((sample) => ({ kind: "check" as const, ...sample }))]);
}

function countSelections(pins: EngagementPins) {
  return effectiveSelections(pins.selections, pins.windowSample?.samples).length
    + pins.policyIds.length
    + pins.manualEvidence.length
    + pins.prowlerEvidence.length
    + pins.documents.length
    + Number(Boolean(pins.statement))
    + Number(Boolean(pins.windowSample))
    + Number(Boolean(pins.iso27001SoaVersionId))
    + pins.riskSnapshotIds.length;
}

/**
 * Mounted only once the operator expands ISO 27001 records in the create drawer so opening Create
 * audit engagement never reads ISO 27001 SoA versions or frozen risk snapshots unless requested.
 */
function CreateEngagementIso27001Choices({
  access,
  iso27001SoaVersionId,
  riskSnapshotIds,
  disabled,
  canAddOne,
  canFitSnapshots,
  onChangeSoa,
  onChangeSnapshots,
  onAuthFailure,
}: {
  access: WorkspaceAccess;
  iso27001SoaVersionId: string | null;
  riskSnapshotIds: string[];
  disabled: boolean;
  canAddOne: boolean;
  canFitSnapshots: (nextCount: number) => boolean;
  onChangeSoa: (next: string | null) => void;
  onChangeSnapshots: (next: string[]) => void;
  onAuthFailure: (error?: ApiError) => void;
}) {
  const onAccessError = useCallback((failure: unknown) => {
    if (isAuthError(failure)) onAuthFailure(failure);
  }, [onAuthFailure]);

  const readSoa = useCallback(
    (before: string | null, signal: AbortSignal) => listApprovedIso27001SoaVersions(access, before, signal),
    [access],
  );
  const readSnapshots = useCallback(
    (before: string | null, signal: AbortSignal) => listRiskAssessmentSnapshots(access, before, signal),
    [access],
  );

  const soaVersions = usePagedRecordsQuery(assuranceChoiceKeys.iso27001SoaVersions(access), readSoa, onAccessError);
  const snapshots = usePagedRecordsQuery(assuranceChoiceKeys.riskSnapshots(access), readSnapshots, onAccessError);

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

  const soaOptions = (soaVersions.page?.items ?? []).map((item) => ({
    value: item.id,
    label: `Version ${item.versionNumber} · ${item.title}`,
  }));
  const snapshotOptions = (snapshots.page?.items ?? []).map((item) => ({
    value: item.id,
    label: `${item.title} (${formatDate(item.capturedOn)}, ${item.riskCount} ${item.riskCount === 1 ? "risk" : "risks"})`,
  }));

  const soaLoading = soaVersions.status === "loading" && !soaVersions.page;
  const snapLoading = snapshots.status === "loading" && !snapshots.page;

  return (
    <ContentStack>
      {soaVersions.status === "error" && (
        <Banner
          status="error"
          role="alert"
          title="Could not load approved ISO 27001 Statements of Applicability."
          endContent={<Button type="button" label="Retry" variant="secondary" onClick={() => void soaVersions.load(soaCursor)} />}
        />
      )}
      <Selector
        label="Approved ISO 27001 Statement of Applicability"
        placeholder={soaLoading ? "Loading approved versions…" : soaOptions.length > 0 ? "Choose an approved version" : "No approved versions yet"}
        options={soaOptions}
        value={iso27001SoaVersionId}
        onChange={(next) => {
          if (next && !iso27001SoaVersionId && !canAddOne) return;
          onChangeSoa(next);
        }}
        hasClear
        isOptional
        isDisabled={disabled || soaLoading || (soaOptions.length === 0 && !iso27001SoaVersionId)}
      />
      {snapshots.status === "error" && (
        <Banner
          status="error"
          role="alert"
          title="Could not load frozen risk assessment snapshots."
          endContent={<Button type="button" label="Retry" variant="secondary" onClick={() => void snapshots.load(snapCursor)} />}
        />
      )}
      <MultiSelector
        label="Frozen risk assessment snapshots"
        placeholder={snapLoading ? "Loading frozen snapshots…" : snapshotOptions.length > 0 ? "Choose frozen snapshots" : "No frozen snapshots yet"}
        options={snapshotOptions}
        value={riskSnapshotIds}
        onChange={(next) => {
          if (next.length > riskSnapshotIds.length && !canFitSnapshots(next.length)) return;
          onChangeSnapshots(next);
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

/** The operating period being entered, kept while a point-in-time type is chosen. */
function usePeriodDates() {
  const [from, setFrom] = useState("");
  const [until, setUntil] = useState("");
  return [{ from, until }, setFrom, setUntil] as const;
}

function asDate(value: string) {
  return isValidIsoDate(value) ? (value as ISODateString) : undefined;
}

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
  const [assurance, setAssurance] = useState<Omit<AssuranceInput, "policyIds">>({ firm: "", scopeIds: [] });
  const [asOfOn, setAsOfOn] = useState("");
  const [periodDates, setPeriodFrom, setPeriodUntil] = usePeriodDates();
  const [accessStartsOn, setAccessStartsOn] = useState("");
  const [accessEndsOn, setAccessEndsOn] = useState("");
  const [browsingIso27001, setBrowsingIso27001] = useState(false);
  const [pinned, setPinned] = useState<EngagementPins>({
    policyIds: [],
    selections: [],
    manualEvidence: [],
    prowlerEvidence: [],
    documents: [],
    iso27001SoaVersionId: null,
    riskSnapshotIds: [],
  });
  const {
    selections,
    manualEvidence,
    prowlerEvidence,
    documents,
    statement,
    windowSample,
    iso27001SoaVersionId,
    riskSnapshotIds,
  } = pinned;
  const pointInTime = isPointInTime(assurance.type);
  // Evidence of a point-in-time engagement is judged up to and including its as-of date; its
  // stored period is that one day.
  const periodFrom = pointInTime ? asOfOn : periodDates.from;
  const periodUntil = pointInTime ? (isValidIsoDate(asOfOn) ? dayAfter(asOfOn) : "") : periodDates.until;

  const [submitting, setSubmitting] = useState(false);
  const [submitError, setSubmitError] = useState("");
  const [refusal, setRefusal] = useState<{ period: string; records: readonly RecordPeriod[] }>();
  const [scopeRefusal, setScopeRefusal] = useState<{ period: string; entries: readonly EngagementScopeEntry[] }>();
  const formRef = useRef<HTMLFormElement>(null);
  const refusalBannerRef = useRef<HTMLDivElement>(null);
  const submittingRef = useRef(false);
  const scopeInvalid = useRef(false);
  const guardAccess = useCallback((failure?: ApiError) => {
    scopeInvalid.current = true;
    onAuthFailure(failure);
  }, [onAuthFailure]);

  const [selectionLabels, setSelectionLabels] = useState<SelectionTitles>(new Map());
  const rememberSelectionLabel = useCallback((selection: AuditSelection, label: string) => {
    setSelectionLabels((prev) => new Map(prev).set(selectionKey(selection), label));
  }, []);
  const addSelection = useCallback((selection: AuditSelection, label?: string) => {
    if (label) setSelectionLabels((prev) => new Map(prev).set(selectionKey(selection), label));
    setPinned((prev) => {
      const next = { ...prev, selections: [...prev.selections, selection] };
      if (prev.selections.some((entry) => selectionMatches(entry, selection)) || countSelections(next) > MAX_ENGAGEMENT_SELECTIONS) return prev;
      return next;
    });
  }, []);

  const removeSelection = useCallback((selection: AuditSelection) => {
    setPinned((prev) => ({
      ...prev,
      selections: prev.selections.filter((entry) => !selectionMatches(entry, selection)),
      windowSample: prev.windowSample && {
        ...prev.windowSample,
        samples: prev.windowSample.samples.filter((sample) => !selectionMatches({ kind: "check", ...sample }, selection)),
      },
    }));
  }, []);

  function pinManualEvidence(item: SelectedManualEvidence) {
    setPinned((prev) => {
      if (countSelections(prev) >= MAX_ENGAGEMENT_SELECTIONS
        || prev.manualEvidence.some(({ selection }) => selection.controlId === item.selection.controlId
          && selection.manualEvidenceId === item.selection.manualEvidenceId)) return prev;
      return { ...prev, manualEvidence: [...prev.manualEvidence, item] };
    });
  }

  const pinProwlerEvidence = useCallback((item: PinnedProwlerCandidate) => {
    const key = prowlerRecordKey(item.selection.controlId, item.selection.prowlerEvidenceId);
    setPinned((prev) => {
      if (countSelections(prev) >= MAX_ENGAGEMENT_SELECTIONS
        || prev.prowlerEvidence.some(({ selection }) =>
          prowlerRecordKey(selection.controlId, selection.prowlerEvidenceId) === key)) {
        return prev;
      }
      return { ...prev, prowlerEvidence: [...prev.prowlerEvidence, item] };
    });
  }, []);

  const removeProwlerEvidence = useCallback((item: PinnedProwlerCandidate) => {
    const key = prowlerRecordKey(item.selection.controlId, item.selection.prowlerEvidenceId);
    setPinned((prev) => ({
      ...prev,
      prowlerEvidence: prev.prowlerEvidence.filter(
        ({ selection }) => prowlerRecordKey(selection.controlId, selection.prowlerEvidenceId) !== key,
      ),
    }));
  }, []);

  const canonicalSelections = useMemo(() => effectiveSelections(selections, windowSample?.samples), [selections, windowSample]);
  const {
    signal,
    checkState,
    findingState,
    selectChecks,
    unselectChecks,
    searchChecks,
    filterChecks,
    retryChecks,
    loadMoreChecks,
    loadFindingReports,
    loadMoreFindings,
  } = useCreateEngagementCandidates({
    access,
    selections: canonicalSelections,
    onAddSelection: addSelection,
    onRemoveSelection: removeSelection,
    onAuthFailure: guardAccess,
  });

  const canonicalManualSelections = useMemo(() => manualEvidence.map(({ selection }) => selection)
    .sort((a, b) => a.controlId.localeCompare(b.controlId) || a.manualEvidenceId.localeCompare(b.manualEvidenceId)), [manualEvidence]);
  const effectiveSelectionLabels = useMemo<SelectionTitles>(() => {
    const labels = new Map(selectionLabels);
    for (const check of checkState.checks) {
      for (const entry of canonicalSelections) {
        if (entry.kind === "check" && entry.checkId === check.id && !labels.has(selectionKey(entry))) {
          labels.set(selectionKey(entry), check.title);
        }
      }
    }
    return labels;
  }, [canonicalSelections, checkState.checks, selectionLabels]);
  const canonicalProwlerSelections = useMemo(
    () => canonicalizeProwlerSelections(prowlerEvidence.map(({ selection }) => selection)),
    [prowlerEvidence],
  );
  const canonicalDocumentSelections = useMemo(() => documents
    .map(({ pin }) => ({ controlId: pin.controlId, pinId: pin.id }))
    .sort((a, b) => a.controlId.localeCompare(b.controlId) || a.pinId.localeCompare(b.pinId)), [documents]);
  const normalizedTitle = title.trim();
  const normalizedReviewer = leadMemberId ?? "";
  const periodValid = isValidIsoDate(periodFrom) && isValidIsoDate(periodUntil) && periodFrom < periodUntil;
  const choices = useAssuranceChoices(access, onAuthFailure, periodValid ? { from: periodFrom, until: periodUntil } : undefined);
  const firm = assurance.firm.trim();
  const assuranceValid = assurance.type !== undefined && firm.length <= TITLE_MAX;
  const pack = parsePackKey(assurance.pack ?? null);
  const accessValid = isValidIsoDate(accessStartsOn) && isValidIsoDate(accessEndsOn) && accessStartsOn <= accessEndsOn;
  const reviewerOptions = reviewerDirectory.status === "ready"
    ? reviewerDirectory.reviewers.filter((member) => member.deactivatedAt === null && member.memberId !== access.memberId)
      .map((member): PickerPerson => ({
        memberId: member.memberId,
        displayName: memberLabel(member),
        detail: memberOptionDescription(member, member.contactEmail),
      }))
    : [];
  const titleValid = isValidTitle(normalizedTitle);
  const selectionCount = countSelections(pinned);
  // A refusal answers the period that was submitted and applies to the records still selected: once the
  // period changes the rows show the new answers, and a removed record no longer counts as refused.
  const selectedRecordKeys = useMemo(
    () => new Set([
      ...canonicalSelections.map(selectionRecord),
      ...manualEvidence.map(manualRecord),
      ...prowlerEvidence.map(prowlerRecord),
      ...documents.map(documentRecord),
      ...pinned.policyIds.map((policyId) => ({ kind: "policy" as const, policyId })),
    ].map(periodKey)),
    [canonicalSelections, documents, manualEvidence, pinned.policyIds, prowlerEvidence],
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
      ? scopeRefusal.entries.filter((entry) => assurance.scopeIds.includes(entry.id))
      : [],
    [assurance.scopeIds, periodFrom, periodUntil, scopeRefusal],
  );
  const refusals = useMemo(
    () => new Map(refused.map((entry) => [periodKey(entry.record), entry])),
    [refused],
  );
  const windowFrom = pointInTime ? undefined : periodFrom;
  const windowValid = !windowSample || (windowFits(windowSample.window, windowFrom, periodUntil)
    && (windowSample.window.populationCount === 0 || windowSample.samples.length > 0));
  const canonicalWindow = useMemo(() => windowSample ? canonicalWindowSample(windowSample) : undefined, [windowSample]);
  const canSubmit = titleValid
    && assuranceValid
    && periodValid
    && accessValid
    && selectionCount >= 1
    && selectionCount <= MAX_ENGAGEMENT_SELECTIONS
    && windowValid;
  const isDirty = title !== "" || leadMemberId !== undefined || firm !== "" || assurance.type !== undefined
    || assurance.pack !== undefined || assurance.scopeIds.length > 0 || asOfOn !== "" || periodDates.from !== ""
    || periodDates.until !== "" || accessStartsOn !== "" || accessEndsOn !== "" || selectionCount > 0;
  const missing = [
    !titleValid && "a title",
    !assuranceValid && "the audit type",
    !periodValid && (pointInTime ? "the as-of date" : "a valid UTC period"),
    !accessValid && "the audit team's access dates",
    selectionCount < 1 && "at least one evidence selection",
    !windowValid && "a collection window that fits the period with its sample",
  ].filter((entry): entry is string => Boolean(entry));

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
        scopeEntryIds: [...assurance.scopeIds].sort(),
        policyIds: [...pinned.policyIds].sort(),
        accessStartsOn,
        accessEndsOn,
        selections: canonicalSelections,
        manualEvidenceSelections: canonicalManualSelections,
        prowlerEvidenceSelections: canonicalProwlerSelections,
        applicabilityStatementId: statement?.id,
        ...(iso27001SoaVersionId ? { iso27001SoaVersionId } : {}),
        ...(riskSnapshotIds.length ? { riskSnapshotIds: [...riskSnapshotIds].sort() } : {}),
        githubWindowSample: canonicalWindow,
        documentVersionSelections: canonicalDocumentSelections,
      }),
    [access.memberId, access.workspaceId, assurance, asOfOn, canonicalDocumentSelections, canonicalManualSelections, canonicalProwlerSelections, canonicalSelections, canonicalWindow, firm, iso27001SoaVersionId, normalizedReviewer, normalizedTitle, pack, periodFrom, periodUntil, pinned.policyIds, pointInTime, riskSnapshotIds, accessStartsOn, accessEndsOn, statement?.id],
  );
  const { getRequestId, rotateRequestId } = useStableRequestId(normalizedKey);

  async function handleSubmit() {
    if (!signal || signal.aborted || scopeInvalid.current || submittingRef.current || !canSubmit) return;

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
          ...(assurance.scopeIds.length ? { scopeEntryIds: [...assurance.scopeIds].sort() } : {}),
          ...(pinned.policyIds.length ? { policyIds: [...pinned.policyIds].sort() } : {}),
          accessStartsOn,
          accessEndsOn,
          selections: canonicalSelections,
          ...(canonicalManualSelections.length ? { manualEvidenceSelections: canonicalManualSelections } : {}),
          ...(canonicalProwlerSelections.length ? { prowlerEvidenceSelections: canonicalProwlerSelections } : {}),
          ...(statement ? { applicabilityStatementId: statement.id } : {}),
          ...(iso27001SoaVersionId ? { iso27001SoaVersionId } : {}),
          ...(riskSnapshotIds.length ? { riskSnapshotIds: [...riskSnapshotIds].sort() } : {}),
          ...(canonicalWindow ? { githubWindowSample: canonicalWindow } : {}),
          ...(canonicalDocumentSelections.length ? { documentVersionSelections: canonicalDocumentSelections } : {}),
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
      if (isAuthError(error)) {
        guardAccess(error);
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
        } else if (error.code === "iso27001_soa_not_approved") {
          setSubmitError("Only an approved ISO 27001 Statement of Applicability version can be selected.");
        } else if (error.code === "github_window_outside_engagement_period") {
          setSubmitError("The complete collection window must fit within the engagement’s UTC dates.");
        } else if (error.code === "invalid_github_window_sample" || error.code === "invalid_github_population"
          || error.code === "github_window_incomplete") {
          setSubmitError("This collection window or its exact sample is unavailable. Choose the window and sample again.");
        } else if (error.code === "invalid_access_window") {
          setSubmitError("The access window must start on or before its last day, and the last day cannot be in the past.");
        } else if (error.code === "access_window_too_long") {
          setSubmitError("This access window is longer than this deployment allows. Choose an earlier last day.");
        } else if (error.status === 404) {
          setSubmitError("The reviewer, framework pack, a scope entry or a selected record is unavailable in this workspace.");
        } else if (error.status === 400) {
          setSubmitError("Check the title, the lead reviewer, the dates and the selected items.");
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

  return (
    <FormDrawer title="Create audit engagement" size="wide"
      subtitle="The audit team sees it after you release it, during its access window."
      onClose={onCancel} onSubmit={() => void handleSubmit()} submitLabel="Create engagement" isSubmitting={submitting}
      isDirty={isDirty} isSubmitDisabled={!canSubmit}
      disabledReason={!canSubmit && missing.length > 0 ? `Add ${missing.join(", ")} to create the engagement.` : undefined}
      error={submitError || undefined} formRef={formRef}>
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
      <TextInput
        label="Engagement title"
        description="Up to 160 characters."
        value={title}
        onChange={setTitle}
        isRequired
        isDisabled={submitting}
        status={
          title.trim().length > 0 && !titleValid
            ? { type: "error", message: "Title must be 1 to 160 printable characters." }
            : undefined
        }
      />

      <EngagementAssuranceFields
        value={{ ...assurance, policyIds: pinned.policyIds }}
        onChange={({ policyIds, ...next }) => {
          setAssurance(next);
          setPinned((previous) => ({ ...previous, policyIds }));
        }}
        choices={choices}
        disabled={submitting}
        atLimit={selectionCount >= MAX_ENGAGEMENT_SELECTIONS}
        refusedPolicyIds={refused.flatMap(({ record }) => record.kind === "policy" ? [record.policyId] : [])}
        refusedScopeEntries={refusedScopeEntries}
        dates={(
          pointInTime ? (
            <DateField
              label="As of"
              description="UTC. Evidence dated up to and including this day is taken."
              value={asDate(asOfOn)}
              onChange={(next) => setAsOfOn(next ?? "")}
              isRequired
              isDisabled={submitting}
            />
          ) : (
            <FormRow>
              <DateField
                label="Audit period start"
                description="UTC, first included day."
                value={asDate(periodDates.from)}
                onChange={(next) => setPeriodFrom(next ?? "")}
                isRequired
                isDisabled={submitting}
              />
              <DateField
                label="Audit period end"
                description="UTC, first excluded day."
                value={asDate(periodDates.until)}
                onChange={(next) => setPeriodUntil(next ?? "")}
                isRequired
                isDisabled={submitting}
                status={
                  isValidIsoDate(periodDates.from) && isValidIsoDate(periodDates.until) && periodDates.from >= periodDates.until
                    ? { type: "error", message: "Period end must be after period start." }
                    : undefined
                }
              />
            </FormRow>
          )
        )}
      />

      <FormRow>
        <DateField
          label="Access starts"
          description="UTC. The audit team can sign in from this day."
          value={asDate(accessStartsOn)}
          onChange={(next) => setAccessStartsOn(next ?? "")}
          isRequired
          isDisabled={submitting}
        />
        <DateField
          label="Access ends"
          description="UTC, last day included. It cannot be in the past."
          value={asDate(accessEndsOn)}
          onChange={(next) => setAccessEndsOn(next ?? "")}
          isRequired
          isDisabled={submitting}
          status={
            isValidIsoDate(accessStartsOn) && isValidIsoDate(accessEndsOn) && accessStartsOn > accessEndsOn
              ? { type: "error", message: "Access must end on or after the day it starts." }
              : undefined
          }
        />
      </FormRow>

      <PersonPicker
        label="Lead reviewer"
        description={reviewerDirectory.status === "error"
          ? "Reviewers could not be loaded. You can invite the audit team after creating the engagement."
          : "The lead reviewer can complete the engagement. Invite more reviewers from the engagement."}
        placeholder={reviewerOptions.length > 0 ? "Search by name" : "No reviewers in this workspace yet"}
        people={reviewerOptions}
        value={leadMemberId ?? ""}
        onChange={(value) => setLeadMemberId(value || undefined)}
        isOptional
        isDisabled={submitting || reviewerOptions.length === 0}
      />

      <Divider />

      <AsOfDateContext.Provider value={pointInTime && isValidIsoDate(asOfOn) ? asOfOn : undefined}>
        <CreateEngagementSelectionPicker
          periodFrom={periodFrom}
          periodUntil={periodUntil}
          selections={canonicalSelections}
          canonicalSelections={canonicalSelections}
          selectionLabels={effectiveSelectionLabels}
          manualEvidence={manualEvidence}
          prowlerEvidence={prowlerEvidence}
          selectionCount={selectionCount}
          manualEvidencePicker={(
            <ManualEvidencePicker
              access={access}
              periodFrom={periodFrom}
              periodUntil={periodUntil}
              selected={manualEvidence}
              atLimit={selectionCount >= MAX_ENGAGEMENT_SELECTIONS}
              disabled={submitting}
              onPin={pinManualEvidence}
              onAuthFailure={guardAccess}
            />
          )}
          checkState={checkState}
          findingState={findingState}
          submitting={submitting}
          onSelectChecks={(checks) => void selectChecks(checks)}
          onUnselectChecks={unselectChecks}
          onSearchChecks={searchChecks}
          onFilterChecks={filterChecks}
          onRetryChecks={retryChecks}
          onLoadMoreChecks={() => void loadMoreChecks()}
          onLoadFindingReports={(findingId, beforeRevision) => void loadFindingReports(findingId, beforeRevision)}
          onLoadMoreFindings={() => void loadMoreFindings()}
          onAddSelection={addSelection}
          onRemoveSelection={removeSelection}
          onRemoveManualEvidence={(item) => setPinned((prev) => ({
            ...prev, manualEvidence: prev.manualEvidence.filter((entry) => entry !== item),
          }))}
          onRemoveProwlerEvidence={removeProwlerEvidence}
          refusals={refusals}
          onAuthFailure={guardAccess}
        />

        <Divider />

        <DocumentVersionPicker
          access={access}
          periodFrom={periodFrom}
          periodUntil={periodUntil}
          selected={documents}
          atLimit={selectionCount >= MAX_ENGAGEMENT_SELECTIONS}
          disabled={submitting}
          inDrawer
          onSelect={(item) => setPinned((prev) => prev.documents.some(({ pin }) => pin.id === item.pin.id)
            ? prev : { ...prev, documents: [...prev.documents, item] })}
          onRemove={(item) => setPinned((prev) => ({ ...prev, documents: prev.documents.filter((entry) => entry !== item) }))}
          onAuthFailure={guardAccess}
        />

        <Divider />

        <CreateEngagementProwler
          access={access}
          periodFrom={periodFrom}
          periodUntil={periodUntil}
          selected={prowlerEvidence}
          selections={canonicalSelections}
          atLimit={selectionCount >= MAX_ENGAGEMENT_SELECTIONS}
          disabled={submitting}
          onPin={pinProwlerEvidence}
          onRemove={removeProwlerEvidence}
          onPinCheck={addSelection}
          onRemoveCheck={removeSelection}
          onAuthFailure={guardAccess}
        />

        <Divider />

        <EngagementStatementPicker
          access={access} pinned={statement} disabled={submitting} atLimit={selectionCount >= MAX_ENGAGEMENT_SELECTIONS}
          onAuthFailure={guardAccess}
          onPin={(selected) => setPinned((previous) =>
            !previous.statement && countSelections(previous) < MAX_ENGAGEMENT_SELECTIONS
              ? { ...previous, statement: selected } : previous)}
          onRemove={() => setPinned((previous) => ({ ...previous, statement: undefined }))}
        />

        <Divider />

        <ContentStack as="section" aria-labelledby="engagement-iso27001-heading">
          <InlineRow justify="between">
            <TightStack>
              <Heading id="engagement-iso27001-heading" level={3} accessibilityLevel={2}>
                ISO 27001 Statement of Applicability and risk snapshots
              </Heading>
              <Text as="p" color="secondary">
                Optional approved ISO/IEC 27001:2022 Statement of Applicability version and frozen risk assessment snapshots.
              </Text>
            </TightStack>
            {!browsingIso27001 && (
              <Actions stretchBelow="narrow">
                <Button
                  type="button"
                  label="Choose ISO 27001 records"
                  variant="secondary"
                  isDisabled={submitting || selectionCount >= MAX_ENGAGEMENT_SELECTIONS}
                  onClick={() => setBrowsingIso27001(true)}
                />
              </Actions>
            )}
          </InlineRow>
          {browsingIso27001 && (
            <CreateEngagementIso27001Choices
              access={access}
              iso27001SoaVersionId={iso27001SoaVersionId}
              riskSnapshotIds={riskSnapshotIds}
              disabled={submitting}
              canAddOne={selectionCount < MAX_ENGAGEMENT_SELECTIONS}
              canFitSnapshots={(nextCount) => selectionCount - riskSnapshotIds.length + nextCount <= MAX_ENGAGEMENT_SELECTIONS}
              onChangeSoa={(next) => setPinned((previous) => ({ ...previous, iso27001SoaVersionId: next }))}
              onChangeSnapshots={(next) => setPinned((previous) => ({ ...previous, riskSnapshotIds: next }))}
              onAuthFailure={guardAccess}
            />
          )}
        </ContentStack>

        <Divider />

        <CreateEngagementWindow
          access={access} pinned={windowSample} disabled={submitting} atLimit={selectionCount >= MAX_ENGAGEMENT_SELECTIONS}
          periodFrom={windowFrom} periodUntil={periodUntil} onAuthFailure={guardAccess}
          onResolveCheckTitle={rememberSelectionLabel}
          canPin={(samples) =>
            effectiveSelections(selections, samples).length
            + pinned.policyIds.length
            + manualEvidence.length
            + prowlerEvidence.length
            + documents.length
            + Number(Boolean(statement))
            + Number(Boolean(iso27001SoaVersionId))
            + riskSnapshotIds.length
            < MAX_ENGAGEMENT_SELECTIONS}
          onPin={(sample) => setPinned((previous) => {
            const next = { ...previous, windowSample: sample };
            return previous.windowSample || countSelections(next) > MAX_ENGAGEMENT_SELECTIONS ? previous : next;
          })}
          onRemove={() => setPinned((previous) => ({ ...previous, windowSample: undefined }))}
        />
      </AsOfDateContext.Provider>
    </FormDrawer>
  );
}
