import { translate, inlineCount } from "../i18n/auditEngagements";
import { useTranslation } from "react-i18next";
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
import { memberInSentence, memberLabel, memberOptionDescription, type NamedMember } from "../people/personRecord";
import { isAuthError, type ApiError } from "../shared/apiError";
import { TITLE_MAX } from "../shared/limits";
import { ENGAGEMENT_RECORDS_TIMEOUT_MS, withRequestTimeout } from "../shared/timeouts";
import { utcTodayIso } from "../policies/dateHelpers";
import { useIsNarrow } from "../ui/breakpoints";
import { DateField } from "../ui/DateField";
import { formatDate } from "../ui/format";
import { Actions, ContentStack, FormRow, InlineRow, PageFailure, TightStack } from "../ui/layout";
import { FieldPair, FormSection } from "../ui/forms/FormSection";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { scrollDrawerToTop } from "../ui/overlay/scrollDrawerToTop";
import { PersonPicker, type PickerPerson } from "../ui/pickers/PersonPicker";
import type { TrayItem } from "../ui/pickers/RecordPicker";
import { CarriedRequestsSection } from "./CarriedRequestsSection";
import { carriedValues, EMPTY_CARRIED_FORM, fillForm, handEdits, NO_HAND_EDITS, readCarryOver, takenCounts, type CarriedForm } from "./carryOver";
import { AsOfDateContext, dayAfter, inScopeText, isPointInTime, type EngagementScopeEntry } from "./assurance";
import { EarlierEngagementPicker, type EarlierEngagement } from "./EarlierEngagementPicker";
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
import { assuranceChoiceKeys, auditEngagementKeys, invalidateIso27001ReadinessForEngagement } from "./queries";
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
import { MissingNote, useMissingInput } from "../ui/forms/useMissingInput";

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
    + pins.registers.length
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
  const { t: auditT } = useTranslation("audit-engagements");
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
    label: auditT("versionVersionNumberTitle", { versionNumber: inlineCount(item.versionNumber), title: item.title }),
  }));
  const snapshotOptions = snapshotItems.map((item) => ({
    value: item.id,
    label: auditT("snapshotOption", { title: item.title, date: formatDate(item.capturedOn), risks: translate("counts.risk", { count: item.riskCount, value: inlineCount(item.riskCount) }) }),
  }));

  const soaLoading = soaVersions.status === "loading" && !soaVersions.page;
  const snapLoading = snapshots.status === "loading" && !snapshots.page;

  return (
    <ContentStack id={id}>
      {soaVersions.status === "error" && (
        <PageFailure
          kind="load"
          title={auditT("couldNotLoadApprovedISO27001StatementsOfApplicability")}
          onRetry={() => void soaVersions.load(soaCursor)}
        />
      )}
      <Selector
        label={auditT("approvedISO27001StatementOfApplicability")}
        placeholder={soaLoading ? auditT("loadingApprovedVersions") : soaVersions.page && soaOptions.length === 0 ? auditT("noApprovedVersionsYet") : auditT("chooseAnApprovedVersion")}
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
            ? auditT("versionVersionNumberTitle", { versionNumber: inlineCount(matched.versionNumber), title: matched.title })
            : (selectedIsoSoa?.id === nextId ? selectedIsoSoa.label : auditT("iso27001SoANextId", { nextId }));
          onChangeSoa({ id: nextId, label });
        }}
        hasClear
        isOptional
        isDisabled={disabled || soaLoading || (soaOptions.length === 0 && !iso27001SoaVersionId)}
      />
      {snapshots.status === "error" && (
        <PageFailure
          kind="load"
          title={auditT("couldNotLoadFrozenRiskAssessmentSnapshots")}
          onRetry={() => void snapshots.load(snapCursor)}
        />
      )}
      <MultiSelector
        triggerDisplay="labels"
        label={auditT("frozenRiskAssessmentSnapshots")}
        placeholder={snapLoading ? auditT("loadingFrozenSnapshots") : snapshots.page && snapshotOptions.length === 0 ? auditT("noFrozenSnapshotsYet") : auditT("chooseFrozenSnapshots")}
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
  return translate("counts.selectedRecordCannotBeIncluded", { count, value: inlineCount(count) });
}

/** A reviewer to choose: by name and, for a field that shows labels only, by a name that tells two nameless people apart. */
function reviewerOption(member: NamedMember, contactEmail?: string | null): PickerPerson & { inSentence: string } {
  return {
    memberId: member.memberId,
    displayName: memberLabel(member),
    detail: memberOptionDescription(member, contactEmail),
    inSentence: memberInSentence(member),
  };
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
  /** The earlier engagement the form starts from, when the drawer opens from its record. */
  startFrom?: Pick<AuditEngagement, "id" | "title">;
  onCreated: (engagement: AuditEngagement) => void;
  onCancel: () => void;
  onAuthFailure: (error?: ApiError) => void;
}) {
  return isOpen ? <CreateEngagementForm {...props} /> : null;
}

function CreateEngagementForm({
  access,
  startFrom,
  onCreated,
  onCancel,
  onAuthFailure,
}: {
  access: WorkspaceAccess;
  startFrom?: Pick<AuditEngagement, "id" | "title">;
  onCreated: (engagement: AuditEngagement) => void;
  onCancel: () => void;
  onAuthFailure: (error?: ApiError) => void;
}) {
  const { t: auditT } = useTranslation("audit-engagements");
  const queryClient = useQueryClient();
  const [title, setTitle] = useState("");
  const [leadMemberId, setLeadMemberId] = useState<string>();
  const [otherReviewerIds, setOtherReviewerIds] = useState<string[]>([]);
  const [earlier, setEarlier] = useState<EarlierEngagement>();
  const [carriedRequestIds, setCarriedRequestIds] = useState<string[]>([]);
  const reviewerDirectory = useReviewerDirectory(access, true);
  const narrow = useIsNarrow();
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

  // What the form holds now, for the moment a read ends, what it held after it was last filled in, and what the
  // operator changed by hand since the drawer opened.
  const formNowRef = useRef<CarriedForm>(EMPTY_CARRIED_FORM);
  formNowRef.current = {
    title, type: assurance.type, period: periodDates, firm: assurance.firm, pack: assurance.pack,
    scopeEntry: assurance.scopeEntries, lead: leadMemberId, otherReviewers: otherReviewerIds,
    exportRestrictions: restrictedExportClasses, control: pinned.controls, policy: pinned.policies, vendor: selectedVendors,
  };
  const shownRef = useRef<CarriedForm>(EMPTY_CARRIED_FORM);
  const editsRef = useRef(NO_HAND_EDITS);
  /** Fills the form in under what the operator changed by hand, and answers which fields that made a difference to. */
  const fillIn = useCallback((carried: CarriedForm) => {
    editsRef.current = handEdits(formNowRef.current, shownRef.current, editsRef.current);
    const { form: values, kept } = fillForm(formNowRef.current, editsRef.current, carried);
    formNowRef.current = values;
    shownRef.current = values;
    setTitle(values.title);
    setAssurance({
      firm: values.firm,
      scopeEntries: values.scopeEntry,
      ...(values.type ? { type: values.type } : {}),
      ...(values.pack ? { pack: values.pack } : {}),
    });
    setPeriodFrom(values.period.from);
    setPeriodUntil(values.period.until);
    setLeadMemberId(values.lead);
    setOtherReviewerIds(values.otherReviewers);
    setRestrictedExportClasses(values.exportRestrictions);
    setPinned((prev) => ({ ...prev, controls: values.control, policies: values.policy }));
    setSelectedVendors(values.vendor);
    return kept;
  }, [setPeriodFrom, setPeriodUntil]);
  /** Takes back what an earlier engagement filled in, so none of its people or records stay unseen. What the operator entered stays. */
  const takeBackCarryOver = useCallback(() => {
    fillIn(EMPTY_CARRIED_FORM);
    setCarriedRequestIds([]);
  }, [fillIn]);

  const earlierRead = useRef<AbortController | null>(null);
  /** Reads what the earlier engagement offers and fills the form with it; the operator changes it from there. */
  const startFromEarlier = useCallback(async ({ id, title: name }: Pick<AuditEngagement, "id" | "title">) => {
    earlierRead.current?.abort();
    const own = new AbortController();
    earlierRead.current = own;
    takeBackCarryOver();
    setEarlier({ id, title: name, status: "loading" });
    try {
      const source = await queryClient.fetchQuery({
        queryKey: auditEngagementKeys.carryOver(access, id),
        queryFn: ({ signal }) => readCarryOver(access, id, withRequestTimeout(signal, ENGAGEMENT_RECORDS_TIMEOUT_MS)),
        // People and records may have changed since it was last read.
        staleTime: 0,
      });
      if (own.signal.aborted) return;
      const carried = carriedValues(source);
      const kept = fillIn(carried);
      const taken = takenCounts(carried, editsRef.current);
      setCarriedRequestIds(source.requests.map((request) => request.id));
      setEarlier({ id, title: name, status: "ready", source, kept, taken });
    } catch (failure: unknown) {
      if (own.signal.aborted) return;
      setEarlier({ id, title: name, status: "error" });
      handleScopeAccessError(failure);
    }
  }, [access, fillIn, handleScopeAccessError, queryClient, takeBackCarryOver]);

  function clearEarlier() {
    earlierRead.current?.abort();
    setEarlier(undefined);
    takeBackCarryOver();
  }

  // Only the record the drawer opened from starts the form; choosing another one there is the operator's.
  const startFromRef = useRef(startFrom);
  const startRef = useRef(startFromEarlier);
  useEffect(() => {
    if (startFromRef.current) void startRef.current(startFromRef.current);
    return () => earlierRead.current?.abort();
  }, []);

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
  const governancePins = useMemo(() => pinned.registers.map(({ id, revision }) => ({ id, revision })), [pinned.registers]);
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
  const sortedOtherReviewerIds = useMemo(
    () => otherReviewerIds.filter((id) => id !== leadMemberId).sort(),
    [leadMemberId, otherReviewerIds],
  );
  const carriedRequests = useMemo(
    () => (earlier && carriedRequestIds.length ? { engagementId: earlier.id, requestIds: [...carriedRequestIds].sort() } : undefined),
    [carriedRequestIds, earlier],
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
  const listedReviewers = reviewerDirectory.status === "ready"
    ? reviewerDirectory.reviewers.filter((member) => member.memberId !== access.memberId)
      .map((member) => reviewerOption(member, member.contactEmail))
    : [];
  // The people taken over have a name also while the list of reviewers cannot be read.
  const reviewerOptions = [...listedReviewers, ...(earlier?.source?.reviewers ?? [])
    .filter(({ person, availability }) => availability === "available" && person.id !== access.memberId
      && !listedReviewers.some(({ memberId }) => memberId === person.id))
    .map(({ person: { id, displayName } }) => reviewerOption({ memberId: id, displayName }))];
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
      detail: <Text type="supporting" color="secondary">{auditT("programScope")}</Text>,
      warning: refusedEntry ? (
        <InlineRow>
          <RefusedMarker />
          <Text type="supporting" color="secondary">
            {datesText ? auditT("inScopeDatesText", { datesText }) : auditT("notInScopeOnAnyDay")}
          </Text>
        </InlineRow>
      ) : undefined,
      isRefused: refusedEntry !== undefined,
      onRemove: () => setAssurance((prev) => ({
        ...prev,
        scopeEntries: prev.scopeEntries.filter(({ id }) => id !== entry.id),
      })),
    };
  }), [auditT, assurance.scopeEntries, refusedScopeById]);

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
        detail: <Text type="supporting" color="secondary">{auditT("iso27001SoA")}</Text>,
        onRemove: () => setSelectedIsoSoa(null),
      } satisfies TrayItem]
      : []),
    ...selectedRiskSnapshots.map((snap): TrayItem => ({
      key: `risk_snapshot:${snap.id}`,
      label: snap.label,
      detail: <Text type="supporting" color="secondary">{auditT("riskAssessmentSnapshot")}</Text>,
      onRemove: () => setSelectedRiskSnapshots((prev) => prev.filter((item) => item.id !== snap.id)),
    })),
    ...selectedVendors.map((vendor): TrayItem => ({
      key: `vendor:${vendor.id}`,
      label: vendor.label,
      detail: <Text type="supporting" color="secondary">{auditT("vendor")}</Text>,
      onRemove: () => setSelectedVendors((prev) => prev.filter((item) => item.id !== vendor.id)),
    })),
  ], [auditT, selectedIsoSoa, selectedRiskSnapshots, selectedVendors]);

  const windowSampleTrayItems: TrayItem[] = useMemo(
    () => (windowSample
      ? [{
        key: "github_window_sample",
        label: auditT("githubCollectionWindow"),
        detail: <Text type="supporting" color="secondary">{auditT("windowSample")}</Text>,
        onRemove: () => setWindowSample(undefined),
      }]
      : []),
    [auditT, windowSample],
  );

  const extraTrayItems = useMemo(
    () => [...scopeTrayItems, ...policyTrayItems, ...isoTrayItems, ...windowSampleTrayItems],
    [isoTrayItems, policyTrayItems, scopeTrayItems, windowSampleTrayItems],
  );

  const windowFrom = pointInTime ? undefined : periodFrom;
  const windowValid = !windowSample || (windowFits(windowSample.window, windowFrom, periodUntil)
    && (windowSample.window.populationCount === 0 || windowSample.samples.length > 0));
  const canonicalWindow = useMemo(() => (windowSample ? canonicalWindowSample(windowSample) : undefined), [windowSample]);
  // The server would make the first of them the lead, who can complete the engagement, so the operator names one.
  const leadMissing = sortedOtherReviewerIds.length > 0 && !leadMemberId;
  const scopeStepValid = titleValid && assuranceValid && periodValid && accessValid && !leadMissing;
  const canSubmit = scopeStepValid
    && evidenceCount >= 1
    && pendingCheckCount === 0
    && effectiveCount <= MAX_ENGAGEMENT_SELECTIONS
    && windowValid;
  const canonicalRestrictedClasses = useMemo(
    () => [...restrictedExportClasses].sort(),
    [restrictedExportClasses],
  );
  const addsUnredactedChecks = canonicalSelections.some((selection) => selection.kind === "check")
    && !restrictedExportClasses.includes("check_receipts");
  const isDirty = earlier !== undefined || title !== "" || leadMemberId !== undefined || otherReviewerIds.length > 0 || firm !== "" || assurance.type !== undefined
    || assurance.pack !== undefined || assurance.scopeEntries.length > 0 || asOfOn !== "" || periodDates.from !== ""
    || periodDates.until !== "" || accessStartsOn !== "" || accessEndsOn !== "" || restrictedExportClasses.length > 0
    || effectiveCount > 0;
  // What no field on this step can fix: too many records, or checks still loading.
  const blockedReason = effectiveCount > MAX_ENGAGEMENT_SELECTIONS
    ? auditT("chooseAtMostLimitSelections", { limit: inlineCount(MAX_ENGAGEMENT_SELECTIONS) })
    : pendingCheckCount > 0 ? auditT("waitingForSelectedChecksToFinishLoading") : undefined;

  const normalizedKey = useMemo(
    () =>
      JSON.stringify({
        workspaceId: access.workspaceId,
        memberId: access.memberId,
        title: normalizedTitle,
        reviewerMemberId: normalizedReviewer,
        otherReviewerMemberIds: sortedOtherReviewerIds,
        carriedRequests,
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
        governancePins,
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
      carriedRequests,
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
      governancePins,
      sortedInternalAuditIds,
      sortedManagementReviewIds,
      sortedNonconformityIds,
      sortedOtherReviewerIds,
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
    if (!signal || signal.aborted || submittingRef.current) return;
    // The first step can stop fitting while this one is open: its last day of access may pass at midnight.
    if (!scopeStepValid) setStep("scope");
    if (!canSubmit) return;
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
          ...(sortedOtherReviewerIds.length ? { otherReviewerMemberIds: sortedOtherReviewerIds } : {}),
          ...(carriedRequests ? { carriedRequests } : {}),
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
          ...(governancePins.length ? { governancePins } : {}),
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
        withRequestTimeout(signal, ENGAGEMENT_RECORDS_TIMEOUT_MS),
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
          setSubmitError(auditT("thisRequestIDWasAlreadyUsedForDifferentParameters"));
        } else if (error.code === "selection_unavailable") {
          if (error.refused.length > 0) {
            setRefusal({ period: `${periodFrom}/${periodUntil}`, records: error.refused });
            requestAnimationFrame(() => refusalBannerRef.current?.focus());
          } else {
            setSubmitError(auditT(carriedRequests ? "aReviewerRecordOrEarlierRequestIsUnavailable" : "theReviewerOrASelectedEvidenceRecordIsUnavailable"));
          }
        } else if (error.code === "scope_entry_not_in_scope" && error.refusedScopeEntries.length > 0) {
          setScopeRefusal({ period: `${periodFrom}/${periodUntil}`, entries: error.refusedScopeEntries });
          setSubmitError(auditT("aProgramScopeEntryIsNotInScopeOn"));
          setStep("scope");
        } else if (error.code === "iso27001_soa_not_approved") {
          setSubmitError(auditT("onlyAnApprovedISO27001StatementOfApplicabilityVersion2"));
          setStep("scope");
        } else if (error.code === "github_window_outside_engagement_period") {
          setSubmitError(auditT("theCompleteCollectionWindowMustFitWithinTheEngagement"));
        } else if (error.code === "invalid_github_window_sample" || error.code === "invalid_github_population"
          || error.code === "github_window_incomplete") {
          setSubmitError(auditT("thisCollectionWindowOrItsExactSampleIsUnavailable"));
        } else if (error.code === "invalid_access_window") {
          setSubmitError(auditT("theAccessWindowMustStartOnOrBeforeIts"));
          setStep("scope");
        } else if (error.code === "access_window_too_long") {
          setSubmitError(auditT("thisAccessWindowIsLongerThanThisServerAllows"));
          setStep("scope");
        } else if (error.status === 404) {
          setSubmitError(auditT("theReviewerFrameworkPackAScopeEntryOrA"));
          setStep("scope");
        } else if (error.status === 400) {
          setSubmitError(auditT("checkTheTitleTheLeadReviewerTheDatesAnd"));
          setStep("scope");
        } else {
          setSubmitError(auditT("couldNotCreateTheAuditEngagementTryAgain"));
        }
      } else {
        setSubmitError(auditT("couldNotCreateTheAuditEngagementTryAgain"));
      }
    } finally {
      submittingRef.current = false;
      if (!signal.aborted) setSubmitting(false);
    }
  }

  function continueToEvidence() {
    if (submitting) return;
    setSubmitError("");
    setStep("evidence");
  }

  function backToScope() {
    if (submitting) return;
    setSubmitError("");
    setStep("scope");
  }

  const onEvidenceStep = step === "evidence";

  const { showMissing, missingStatus } = useMissingInput(onEvidenceStep
    ? (pendingCheckCount > 0 || effectiveCount > MAX_ENGAGEMENT_SELECTIONS ? null
      : evidenceCount < 1 ? ["evidence", auditT("addValueToCreateTheEngagement", { value: auditT("atLeastOneEvidenceSelection") })]
        : !windowValid ? ["window", auditT("addValueToCreateTheEngagement", { value: auditT("aCollectionWindowThatFitsThePeriodWithIts") })] : null)
    : !titleValid ? ["title", title.trim() ? auditT("titleMustBe1To160PrintableCharacters") : auditT("enterATitle")]
      : assurance.type === undefined ? ["type", auditT("chooseTheAuditType2")]
        : !periodValid ? [pointInTime ? "asOf" : isValidIsoDate(periodDates.from) ? "until" : "from",
          auditT("addValueToContinue", { value: pointInTime ? auditT("theAsOfDate") : auditT("aValidUTCPeriod") })]
          : !assuranceValid ? ["firm", auditT("useAtMostLimitCharacters", { limit: inlineCount(TITLE_MAX) })]
            : !accessValid ? [isValidIsoDate(accessStartsOn) ? "accessEnd" : "accessStart",
              auditT("addValueToContinue", { value: auditT("theAuditTeamSAccessDates") })]
              : leadMissing ? ["lead", auditT("chooseWhoLeadsTheAuditTeam")] : null, step);
  return (
    <FormDrawer title={auditT("createAuditEngagement")} size="wide"
      subtitle={onEvidenceStep ? auditT("step2Of2Evidence") : auditT("step1Of2ScopeAndAccess")}
      stepKey={step}
      onClose={onCancel}
      onSubmit={() => void (onEvidenceStep ? handleSubmit() : continueToEvidence())}
      submitLabel={onEvidenceStep ? auditT("createEngagement") : auditT("continue")}
      isSubmitting={onEvidenceStep && submitting}
      isDirty={isDirty}
      onMissing={showMissing} disabledReason={onEvidenceStep ? blockedReason : earlier?.status === "loading" ? auditT("readingTheEarlierAudit") : undefined}
      onBack={onEvidenceStep ? backToScope : undefined}
      isBackDisabled={onEvidenceStep ? pendingCheckCount > 0 : undefined}
      error={submitError || undefined} formRef={formRef}>
      {onEvidenceStep ? (
        <ContentStack containerRef={stepContainer} tabIndex={-1} role="group" aria-label={auditT("evidence")}>
          {refused.length > 0 && (
            <ContentStack containerRef={refusalBannerRef} tabIndex={-1}>
              <Banner
                status="warning"
                role="alert"
                title={refusalSummary(refused.length)}
                description={auditT("eachRefusedRowIsMarkedWithTheDateThat2")}
                endContent={(
                  <Button
                    label={auditT("goToFirstRefusedRow")}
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
                trayExtraNote={addsUnredactedChecks ? auditT("unredactedChecksCanNamePeople") : undefined}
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
              <MissingNote status={missingStatus("evidence")} />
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
                  + pinned.registers.length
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
              <MissingNote status={missingStatus("window")} />
            </FormSection>
          </AsOfDateContext.Provider>
        </ContentStack>
      ) : (
        <ContentStack containerRef={stepContainer} tabIndex={-1} role="group" aria-label={auditT("scopeAndAccess")}>
          <FormSection title={auditT("basics")} description={auditT("theAuditTeamSeesItAfterYouReleaseIt")}>
            <EarlierEngagementPicker
              access={access}
              value={earlier}
              chosenPack={assurance.pack}
              disabled={submitting}
              onChoose={(engagement) => { if (engagement) void startFromEarlier(engagement); else clearEarlier(); }}
              onRetry={() => { if (earlier) void startFromEarlier(earlier); }}
              onAccessError={handleScopeAccessError}
            />

            <TextInput
              label={auditT("engagementTitle")}
              value={title}
              onChange={setTitle}
              isDisabled={submitting}
              status={missingStatus("title") ?? (title.trim().length > 0 && !titleValid
                  ? { type: "error", message: auditT("titleMustBe1To160PrintableCharacters") }
                  : undefined)}
            />

            <EngagementAssuranceFields
              typeStatus={missingStatus("type")}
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
                    label={auditT("asOf")} status={missingStatus("asOf")}
                    labelTooltip={auditT("utcEvidenceDatedUpToAndIncludingThisDay")}
                    value={asDate(asOfOn)}
                    onChange={(next) => setAsOfOn(next ?? "")}
                    isDisabled={submitting}
                  />
                ) : (
                  <FormRow>
                    <DateField
                      label={auditT("auditPeriodStart")} status={missingStatus("from")}
                      value={asDate(periodDates.from)}
                      onChange={(next) => setPeriodFrom(next ?? "")}
                      isDisabled={submitting}
                    />
                    <DateField
                      label={auditT("auditPeriodEnd")}
                      labelTooltip={auditT("utcLastDayIncluded")}
                      value={asDate(periodDates.until)}
                      onChange={(next) => setPeriodUntil(next ?? "")}
                      isDisabled={submitting}
                      status={
                        isValidIsoDate(periodDates.from) && isValidIsoDate(periodDates.until) && periodDates.from > periodDates.until
                          ? { type: "error", message: auditT("periodEndMustBeOnOrAfterPeriodStart") }
                          : missingStatus("until")
                      }
                    />
                  </FormRow>
                )
              )}
            />
          </FormSection>

          <FormSection title={auditT("auditTeamAccess")}>
            <FieldPair>
              <DateField
                label={auditT("accessStarts")} status={missingStatus("accessStart")}
                value={asDate(accessStartsOn)}
                onChange={(next) => setAccessStartsOn(next ?? "")}
                isDisabled={submitting}
              />
              <DateField
                label={auditT("accessEnds")}
                labelTooltip={auditT("utcLastDayIncludedItCannotBeInThe")}
                value={asDate(accessEndsOn)}
                onChange={(next) => setAccessEndsOn(next ?? "")}
                isDisabled={submitting}
                status={
                  accessEndsInPast
                    ? { type: "error", message: auditT("accessCannotEndBeforeTodayUTC") }
                    : isValidIsoDate(accessStartsOn) && isValidIsoDate(accessEndsOn) && accessStartsOn > accessEndsOn
                      ? { type: "error", message: auditT("accessMustEndOnOrAfterTheDayIt") }
                      : missingStatus("accessEnd")
                }
              />
            </FieldPair>

            <PersonPicker
              label={auditT("leadReviewer")}
              status={missingStatus("lead")}
              description={reviewerDirectory.status === "error"
                ? auditT("reviewersCouldNotBeLoadedInviteTheAuditTeam")
                : auditT("canCompleteTheEngagement")}
              placeholder={reviewerDirectory.status === "loading"
                ? auditT("loadingReviewers")
                : reviewerDirectory.status === "ready" && reviewerOptions.length === 0
                  ? auditT("noReviewersInThisWorkspaceYet")
                  : auditT("searchByName")}
              people={reviewerOptions}
              value={leadMemberId ?? ""}
              onChange={(value) => setLeadMemberId(value || undefined)}
              isOptional={sortedOtherReviewerIds.length === 0}
              isDisabled={submitting || reviewerOptions.length === 0}
            />

            <MultiSelector
              triggerDisplay="labels"
              label={auditT("otherReviewers")}
              placeholder={auditT("searchByName")}
              options={reviewerOptions.filter(({ memberId }) => memberId !== leadMemberId)
                .map((member) => ({ value: member.memberId, label: member.inSentence }))}
              value={sortedOtherReviewerIds}
              onChange={setOtherReviewerIds}
              isOptional
              hasSearch
              isLoading={reviewerDirectory.status === "loading"}
              isDisabled={submitting || reviewerOptions.length === 0}
            />

            <CheckboxList
              label={auditT("restrictExportToRedactedCopies")}
              value={restrictedExportClasses}
              onChange={(values) => setRestrictedExportClasses(values as RestrictedExportClass[])}
              isDisabled={submitting}
            >
              <CheckboxListItem value="document_versions" label={auditT("uploadedDocuments")} />
              <CheckboxListItem value="check_receipts" label={auditT("connectorCheckReceipts")} />
            </CheckboxList>
          </FormSection>

          {earlier?.source && earlier.source.requests.length > 0 && (
            <FormSection>
              <CarriedRequestsSection
                requests={earlier.source.requests}
                chosen={carriedRequestIds}
                disabled={submitting}
                onChange={setCarriedRequestIds}
              />
            </FormSection>
          )}

          <FormSection>
            <ContentStack as="section" aria-labelledby="engagement-iso27001-heading">
              <InlineRow justify="between" {...(!narrow && { wrap: "nowrap", fill: "start" })}>
                <TightStack>
                  <Heading id="engagement-iso27001-heading" level={3} accessibilityLevel={2}>{auditT("iso27001StatementOfApplicabilityAndRiskSnapshots")}</Heading>
                  <Text as="p" color="secondary">{auditT("optionalReviewersSeeTheVersionsYouPickHereEven")}</Text>
                </TightStack>
                <Actions stretchBelow="narrow">
                  <Button
                    type="button"
                    label={browsingIso27001 ? auditT("hideISO27001Records") : auditT("chooseISO27001Records")}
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
              <InlineRow justify="between" {...(!narrow && { wrap: "nowrap", fill: "start" })}>
                <TightStack>
                  <Heading id="engagement-vendors-heading" level={3} accessibilityLevel={2}>{auditT("vendors")}</Heading>
                  <Text as="p" color="secondary">
                    {selectedVendors.length > 0
                      ? auditT("optionalValueSelected", { value: inlineCount(selectedVendors.length) })
                      : auditT("optionalVendorsWhoseRecordsTheAuditTeamCanRead")}
                  </Text>
                </TightStack>
                <Actions stretchBelow="narrow">
                  <Button
                    type="button"
                    label={browsingVendors ? auditT("hideVendors") : auditT("chooseVendors")}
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
