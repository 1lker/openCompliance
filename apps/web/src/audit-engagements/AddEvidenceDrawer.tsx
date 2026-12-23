import { translate, inlineCount } from "../i18n/auditEngagements";
import { useTranslation } from "react-i18next";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { MultiSelector } from "@astryxdesign/core/MultiSelector";
import { Selector } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import { useQueryClient, type QueryKey } from "@tanstack/react-query";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import { usePagedRecordsQuery } from "../data/usePagedRecordsQuery";
import type { ScopePage } from "../program-scope/transport";
import { sameMemberScope } from "../shared/access";
import { isAuthError, isNotFoundError, type ApiError } from "../shared/apiError";
import { ENGAGEMENT_RECORDS_TIMEOUT_MS, withRequestTimeout } from "../shared/timeouts";
import { formatDate } from "../ui/format";
import { Actions, ContentStack, InlineRow, PageFailure } from "../ui/layout";
import { FormSection } from "../ui/forms/FormSection";
import { FormDrawer, FormDrawerFooterContent } from "../ui/overlay/FormDrawer";
import { SelectionTray, type TrayItem } from "../ui/pickers/RecordPicker";
import { AsOfDateContext } from "./assurance";
import {
  emptyEvidenceSelectionBundle,
  EngagementEvidencePicker,
  manualKey,
  type EvidenceSelectionBundle,
} from "./EngagementEvidencePicker";
import PolicyRosterPicker, {
  type HeldPolicyRoster,
  type HeldPolicyVersion,
  type SelectedPolicyRosterPin,
  type SelectedPolicyVersionPin,
} from "./PolicyRosterPicker";
import { buildPolicyRosterTrayItems } from "./policyTrayItems";
import {
  canonicalizePolicyRosterSelections,
  canonicalizePolicyVersionSelections,
  canonicalizeProwlerSelections,
  canonicalizeSelections,
  periodKey,
  policyRosterRecord,
  policyRosterSelectionKey,
  policyVersionRecord,
  policyVersionSelectionKey,
  prowlerRecordKey,
  selectionKey,
  selectionMatches,
  selectionRecord,
  type SelectionTitles,
} from "./helpers";
import {
  listApprovedIso27001SoaVersions,
  listRiskAssessmentSnapshots,
  selectEngagementIso27001Soa,
  selectEngagementRiskSnapshot,
} from "./iso27001Transport";
import { assuranceChoiceKeys, invalidateIso27001ReadinessForEngagement } from "./queries";
import { addEngagementEvidence } from "./teamTransport";
import { getAuditEngagement } from "./transport";
import {
  EngagementApiError,
  MAX_ENGAGEMENT_SELECTIONS,
  type AuditEngagement,
  type AuditSelection,
  type HeldDocumentVersion,
  type PeriodRecord,
  type RecordPeriod,
} from "./types";
import { getCachedEngagementDetail } from "./useEngagementDetail";
import { MissingNote, useMissingInput } from "../ui/forms/useMissingInput";

function countBundleSlots(target: EvidenceSelectionBundle): number {
  return canonicalizeSelections(target.selections).length
    + target.manualEvidence.length
    + target.prowlerEvidence.length
    + target.documents.length
    + target.requestUploads.length
    + target.controls.length
    + target.policies.length
    + target.risks.length
    + target.registers.length
    + target.internalAudits.length
    + target.managementReviews.length
    + target.nonconformities.length
    + Number(Boolean(target.statement));
}

function failureMessage(error: unknown): string {
  if (!(error instanceof EngagementApiError)) return translate("theEvidenceCouldNotBeAddedTryAgain");
  switch (error.code) {
    case "selection_unavailable":
      return translate("aChosenRecordIsUnavailableOrOutsideThisEngagement");
    case "evidence_tombstoned":
      return translate("aChosenRecordHasADeletedCheckReceiptAnd");
    case "iso27001_soa_not_approved":
      return translate("onlyAnApprovedISO27001StatementOfApplicabilityVersion");
    case "conflict":
      return translate("theCurrentlySelectedISO27001StatementOfApplicabilityAlready");
    case "audit_selection_limit":
      return translate("thisEngagementAlreadyHoldsLimitRecordsTheMostIt", { limit: inlineCount(MAX_ENGAGEMENT_SELECTIONS) });
    case "engagement_completed":
    case "engagement_revoked":
      return translate("thisEngagementIsClosedSoNothingCanBeAdded");
    default:
      return translate("theEvidenceCouldNotBeAddedTryAgain");
  }
}

function refusalSummary(count: number) {
  return translate("counts.selectedRecordCannotBeIncluded", { count, value: inlineCount(count) });
}

/**
 * Every record of an ISO 27001 list the drawer offers, read through the query the create form uses.
 * Each older page is read as soon as the newer one has arrived and no other read is in flight.
 */
function useEveryRecord<T extends { id: string }>(
  queryKey: QueryKey,
  list: (before: string | null, signal: AbortSignal) => Promise<ScopePage<T>>,
) {
  const records = usePagedRecordsQuery(queryKey, list);
  const cursor = records.page?.nextBefore ?? null;
  const { status, busy } = records;
  const load = useRef(records.load);
  load.current = records.load;
  useEffect(() => {
    if (cursor !== null && status === "ready" && !busy) load.current(cursor);
  }, [cursor, status, busy]);
  const failed = status === "error" || status === "unavailable";
  return {
    status: failed ? "error" as const : records.page && cursor === null && status === "ready" ? "ready" as const : "loading" as const,
    items: records.page?.items ?? [],
    /** A scope failure withdraws the list for good, so only a failed read can be tried again. */
    canRetry: status !== "unavailable",
    /** Reads the page that failed again: the first, or the next older one. */
    retry: () => load.current(cursor),
  };
}

/** One register's read failure, with the Retry that can repeat it. */
function ReadFailure({ read, noun }: { read: { status: string; canRetry: boolean; retry: () => void }; noun: string }) {
  const { t: auditT } = useTranslation("audit-engagements");
  if (read.status !== "error") return null;
  return read.canRetry
    ? <PageFailure kind="load" title={auditT("nounCouldNotBeLoaded", { noun })} onRetry={read.retry} />
    : <PageFailure kind="load" title={auditT("nounAreNotAvailable", { noun })} description={auditT("reloadThePageToReadThemAgain")} />;
}

type LabeledSelection = { id: string; label: string };

/**
 * Mounted only when the engagement still has remaining slot capacity or already has pending
 * snapshot selections, avoiding unnecessary `/api/program/risks/snapshots` reads when it is full.
 */
function Iso27001RiskSnapshotSelector({
  access,
  heldRiskSnapshotIds,
  selectedRiskSnapshots,
  onChangeRiskSnapshots,
  busy,
}: {
  access: WorkspaceAccess;
  heldRiskSnapshotIds: readonly string[];
  selectedRiskSnapshots: readonly LabeledSelection[];
  onChangeRiskSnapshots: (next: LabeledSelection[]) => void;
  busy: boolean;
}) {
  const { t: auditT } = useTranslation("audit-engagements");
  const readSnapshots = useCallback(
    (before: string | null, signal: AbortSignal) => listRiskAssessmentSnapshots(access, before, signal),
    [access],
  );
  const snapshots = useEveryRecord(assuranceChoiceKeys.riskSnapshots(access), readSnapshots);

  const snapshotOptions = snapshots.items
    .filter((item) => !heldRiskSnapshotIds.includes(item.id))
    .map((item) => ({
      value: item.id,
      label: auditT("snapshotOption", { title: item.title, date: formatDate(item.capturedOn), risks: translate("counts.risk", { count: item.riskCount, value: inlineCount(item.riskCount) }) }),
    }));
  const selectedIds = useMemo(
    () => selectedRiskSnapshots.map((item) => item.id),
    [selectedRiskSnapshots],
  );

  return (
    <>
      <ReadFailure read={snapshots} noun={auditT("riskAssessmentSnapshots")} />
      <MultiSelector
        triggerDisplay="labels"
        label={auditT("frozenRiskAssessmentSnapshots")}
        placeholder={snapshots.status !== "ready" || snapshotOptions.length > 0 ? auditT("chooseFrozenSnapshots") : auditT("noOtherFrozenSnapshots")}
        options={snapshotOptions}
        value={selectedIds}
        onChange={(nextIds) => {
          const loadedById = new Map(snapshots.items.map((item) => [item.id, item.title]));
          const existingById = new Map(selectedRiskSnapshots.map((item) => [item.id, item.label]));
          onChangeRiskSnapshots(nextIds.map((id) => ({
            id,
            label: loadedById.get(id) ?? existingById.get(id) ?? id,
          })));
        }}
        isLoading={snapshots.status === "loading"}
        isDisabled={busy || snapshots.status !== "ready"}
      />
    </>
  );
}

/**
 * Mounted only once the operator expands ISO 27001 records (or when a full engagement can still
 * replace its existing ISO 27001 SoA) so opening Add evidence for policies, risks, or documents
 * never reads ISO 27001 SoA versions or frozen risk snapshots unless requested.
 */
function Iso27001EvidenceSelectors({
  id,
  access,
  heldIsoSoaVersionId,
  heldRiskSnapshotIds,
  selectedIsoSoa,
  selectedRiskSnapshots,
  canAddSnapshots,
  onChangeIsoSoa,
  onChangeRiskSnapshots,
  busy,
}: {
  id?: string;
  access: WorkspaceAccess;
  heldIsoSoaVersionId: string | null;
  heldRiskSnapshotIds: readonly string[];
  selectedIsoSoa: LabeledSelection | null;
  selectedRiskSnapshots: readonly LabeledSelection[];
  canAddSnapshots: boolean;
  onChangeIsoSoa: (next: LabeledSelection | null) => void;
  onChangeRiskSnapshots: (next: LabeledSelection[]) => void;
  busy: boolean;
}) {
  const { t: auditT } = useTranslation("audit-engagements");
  const readSoaVersions = useCallback(
    (before: string | null, signal: AbortSignal) => listApprovedIso27001SoaVersions(access, before, signal),
    [access],
  );
  const soaVersions = useEveryRecord(assuranceChoiceKeys.iso27001SoaVersions(access), readSoaVersions);

  const soaOptions = soaVersions.items
    .filter((item) => item.id !== heldIsoSoaVersionId)
    .map((item) => ({ value: item.id, label: auditT("versionVersionNumberTitle", { versionNumber: inlineCount(item.versionNumber), title: item.title }) }));

  return (
    <ContentStack id={id}>
      <ReadFailure read={soaVersions} noun={auditT("iso27001StatementsOfApplicability")} />
      <Selector
        label={auditT("approvedISO27001StatementOfApplicability")}
        placeholder={soaVersions.status !== "ready" || soaOptions.length > 0
          ? (heldIsoSoaVersionId ? auditT("replaceSelectedVersion") : auditT("chooseAnApprovedVersion"))
          : auditT("noOtherApprovedVersions")}
        options={soaOptions}
        value={selectedIsoSoa?.id ?? null}
        onChange={(nextId) => {
          if (!nextId) {
            onChangeIsoSoa(null);
            return;
          }
          const matched = soaVersions.items.find((item) => item.id === nextId);
          const label = matched
            ? auditT("versionVersionNumberTitle", { versionNumber: inlineCount(matched.versionNumber), title: matched.title })
            : (selectedIsoSoa?.id === nextId ? selectedIsoSoa.label : auditT("iso27001SoANextId", { nextId }));
          onChangeIsoSoa({ id: nextId, label });
        }}
        hasClear
        isOptional
        isDisabled={busy || soaVersions.status !== "ready"}
      />
      {(canAddSnapshots || selectedRiskSnapshots.length > 0) && (
        <Iso27001RiskSnapshotSelector
          access={access}
          heldRiskSnapshotIds={heldRiskSnapshotIds}
          selectedRiskSnapshots={selectedRiskSnapshots}
          onChangeRiskSnapshots={onChangeRiskSnapshots}
          busy={busy}
        />
      )}
    </ContentStack>
  );
}

/**
 * Adds published policies, document versions pinned to controls, risks of the risk register,
 * governance records (internal audits, management reviews, corrective actions), and ISO 27001
 * Statement of Applicability / frozen risk snapshots to an engagement after it was created.
 */
export default function AddEvidenceDrawer({
  access,
  engagement,
  heldPolicyIds,
  heldPolicyVersions = [],
  heldPolicyRosters = [],
  heldControlIds = [],
  heldRiskIds,
  heldDocuments,
  heldRegisterIds = [],
  heldInternalAuditIds = [],
  heldManagementReviewIds = [],
  heldNonconformityIds = [],
  heldIsoSoaVersionId = null,
  heldRiskSnapshotIds = [],
  heldCount,
  onAdded,
  onPartialCommit,
  onClose,
  onEngagementMissing,
  onAuthFailure,
}: {
  access: WorkspaceAccess;
  engagement: AuditEngagement;
  heldPolicyIds: readonly string[];
  heldPolicyVersions?: readonly HeldPolicyVersion[];
  heldPolicyRosters?: readonly HeldPolicyRoster[];
  heldControlIds?: readonly string[];
  heldRiskIds: readonly string[];
  heldDocuments: readonly HeldDocumentVersion[];
  heldRegisterIds?: readonly string[];
  heldInternalAuditIds?: readonly string[];
  heldManagementReviewIds?: readonly string[];
  heldNonconformityIds?: readonly string[];
  heldIsoSoaVersionId?: string | null;
  heldRiskSnapshotIds?: readonly string[];
  /** Records the engagement holds against the shared limit: each policy once, whatever its revisions. */
  heldCount: number;
  /** `added` is false when the engagement already held every chosen item. */
  onAdded: (added: boolean) => void;
  /** Called when the server engagement detail should refresh while keeping the drawer open (partial commit or 409 state/capacity conflict). */
  onPartialCommit?: () => void;
  onClose: () => void;
  onEngagementMissing: () => void;
  onAuthFailure: (error?: ApiError) => void;
}) {
  const { t: auditT } = useTranslation("audit-engagements");
  const queryClient = useQueryClient();
  const [bundle, setBundle] = useState<EvidenceSelectionBundle>(emptyEvidenceSelectionBundle);
  const [selectionLabels, setSelectionLabels] = useState<SelectionTitles>(new Map());
  const [pendingCheckCount, setPendingCheckCount] = useState(0);
  const [policyVersions, setPolicyVersions] = useState<SelectedPolicyVersionPin[]>([]);
  const [policyRosters, setPolicyRosters] = useState<SelectedPolicyRosterPin[]>([]);
  const [browsingIso27001, setBrowsingIso27001] = useState(false);
  const [selectedIsoSoa, setSelectedIsoSoa] = useState<LabeledSelection | null>(null);
  const [selectedRiskSnapshots, setSelectedRiskSnapshots] = useState<LabeledSelection[]>([]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [refusedRecords, setRefusedRecords] = useState<readonly RecordPeriod[]>([]);
  const running = useRef<AbortController | null>(null);
  const formRef = useRef<HTMLFormElement>(null);
  const refusalBannerRef = useRef<HTMLDivElement>(null);
  const scopeKey = `${access.workspaceId}:${access.memberId}`;
  useEffect(() => {
    setBusy(false);
    setSelectionLabels(new Map());
    setPendingCheckCount(0);
    return () => {
      running.current?.abort();
      running.current = null;
    };
  }, [scopeKey]);

  const cachedDetail = getCachedEngagementDetail(access, engagement.id);
  const canonicalSelections = useMemo(
    () => canonicalizeSelections(bundle.selections),
    [bundle.selections],
  );

  const standardChosen = countBundleSlots(bundle)
    + policyVersions.length
    + policyRosters.length;
  const isoSoaNewSlots = selectedIsoSoa && !heldIsoSoaVersionId ? 1 : 0;
  const isReplacingIsoSoa = selectedIsoSoa !== null && heldIsoSoaVersionId !== null;
  const isoSlots = isoSoaNewSlots + selectedRiskSnapshots.length;
  const chosenSlots = standardChosen + isoSlots;
  const hasAnySelection = standardChosen > 0 || selectedIsoSoa !== null || selectedRiskSnapshots.length > 0;
  const addsUnredactedChecks = canonicalSelections.some((selection) => selection.kind === "check")
    && !engagement.restrictedExportClasses?.includes("check_receipts");
  const committedCount = heldCount + chosenSlots;
  const effectiveCount = committedCount + pendingCheckCount;
  const remainingCapacity = Math.max(MAX_ENGAGEMENT_SELECTIONS - heldCount, 0);
  const pickerRemainingCapacity = Math.max(MAX_ENGAGEMENT_SELECTIONS - effectiveCount, 0);
  const engagementClosed = Boolean(engagement.revokedAt || engagement.completedAt || engagement.state === "completed");
  const canAddNewRecords = remainingCapacity > 0;
  const canReplaceIsoSoa = heldIsoSoaVersionId !== null;
  const engagementFull = !canAddNewRecords && !canReplaceIsoSoa;
  const fits = (count: number) => heldCount + count + pendingCheckCount <= MAX_ENGAGEMENT_SELECTIONS;
  const canSubmit = !engagementClosed
    && !engagementFull
    && hasAnySelection
    && pendingCheckCount === 0
    && effectiveCount <= MAX_ENGAGEMENT_SELECTIONS;
  const showIso27001Selectors = browsingIso27001 || !canAddNewRecords;

  useEffect(() => {
    if (canAddNewRecords) return;
    setBundle(emptyEvidenceSelectionBundle());
    setSelectionLabels(new Map());
    setPendingCheckCount(0);
    setPolicyVersions([]);
    setPolicyRosters([]);
    setRefusedRecords([]);
  }, [canAddNewRecords]);

  const heldCountRef = useRef(heldCount);
  heldCountRef.current = heldCount;
  const frozenPolicyCountRef = useRef(policyVersions.length + policyRosters.length);
  frozenPolicyCountRef.current = policyVersions.length + policyRosters.length;
  const isoSlotsRef = useRef(isoSlots);
  isoSlotsRef.current = isoSlots;

  const addSelection = useCallback((selection: AuditSelection, label?: string) => {
    if (heldCountRef.current >= MAX_ENGAGEMENT_SELECTIONS) return;
    if (label) setSelectionLabels((prev) => new Map(prev).set(selectionKey(selection), label));
    setBundle((prev) => {
      if (prev.selections.some((entry) => selectionMatches(entry, selection))) return prev;
      const next = { ...prev, selections: [...prev.selections, selection] };
      if (
        heldCountRef.current
        + countBundleSlots(next)
        + frozenPolicyCountRef.current
        + isoSlotsRef.current
        > MAX_ENGAGEMENT_SELECTIONS
      ) {
        return prev;
      }
      return next;
    });
  }, []);

  const removeSelection = useCallback((selection: AuditSelection) => {
    setBundle((prev) => ({
      ...prev,
      selections: prev.selections.filter((entry) => !selectionMatches(entry, selection)),
    }));
  }, []);

  const isoTrayItems: TrayItem[] = useMemo(() => [
    ...(selectedIsoSoa
      ? [{
        key: `iso27001_soa:${selectedIsoSoa.id}`,
        label: selectedIsoSoa.label,
        detail: (
          <Text type="supporting" color="secondary">
            {heldIsoSoaVersionId ? auditT("replacesISO27001SoA") : auditT("iso27001SoA")}
          </Text>
        ),
        onRemove: () => setSelectedIsoSoa(null),
      } satisfies TrayItem]
      : []),
    ...selectedRiskSnapshots.map((snap): TrayItem => ({
      key: `risk_snapshot:${snap.id}`,
      label: snap.label,
      detail: <Text type="supporting" color="secondary">{auditT("riskAssessmentSnapshot")}</Text>,
      onRemove: () => setSelectedRiskSnapshots((prev) => prev.filter((item) => item.id !== snap.id)),
    })),
  ], [auditT, heldIsoSoaVersionId, selectedIsoSoa, selectedRiskSnapshots]);

  const held = useMemo(() => ({
    policyIds: heldPolicyIds,
    controlIds: heldControlIds,
    riskIds: heldRiskIds,
    documents: heldDocuments,
    registerIds: heldRegisterIds,
    internalAuditIds: heldInternalAuditIds,
    managementReviewIds: heldManagementReviewIds,
    nonconformityIds: heldNonconformityIds,
    checkIds: (cachedDetail?.selections ?? [])
      .filter((selection) => selection.kind === "check")
      .map((selection) => selection.checkId),
    reportKeys: (cachedDetail?.selections ?? [])
      .filter((selection) => selection.kind === "report")
      .map((selection) => `${selection.findingId}:${selection.reportId}`),
    manualEvidenceKeys: (cachedDetail?.manualEvidenceSelections ?? [])
      .map((item) => manualKey(item.controlId, item.manualEvidenceId)),
    prowlerEvidenceKeys: (cachedDetail?.prowlerEvidence ?? [])
      .map((item) => prowlerRecordKey(item.controlId, item.evidence.id)),
    applicabilityStatementId: cachedDetail?.applicabilityStatement?.id ?? null,
  }), [
    cachedDetail,
    heldControlIds,
    heldDocuments,
    heldRegisterIds,
    heldInternalAuditIds,
    heldManagementReviewIds,
    heldNonconformityIds,
    heldPolicyIds,
    heldRiskIds,
  ]);

  const selectedRecordKeys = useMemo(
    () => new Set([
      ...canonicalSelections.map(selectionRecord),
      ...bundle.manualEvidence.map((item): PeriodRecord => ({
        kind: "manual_evidence",
        controlId: item.controlId,
        manualEvidenceId: item.manualEvidenceId,
      })),
      ...bundle.prowlerEvidence.map((item): PeriodRecord => ({
        kind: "prowler",
        controlId: item.controlId,
        controlRevision: item.controlRevision,
        prowlerEvidenceId: item.prowlerEvidenceId,
      })),
      ...bundle.policies.map((policy): PeriodRecord => ({ kind: "policy", policyId: policy.id })),
      ...policyVersions.map(policyVersionRecord),
      ...policyRosters.map(policyRosterRecord),
      ...bundle.documents.map((doc): PeriodRecord => ({
        kind: "document_version",
        controlId: doc.controlId,
        pinId: doc.pinId,
      })),
      ...bundle.requestUploads.map((upload): PeriodRecord => ({
        kind: "evidence_request_upload",
        controlId: upload.controlId,
        evidenceRequestId: upload.evidenceRequestId,
        attempt: upload.attempt,
      })),
    ].map(periodKey)),
    [
      bundle.documents,
      bundle.manualEvidence,
      bundle.policies,
      bundle.prowlerEvidence,
      bundle.requestUploads,
      canonicalSelections,
      policyRosters,
      policyVersions,
    ],
  );
  const refused = useMemo(
    () => refusedRecords.filter((entry) => selectedRecordKeys.has(periodKey(entry.record))),
    [refusedRecords, selectedRecordKeys],
  );
  const refusals = useMemo(
    () => new Map(refused.map((entry) => [periodKey(entry.record), entry])),
    [refused],
  );

  const policyTrayItems = useMemo(
    () => buildPolicyRosterTrayItems({
      policyVersions,
      policyRosters,
      refusals,
      window: {
        asOfDate: engagement.asOfOn ?? undefined,
        periodFrom: engagement.periodFrom,
        periodUntil: engagement.periodUntil,
      },
      onRemoveVersion: (item) => setPolicyVersions((prev) =>
        prev.filter((entry) => policyVersionSelectionKey(entry) !== policyVersionSelectionKey(item))),
      onRemoveRoster: (item) => setPolicyRosters((prev) =>
        prev.filter((entry) => policyRosterSelectionKey(entry) !== policyRosterSelectionKey(item))),
    }),
    [engagement.asOfOn, engagement.periodFrom, engagement.periodUntil, policyRosters, policyVersions, refusals],
  );

  const extraTrayItems = useMemo(
    () => [...policyTrayItems, ...isoTrayItems],
    [isoTrayItems, policyTrayItems],
  );

  async function submit() {
    if (busy || !canSubmit) return;
    running.current?.abort();
    const controller = new AbortController();
    running.current = controller;
    setBusy(true);
    setError("");
    setRefusedRecords([]);
    let anyAdded = false;
    let committedSteps = 0;
    let committedIso = false;
    let failedStep: "evidence" | "iso_soa" | "risk_snapshot" = "evidence";
    const sentStatement = Boolean(bundle.statement);
    const pendingSnapshots = selectedRiskSnapshots.map((item) => item.id);
    try {
      if (standardChosen > 0) {
        failedStep = "evidence";
        const canonicalPolicyVersions = canonicalizePolicyVersionSelections(
          policyVersions.map(({ policyId, revision }) => ({ policyId, revision })),
        );
        const canonicalPolicyRosters = canonicalizePolicyRosterSelections(
          policyRosters.map(({ policyId, revision, asOfOn, roundId }) => ({
            policyId,
            revision,
            asOfOn,
            ...(roundId ? { roundId } : {}),
          })),
        );
        const policyIds = bundle.policies.map(({ id }) => id);
        const controlIds = bundle.controls.map(({ id }) => id);
        const riskIds = bundle.risks.map(({ id }) => id);
        const internalAuditIds = bundle.internalAudits.map(({ id }) => id);
        const managementReviewIds = bundle.managementReviews.map(({ id }) => id);
        const nonconformityIds = bundle.nonconformities.map(({ id }) => id);
        const documentVersionSelections = bundle.documents.map(({ controlId, pinId }) => ({ controlId, pinId }));
        const evidenceRequestUploadSelections = bundle.requestUploads.map(({ controlId, evidenceRequestId, attempt }) => ({
          controlId,
          evidenceRequestId,
          attempt,
        }));
        const canonicalManualSelections = bundle.manualEvidence
          .map(({ controlId, manualEvidenceId }) => ({ controlId, manualEvidenceId }))
          .sort((a, b) => a.controlId.localeCompare(b.controlId) || a.manualEvidenceId.localeCompare(b.manualEvidenceId));
        const canonicalProwlerSelections = canonicalizeProwlerSelections(
          bundle.prowlerEvidence.map(({ controlId, controlRevision, prowlerEvidenceId }) => ({
            controlId,
            controlRevision,
            prowlerEvidenceId,
          })),
        );
        const { added } = await addEngagementEvidence(access, engagement.id, {
          policyIds,
          ...(canonicalPolicyVersions.length > 0 ? { policyVersionSelections: canonicalPolicyVersions } : {}),
          ...(canonicalPolicyRosters.length > 0 ? { policyRosterSelections: canonicalPolicyRosters } : {}),
          ...(controlIds.length > 0 ? { controlIds } : {}),
          ...(riskIds.length > 0 ? { riskIds } : {}),
          ...(bundle.registers.length ? { governancePins: bundle.registers.map(({ id, revision }) => ({ id, revision })) } : {}),
          ...(internalAuditIds.length > 0 ? { internalAuditIds } : {}),
          ...(managementReviewIds.length > 0 ? { managementReviewIds } : {}),
          ...(nonconformityIds.length > 0 ? { nonconformityIds } : {}),
          documentVersionSelections,
          ...(evidenceRequestUploadSelections.length > 0 ? { evidenceRequestUploadSelections } : {}),
          ...(canonicalSelections.length > 0 ? { selections: canonicalSelections } : {}),
          ...(canonicalManualSelections.length > 0 ? { manualEvidenceSelections: canonicalManualSelections } : {}),
          ...(canonicalProwlerSelections.length > 0 ? { prowlerEvidenceSelections: canonicalProwlerSelections } : {}),
          ...(bundle.statement ? { applicabilityStatementId: bundle.statement.id } : {}),
        }, withRequestTimeout(controller.signal, ENGAGEMENT_RECORDS_TIMEOUT_MS));
        if (controller.signal.aborted) return;
        anyAdded = anyAdded || added;
        committedSteps += 1;
        setBundle(emptyEvidenceSelectionBundle());
        setSelectionLabels(new Map());
        setPolicyVersions([]);
        setPolicyRosters([]);
      }
      if (selectedIsoSoa) {
        failedStep = "iso_soa";
        await selectEngagementIso27001Soa(engagement.id, access, selectedIsoSoa.id, controller.signal);
        if (controller.signal.aborted) return;
        anyAdded = true;
        committedIso = true;
        committedSteps += 1;
        setSelectedIsoSoa(null);
      }
      for (const snapshotId of pendingSnapshots) {
        failedStep = "risk_snapshot";
        await selectEngagementRiskSnapshot(engagement.id, access, snapshotId, controller.signal);
        if (controller.signal.aborted) return;
        anyAdded = true;
        committedIso = true;
        committedSteps += 1;
        setSelectedRiskSnapshots((prev) => prev.filter((item) => item.id !== snapshotId));
      }
      if (committedIso) {
        void invalidateIso27001ReadinessForEngagement(queryClient, access);
      }
      if (!controller.signal.aborted) onAdded(anyAdded);
    } catch (failure: unknown) {
      if (controller.signal.aborted) return;
      if (committedIso) {
        void invalidateIso27001ReadinessForEngagement(queryClient, access);
      }
      const refreshOnConflict = failure instanceof EngagementApiError
        && (failure.code === "engagement_completed"
          || failure.code === "engagement_revoked"
          || failure.code === "audit_selection_limit");
      if (committedSteps > 0 || refreshOnConflict) {
        onPartialCommit?.();
      }
      if (isAuthError(failure) || failure instanceof ControlScopeError) {
        onAuthFailure(isAuthError(failure) ? failure : undefined);
        return;
      }
      if (isNotFoundError(failure)) {
        if (failedStep === "evidence" && !sentStatement) {
          onEngagementMissing();
          return;
        }
        try {
          const detail = await getAuditEngagement(engagement.id, withRequestTimeout(controller.signal));
          if (controller.signal.aborted) return;
          if (!sameMemberScope(detail.access, access)) {
            onAuthFailure();
            return;
          }
          const detailMessage = failedStep === "evidence"
            ? auditT("theSelectedApplicabilityStatementIsNoLongerAvailableIn")
            : failedStep === "iso_soa"
              ? auditT("theSelectedISO27001StatementOfApplicabilityIsNo")
              : auditT("aSelectedRiskAssessmentSnapshotIsNoLongerAvailable");
          setError(
            committedSteps > 0
              ? auditT("earlierSelectionsWereAddedToTheEngagementBeforeA", { detailMessage })
              : detailMessage,
          );
          return;
        } catch (probeError: unknown) {
          if (controller.signal.aborted) return;
          if (isAuthError(probeError) || probeError instanceof ControlScopeError) {
            onAuthFailure(isAuthError(probeError) ? probeError : undefined);
            return;
          }
          if (isNotFoundError(probeError)) {
            onEngagementMissing();
            return;
          }
          const detailMessage = failedStep === "evidence"
            ? auditT("theEngagementOrSelectedApplicabilityStatementCouldNotBe")
            : failedStep === "iso_soa"
              ? auditT("theEngagementOrSelectedISO27001StatementOfApplicability")
              : auditT("theEngagementOrASelectedRiskAssessmentSnapshotCould");
          setError(
            committedSteps > 0
              ? auditT("earlierSelectionsWereAddedToTheEngagementBeforeA", { detailMessage })
              : detailMessage,
          );
          return;
        }
      }
      if (
        failure instanceof EngagementApiError
        && failure.code === "selection_unavailable"
        && failure.refused.length > 0
      ) {
        setRefusedRecords(failure.refused);
        requestAnimationFrame(() => refusalBannerRef.current?.focus());
        return;
      }
      const detail = failureMessage(failure);
      setError(
        committedSteps > 0
          ? auditT("earlierSelectionsWereAddedToTheEngagementBeforeA2", { detail })
          : detail,
      );
    } finally {
      if (running.current === controller) {
        running.current = null;
        if (!controller.signal.aborted) setBusy(false);
      }
    }
  }

  const browseIso27001Button = canAddNewRecords && (
    <Actions stretchBelow="narrow">
      <Button
        type="button"
        label={browsingIso27001 ? auditT("hideISO27001Records") : auditT("browseISO27001Records")}
        variant="secondary"
        aria-expanded={browsingIso27001}
        aria-controls={browsingIso27001 ? "add-evidence-iso27001-selectors" : undefined}
        isDisabled={busy || engagementClosed}
        onClick={() => setBrowsingIso27001((open) => !open)}
      />
    </Actions>
  );

  const { showMissing, missingStatus } = useMissingInput(hasAnySelection || pendingCheckCount > 0 ? null
    : ["records", canAddNewRecords ? auditT("chooseAtLeastOneRecordToAdd") : auditT("chooseAnApprovedISO27001StatementOfApplicabilityVersion")]);
  return (
    <FormDrawer
      title={auditT("addEvidence")}
      size="wide"
      onClose={onClose}
      onSubmit={() => void submit()}
      submitLabel={auditT("addEvidence")}
      isSubmitting={busy}
      isSubmitDisabled={engagementClosed || engagementFull}
      isDirty={!engagementFull && !engagementClosed && (hasAnySelection || pendingCheckCount > 0)}
      error={error || undefined}
      onMissing={showMissing}
      disabledReason={
        engagementClosed
          ? (error ? undefined : auditT("thisEngagementIsClosedSoNothingCanBeAdded"))
          : engagementFull
            ? (error ? undefined : auditT("thisEngagementAlreadyHoldsLimitRecordsTheMostIt", { limit: inlineCount(MAX_ENGAGEMENT_SELECTIONS) }))
            : effectiveCount > MAX_ENGAGEMENT_SELECTIONS
              ? auditT("anEngagementCanHoldAtMostLimitRecords", { limit: inlineCount(MAX_ENGAGEMENT_SELECTIONS) })
              : pendingCheckCount > 0
                ? auditT("waitingForSelectedChecksToFinishLoading")
                : undefined
      }
      formRef={formRef}
    >
      {engagementFull ? (
        engagementClosed ? (
          <EmptyState
            isCompact
            headingLevel={3}
            title={auditT("thisEngagementIsClosed")}
            description={auditT("closeThisDrawerToReturnToTheUpdatedEngagement")}
          />
        ) : error ? (
          <EmptyState
            isCompact
            headingLevel={3}
            title={auditT("noMoreRecordsCanBeAdded")}
            description={auditT("closeThisDrawerToReturnToTheUpdatedEngagement")}
          />
        ) : (
          <EmptyState
            isCompact
            headingLevel={3}
            title={auditT("thisEngagementAlreadyHoldsLimitRecords", { limit: inlineCount(MAX_ENGAGEMENT_SELECTIONS) })}
            description={auditT("anEngagementCanHoldAtMostLimitRecords", { limit: inlineCount(MAX_ENGAGEMENT_SELECTIONS) })}
          />
        )
      ) : (
        <>
          {refused.length > 0 && (
            <ContentStack containerRef={refusalBannerRef} tabIndex={-1}>
              <Banner
                status="warning"
                role="alert"
                title={refusalSummary(refused.length)}
                description={auditT("eachRefusedRowIsMarkedWithTheDateThat")}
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
          {canAddNewRecords ? (
            <FormSection title={auditT("evidence")} description={auditT("recordsArePinnedForThisEngagementSDatesAnd")}>
              <AsOfDateContext.Provider value={engagement.asOfOn ?? undefined}>
                <EngagementEvidencePicker
                  access={access}
                  mode="add"
                  periodFrom={engagement.periodFrom}
                  periodUntil={engagement.periodUntil}
                  bundle={bundle}
                  canonicalSelections={canonicalSelections}
                  selectionLabels={selectionLabels}
                  committedCount={committedCount}
                  heldCount={heldCount}
                  held={held}
                  refusals={refusals}
                  extraTrayItems={extraTrayItems}
                  replacementCount={isReplacingIsoSoa ? 1 : 0}
                  trayExtraNote={[
                    isReplacingIsoSoa && auditT("soaReplacementUsesExistingSlot"),
                    addsUnredactedChecks && auditT("unredactedChecksCanNamePeople"),
                  ].filter(Boolean).join(" · ") || undefined}
                  policyVersionsSlot={(
                    <PolicyRosterPicker
                      access={access}
                      periodFrom={engagement.periodFrom}
                      periodUntil={engagement.periodUntil}
                      selectedVersions={policyVersions}
                      selectedRosters={policyRosters}
                      heldVersions={heldPolicyVersions}
                      heldRosters={heldPolicyRosters}
                      remainingCapacity={pickerRemainingCapacity}
                      atLimit={effectiveCount >= MAX_ENGAGEMENT_SELECTIONS}
                      disabled={busy || engagementClosed}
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
                      onAuthFailure={onAuthFailure}
                    />
                  )}
                  submitting={busy || engagementClosed}
                  onChangeBundle={setBundle}
                  onAddSelection={addSelection}
                  onRemoveSelection={removeSelection}
                  onPendingCountChange={setPendingCheckCount}
                  onAuthFailure={onAuthFailure}
                />
              </AsOfDateContext.Provider>
              <MissingNote status={missingStatus("records")} />
            </FormSection>
          ) : (
            <>
              {!engagementClosed && !error && (
                <Banner
                  status="info"
                  title={auditT("thisEngagementAlreadyHoldsLimitRecords", { limit: inlineCount(MAX_ENGAGEMENT_SELECTIONS) })}
                  description={auditT("noAdditionalRecordsCanBeAddedButYouCan")}
                />
              )}
              <FormDrawerFooterContent>
                <SelectionTray
                  items={isoTrayItems}
                  count={isoTrayItems.length}
                  limit={1}
                  note={
                    isReplacingIsoSoa
                      ? auditT("heldcountAlreadyInThisEngagementReplacingExistingSoA", { heldCount: inlineCount(heldCount) })
                      : auditT("heldcountAlreadyInThisEngagement", { heldCount: inlineCount(heldCount) })
                  }
                  isDisabled={busy || engagementClosed}
                />
              </FormDrawerFooterContent>
            </>
          )}
          <FormSection>
            <ContentStack as="section" aria-labelledby="add-evidence-iso27001-heading">
              <InlineRow justify="between">
                <Heading level={3} accessibilityLevel={2} id="add-evidence-iso27001-heading">{auditT("iso27001StatementOfApplicabilityAndRiskSnapshots")}</Heading>
                {browseIso27001Button}
              </InlineRow>
              <Text as="p" color="secondary">
                {canAddNewRecords
                  ? auditT("shareAnApproved93ControlISOIEC270012022")
                  : auditT("replaceTheSelected93ControlISOIEC270012022")}
              </Text>
              {showIso27001Selectors && (
                <Iso27001EvidenceSelectors
                  id="add-evidence-iso27001-selectors"
                  access={access}
                  heldIsoSoaVersionId={heldIsoSoaVersionId}
                  heldRiskSnapshotIds={heldRiskSnapshotIds}
                  selectedIsoSoa={selectedIsoSoa}
                  selectedRiskSnapshots={selectedRiskSnapshots}
                  canAddSnapshots={canAddNewRecords}
                  onChangeIsoSoa={(next) => {
                    const nextNewSlots = next && !heldIsoSoaVersionId ? 1 : 0;
                    if (nextNewSlots > isoSoaNewSlots && !fits(standardChosen + nextNewSlots + selectedRiskSnapshots.length)) return;
                    setSelectedIsoSoa(next);
                  }}
                  onChangeRiskSnapshots={(next) => setSelectedRiskSnapshots(
                    next.length > selectedRiskSnapshots.length && !fits(standardChosen + isoSoaNewSlots + next.length)
                      ? selectedRiskSnapshots
                      : next,
                  )}
                  busy={busy || engagementClosed}
                />
              )}
              {!canAddNewRecords && <MissingNote status={missingStatus("records")} />}
            </ContentStack>
          </FormSection>
        </>
      )}
    </FormDrawer>
  );
}
