import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Divider } from "@astryxdesign/core/Divider";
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
import { isAuthError, isNotFoundError, type ApiError } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import { formatDate } from "../ui/format";
import { Actions, ContentStack, InlineRow } from "../ui/layout";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { AsOfDateContext } from "./assurance";
import {
  emptyEvidenceSelectionBundle,
  EngagementEvidencePicker,
  type EvidenceSelectionBundle,
} from "./EngagementEvidencePicker";
import { periodKey } from "./helpers";
import {
  listApprovedIso27001SoaVersions,
  listRiskAssessmentSnapshots,
  selectEngagementIso27001Soa,
  selectEngagementRiskSnapshot,
} from "./iso27001Transport";
import { assuranceChoiceKeys, invalidateIso27001ReadinessForEngagement } from "./queries";
import { addEngagementEvidence } from "./teamTransport";
import {
  EngagementApiError,
  MAX_ENGAGEMENT_SELECTIONS,
  type AuditEngagement,
  type HeldDocumentVersion,
  type PeriodRecord,
  type RecordPeriod,
} from "./types";

function failureMessage(error: unknown): string {
  if (!(error instanceof EngagementApiError)) return "The evidence could not be added. Try again.";
  switch (error.code) {
    case "selection_unavailable":
      return "A chosen record is no longer available, or a policy or document is not in force or dated on this engagement's dates. Remove it and try again.";
    case "iso27001_soa_not_approved":
      return "Only an approved ISO 27001 Statement of Applicability version can be added to an engagement.";
    case "conflict":
      return "The currently selected ISO 27001 Statement of Applicability already has reviewer feedback and cannot be replaced.";
    case "audit_selection_limit":
      return `This engagement already holds ${MAX_ENGAGEMENT_SELECTIONS} records, the most it can hold.`;
    case "engagement_completed":
    case "engagement_revoked":
      return "This engagement is closed, so nothing can be added to it.";
    default:
      return "The evidence could not be added. Try again.";
  }
}

function refusalSummary(count: number) {
  return count === 1
    ? "1 selected record cannot be included."
    : `${count} selected records cannot be included.`;
}

/**
 * Every record of an ISO 27001 list the drawer offers, read through the query the create form uses.
 * Each older page is read as soon as the newer one has arrived and no other read is in flight.
 */
function useEveryRecord<T extends { id: string }>(
  queryKey: QueryKey,
  list: (before: string | null, signal: AbortSignal) => Promise<ScopePage<T>>,
  onAuthFailure: (error?: ApiError) => void,
) {
  const onAuthFailureRef = useRef(onAuthFailure);
  onAuthFailureRef.current = onAuthFailure;
  const onAccessError = useCallback((failure: unknown) => {
    if (isAuthError(failure)) onAuthFailureRef.current(failure);
  }, []);
  const records = usePagedRecordsQuery(queryKey, list, onAccessError);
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

type ReadNoun =
  | "ISO 27001 Statements of Applicability"
  | "Risk assessment snapshots";

/** One register's read failure, with the Retry that can repeat it. */
function ReadFailure({ read, noun }: { read: { status: string; canRetry: boolean; retry: () => void }; noun: ReadNoun }) {
  if (read.status !== "error") return null;
  return read.canRetry
    ? <Banner status="error" role="alert" title={`${noun} could not be loaded`}
      endContent={<Button label="Retry" variant="secondary" onClick={read.retry} />} />
    : <Banner status="error" role="alert" title={`${noun} are not available`}
      description="Reload the page to read them again." />;
}

/**
 * Mounted only once the operator expands ISO 27001 records so opening Add evidence for policies,
 * risks, or documents never reads ISO 27001 SoA versions or frozen risk snapshots unless requested.
 */
function Iso27001EvidenceSelectors({
  access,
  heldIsoSoaVersionId,
  heldRiskSnapshotIds,
  isoSoaVersionId,
  riskSnapshotIds,
  onChangeIsoSoa,
  onChangeRiskSnapshots,
  busy,
  onAuthFailure,
}: {
  access: WorkspaceAccess;
  heldIsoSoaVersionId: string | null;
  heldRiskSnapshotIds: readonly string[];
  isoSoaVersionId: string | null;
  riskSnapshotIds: string[];
  onChangeIsoSoa: (next: string | null) => void;
  onChangeRiskSnapshots: (next: string[]) => void;
  busy: boolean;
  onAuthFailure: (error?: ApiError) => void;
}) {
  const readSoaVersions = useCallback(
    (before: string | null, signal: AbortSignal) => listApprovedIso27001SoaVersions(access, before, signal),
    [access],
  );
  const readSnapshots = useCallback(
    (before: string | null, signal: AbortSignal) => listRiskAssessmentSnapshots(access, before, signal),
    [access],
  );
  const soaVersions = useEveryRecord(assuranceChoiceKeys.iso27001SoaVersions(access), readSoaVersions, onAuthFailure);
  const snapshots = useEveryRecord(assuranceChoiceKeys.riskSnapshots(access), readSnapshots, onAuthFailure);

  const soaOptions = soaVersions.items
    .filter((item) => item.id !== heldIsoSoaVersionId)
    .map((item) => ({ value: item.id, label: `Version ${item.versionNumber} · ${item.title}` }));
  const snapshotOptions = snapshots.items
    .filter((item) => !heldRiskSnapshotIds.includes(item.id))
    .map((item) => ({
      value: item.id,
      label: `${item.title} (${formatDate(item.capturedOn)}, ${item.riskCount} ${item.riskCount === 1 ? "risk" : "risks"})`,
    }));

  return (
    <ContentStack>
      <ReadFailure read={soaVersions} noun="ISO 27001 Statements of Applicability" />
      <Selector
        label="Approved ISO 27001 Statement of Applicability"
        placeholder={soaVersions.status !== "ready" || soaOptions.length > 0
          ? (heldIsoSoaVersionId ? "Replace selected version" : "Choose an approved version")
          : "No other approved versions"}
        options={soaOptions}
        value={isoSoaVersionId}
        onChange={onChangeIsoSoa}
        hasClear
        isOptional
        isDisabled={busy || soaVersions.status !== "ready"}
      />
      <ReadFailure read={snapshots} noun="Risk assessment snapshots" />
      <MultiSelector
        label="Frozen risk assessment snapshots"
        placeholder={snapshots.status !== "ready" || snapshotOptions.length > 0 ? "Choose frozen snapshots" : "No other frozen snapshots"}
        options={snapshotOptions}
        value={riskSnapshotIds}
        onChange={onChangeRiskSnapshots}
        isLoading={snapshots.status === "loading"}
        isDisabled={busy || snapshots.status !== "ready"}
      />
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
  heldRiskIds,
  heldDocuments,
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
  heldRiskIds: readonly string[];
  heldDocuments: readonly HeldDocumentVersion[];
  heldInternalAuditIds?: readonly string[];
  heldManagementReviewIds?: readonly string[];
  heldNonconformityIds?: readonly string[];
  heldIsoSoaVersionId?: string | null;
  heldRiskSnapshotIds?: readonly string[];
  /** Records the engagement holds against the shared limit: each policy once, whatever its revisions. */
  heldCount: number;
  /** `added` is false when the engagement already held every chosen item. */
  onAdded: (added: boolean) => void;
  /** Called when one or more selections committed before a subsequent step failed. */
  onPartialCommit?: () => void;
  onClose: () => void;
  onEngagementMissing: () => void;
  onAuthFailure: (error?: ApiError) => void;
}) {
  const queryClient = useQueryClient();
  const [bundle, setBundle] = useState<EvidenceSelectionBundle>(emptyEvidenceSelectionBundle);
  const [browsingIso27001, setBrowsingIso27001] = useState(false);
  const [isoSoaVersionId, setIsoSoaVersionId] = useState<string | null>(null);
  const [riskSnapshotIds, setRiskSnapshotIds] = useState<string[]>([]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [refusedRecords, setRefusedRecords] = useState<readonly RecordPeriod[]>([]);
  const running = useRef<AbortController | null>(null);
  const formRef = useRef<HTMLFormElement>(null);
  const refusalBannerRef = useRef<HTMLDivElement>(null);
  const scopeKey = `${access.workspaceId}:${access.memberId}`;
  useEffect(() => {
    setBusy(false);
    return () => {
      running.current?.abort();
      running.current = null;
    };
  }, [scopeKey]);

  const standardChosen = bundle.policies.length
    + bundle.documents.length
    + bundle.risks.length
    + bundle.internalAudits.length
    + bundle.managementReviews.length
    + bundle.nonconformities.length;
  const isoSoaNewSlots = isoSoaVersionId && !heldIsoSoaVersionId ? 1 : 0;
  const isoSlots = isoSoaNewSlots + riskSnapshotIds.length;
  const chosenSlots = standardChosen + isoSlots;
  const hasAnySelection = standardChosen > 0 || isoSoaVersionId !== null || riskSnapshotIds.length > 0;
  const committedCount = heldCount + chosenSlots;
  const remainingCapacity = Math.max(MAX_ENGAGEMENT_SELECTIONS - heldCount, 0);
  const engagementFull = remainingCapacity === 0;
  const fits = (count: number) => heldCount + count <= MAX_ENGAGEMENT_SELECTIONS;
  const canSubmit = !engagementFull && hasAnySelection && committedCount <= MAX_ENGAGEMENT_SELECTIONS;

  const held = useMemo(() => ({
    policyIds: heldPolicyIds,
    riskIds: heldRiskIds,
    documents: heldDocuments,
    internalAuditIds: heldInternalAuditIds,
    managementReviewIds: heldManagementReviewIds,
    nonconformityIds: heldNonconformityIds,
  }), [
    heldDocuments,
    heldInternalAuditIds,
    heldManagementReviewIds,
    heldNonconformityIds,
    heldPolicyIds,
    heldRiskIds,
  ]);

  const selectedRecordKeys = useMemo(
    () => new Set([
      ...bundle.policies.map((policy): PeriodRecord => ({ kind: "policy", policyId: policy.id })),
      ...bundle.documents.map((doc): PeriodRecord => ({
        kind: "document_version",
        controlId: doc.controlId,
        pinId: doc.pinId,
      })),
    ].map(periodKey)),
    [bundle.documents, bundle.policies],
  );
  const refused = useMemo(
    () => refusedRecords.filter((entry) => selectedRecordKeys.has(periodKey(entry.record))),
    [refusedRecords, selectedRecordKeys],
  );
  const refusals = useMemo(
    () => new Map(refused.map((entry) => [periodKey(entry.record), entry])),
    [refused],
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
    const pendingSnapshots = [...riskSnapshotIds];
    try {
      if (standardChosen > 0) {
        const policyIds = bundle.policies.map(({ id }) => id);
        const riskIds = bundle.risks.map(({ id }) => id);
        const internalAuditIds = bundle.internalAudits.map(({ id }) => id);
        const managementReviewIds = bundle.managementReviews.map(({ id }) => id);
        const nonconformityIds = bundle.nonconformities.map(({ id }) => id);
        const documentVersionSelections = bundle.documents.map(({ controlId, pinId }) => ({ controlId, pinId }));
        const { added } = await addEngagementEvidence(access, engagement.id, {
          policyIds,
          ...(riskIds.length > 0 ? { riskIds } : {}),
          ...(internalAuditIds.length > 0 ? { internalAuditIds } : {}),
          ...(managementReviewIds.length > 0 ? { managementReviewIds } : {}),
          ...(nonconformityIds.length > 0 ? { nonconformityIds } : {}),
          documentVersionSelections,
        }, withRequestTimeout(controller.signal));
        if (controller.signal.aborted) return;
        anyAdded = anyAdded || added;
        committedSteps += 1;
        setBundle(emptyEvidenceSelectionBundle());
      }
      if (isoSoaVersionId) {
        await selectEngagementIso27001Soa(engagement.id, access, isoSoaVersionId, controller.signal);
        if (controller.signal.aborted) return;
        anyAdded = true;
        committedIso = true;
        committedSteps += 1;
        setIsoSoaVersionId(null);
      }
      for (const snapshotId of pendingSnapshots) {
        await selectEngagementRiskSnapshot(engagement.id, access, snapshotId, controller.signal);
        if (controller.signal.aborted) return;
        anyAdded = true;
        committedIso = true;
        committedSteps += 1;
        setRiskSnapshotIds((prev) => prev.filter((id) => id !== snapshotId));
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
      if (committedSteps > 0) {
        onPartialCommit?.();
      }
      if (isAuthError(failure) || failure instanceof ControlScopeError) {
        onAuthFailure(isAuthError(failure) ? failure : undefined);
        return;
      }
      if (isNotFoundError(failure)) {
        onEngagementMissing();
        return;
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
          ? `Earlier selections were added to the engagement before a later step failed. ${detail}`
          : detail,
      );
    } finally {
      if (running.current === controller) {
        running.current = null;
        if (!controller.signal.aborted) setBusy(false);
      }
    }
  }

  const browseIso27001Button = !browsingIso27001 && (
    <Actions stretchBelow="narrow">
      <Button
        label="Browse ISO 27001 records"
        variant="secondary"
        isDisabled={busy}
        onClick={() => setBrowsingIso27001(true)}
      />
    </Actions>
  );

  return (
    <FormDrawer
      title="Add evidence"
      size="wide"
      subtitle="Policies and documents are pinned at their revision on this engagement's dates; risks and governance records are pinned at their current revision. The audit team can read them once added."
      onClose={onClose}
      onSubmit={() => void submit()}
      submitLabel="Add evidence"
      isSubmitting={busy}
      isSubmitDisabled={!canSubmit}
      isDirty={hasAnySelection}
      error={error || undefined}
      disabledReason={
        engagementFull
          ? `This engagement already holds ${MAX_ENGAGEMENT_SELECTIONS} records, the most it can hold.`
          : !hasAnySelection
            ? "Choose at least one record to add."
            : committedCount > MAX_ENGAGEMENT_SELECTIONS
              ? `An engagement can hold at most ${MAX_ENGAGEMENT_SELECTIONS} records.`
              : undefined
      }
      formRef={formRef}
    >
      {engagementFull ? (
        <EmptyState
          isCompact
          headingLevel={3}
          title={`This engagement already holds ${MAX_ENGAGEMENT_SELECTIONS} records`}
          description={`An engagement can hold at most ${MAX_ENGAGEMENT_SELECTIONS} records.`}
        />
      ) : (
        <>
          {refused.length > 0 && (
            <ContentStack containerRef={refusalBannerRef} tabIndex={-1}>
              <Banner
                status="warning"
                role="alert"
                title={refusalSummary(refused.length)}
                description="Each refused row is marked with the date that put it outside the period, or as unavailable. Remove it and try again."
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
          <AsOfDateContext.Provider value={engagement.asOfOn ?? undefined}>
            <EngagementEvidencePicker
              access={access}
              mode="add"
              periodFrom={engagement.periodFrom}
              periodUntil={engagement.periodUntil}
              bundle={bundle}
              committedCount={committedCount}
              heldCount={heldCount}
              held={held}
              refusals={refusals}
              submitting={busy}
              onChangeBundle={setBundle}
              onAuthFailure={onAuthFailure}
            />
          </AsOfDateContext.Provider>
          <Divider />
          <ContentStack as="section" aria-labelledby="add-evidence-iso27001-heading">
            <InlineRow justify="between">
              <Heading level={3} accessibilityLevel={2} id="add-evidence-iso27001-heading">
                ISO 27001 Statement of Applicability and risk snapshots
              </Heading>
              {browseIso27001Button}
            </InlineRow>
            <Text as="p" color="secondary">
              Share an approved 93-control ISO/IEC 27001:2022 Statement of Applicability version or frozen risk assessment snapshots.
            </Text>
            {browsingIso27001 && (
              <Iso27001EvidenceSelectors
                access={access}
                heldIsoSoaVersionId={heldIsoSoaVersionId}
                heldRiskSnapshotIds={heldRiskSnapshotIds}
                isoSoaVersionId={isoSoaVersionId}
                riskSnapshotIds={riskSnapshotIds}
                onChangeIsoSoa={(next) => {
                  const nextNewSlots = next && !heldIsoSoaVersionId ? 1 : 0;
                  if (nextNewSlots > isoSoaNewSlots && !fits(standardChosen + nextNewSlots + riskSnapshotIds.length)) return;
                  setIsoSoaVersionId(next);
                }}
                onChangeRiskSnapshots={(next) => setRiskSnapshotIds(
                  next.length > riskSnapshotIds.length && !fits(standardChosen + isoSoaNewSlots + next.length)
                    ? riskSnapshotIds
                    : next,
                )}
                busy={busy}
                onAuthFailure={onAuthFailure}
              />
            )}
          </ContentStack>
        </>
      )}
    </FormDrawer>
  );
}
