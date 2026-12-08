import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Divider } from "@astryxdesign/core/Divider";
import { Heading } from "@astryxdesign/core/Heading";
import { MultiSelector } from "@astryxdesign/core/MultiSelector";
import { Selector } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import { useQueryClient, type QueryKey } from "@tanstack/react-query";
import { useCallback, useEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import { usePagedRecordsQuery } from "../data/usePagedRecordsQuery";
import {
  listInternalAudits,
  listManagementReviews,
  listNonconformities,
} from "../internal-audits/transport";
import { listPolicies } from "../policies/transport";
import type { ScopePage } from "../program-scope/transport";
import { listRisks } from "../risk-register/transport";
import { isAuthError, isNotFoundError, type ApiError } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import { formatDate } from "../ui/format";
import { Actions, ContentStack, InlineRow, TightStack } from "../ui/layout";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { AsOfDateContext } from "./assurance";
import DocumentVersionPicker, { type HeldDocumentVersion, type SelectedDocumentPin } from "./DocumentVersionPicker";
import {
  listApprovedIso27001SoaVersions,
  listRiskAssessmentSnapshots,
  selectEngagementIso27001Soa,
  selectEngagementRiskSnapshot,
} from "./iso27001Transport";
import { assuranceChoiceKeys, invalidateIso27001ReadinessForEngagement } from "./queries";
import { addEngagementEvidence } from "./teamTransport";
import { EngagementApiError, MAX_ENGAGEMENT_SELECTIONS, type AuditEngagement } from "./types";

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

/**
 * Every record of a register the drawer offers, read through the query the create form uses. The selector offers every
 * record, so each older page is read as soon as the newer one has arrived and no other read is in flight: a cached first
 * page is read again when the drawer opens, and the older pages follow that read, not the drawer opening.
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
  | "Policies"
  | "Risks"
  | "Internal audits"
  | "Management reviews"
  | "Corrective actions"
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
 * Mounted only once the operator expands governance records so opening Add evidence for policies,
 * risks, or documents never reads governance registers unless requested.
 */
function GovernanceEvidenceSelectors({
  access,
  heldInternalAuditIds,
  heldManagementReviewIds,
  heldNonconformityIds,
  internalAuditIds,
  managementReviewIds,
  nonconformityIds,
  onChangeInternalAudits,
  onChangeManagementReviews,
  onChangeNonconformities,
  busy,
  onAuthFailure,
}: {
  access: WorkspaceAccess;
  heldInternalAuditIds: readonly string[];
  heldManagementReviewIds: readonly string[];
  heldNonconformityIds: readonly string[];
  internalAuditIds: string[];
  managementReviewIds: string[];
  nonconformityIds: string[];
  onChangeInternalAudits: (next: string[]) => void;
  onChangeManagementReviews: (next: string[]) => void;
  onChangeNonconformities: (next: string[]) => void;
  busy: boolean;
  onAuthFailure: (error?: ApiError) => void;
}) {
  const readAudits = useCallback(
    (before: string | null, signal: AbortSignal) =>
      listInternalAudits(access, { before }, signal).then((page) => ({ items: page.audits, nextBefore: page.nextBefore })),
    [access],
  );
  const readReviews = useCallback(
    (before: string | null, signal: AbortSignal) =>
      listManagementReviews(access, { before }, signal).then((page) => ({ items: page.reviews, nextBefore: page.nextBefore })),
    [access],
  );
  const readNonconformities = useCallback(
    (before: string | null, signal: AbortSignal) =>
      listNonconformities(access, { before }, signal).then((page) => ({ items: page.nonconformities, nextBefore: page.nextBefore })),
    [access],
  );
  const audits = useEveryRecord(assuranceChoiceKeys.internalAudits(access), readAudits, onAuthFailure);
  const reviews = useEveryRecord(assuranceChoiceKeys.managementReviews(access), readReviews, onAuthFailure);
  const nonconformities = useEveryRecord(assuranceChoiceKeys.nonconformities(access), readNonconformities, onAuthFailure);

  const auditOptions = audits.items
    .filter((item) => !heldInternalAuditIds.includes(item.id))
    .map((item) => ({ value: item.id, label: item.title }));
  const reviewOptions = reviews.items
    .filter((item) => !heldManagementReviewIds.includes(item.id))
    .map((item) => ({ value: item.id, label: item.title }));
  const ncOptions = nonconformities.items
    .filter((item) => !heldNonconformityIds.includes(item.id))
    .map((item) => ({ value: item.id, label: item.title }));

  return (
    <ContentStack>
      <ReadFailure read={audits} noun="Internal audits" />
      <MultiSelector
        label="Internal audits"
        placeholder={audits.status !== "ready" || auditOptions.length > 0 ? "Choose internal audits" : "No other internal audits"}
        options={auditOptions}
        value={internalAuditIds}
        onChange={onChangeInternalAudits}
        isLoading={audits.status === "loading"}
        isDisabled={busy || audits.status !== "ready"}
      />
      <ReadFailure read={reviews} noun="Management reviews" />
      <MultiSelector
        label="Management reviews"
        placeholder={reviews.status !== "ready" || reviewOptions.length > 0 ? "Choose management reviews" : "No other management reviews"}
        options={reviewOptions}
        value={managementReviewIds}
        onChange={onChangeManagementReviews}
        isLoading={reviews.status === "loading"}
        isDisabled={busy || reviews.status !== "ready"}
      />
      <ReadFailure read={nonconformities} noun="Corrective actions" />
      <MultiSelector
        label="Corrective actions"
        placeholder={nonconformities.status !== "ready" || ncOptions.length > 0 ? "Choose corrective actions" : "No other corrective actions"}
        options={ncOptions}
        value={nonconformityIds}
        onChange={onChangeNonconformities}
        isLoading={nonconformities.status === "loading"}
        isDisabled={busy || nonconformities.status !== "ready"}
      />
    </ContentStack>
  );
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
  const readPolicies = useCallback((before: string | null, signal: AbortSignal) => listPolicies(access, before, signal), [access]);
  const readRisks = useCallback((before: string | null, signal: AbortSignal) => listRisks(access, before, signal), [access]);
  const policies = useEveryRecord(assuranceChoiceKeys.policies(access), readPolicies, onAuthFailure);
  const risks = useEveryRecord(assuranceChoiceKeys.risks(access), readRisks, onAuthFailure);
  const [policyIds, setPolicyIds] = useState<string[]>([]);
  const [riskIds, setRiskIds] = useState<string[]>([]);
  const [documents, setDocuments] = useState<SelectedDocumentPin[]>([]);
  const [browsingGovernance, setBrowsingGovernance] = useState(false);
  const [internalAuditIds, setInternalAuditIds] = useState<string[]>([]);
  const [managementReviewIds, setManagementReviewIds] = useState<string[]>([]);
  const [nonconformityIds, setNonconformityIds] = useState<string[]>([]);
  const [browsingIso27001, setBrowsingIso27001] = useState(false);
  const [isoSoaVersionId, setIsoSoaVersionId] = useState<string | null>(null);
  const [riskSnapshotIds, setRiskSnapshotIds] = useState<string[]>([]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const running = useRef<AbortController | null>(null);
  const scopeKey = `${access.workspaceId}:${access.memberId}`;
  useEffect(() => {
    setBusy(false);
    return () => {
      running.current?.abort();
      running.current = null;
    };
  }, [scopeKey]);
  const governanceChosen = internalAuditIds.length + managementReviewIds.length + nonconformityIds.length;
  const standardChosen = policyIds.length + documents.length + riskIds.length + governanceChosen;
  const isoSoaNewSlots = isoSoaVersionId && !heldIsoSoaVersionId ? 1 : 0;
  const isoSlots = isoSoaNewSlots + riskSnapshotIds.length;
  const chosenSlots = standardChosen + isoSlots;
  const hasAnySelection = standardChosen > 0 || isoSoaVersionId !== null || riskSnapshotIds.length > 0;
  const fits = (count: number) => heldCount + count <= MAX_ENGAGEMENT_SELECTIONS;
  const options = policies.items
    .filter((policy) => policy.latestPublishedRevision !== null && !heldPolicyIds.includes(policy.id))
    .map((policy) => ({ value: policy.id, label: policy.title }));
  const riskOptions = risks.items
    .filter((risk) => !heldRiskIds.includes(risk.id))
    .map((risk) => ({ value: risk.id, label: risk.title }));

  async function submit() {
    if (busy || !hasAnySelection) return;
    running.current?.abort();
    const controller = new AbortController();
    running.current = controller;
    setBusy(true);
    setError("");
    let anyAdded = false;
    let committedCount = 0;
    let committedIso = false;
    const pendingSnapshots = [...riskSnapshotIds];
    try {
      if (standardChosen > 0) {
        const { added } = await addEngagementEvidence(access, engagement.id, {
          policyIds,
          ...(riskIds.length > 0 ? { riskIds } : {}),
          ...(internalAuditIds.length > 0 ? { internalAuditIds } : {}),
          ...(managementReviewIds.length > 0 ? { managementReviewIds } : {}),
          ...(nonconformityIds.length > 0 ? { nonconformityIds } : {}),
          documentVersionSelections: documents.map(({ pin }) => ({ controlId: pin.controlId, pinId: pin.id })),
        }, withRequestTimeout(controller.signal));
        if (controller.signal.aborted) return;
        anyAdded = anyAdded || added;
        committedCount += 1;
        setPolicyIds([]);
        setRiskIds([]);
        setDocuments([]);
        setInternalAuditIds([]);
        setManagementReviewIds([]);
        setNonconformityIds([]);
      }
      if (isoSoaVersionId) {
        await selectEngagementIso27001Soa(engagement.id, access, isoSoaVersionId, controller.signal);
        if (controller.signal.aborted) return;
        anyAdded = true;
        committedIso = true;
        committedCount += 1;
        setIsoSoaVersionId(null);
      }
      for (const snapshotId of pendingSnapshots) {
        await selectEngagementRiskSnapshot(engagement.id, access, snapshotId, controller.signal);
        if (controller.signal.aborted) return;
        anyAdded = true;
        committedIso = true;
        committedCount += 1;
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
      if (committedCount > 0) {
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
      const detail = failureMessage(failure);
      setError(
        committedCount > 0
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

  const browseGovernanceButton = !browsingGovernance && (
    <Actions stretchBelow="narrow">
      <Button
        label="Browse governance records"
        variant="secondary"
        isDisabled={busy}
        onClick={() => setBrowsingGovernance(true)}
      />
    </Actions>
  );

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
    <FormDrawer title="Add evidence" size="wide"
      subtitle="Policies and documents are pinned at their revision on this engagement's dates; risks and governance records are pinned at their current revision. The audit team can read them once added."
      onClose={onClose} onSubmit={() => void submit()} submitLabel="Add evidence" isSubmitting={busy}
      isDirty={hasAnySelection} error={error || undefined}
      disabledReason={!hasAnySelection ? "Choose at least one record to add." : undefined}>
      <ContentStack as="section" aria-labelledby="add-evidence-policies-heading">
        <TightStack>
          <Heading level={3} accessibilityLevel={2} id="add-evidence-policies-heading">Policies</Heading>
          <Text as="p" color="secondary">
            Published policies with a revision in force on this engagement's dates.
          </Text>
        </TightStack>
        <ReadFailure read={policies} noun="Policies" />
        <MultiSelector
          label="Policies"
          isLabelHidden
          placeholder={policies.status !== "ready" || options.length > 0 ? "Choose policies" : "No other published policies"}
          options={options}
          value={policyIds}
          onChange={(next) => setPolicyIds(
            next.length > policyIds.length && !fits(next.length + documents.length + riskIds.length + governanceChosen + isoSlots)
              ? policyIds
              : next,
          )}
          isLoading={policies.status === "loading"}
          isDisabled={busy || policies.status !== "ready"}
        />
      </ContentStack>
      <Divider />
      <ContentStack as="section" aria-labelledby="add-evidence-risks-heading">
        <TightStack>
          <Heading level={3} accessibilityLevel={2} id="add-evidence-risks-heading">Risks</Heading>
          <Text as="p" color="secondary">
            Risks from the risk register. Each is added at its current revision with the acceptance it holds.
          </Text>
        </TightStack>
        <ReadFailure read={risks} noun="Risks" />
        <MultiSelector
          label="Risks"
          isLabelHidden
          placeholder={risks.status !== "ready" || riskOptions.length > 0 ? "Choose risks" : "No other risks"}
          options={riskOptions}
          value={riskIds}
          onChange={(next) => setRiskIds(
            next.length > riskIds.length && !fits(policyIds.length + documents.length + next.length + governanceChosen + isoSlots)
              ? riskIds
              : next,
          )}
          isLoading={risks.status === "loading"}
          isDisabled={busy || risks.status !== "ready"}
        />
      </ContentStack>
      <Divider />
      <AsOfDateContext.Provider value={engagement.asOfOn ?? undefined}>
        <DocumentVersionPicker
          access={access}
          periodFrom={engagement.periodFrom}
          periodUntil={engagement.periodUntil}
          selected={documents}
          held={heldDocuments}
          atLimit={!fits(chosenSlots + 1)}
          disabled={busy}
          inDrawer
          onSelect={(item) => setDocuments((prev) => prev.some(({ pin }) => pin.id === item.pin.id) ? prev : [...prev, item])}
          onRemove={(item) => setDocuments((prev) => prev.filter((entry) => entry !== item))}
          onAuthFailure={onAuthFailure}
        />
      </AsOfDateContext.Provider>
      <Divider />
      <ContentStack as="section" aria-labelledby="add-evidence-governance-heading">
        <InlineRow justify="between">
          <Heading level={3} accessibilityLevel={2} id="add-evidence-governance-heading">
            Internal audits, management reviews and corrective actions
          </Heading>
          {browseGovernanceButton}
        </InlineRow>
        <Text as="p" color="secondary">
          Pinned at their current revision so external auditors can review internal assurance and corrective actions.
        </Text>
        {browsingGovernance && (
          <GovernanceEvidenceSelectors
            access={access}
            heldInternalAuditIds={heldInternalAuditIds}
            heldManagementReviewIds={heldManagementReviewIds}
            heldNonconformityIds={heldNonconformityIds}
            internalAuditIds={internalAuditIds}
            managementReviewIds={managementReviewIds}
            nonconformityIds={nonconformityIds}
            onChangeInternalAudits={(next) => setInternalAuditIds(
              next.length > internalAuditIds.length
              && !fits(policyIds.length + documents.length + riskIds.length + next.length + managementReviewIds.length + nonconformityIds.length + isoSlots)
                ? internalAuditIds
                : next,
            )}
            onChangeManagementReviews={(next) => setManagementReviewIds(
              next.length > managementReviewIds.length
              && !fits(policyIds.length + documents.length + riskIds.length + internalAuditIds.length + next.length + nonconformityIds.length + isoSlots)
                ? managementReviewIds
                : next,
            )}
            onChangeNonconformities={(next) => setNonconformityIds(
              next.length > nonconformityIds.length
              && !fits(policyIds.length + documents.length + riskIds.length + internalAuditIds.length + managementReviewIds.length + next.length + isoSlots)
                ? nonconformityIds
                : next,
            )}
            busy={busy}
            onAuthFailure={onAuthFailure}
          />
        )}
      </ContentStack>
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
    </FormDrawer>
  );
}
