import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Divider } from "@astryxdesign/core/Divider";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { useEffect, useMemo, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { isAuthError, isNotFoundError, type ApiError } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import { ContentStack } from "../ui/layout";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { AsOfDateContext } from "./assurance";
import {
  emptyEvidenceSelectionBundle,
  EngagementEvidencePicker,
  type EvidenceSelectionBundle,
} from "./EngagementEvidencePicker";
import PolicyRosterPicker, {
  type HeldPolicyRoster,
  type HeldPolicyVersion,
  type SelectedPolicyRosterPin,
  type SelectedPolicyVersionPin,
} from "./PolicyRosterPicker";
import {
  canonicalizePolicyRosterSelections,
  canonicalizePolicyVersionSelections,
  periodKey,
  policyRosterRecord,
  policyRosterSelectionKey,
  policyVersionRecord,
  policyVersionSelectionKey,
} from "./helpers";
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
 * Adds published policies, document versions pinned to controls, risks of the risk register, and
 * governance records (internal audits, management reviews, corrective actions) to an engagement
 * after it was created. The audit team reads them as soon as they are added.
 */
export default function AddEvidenceDrawer({
  access,
  engagement,
  heldPolicyIds,
  heldPolicyVersions = [],
  heldPolicyRosters = [],
  heldRiskIds,
  heldDocuments,
  heldInternalAuditIds = [],
  heldManagementReviewIds = [],
  heldNonconformityIds = [],
  heldCount,
  onAdded,
  onClose,
  onEngagementMissing,
  onAuthFailure,
}: {
  access: WorkspaceAccess;
  engagement: AuditEngagement;
  heldPolicyIds: readonly string[];
  heldPolicyVersions?: readonly HeldPolicyVersion[];
  heldPolicyRosters?: readonly HeldPolicyRoster[];
  heldRiskIds: readonly string[];
  heldDocuments: readonly HeldDocumentVersion[];
  heldInternalAuditIds?: readonly string[];
  heldManagementReviewIds?: readonly string[];
  heldNonconformityIds?: readonly string[];
  /** Records the engagement holds against the shared limit: each policy once, whatever its revisions. */
  heldCount: number;
  /** `added` is false when the engagement already held every chosen item. */
  onAdded: (added: boolean) => void;
  onClose: () => void;
  onEngagementMissing: () => void;
  onAuthFailure: (error?: ApiError) => void;
}) {
  const [bundle, setBundle] = useState<EvidenceSelectionBundle>(emptyEvidenceSelectionBundle);
  const [policyVersions, setPolicyVersions] = useState<SelectedPolicyVersionPin[]>([]);
  const [policyRosters, setPolicyRosters] = useState<SelectedPolicyRosterPin[]>([]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [refusedRecords, setRefusedRecords] = useState<readonly RecordPeriod[]>([]);
  const running = useRef<AbortController | null>(null);
  const formRef = useRef<HTMLFormElement>(null);
  const refusalBannerRef = useRef<HTMLDivElement>(null);
  useEffect(() => () => running.current?.abort(), []);
  const chosen = bundle.policies.length
    + policyVersions.length
    + policyRosters.length
    + bundle.documents.length
    + bundle.risks.length
    + bundle.internalAudits.length
    + bundle.managementReviews.length
    + bundle.nonconformities.length;
  const committedCount = heldCount + chosen;
  const remainingCapacity = Math.max(MAX_ENGAGEMENT_SELECTIONS - heldCount, 0);
  const pickerRemainingCapacity = Math.max(MAX_ENGAGEMENT_SELECTIONS - committedCount, 0);
  const engagementFull = remainingCapacity === 0;
  const canSubmit = chosen > 0 && committedCount <= MAX_ENGAGEMENT_SELECTIONS;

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
      ...policyVersions.map(policyVersionRecord),
      ...policyRosters.map(policyRosterRecord),
      ...bundle.documents.map((doc): PeriodRecord => ({
        kind: "document_version",
        controlId: doc.controlId,
        pinId: doc.pinId,
      })),
    ].map(periodKey)),
    [bundle.documents, bundle.policies, policyRosters, policyVersions],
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
    const controller = new AbortController();
    running.current = controller;
    setBusy(true);
    setError("");
    setRefusedRecords([]);
    try {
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
      const riskIds = bundle.risks.map(({ id }) => id);
      const internalAuditIds = bundle.internalAudits.map(({ id }) => id);
      const managementReviewIds = bundle.managementReviews.map(({ id }) => id);
      const nonconformityIds = bundle.nonconformities.map(({ id }) => id);
      const documentVersionSelections = bundle.documents.map(({ controlId, pinId }) => ({ controlId, pinId }));
      const { added } = await addEngagementEvidence(access, engagement.id, {
        policyIds,
        ...(canonicalPolicyVersions.length > 0 ? { policyVersionSelections: canonicalPolicyVersions } : {}),
        ...(canonicalPolicyRosters.length > 0 ? { policyRosterSelections: canonicalPolicyRosters } : {}),
        ...(riskIds.length > 0 ? { riskIds } : {}),
        ...(internalAuditIds.length > 0 ? { internalAuditIds } : {}),
        ...(managementReviewIds.length > 0 ? { managementReviewIds } : {}),
        ...(nonconformityIds.length > 0 ? { nonconformityIds } : {}),
        documentVersionSelections,
      }, withRequestTimeout(controller.signal));
      if (!controller.signal.aborted) onAdded(added);
    } catch (failure: unknown) {
      if (controller.signal.aborted) return;
      if (isAuthError(failure)) {
        onAuthFailure(failure);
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
      setError(failureMessage(failure));
    } finally {
      if (!controller.signal.aborted) setBusy(false);
    }
  }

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
      isDirty={chosen > 0}
      error={error || undefined}
      disabledReason={
        engagementFull
          ? `This engagement already holds ${MAX_ENGAGEMENT_SELECTIONS} records, the most it can hold.`
          : chosen === 0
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
            <Divider />
            <PolicyRosterPicker
              access={access}
              periodFrom={engagement.periodFrom}
              periodUntil={engagement.periodUntil}
              selectedVersions={policyVersions}
              selectedRosters={policyRosters}
              heldVersions={heldPolicyVersions}
              heldRosters={heldPolicyRosters}
              remainingCapacity={pickerRemainingCapacity}
              atLimit={committedCount >= MAX_ENGAGEMENT_SELECTIONS}
              disabled={busy}
              inDrawer
              refusals={refusals}
              onSelectVersion={(item) => setPolicyVersions((prev) => {
                const key = policyVersionSelectionKey(item);
                if (committedCount >= MAX_ENGAGEMENT_SELECTIONS
                  || prev.some((entry) => policyVersionSelectionKey(entry) === key)) return prev;
                return [...prev, item];
              })}
              onSelectVersions={(items) => setPolicyVersions((prev) => {
                const existing = new Set(prev.map(policyVersionSelectionKey));
                const next = [...prev];
                let count = committedCount;
                for (const item of items) {
                  const key = policyVersionSelectionKey(item);
                  if (count >= MAX_ENGAGEMENT_SELECTIONS || existing.has(key)) continue;
                  existing.add(key);
                  next.push(item);
                  count += 1;
                }
                return next.length === prev.length ? prev : next;
              })}
              onRemoveVersion={(item) => setPolicyVersions((prev) => prev.filter((entry) => entry !== item))}
              onSelectRoster={(item) => setPolicyRosters((prev) => {
                const key = policyRosterSelectionKey(item);
                if (committedCount >= MAX_ENGAGEMENT_SELECTIONS
                  || prev.some((entry) => policyRosterSelectionKey(entry) === key)) return prev;
                return [...prev, item];
              })}
              onRemoveRoster={(item) => setPolicyRosters((prev) => prev.filter((entry) => entry !== item))}
              onAuthFailure={onAuthFailure}
            />
          </AsOfDateContext.Provider>
        </>
      )}
    </FormDrawer>
  );
}
