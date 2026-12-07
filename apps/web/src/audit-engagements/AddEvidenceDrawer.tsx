import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Divider } from "@astryxdesign/core/Divider";
import { Heading } from "@astryxdesign/core/Heading";
import { MultiSelector } from "@astryxdesign/core/MultiSelector";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import type { QueryKey } from "@tanstack/react-query";
import { useCallback, useEffect, useRef, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { usePagedRecordsQuery } from "../data/usePagedRecordsQuery";
import { listPolicies } from "../policies/transport";
import type { ScopePage } from "../program-scope/transport";
import { listRisks } from "../risk-register/transport";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { AsOfDateContext } from "./assurance";
import DocumentVersionPicker, { type HeldDocumentVersion, type SelectedDocumentPin } from "./DocumentVersionPicker";
import { isAuthError, isNotFoundError } from "./helpers";
import { assuranceChoiceKeys } from "./queries";
import { addEngagementEvidence } from "./teamTransport";
import { EngagementApiError, MAX_ENGAGEMENT_SELECTIONS, type AuditEngagement } from "./types";

function failureMessage(error: unknown): string {
  if (!(error instanceof EngagementApiError)) return "The evidence could not be added. Try again.";
  switch (error.code) {
    case "selection_unavailable":
      return "A chosen policy, document or risk is no longer available, or a policy or document is not in force or dated on this engagement's dates. Remove it and try again.";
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

/** One register's read failure, with the Retry that can repeat it. */
function ReadFailure({ read, noun }: { read: { status: string; canRetry: boolean; retry: () => void }; noun: "Policies" | "Risks" }) {
  if (read.status !== "error") return null;
  return read.canRetry
    ? <Banner status="error" role="alert" title={`${noun} could not be loaded`}
      endContent={<Button label="Retry" variant="secondary" onClick={read.retry} />} />
    : <Banner status="error" role="alert" title={`${noun} are not available`}
      description="Reload the page to read them again." />;
}

/**
 * Adds published policies, document versions pinned to controls and risks of the risk register to an engagement after
 * it was created. Each is pinned as a selection made at creation is: a policy at the revisions in force on the
 * engagement's dates, a document at its pinned version and digest, a risk at its current revision with the acceptance
 * it holds. The audit team reads them as soon as they are added.
 */
export default function AddEvidenceDrawer({
  access, engagement, heldPolicyIds, heldRiskIds, heldDocuments, heldCount, onAdded, onClose, onEngagementMissing, onAuthFailure,
}: {
  access: WorkspaceAccess;
  engagement: AuditEngagement;
  heldPolicyIds: readonly string[];
  heldRiskIds: readonly string[];
  heldDocuments: readonly HeldDocumentVersion[];
  /** Records the engagement holds against the shared limit: each policy once, whatever its revisions. */
  heldCount: number;
  /** `added` is false when the engagement already held every chosen item. */
  onAdded: (added: boolean) => void;
  onClose: () => void;
  onEngagementMissing: () => void;
  onAuthFailure: (error?: ApiError) => void;
}) {
  const readPolicies = useCallback((before: string | null, signal: AbortSignal) => listPolicies(access, before, signal), [access]);
  const readRisks = useCallback((before: string | null, signal: AbortSignal) => listRisks(access, before, signal), [access]);
  const policies = useEveryRecord(assuranceChoiceKeys.policies(access), readPolicies, onAuthFailure);
  const risks = useEveryRecord(assuranceChoiceKeys.risks(access), readRisks, onAuthFailure);
  const [policyIds, setPolicyIds] = useState<string[]>([]);
  const [riskIds, setRiskIds] = useState<string[]>([]);
  const [documents, setDocuments] = useState<SelectedDocumentPin[]>([]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const running = useRef<AbortController | null>(null);
  useEffect(() => () => running.current?.abort(), []);
  const chosen = policyIds.length + documents.length + riskIds.length;
  const fits = (count: number) => heldCount + count <= MAX_ENGAGEMENT_SELECTIONS;
  const options = policies.items
    .filter((policy) => policy.latestPublishedRevision !== null && !heldPolicyIds.includes(policy.id))
    .map((policy) => ({ value: policy.id, label: policy.title }));
  const riskOptions = risks.items
    .filter((risk) => !heldRiskIds.includes(risk.id))
    .map((risk) => ({ value: risk.id, label: risk.title }));

  async function submit() {
    if (busy || chosen === 0) return;
    const controller = new AbortController();
    running.current = controller;
    setBusy(true);
    setError("");
    try {
      const { added } = await addEngagementEvidence(access, engagement.id, {
        policyIds,
        ...(riskIds.length > 0 ? { riskIds } : {}),
        documentVersionSelections: documents.map(({ pin }) => ({ controlId: pin.controlId, pinId: pin.id })),
      }, AbortSignal.any([controller.signal, AbortSignal.timeout(10_000)]));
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
      setError(failureMessage(failure));
    } finally {
      if (!controller.signal.aborted) setBusy(false);
    }
  }

  return (
    <FormDrawer title="Add evidence" size="wide"
      subtitle="Policies and documents are pinned at their revision on this engagement's dates; risks are pinned at their current revision. The audit team can read them once added."
      onClose={onClose} onSubmit={() => void submit()} submitLabel="Add evidence" isSubmitting={busy}
      isDirty={chosen > 0} error={error || undefined}
      disabledReason={chosen === 0 ? "Choose a policy, a document or a risk." : undefined}>
      <VStack as="section" gap={3} aria-labelledby="add-evidence-policies-heading">
        <VStack gap={1}>
          <Heading level={3} accessibilityLevel={2} id="add-evidence-policies-heading">Policies</Heading>
          <Text as="p" type="supporting" color="secondary">
            Published policies with a revision in force on this engagement's dates.
          </Text>
        </VStack>
        <ReadFailure read={policies} noun="Policies" />
        <MultiSelector
          label="Policies"
          isLabelHidden
          placeholder={policies.status !== "ready" || options.length > 0 ? "Choose policies" : "No other published policies"}
          options={options}
          value={policyIds}
          onChange={(next) => setPolicyIds(next.length > policyIds.length && !fits(next.length + documents.length + riskIds.length) ? policyIds : next)}
          isLoading={policies.status === "loading"}
          isDisabled={busy || policies.status !== "ready"}
          width="100%"
        />
      </VStack>
      <Divider />
      <VStack as="section" gap={3} aria-labelledby="add-evidence-risks-heading">
        <VStack gap={1}>
          <Heading level={3} accessibilityLevel={2} id="add-evidence-risks-heading">Risks</Heading>
          <Text as="p" type="supporting" color="secondary">
            Risks from the risk register. Each is added at its current revision with the acceptance it holds.
          </Text>
        </VStack>
        <ReadFailure read={risks} noun="Risks" />
        <MultiSelector
          label="Risks"
          isLabelHidden
          placeholder={risks.status !== "ready" || riskOptions.length > 0 ? "Choose risks" : "No other risks"}
          options={riskOptions}
          value={riskIds}
          onChange={(next) => setRiskIds(next.length > riskIds.length && !fits(policyIds.length + documents.length + next.length) ? riskIds : next)}
          isLoading={risks.status === "loading"}
          isDisabled={busy || risks.status !== "ready"}
          width="100%"
        />
      </VStack>
      <Divider />
      <AsOfDateContext.Provider value={engagement.asOfOn ?? undefined}>
        <DocumentVersionPicker
          access={access}
          periodFrom={engagement.periodFrom}
          periodUntil={engagement.periodUntil}
          selected={documents}
          held={heldDocuments}
          atLimit={!fits(chosen + 1)}
          disabled={busy}
          inDrawer
          onSelect={(item) => setDocuments((prev) => prev.some(({ pin }) => pin.id === item.pin.id) ? prev : [...prev, item])}
          onRemove={(item) => setDocuments((prev) => prev.filter((entry) => entry !== item))}
          onAuthFailure={onAuthFailure}
        />
      </AsOfDateContext.Provider>
    </FormDrawer>
  );
}
