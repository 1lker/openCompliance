import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { MultiSelector } from "@astryxdesign/core/MultiSelector";
import { useEffect, useRef, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import DocumentVersionPicker, { type SelectedDocumentPin } from "./DocumentVersionPicker";
import { isAuthError } from "./helpers";
import { addEngagementEvidence } from "./teamTransport";
import { EngagementApiError, MAX_ENGAGEMENT_SELECTIONS, type AuditEngagement } from "./types";
import { useAssuranceChoices } from "./useAssuranceChoices";

function failureMessage(error: unknown): string {
  if (!(error instanceof EngagementApiError)) return "The evidence could not be added. Try again.";
  switch (error.code) {
    case "selection_unavailable":
      return "A chosen policy has no revision in force, or a chosen document is dated outside this engagement's dates. Remove it and try again.";
    case "audit_selection_limit":
      return `This engagement already holds ${MAX_ENGAGEMENT_SELECTIONS} records, the most it can hold.`;
    case "engagement_completed":
    case "engagement_revoked":
      return "This engagement is closed, so nothing can be added to it.";
    default:
      return error.status === 404
        ? "A chosen document is no longer pinned to its control. Choose it again."
        : "The evidence could not be added. Try again.";
  }
}

/**
 * Adds published policies and document versions pinned to controls to an engagement after it was created. Each
 * is pinned as a selection made at creation is: a policy at the revisions in force on the engagement's dates, a
 * document at its pinned version and digest. The audit team reads them as soon as they are added.
 */
export default function AddEvidenceDrawer({ access, engagement, heldPolicyIds, heldCount, onAdded, onClose, onAuthFailure }: {
  access: WorkspaceAccess;
  engagement: AuditEngagement;
  heldPolicyIds: readonly string[];
  heldCount: number;
  onAdded: () => void;
  onClose: () => void;
  onAuthFailure: (error?: ApiError) => void;
}) {
  const period = { from: engagement.periodFrom, until: engagement.periodUntil };
  const { policies } = useAssuranceChoices(access, onAuthFailure, period);
  const [policyIds, setPolicyIds] = useState<string[]>([]);
  const [documents, setDocuments] = useState<SelectedDocumentPin[]>([]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const running = useRef<AbortController | null>(null);
  useEffect(() => () => running.current?.abort(), []);
  const chosen = policyIds.length + documents.length;
  const atLimit = heldCount + chosen >= MAX_ENGAGEMENT_SELECTIONS;
  const options = policies.items
    .filter((policy) => !heldPolicyIds.includes(policy.id))
    .map((policy) => ({ value: policy.id, label: policy.title }));

  async function submit() {
    if (busy || chosen === 0) return;
    const controller = new AbortController();
    running.current = controller;
    setBusy(true);
    setError("");
    try {
      await addEngagementEvidence(access, engagement.id, {
        policyIds,
        documentVersionSelections: documents.map(({ pin }) => ({ controlId: pin.controlId, pinId: pin.id })),
      }, AbortSignal.any([controller.signal, AbortSignal.timeout(10_000)]));
      if (!controller.signal.aborted) onAdded();
    } catch (failure: unknown) {
      if (controller.signal.aborted) return;
      if (isAuthError(failure)) {
        onAuthFailure(failure);
        return;
      }
      setError(failureMessage(failure));
    } finally {
      if (!controller.signal.aborted) setBusy(false);
    }
  }

  return (
    <FormDrawer title="Add evidence" size="wide"
      subtitle="Each item is pinned at its revision on this engagement's dates, and the audit team can read it once added."
      onClose={onClose} onSubmit={() => void submit()} submitLabel="Add evidence" isSubmitting={busy}
      isDirty={chosen > 0} error={error || undefined}
      disabledReason={chosen === 0 ? "Choose a policy or a document." : undefined}>
      {policies.status === "error" && (
        <Banner status="error" role="alert" title="Policies could not be loaded" description="Close this panel and try again." />
      )}
      <MultiSelector
        label="Policies"
        description="Published policies with a revision in force on this engagement's dates."
        placeholder={options.length > 0 ? "Choose policies" : "No other published policies"}
        options={options}
        value={policyIds}
        onChange={(next) => setPolicyIds(atLimit && next.length > policyIds.length ? policyIds : next)}
        isOptional
        isDisabled={busy || policies.status !== "ready"}
        width="100%"
      />
      {policies.loadMore && (
        <Button label="Load more policies" variant="secondary" size="sm" isDisabled={busy} onClick={policies.loadMore} />
      )}
      <DocumentVersionPicker
        access={access}
        periodFrom={engagement.periodFrom}
        periodUntil={engagement.periodUntil}
        selected={documents}
        atLimit={atLimit}
        disabled={busy}
        onSelect={(item) => setDocuments((prev) => prev.some(({ pin }) => pin.id === item.pin.id) ? prev : [...prev, item])}
        onRemove={(item) => setDocuments((prev) => prev.filter((entry) => entry !== item))}
        onAuthFailure={onAuthFailure}
      />
    </FormDrawer>
  );
}
