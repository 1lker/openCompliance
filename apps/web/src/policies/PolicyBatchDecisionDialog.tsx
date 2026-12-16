import { useEffect, useRef, useState, type RefObject } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import { createRequestId } from "../shared/requestId";
import { withRequestTimeout } from "../shared/timeouts";
import { ConfirmDialog, ReasonDialog } from "../ui/overlay/Dialogs";
import { batchMessage, policyCount, type SkippedItems } from "./SkippedItemsDialog";
import {
  decidePolicyRevision,
  normalizePolicyReason,
  type Policy,
  type PolicyBatchDecision,
} from "./transport";

export type PolicyBatchKind = PolicyBatchDecision["kind"];
export type PolicyBatchTarget = Pick<Policy, "id" | "title" | "currentState" | "currentRevision" | "latestPublishedRevision">;
/** Why a selected policy was left as it was. */
export type PolicyBatchSkipReason =
  | "not_in_review"
  | "not_approved"
  | "independent_approver"
  | "placeholders"
  | "changed"
  | "unavailable"
  | "failed";
export type PolicyBatchOutcome = {
  kind: PolicyBatchKind;
  updated: string[];
  skipped: { id: string; title: string; reason: PolicyBatchSkipReason }[];
};

const SKIP_LABELS: Record<PolicyBatchSkipReason, string> = {
  not_in_review: "Not in review",
  not_approved: "Not waiting to be put in force",
  independent_approver: "Needs another approver, because you wrote or edited the revision",
  placeholders: "Template placeholders still to fill in",
  changed: "Changed since the list loaded",
  unavailable: "No longer available",
  failed: "Could not be saved; try again",
};

/** A batch's toast message, and the policies it skipped with why, for its "Show skipped". */
export function batchSummary({ kind, updated, skipped }: PolicyBatchOutcome): { message: string; skipped: SkippedItems } {
  const done = kind === "approve" ? `Approved ${policyCount(updated.length)}` : `Put ${policyCount(updated.length)} in force`;
  return {
    message: batchMessage(done, skipped.length),
    skipped: {
      title: "Skipped policies",
      items: skipped.map(({ id, title, reason }) => ({ key: id, name: title, reason: SKIP_LABELS[reason] })),
    },
  };
}

/** Whether the batch acts on this policy: approval needs a revision in review, putting in force an approved one. */
export function inBatchScope(kind: PolicyBatchKind, policy: PolicyBatchTarget): boolean {
  return kind === "approve"
    ? policy.currentState === "in_review"
    : policy.currentState === "approved" && policy.latestPublishedRevision !== policy.currentRevision;
}

function skipReason(failure: unknown): PolicyBatchSkipReason {
  if (!(failure instanceof ApiError)) return "failed";
  if (failure.code === "independent_approver_required") return "independent_approver";
  if (failure.status === 422) return "placeholders";
  if (failure.status === 404) return "unavailable";
  if (failure.status === 409) return "changed";
  return "failed";
}

/**
 * Approves, or puts in force today, the current revision of each selected policy, one request per policy with the
 * same checks as the policy record. A policy out of scope or refused is skipped and reported, never dropped.
 */
export default function PolicyBatchDecisionDialog({
  kind,
  access,
  targets,
  onClose,
  onDone,
  onAccessChange,
  returnFocusFallbackRef,
}: {
  kind: PolicyBatchKind;
  access: WorkspaceAccess;
  targets: readonly PolicyBatchTarget[];
  onClose: () => void;
  onDone: (outcome: PolicyBatchOutcome) => void;
  onAccessChange: (error?: ApiError) => void;
  returnFocusFallbackRef?: RefObject<HTMLElement | null>;
}) {
  const [reason, setReason] = useState("");
  const [reasonError, setReasonError] = useState<string>();
  const [busy, setBusy] = useState(false);
  const inflight = useRef<AbortController | null>(null);
  useEffect(() => () => inflight.current?.abort(), []);

  const inScope = targets.filter((target) => inBatchScope(kind, target));
  const outOfScope = targets.length - inScope.length;
  const leftOut = outOfScope === 0 ? "" : kind === "approve"
    ? ` ${policyCount(outOfScope)} not in review ${outOfScope === 1 ? "is" : "are"} skipped.`
    : ` ${policyCount(outOfScope)} not waiting to be put in force ${outOfScope === 1 ? "is" : "are"} skipped.`;

  async function run(decision: PolicyBatchDecision) {
    if (inflight.current) return;
    const controller = new AbortController();
    inflight.current = controller;
    setBusy(true);
    const updated: string[] = [];
    const skipped: PolicyBatchOutcome["skipped"] = targets
      .filter((target) => !inBatchScope(kind, target))
      .map(({ id, title }) => ({ id, title, reason: kind === "approve" ? "not_in_review" : "not_approved" }));
    for (const target of inScope) {
      try {
        await decidePolicyRevision(
          access,
          target.id,
          target.currentRevision,
          decision,
          createRequestId(kind === "approve" ? "policy-approve" : "policy-publish"),
          withRequestTimeout(controller.signal),
        );
        updated.push(target.id);
      } catch (failure: unknown) {
        if (controller.signal.aborted) return;
        const refused = failure instanceof ApiError
          && (failure.status === 401 || (failure.status === 403 && failure.code !== "independent_approver_required"));
        if (refused || failure instanceof ControlScopeError) {
          inflight.current = null;
          setBusy(false);
          onAccessChange(refused ? failure : undefined);
          return;
        }
        skipped.push({ id: target.id, title: target.title, reason: skipReason(failure) });
      }
    }
    inflight.current = null;
    setBusy(false);
    onDone({ kind, updated, skipped });
  }

  if (kind === "publish") {
    return (
      <ConfirmDialog
        title={`Put ${policyCount(inScope.length)} in force?`}
        description={`The approved revision of each takes effect today, and any earlier revision stops being in force.${leftOut}`}
        actionLabel={inScope.length === 1 ? "Put 1 policy in force" : `Put ${inScope.length} policies in force`}
        actionVariant="primary"
        isBusy={busy}
        returnFocusFallbackRef={returnFocusFallbackRef}
        onClose={onClose}
        onConfirm={() => { if (inScope.length > 0) void run({ kind: "publish" }); }}
      />
    );
  }
  return (
    <ReasonDialog
      title={`Approve ${policyCount(inScope.length)}?`}
      consequence={`Approves the revision in review of each. A revision you wrote or edited needs another approver and is skipped.${leftOut}`}
      reasonLabel="Review reason"
      reasonValue={reason}
      onReasonChange={(value) => { setReason(value); setReasonError(undefined); }}
      reasonError={reasonError}
      actionLabel={inScope.length === 1 ? "Approve 1 policy" : `Approve ${inScope.length} policies`}
      actionVariant="primary"
      isSubmitting={busy}
      isSubmitDisabled={inScope.length === 0}
      returnFocusFallbackRef={returnFocusFallbackRef}
      onClose={onClose}
      onSubmit={() => {
        const given = normalizePolicyReason(reason);
        if (!given) {
          setReasonError("Give the reason for this approval.");
          return;
        }
        void run({ kind: "approve", reason: given });
      }}
    />
  );
}
