import { Text } from "@astryxdesign/core/Text";
import { useEffect, useRef, useState, type RefObject } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import { isTransientFailure } from "../data/queryClient";
import { createRequestId } from "../shared/requestId";
import { withRequestTimeout } from "../shared/timeouts";
import { ConfirmDialog, ReasonDialog } from "../ui/overlay/Dialogs";
import { localTodayIso, validatePolicyDecisionDates } from "./dateHelpers";
import { policyCount, skippedNotice, type BatchNotice } from "./batchNotice";
import {
  decidePolicyRevision,
  normalizePolicyReason,
  readPolicy,
  type Policy,
  type PolicyBatchDecision,
} from "./transport";

export type PolicyBatchKind = PolicyBatchDecision["kind"];
/** The selected revisions in review that the member wrote or edited, by policy ID, as the policy record tells them. */
export type OwnRevisions = ReadonlyMap<string, "wrote" | "edited">;
export type PolicyBatchTarget = Pick<Policy, "id" | "title" | "currentState" | "currentRevision" | "latestPublishedRevision">;
/** Why a selected policy was left as it was. */
export type PolicyBatchSkipReason =
  | "not_in_review"
  | "not_approved"
  | "independent_approver"
  | "placeholders"
  | "changed"
  | "unavailable"
  | "failed"
  | "unconfirmed";
export type PolicyBatchOutcome = {
  kind: PolicyBatchKind;
  updated: string[];
  skipped: { id: string; title: string; reason: PolicyBatchSkipReason }[];
};

const SKIP_LABELS: Record<PolicyBatchSkipReason, string> = {
  not_in_review: "Not in review",
  not_approved: "Not waiting to be put in force",
  independent_approver: "Needs an independent approver",
  placeholders: "Template placeholders still to fill in",
  changed: "Changed since the list loaded",
  unavailable: "No longer available",
  failed: "Could not be saved",
  unconfirmed: "Not confirmed. Check the register before deciding again",
};

/** A batch's toast, when it changed any policy, and its notice of the policies it skipped with why, when it skipped any. */
export function batchSummary({ kind, updated, skipped }: PolicyBatchOutcome): { message: string | null; notice: BatchNotice | null } {
  const unconfirmed = skipped.filter(({ reason }) => reason === "unconfirmed").length;
  const refused = skipped.length - unconfirmed;
  const done = kind === "approve" ? "approved" : "put in force";
  const were = (count: number) => `${policyCount(count)} ${count === 1 ? "was" : "were"}`;
  // Only a policy the server did not answer for may have been decided; one it refused was not.
  const title = [
    ...(refused > 0 ? [`${were(refused)} not ${done}`] : []),
    ...(unconfirmed > 0 ? [`${were(unconfirmed)} not confirmed as ${done}`] : []),
  ].join(" and ");
  return {
    message: updated.length === 0 ? null
      : kind === "approve" ? `Approved ${policyCount(updated.length)}` : `Put ${policyCount(updated.length)} in force`,
    notice: skippedNotice(title, skipped.map(({ title: policy, reason }) => ({ title: policy, reason: SKIP_LABELS[reason] }))),
  };
}

/** Whether the batch acts on this policy: approval needs a revision in review, putting in force an approved one. */
export function inBatchScope(kind: PolicyBatchKind, policy: PolicyBatchTarget): boolean {
  return kind === "approve"
    ? policy.currentState === "in_review"
    : policy.currentState === "approved" && policy.latestPublishedRevision !== policy.currentRevision;
}

/**
 * Reads who wrote and edited the revision in review of each selected policy, so the approval asks the same
 * confirmation the policy record asks before a member approves their own revision. A policy that is gone is left
 * to the approval, which reports it.
 */
export async function readOwnRevisions(
  access: WorkspaceAccess,
  targets: readonly PolicyBatchTarget[],
  signal: AbortSignal,
): Promise<OwnRevisions> {
  const own = new Map<string, "wrote" | "edited">();
  await Promise.all(targets.filter((target) => inBatchScope("approve", target)).map(async (target) => {
    try {
      const { currentRevision } = await readPolicy(access, target.id, signal);
      if (currentRevision.revision !== target.currentRevision) return;
      if (currentRevision.createdByMemberId === access.memberId) own.set(target.id, "wrote");
      else if (currentRevision.editedByMemberIds?.includes(access.memberId)) own.set(target.id, "edited");
    } catch (failure: unknown) {
      if (!(failure instanceof ApiError && failure.status === 404)) throw failure;
    }
  }));
  return own;
}

/** The record's own-revision confirmation, said of the selected revisions the member wrote or edited. */
function ownConfirmation(targets: readonly PolicyBatchTarget[], own: OwnRevisions): string {
  const mine = targets.filter((target) => own.has(target.id));
  const verbs = new Set(mine.map((target) => own.get(target.id)));
  const verb = verbs.size > 1 ? "wrote or edited" : verbs.has("edited") ? "edited" : "wrote";
  if (targets.length === 1) return `You ${verb} this revision. It is recorded as a single-operator approval.`;
  return mine.length === 1
    ? `You ${verb} 1 of them. It is recorded as a single-operator approval.`
    : `You ${verb} ${mine.length} of them. They are recorded as single-operator approvals.`;
}

function skipReason(failure: unknown): PolicyBatchSkipReason {
  // Without the server's own answer (a timeout, a network error or a gateway's 502, 503 or 504) the decision may
  // have been recorded.
  if (!(failure instanceof ApiError) || isTransientFailure(failure)) return "unconfirmed";
  if (failure.code === "independent_approver_required") return "independent_approver";
  if (failure.status === 422) return "placeholders";
  if (failure.status === 404) return "unavailable";
  if (failure.status === 409) return "changed";
  return "failed";
}

/**
 * Approves, or puts in force today, the current revision of each selected policy, one request per policy with the
 * same request and checks as the policy record: an approval takes effect today, and a revision the member wrote or
 * edited is approved as a single-operator approval after the record's own confirmation. A policy out of scope or
 * refused is skipped and reported, never dropped.
 */
export default function PolicyBatchDecisionDialog({
  kind,
  access,
  targets,
  own,
  onClose,
  onDone,
  onAccessChange,
  returnFocusFallbackRef,
}: {
  kind: PolicyBatchKind;
  access: WorkspaceAccess;
  targets: readonly PolicyBatchTarget[];
  /** For an approval, the selected revisions the member wrote or edited. */
  own: OwnRevisions;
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

  async function run(decisionFor: (target: PolicyBatchTarget) => PolicyBatchDecision) {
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
          decisionFor(target),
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
        description={`${inScope.length === 1 ? "The approved revision takes" : "The approved revision of each takes"} effect today and replaces any earlier revision.${leftOut}`}
        actionLabel={inScope.length === 1 ? "Put 1 policy in force" : `Put ${inScope.length} policies in force`}
        actionVariant="primary"
        isBusy={busy}
        returnFocusFallbackRef={returnFocusFallbackRef}
        onClose={onClose}
        onConfirm={() => { if (inScope.length > 0) void run(() => ({ kind: "publish" })); }}
      />
    );
  }
  const ownInScope = inScope.some((target) => own.has(target.id));
  const ownOnly = ownInScope && inScope.length === 1;
  const takesEffect = `${inScope.length === 1 ? "It takes" : "Each takes"} effect today and replaces any earlier revision.${leftOut}`;
  return (
    <ReasonDialog
      title={ownOnly
        ? `Approve your own revision of ${inScope[0]!.title}?`
        : `Approve ${policyCount(inScope.length)}?`}
      consequence={ownInScope ? (
        <>
          <Text color="secondary">{takesEffect}</Text>
          <Text color="secondary">{ownConfirmation(inScope, own)}</Text>
        </>
      ) : takesEffect}
      reasonLabel="Reason"
      reasonValue={reason}
      onReasonChange={(value) => { setReason(value); setReasonError(undefined); }}
      reasonError={reasonError}
      actionLabel={ownOnly ? "Approve revision" : inScope.length === 1 ? "Approve 1 policy" : `Approve ${inScope.length} policies`}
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
        const { serverEffective } = validatePolicyDecisionDates(localTodayIso(), undefined);
        if (!serverEffective) return;
        void run((target) => ({ kind: "approve", reason: given, effectiveFrom: serverEffective, singleOperator: own.has(target.id) }));
      }}
    />
  );
}
