import { useTranslation } from "react-i18next";
import { translate, formatInlineCount } from "../i18n/policiesRisksChecks";
import { Text } from "@astryxdesign/core/Text";
import { useEffect, useRef, useState, type RefObject } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import { isOutcomeUnknown } from "../data/queryClient";
import { createRequestId } from "../shared/requestId";
import { withRequestTimeout } from "../shared/timeouts";
import { ConfirmDialog, ReasonDialog } from "../ui/overlay/Dialogs";
import { i18n } from "../i18n";
import { Notice } from "../ui/states/Notice";
import { policyLanguageName } from "./secondText";
import { trustCenterEffects } from "./trustCenterEffect";
import { utcTodayIso } from "./dateHelpers";
import { batchTitle, skippedNotice, type BatchNotice } from "./batchNotice";
import {
  decidePolicyRevision,
  normalizePolicyReason,
  readPolicy,
  type Policy,
  type PolicyBatchDecision,
} from "./transport";

export type PolicyBatchKind = PolicyBatchDecision["kind"];
/** The selected revisions in review that the member wrote or edited, by policy ID, as the policy record tells them. */
type OwnRevisions = ReadonlyMap<string, "wrote" | "edited">;
/** The selected revisions in review as they were read when the dialog opened. */
export type ReadRevisions = {
  own: OwnRevisions;
  /** How many times each draft had been saved again, by policy ID: the approval is refused when it changed since. */
  draftEdits: ReadonlyMap<string, number>;
  /** The language whose text was left behind when the other one changed, by policy ID. */
  outdated: ReadonlyMap<string, string>;
};
/** A publication asks nothing about the revisions, so it reads none. */
export const NO_REVISIONS_READ: ReadRevisions = { own: new Map(), draftEdits: new Map(), outdated: new Map() };
export type PolicyBatchTarget = Pick<Policy, "id" | "title" | "currentState" | "currentRevision" | "latestPublishedRevision" | "trustCenter">;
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
  get not_in_review() { return translate("policies.notInReview"); },
  get not_approved() { return translate("policies.notWaitingToBePutInForce"); },
  get independent_approver() { return translate("policies.needsAnIndependentApprover"); },
  get placeholders() { return translate("policies.templatePlaceholdersStillToFillIn"); },
  get changed() { return translate("policies.listChanged"); },
  get unavailable() { return translate("policies.noLongerAvailable"); },
  get failed() { return translate("policies.couldNotBeSaved"); },
  get unconfirmed() { return translate("policies.decisionNotConfirmed"); },
};

/** A batch's toast, when it changed any policy, and its notice of the policies it skipped with why, when it skipped any. */
export function batchSummary({ kind, updated, skipped }: PolicyBatchOutcome): { message: string | null; notice: BatchNotice | null } {
  const unconfirmed = skipped.filter(({ reason }) => reason === "unconfirmed").length;
  const refused = skipped.length - unconfirmed;
  const title = batchTitle(
    refused ? translate(kind === "approve" ? "policies.notApproved" : "policies.notInForce",
      { count: refused, value: formatInlineCount(refused) }) : "",
    unconfirmed ? translate(kind === "approve" ? "policies.approvalUnconfirmed" : "policies.publicationUnconfirmed",
      { count: unconfirmed, value: formatInlineCount(unconfirmed) }) : "",
  );
  return {
    message: updated.length === 0 ? null
      : translate(kind === "approve" ? "policies.approvedPolicies" : "policies.publishedPolicies",
        { count: updated.length, value: formatInlineCount(updated.length) }),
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
 * Reads the revision in review of each selected policy: who wrote and edited it, so the approval asks the same
 * confirmation the policy record asks before a member approves their own revision, and which saved version of the
 * draft the approval is for. A policy that is gone is left to the approval, which reports it.
 */
export async function readRevisionsInReview(
  access: WorkspaceAccess,
  targets: readonly PolicyBatchTarget[],
  signal: AbortSignal,
): Promise<ReadRevisions> {
  const own = new Map<string, "wrote" | "edited">();
  const draftEdits = new Map<string, number>();
  const outdated = new Map<string, string>();
  await Promise.all(targets.filter((target) => inBatchScope("approve", target)).map(async (target) => {
    try {
      const { currentRevision } = await readPolicy(access, target.id, signal);
      if (currentRevision.revision !== target.currentRevision) return;
      draftEdits.set(target.id, currentRevision.draftEdits);
      if (currentRevision.outdatedLanguage) outdated.set(target.id, currentRevision.outdatedLanguage);
      if (currentRevision.createdByMemberId === access.memberId) own.set(target.id, "wrote");
      else if (currentRevision.editedByMemberIds?.includes(access.memberId)) own.set(target.id, "edited");
    } catch (failure: unknown) {
      if (!(failure instanceof ApiError && failure.status === 404)) throw failure;
    }
  }));
  return { own, draftEdits, outdated };
}

/** The record's own-revision confirmation, said of the selected revisions the member wrote or edited. */
function ownConfirmation(targets: readonly PolicyBatchTarget[], own: OwnRevisions): string {
  const mine = targets.filter((target) => own.has(target.id));
  const verbs = new Set(mine.map((target) => own.get(target.id)));
  const verb = translate(verbs.size > 1 ? "policies.wroteOrEdited" : verbs.has("edited") ? "policies.edited" : "policies.wrote");
  if (targets.length === 1) return translate("policies.ownRevision", { verb });
  return translate("policies.ownRevisions", { verb, count: mine.length, value: formatInlineCount(mine.length) });
}

function skipReason(failure: unknown): PolicyBatchSkipReason {
  // Without the server's own answer (a timeout, a network error or a gateway's 502, 503 or 504) the decision may
  // have been recorded.
  if (!(failure instanceof ApiError) || isOutcomeUnknown(failure)) return "unconfirmed";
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
  read,
  onClose,
  onDone,
  onAccessChange,
  returnFocusFallbackRef,
}: {
  kind: PolicyBatchKind;
  access: WorkspaceAccess;
  targets: readonly PolicyBatchTarget[];
  /** For an approval, the selected revisions as they were read when the dialog opened. */
  read: ReadRevisions;
  onClose: () => void;
  onDone: (outcome: PolicyBatchOutcome) => void;
  onAccessChange: (error?: ApiError) => void;
  returnFocusFallbackRef?: RefObject<HTMLElement | null>;
}) {
  const { t } = useTranslation("policies-risks-checks");
  const { own, draftEdits, outdated } = read;
  const [reason, setReason] = useState("");
  const [reasonError, setReasonError] = useState<string>();
  const [busy, setBusy] = useState(false);
  const inflight = useRef<AbortController | null>(null);
  useEffect(() => () => inflight.current?.abort(), []);

  const inScope = targets.filter((target) => inBatchScope(kind, target));
  const outOfScope = targets.length - inScope.length;
  const leftOut = outOfScope === 0 ? "" : t(kind === "approve" ? "policies.skipApproval" : "policies.skipPublication",
    { count: outOfScope, value: formatInlineCount(outOfScope) });
  const selected = { count: inScope.length, value: formatInlineCount(inScope.length) };
  const publicEffects = trustCenterEffects(inScope);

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
        title={t("policies.confirmPublication", selected)}
        description={publicEffects.length > 0 ? (
          <>
            <Text as="p" color="secondary">{t("policies.publicationEffect", { count: inScope.length, leftOut })}</Text>
            {publicEffects.map((effect) => <Text as="p" key={effect} color="secondary">{effect}</Text>)}
          </>
        ) : t("policies.publicationEffect", { count: inScope.length, leftOut })}
        actionLabel={t("policies.publishPolicies", selected)}
        actionVariant="primary"
        isBusy={busy}
        returnFocusFallbackRef={returnFocusFallbackRef}
        onClose={onClose}
        onConfirm={() => { if (inScope.length > 0) void run(() => ({ kind: "publish" })); }}
      />
    );
  }
  const ownInScope = inScope.some((target) => own.has(target.id));
  const outdatedTexts = inScope.flatMap((target) => {
    const language = outdated.get(target.id);
    return language ? [t("policies.titleInLanguage", { title: target.title, language: policyLanguageName(language) })] : [];
  });
  const ownOnly = ownInScope && inScope.length === 1;
  const takesEffect = t("policies.approvalEffect", { count: inScope.length, leftOut });
  return (
    <ReasonDialog
      title={ownOnly
        ? t("policies.confirmOwnApproval", { title: inScope[0]!.title })
        : t("policies.confirmApproval", selected)}
      consequence={ownInScope || outdatedTexts.length > 0 || publicEffects.length > 0 ? (
        <>
          <Text color="secondary">{takesEffect}</Text>
          {publicEffects.map((effect) => <Text key={effect} color="secondary">{effect}</Text>)}
          {ownInScope && <Text color="secondary">{ownConfirmation(inScope, own)}</Text>}
          {outdatedTexts.length > 0 && (
            <Notice status="warning"
              title={t("policies.textsMayBeOutdated", { texts: new Intl.ListFormat(i18n.language).format(outdatedTexts) })}
              description={t("policies.compareTextsBeforeApproving")} />
          )}
        </>
      ) : takesEffect}
      reasonLabel={t("policies.reason")}
      reasonValue={reason}
      onReasonChange={(value) => { setReason(value); setReasonError(undefined); }}
      reasonError={reasonError}
      actionLabel={ownOnly ? t("policies.approveRevision") : t("policies.approvePolicies", selected)}
      actionVariant="primary"
      isSubmitting={busy}
      isSubmitDisabled={inScope.length === 0}
      returnFocusFallbackRef={returnFocusFallbackRef}
      onClose={onClose}
      onSubmit={() => {
        const given = normalizePolicyReason(reason);
        if (!given) {
          setReasonError(t("policies.giveTheReasonForThisApproval"));
          return;
        }
        const effectiveFrom = utcTodayIso();
        void run((target) => ({
          kind: "approve", reason: given, effectiveFrom, singleOperator: own.has(target.id),
          expectedDraftEdits: draftEdits.get(target.id),
        }));
      }}
    />
  );
}
