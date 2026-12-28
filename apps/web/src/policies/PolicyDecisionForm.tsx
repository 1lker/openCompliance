import { useTranslation } from "react-i18next";
import { formatNumber } from "../i18n";
import { formatInlineCount } from "../i18n/policiesRisksChecks";
import { Text } from "@astryxdesign/core/Text";
import type { ISODateString } from "@astryxdesign/core/Calendar";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { TextArea } from "@astryxdesign/core/TextArea";
import { useEffect, useRef, useState } from "react";
import { DateField } from "../ui/DateField";
import { ConfirmDialog } from "../ui/overlay/Dialogs";
import { FieldPair, FormSection } from "../ui/forms/FormSection";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { ContentStack } from "../ui/layout";
import { utcTodayIso, validatePolicyDecisionDates } from "./dates";
import { OutdatedTextNotice } from "./PolicyTextLanguage";
import PlaceholderRefusal from "./PlaceholderRefusal";
import { TrustCenterEffect } from "./trustCenterEffect";
import { normalizePolicyReason, type Policy, type PolicyReview, type PolicyRevision } from "./transport";
import { TEXT_MAX } from "../shared/limits";

type DecisionProps = { policy: Policy; revision: PolicyRevision; busy: boolean; error: string; onCancel: () => void };
type Errors = { decision?: string; reason?: string; effectiveFrom?: string; nextReviewOn?: string };

const DISMISS_CONFIRM_CODES = new Set([
  "effective_date_before_scheduled_revision",
  "invalid_request",
  "revision_already_reviewed",
  "revision_changed",
]);

export function PolicyReviewForm({ policy, revision, busy, error, errorCode, refusal, onSave, onCancel, memberId }: DecisionProps & {
  memberId: string;
  onSave: (review: PolicyReview) => void;
  errorCode?: string;
  /** The placeholders the server listed when it refused to approve the revision. */
  refusal?: string[];
}) {
  const { t } = useTranslation("policies-risks-checks");
  const signers = revision.participants?.some((p) => p.duty === "signatory");
  const others = revision.participants?.some((p) => p.duty === "approver" && p.person.id !== memberId && !p.decision);
  const deferPublication = signers || others;
  const authoredByMember = revision.createdByMemberId === memberId;
  const editedByMember = revision.editedByMemberIds?.includes(memberId) ?? false;
  const own = authoredByMember || editedByMember;
  const [defaultEffectiveFrom] = useState<ISODateString>(() => utcTodayIso());
  const [decision, setDecision] = useState<PolicyReview["decision"]>();
  const [reason, setReason] = useState("");
  const [effectiveFrom, setEffectiveFrom] = useState<ISODateString | undefined>(defaultEffectiveFrom);
  const [nextReviewOn, setNextReviewOn] = useState<ISODateString>();
  const [effectiveRejected, setEffectiveRejected] = useState(false);
  const [nextReviewRejected, setNextReviewRejected] = useState(false);
  const [confirming, setConfirming] = useState(false);
  const [confirmFailed, setConfirmFailed] = useState(false);
  const [errors, setErrors] = useState<Errors>({});
  const wasBusy = useRef(false);

  const normalized = normalizePolicyReason(reason);
  const approving = decision === "approved";

  useEffect(() => {
    if (refusal || (errorCode && DISMISS_CONFIRM_CODES.has(errorCode))) {
      setConfirming(false);
      setConfirmFailed(false);
    }
  }, [refusal, errorCode]);

  useEffect(() => {
    if (wasBusy.current && !busy && confirming && error) {
      if (errorCode && DISMISS_CONFIRM_CODES.has(errorCode)) {
        setConfirming(false);
        setConfirmFailed(false);
      } else {
        setConfirmFailed(true);
      }
    }
    wasBusy.current = busy;
  }, [busy, confirming, error, errorCode]);

  function submit() {
    const found: Errors = {};
    if (!decision) found.decision = t("policies.chooseApproveOrRequestChanges");
    if (!normalized) found.reason = reason.trim() ? t("policies.reviewReasonLimit", { limit: formatNumber(TEXT_MAX) }) : t("policies.enterAReviewReason");
    if (approving && !deferPublication) {
      const checked = validatePolicyDecisionDates(effectiveFrom, nextReviewOn);
      if (checked.effectiveFromError) found.effectiveFrom = checked.effectiveFromError;
      if (checked.nextReviewOnError) found.nextReviewOn = checked.nextReviewOnError;
      if (effectiveRejected) found.effectiveFrom = t("policies.enterAValidEffectiveDate");
      if (nextReviewRejected) found.nextReviewOn = t("policies.invalidNextReview");
    }
    setErrors(found);
    if (!decision || !normalized || Object.keys(found).length > 0) return;
    if (approving && own) {
      setConfirmFailed(false);
      setConfirming(true);
      return;
    }
    onSave(approving && !deferPublication && effectiveFrom
      ? {
          decision,
          reason: normalized,
          effectiveFrom,
          nextReviewOn: nextReviewOn ?? null,
          singleOperator: false,
        }
      : { decision, reason: normalized });
  }

  const confirmOpen = confirming && approving && own;

  return (
    <>
      <FormDrawer title={t("policies.reviewRevision")} subtitle={t("policies.numberedRevision", { value: formatInlineCount(revision.revision) })}
        submitLabel={t("policies.recordReview")} isSubmitting={busy} error={confirmOpen ? "" : error} onSubmit={submit} onClose={onCancel}
        isDirty={decision !== undefined || reason !== "" || effectiveFrom !== defaultEffectiveFrom || nextReviewOn !== undefined}>
        {refusal && (
          <PlaceholderRefusal placeholders={refusal} subject="revision" isOpen={false}
            description={t("policies.unresolvedDraftHint")} />
        )}
        <OutdatedTextNotice revision={revision} />
        <ContentStack>
        <RadioList label={t("policies.decision")} value={decision ?? ""} isDisabled={busy}
          status={errors.decision ? { type: "error", message: errors.decision } : undefined}
          onChange={(value) => {
            const next = value as PolicyReview["decision"];
            setDecision(next);
            if (next !== "approved") {
              setEffectiveRejected(false);
              setNextReviewRejected(false);
            }
            setErrors((current) => ({
              ...current,
              decision: undefined,
              ...(next !== "approved" ? { effectiveFrom: undefined, nextReviewOn: undefined } : {}),
            }));
          }}>
          <RadioListItem value="approved" label={t("policies.approve")} align="first-line" />
          <RadioListItem value="changes_requested" label={t("policies.requestChanges")} align="first-line" />
        </RadioList>
        <TextArea label={t("policies.reviewReason")} value={reason} isDisabled={busy}
          onChange={(value) => { setReason(value); setErrors((current) => ({ ...current, reason: undefined })); }}
          onBlur={() => { if (!normalized) setErrors((current) => ({ ...current, reason: t("policies.reviewReasonLimit", { limit: formatNumber(TEXT_MAX) }) })); }}
          status={errors.reason ? { type: "error", message: errors.reason } : undefined} />
        {decision === "approved" && deferPublication && (
          <Text as="p" color="secondary">{signers
            ? t("policies.signatureRequestsHint")
            : t("policies.theLastApproverSetsTheEffectiveDate")}</Text>
        )}
        {approving && deferPublication && <TrustCenterEffect policy={policy} />}
        </ContentStack>
        {decision === "approved" && !deferPublication && (
          <FormSection title={t("schedule")}>
            <FieldPair>
            <DateField label={t("policies.effectiveFrom")} labelTooltip={t("policies.approvalDateHint")}
              value={effectiveFrom} isDisabled={busy}
              onChange={(value) => { setEffectiveFrom(value); setErrors((current) => ({ ...current, effectiveFrom: undefined, nextReviewOn: undefined })); }}
              onEntryErrorChange={(entry) => setEffectiveRejected(entry !== null)}
              status={errors.effectiveFrom ? { type: "error", message: errors.effectiveFrom } : undefined} />
            <DateField label={t("policies.nextReview")} isOptional labelTooltip={t("policies.defaultReviewHint")}
              value={nextReviewOn}
              onChange={(value) => { setNextReviewOn(value); setErrors((current) => ({ ...current, nextReviewOn: undefined })); }}
              onEntryErrorChange={(entry) => setNextReviewRejected(entry !== null)} isDisabled={busy}
              status={errors.nextReviewOn ? { type: "error", message: errors.nextReviewOn } : undefined} />
            </FieldPair>
            <TrustCenterEffect policy={policy} />
          </FormSection>
        )}
      </FormDrawer>
      <ConfirmDialog
        isOpen={confirmOpen}
        onClose={() => { setConfirming(false); setConfirmFailed(false); }}
        title={t("policies.confirmOwnApproval", { title: revision.title })}
        description={
          !authoredByMember && editedByMember
            ? t("policies.ownEditWarning", { revision: formatInlineCount(revision.revision) })
            : t("policies.ownDraftWarning", { revision: formatInlineCount(revision.revision) })
        }
        error={confirmFailed ? error : undefined}
        actionLabel={confirmFailed && error ? t("policies.retryApproval") : t("policies.approveRevision")}
        actionVariant="primary"
        isBusy={busy}
        onConfirm={() => {
          if (!normalized || busy) return;
          if (deferPublication) {
            onSave({ decision: "approved", reason: normalized, singleOperator: true });
            return;
          }
          const checked = validatePolicyDecisionDates(effectiveFrom, nextReviewOn);
          if (checked.effectiveFromError || checked.nextReviewOnError || !effectiveFrom) {
            setConfirming(false);
            setConfirmFailed(false);
            setErrors((current) => ({
              ...current,
              effectiveFrom: checked.effectiveFromError,
              nextReviewOn: checked.nextReviewOnError,
            }));
            return;
          }
          setConfirmFailed(false);
          onSave({
            decision: "approved",
            reason: normalized,
            effectiveFrom,
            nextReviewOn: nextReviewOn ?? null,
            singleOperator: true,
          });
        }}
      />
    </>
  );
}

export function PolicyPublishConfirmation({ policy, revision, busy, error, onPublish, onCancel }: DecisionProps & { onPublish: () => void }) {
  const { t } = useTranslation("policies-risks-checks");
  return (
    <ConfirmDialog
      title={t("policies.confirmRevision", { value: formatInlineCount(revision.revision) })}
      description={policy.trustCenter ? (
        <>
          <Text as="p" color="secondary">{t("policies.revisionEffect", { value: formatInlineCount(revision.revision) })}</Text>
          <TrustCenterEffect policy={policy} />
        </>
      ) : t("policies.revisionEffect", { value: formatInlineCount(revision.revision) })}
      actionLabel={t("policies.putInForce")}
      actionVariant="primary"
      isBusy={busy}
      error={error || undefined}
      onClose={onCancel}
      onConfirm={onPublish}
    />
  );
}
