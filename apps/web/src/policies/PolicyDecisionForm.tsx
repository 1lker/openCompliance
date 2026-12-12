import type { ISODateString } from "@astryxdesign/core/Calendar";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { useEffect, useRef, useState } from "react";
import { DateField } from "../ui/DateField";
import { ConfirmDialog } from "../ui/overlay/Dialogs";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { localTodayIso, validatePolicyDecisionDates } from "./dates";
import PlaceholderRefusal from "./PlaceholderRefusal";
import { normalizePolicyReason, type PolicyReview, type PolicyRevision } from "./transport";

type DecisionProps = { revision: PolicyRevision; busy: boolean; error: string; onCancel: () => void };
type Errors = { decision?: string; reason?: string; effectiveFrom?: string; nextReviewOn?: string };

const DISMISS_CONFIRM_CODES = new Set([
  "effective_date_before_scheduled_revision",
  "invalid_request",
]);

export function PolicyReviewForm({ revision, busy, error, errorCode, refusal, onSave, onCancel, memberId }: DecisionProps & {
  memberId: string;
  onSave: (review: PolicyReview) => void;
  errorCode?: string;
  /** The placeholders the server listed when it refused to approve the revision. */
  refusal?: string[];
}) {
  const authoredByMember = revision.createdByMemberId === memberId;
  const editedByMember = revision.editedByMemberIds?.includes(memberId) ?? false;
  const own = authoredByMember || editedByMember;
  const [defaultEffectiveFrom] = useState<ISODateString>(() => localTodayIso());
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
  const disabledReason = !decision
    ? "Choose approve or request changes."
    : !normalized
      ? (reason.trim() ? "Enter a review reason of up to 2,000 characters." : "Enter a review reason.")
      : approving && effectiveRejected
        ? "Enter a valid effective date."
        : approving && !effectiveFrom
          ? "Choose the date this revision takes effect."
          : approving && nextReviewRejected
            ? "Enter a valid next review date, or clear it."
            : undefined;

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
    if (!decision) found.decision = "Choose approve or request changes.";
    if (!normalized) found.reason = "Enter a review reason of up to 2,000 characters.";
    let serverEffective: ISODateString | undefined;
    if (approving) {
      const checked = validatePolicyDecisionDates(effectiveFrom, nextReviewOn);
      if (checked.effectiveFromError) found.effectiveFrom = checked.effectiveFromError;
      if (checked.nextReviewOnError) found.nextReviewOn = checked.nextReviewOnError;
      serverEffective = checked.serverEffective;
    }
    setErrors(found);
    if (disabledReason || !decision || !normalized || Object.keys(found).length > 0) return;
    if (approving && own) {
      setConfirmFailed(false);
      setConfirming(true);
      return;
    }
    onSave(approving && serverEffective
      ? {
          decision,
          reason: normalized,
          effectiveFrom: serverEffective,
          nextReviewOn: nextReviewOn ?? null,
          singleOperator: false,
        }
      : { decision, reason: normalized });
  }

  const confirmOpen = confirming && approving && own;

  return (
    <>
      <FormDrawer title="Review revision" subtitle={`Records a decision on revision ${revision.revision}`} size="wide"
        submitLabel="Record review" isSubmitting={busy} error={confirmOpen ? "" : error} disabledReason={disabledReason} onSubmit={submit} onClose={onCancel}
        isDirty={decision !== undefined || reason !== "" || effectiveFrom !== defaultEffectiveFrom || nextReviewOn !== undefined}>
        {refusal && (
          <PlaceholderRefusal placeholders={refusal} subject="revision" isOpen={false}
            description="It cannot be approved until each one is replaced in the draft. A request for changes can still be recorded." />
        )}
        <RadioList label="Decision" value={decision ?? ""} isDisabled={busy}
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
          <RadioListItem value="approved" label="Approve" description="The revision can take effect on a date you choose." align="first-line" />
          <RadioListItem value="changes_requested" label="Request changes" description="The author writes a new revision." align="first-line" />
        </RadioList>
        <TextArea label="Review reason" value={reason} isDisabled={busy}
          onChange={(value) => { setReason(value); setErrors((current) => ({ ...current, reason: undefined })); }}
          onBlur={() => { if (!normalized) setErrors((current) => ({ ...current, reason: "Enter a review reason of up to 2,000 characters." })); }}
          status={errors.reason ? { type: "error", message: errors.reason } : undefined} />
        {decision === "approved" && (
          <>
            <DateField label="Effective from" description="Today or later. The earlier revision stays in force until this date."
              value={effectiveFrom} isDisabled={busy}
              onChange={(value) => { setEffectiveFrom(value); setErrors((current) => ({ ...current, effectiveFrom: undefined, nextReviewOn: undefined })); }}
              onEntryErrorChange={(entry) => setEffectiveRejected(entry !== null)}
              status={errors.effectiveFrom ? { type: "error", message: errors.effectiveFrom } : undefined} />
            <DateField label="Next review" isOptional description="Leave empty to use the policy review interval, if one is set."
              value={nextReviewOn}
              onChange={(value) => { setNextReviewOn(value); setErrors((current) => ({ ...current, nextReviewOn: undefined })); }}
              onEntryErrorChange={(entry) => setNextReviewRejected(entry !== null)} isDisabled={busy}
              status={errors.nextReviewOn ? { type: "error", message: errors.nextReviewOn } : undefined} />
          </>
        )}
      </FormDrawer>
      <ConfirmDialog
        isOpen={confirmOpen}
        onClose={() => { setConfirming(false); setConfirmFailed(false); }}
        title={`Approve your own revision of ${revision.title}?`}
        description={
          !authoredByMember && editedByMember
            ? `You edited revision ${revision.revision}. Approving without an independent approver marks it as a single-operator approval in every view and export, and cannot be undone.`
            : `You wrote revision ${revision.revision}. Approving without an independent approver marks it as a single-operator approval in every view and export, and cannot be undone.`
        }
        error={confirmFailed ? error : undefined}
        actionLabel={confirmFailed && error ? "Retry approval" : "Approve revision"}
        actionVariant="primary"
        isBusy={busy}
        onConfirm={() => {
          if (!normalized || busy) return;
          const checked = validatePolicyDecisionDates(effectiveFrom, nextReviewOn);
          if (checked.effectiveFromError || checked.nextReviewOnError || !checked.serverEffective) {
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
            effectiveFrom: checked.serverEffective,
            nextReviewOn: nextReviewOn ?? null,
            singleOperator: true,
          });
        }}
      />
    </>
  );
}

export function PolicyPublishConfirmation({ revision, busy, error, onPublish, onCancel }: DecisionProps & { onPublish: () => void }) {
  return (
    <FormDrawer title="Schedule revision" subtitle={`Puts revision ${revision.revision} in force`}
      submitLabel="Put in force" isSubmitting={busy} isDirty={false} error={error} onSubmit={onPublish} onClose={onCancel}>
      <Text as="p">
        Revision {revision.revision} takes effect today and replaces the revision in force.
      </Text>
    </FormDrawer>
  );
}
