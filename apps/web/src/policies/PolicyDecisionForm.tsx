import { CheckboxInput } from "@astryxdesign/core/CheckboxInput";
import type { ISODateString } from "@astryxdesign/core/Calendar";
import { DateInput } from "@astryxdesign/core/DateInput";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { useState } from "react";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { dateInputFormat } from "./dates";
import PlaceholderRefusal from "./PlaceholderRefusal";
import { normalizePolicyReason, type PolicyReview, type PolicyRevision } from "./transport";

type DecisionProps = { revision: PolicyRevision; busy: boolean; error: string; onCancel: () => void };
type Errors = { decision?: string; reason?: string; effectiveFrom?: string; approver?: string };

export function PolicyReviewForm({ revision, busy, error, refusal, onSave, onCancel, memberId }: DecisionProps & {
  memberId: string; onSave: (review: PolicyReview) => void;
  /** The placeholders the server listed when it refused to approve the revision. */
  refusal?: string[];
}) {
  const own = revision.createdByMemberId === memberId;
  const [decision, setDecision] = useState<PolicyReview["decision"]>();
  const [reason, setReason] = useState("");
  const [effectiveFrom, setEffectiveFrom] = useState<ISODateString>();
  const [nextReviewOn, setNextReviewOn] = useState<ISODateString>();
  const [singleOperator, setSingleOperator] = useState(false);
  const [errors, setErrors] = useState<Errors>({});

  function submit() {
    const found: Errors = {};
    const normalized = normalizePolicyReason(reason);
    const approving = decision === "approved";
    if (!decision) found.decision = "Choose approve or request changes.";
    if (!normalized) found.reason = "Enter a review reason of up to 2,000 characters.";
    if (approving && !effectiveFrom) found.effectiveFrom = "Choose the date this revision takes effect.";
    if (approving && own && !singleOperator) {
      found.approver = "You wrote this revision. Ask another operator to approve it, or confirm a single-operator approval.";
    }
    setErrors(found);
    if (!decision || !normalized || Object.keys(found).length > 0) return;
    onSave(approving ? { decision, reason: normalized, effectiveFrom, nextReviewOn: nextReviewOn ?? null, singleOperator }
      : { decision, reason: normalized });
  }

  return (
    <FormDrawer title="Review revision" subtitle={`Records a decision on revision ${revision.revision}`}
      submitLabel="Record review" isSubmitting={busy} error={error} onSubmit={submit} onClose={onCancel}
      isDirty={decision !== undefined || reason !== "" || effectiveFrom !== undefined || nextReviewOn !== undefined || singleOperator}>
      {refusal && (
        <PlaceholderRefusal placeholders={refusal} subject="revision" isOpen={false}
          description="It cannot be approved until each one is replaced in a new draft revision. A request for changes can still be recorded." />
      )}
      <RadioList label="Decision" value={decision ?? ""} isDisabled={busy} width="100%"
        status={errors.decision ? { type: "error", message: errors.decision } : undefined}
        onChange={(value) => setDecision(value as PolicyReview["decision"])}>
        <RadioListItem value="approved" label="Approve" description="The revision can take effect on a date you choose." align="first-line" />
        <RadioListItem value="changes_requested" label="Request changes" description="The author writes a new revision." align="first-line" />
      </RadioList>
      <TextArea label="Review reason" value={reason} onChange={setReason} isDisabled={busy}
        status={errors.reason ? { type: "error", message: errors.reason } : undefined} />
      {decision === "approved" && (
        <>
          <DateInput label="Effective from" description="UTC, today or later. The earlier revision stays in force until this date."
            presentation="popover" format={dateInputFormat} value={effectiveFrom} onChange={setEffectiveFrom} isDisabled={busy}
            status={errors.effectiveFrom ? { type: "error", message: errors.effectiveFrom } : undefined} />
          <DateInput label="Next review" isOptional description="UTC. Leave empty to use the policy review interval, if one is set."
            presentation="popover" format={dateInputFormat} value={nextReviewOn} onChange={setNextReviewOn} isDisabled={busy} />
          {own && (
            <CheckboxInput label="Approve without an independent approver"
              description="The revision is marked as approved by its author in every view and export."
              value={singleOperator} onChange={setSingleOperator} isDisabled={busy}
              status={errors.approver ? { type: "error", message: errors.approver } : undefined} />
          )}
        </>
      )}
    </FormDrawer>
  );
}

export function PolicyPublishConfirmation({ revision, busy, error, onPublish, onCancel }: DecisionProps & { onPublish: () => void }) {
  return (
    <FormDrawer title="Schedule revision" subtitle={`Puts revision ${revision.revision} in force`}
      submitLabel="Put in force" isSubmitting={busy} isDirty={false} error={error} onSubmit={onPublish} onClose={onCancel}>
      <Text as="p">
        Revision {revision.revision} takes effect today (UTC) and replaces the revision in force.
      </Text>
    </FormDrawer>
  );
}
