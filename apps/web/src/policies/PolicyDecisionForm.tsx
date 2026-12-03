import { Button } from "@astryxdesign/core/Button";
import type { ISODateString } from "@astryxdesign/core/Calendar";
import { CheckboxInput } from "@astryxdesign/core/CheckboxInput";
import { DateInput } from "@astryxdesign/core/DateInput";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { VStack } from "@astryxdesign/core/VStack";
import { useId, useLayoutEffect, useRef, useState, type FormEvent } from "react";
import PolicyRevisionView from "./PolicyRevisionView";
import { normalizePolicyReason, type PolicyReview, type PolicyRevision } from "./transport";

type DecisionProps = { revision: PolicyRevision; busy: boolean; error: string; onCancel: () => void };

export function PolicyReviewForm({ revision, busy, error, onSave, onCancel, memberId }: DecisionProps & {
  memberId: string; onSave: (review: PolicyReview) => void;
}) {
  const own = revision.createdByMemberId === memberId;
  const [effectiveFrom, setEffectiveFrom] = useState<ISODateString>();
  const [nextReviewOn, setNextReviewOn] = useState<ISODateString>();
  const [singleOperator, setSingleOperator] = useState(false);
  const headingId = useId();
  const heading = useRef<HTMLHeadingElement>(null);
  const reasonInput = useRef<HTMLTextAreaElement>(null);
  const [decision, setDecision] = useState<PolicyReview["decision"]>();
  const [reason, setReason] = useState("");
  const [validation, setValidation] = useState("");
  useLayoutEffect(() => { (decision ? reasonInput.current : heading.current)?.focus(); }, [decision]);

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!decision || busy) return;
    const normalized = normalizePolicyReason(reason);
    const approving = decision === "approved";
    if (!normalized) setValidation("Enter a review reason of up to 2,000 characters.");
    else if (approving && !effectiveFrom) setValidation("Choose the date this revision takes effect.");
    else if (approving && own && !singleOperator) setValidation("You wrote this revision. Ask another operator to approve it, or confirm a single-operator approval.");
    else {
      setValidation("");
      onSave(approving ? { decision, reason: normalized, effectiveFrom, nextReviewOn: nextReviewOn ?? null, singleOperator }
        : { decision, reason: normalized });
    }
  }

  return (
    <VStack as="section" aria-labelledby={headingId} gap={4}>
      <Heading level={3} id={headingId} ref={heading} tabIndex={-1}>Review policy revision</Heading>
      <PolicyRevisionView revision={revision} />
      <form noValidate onSubmit={submit}>
        <VStack gap={3} maxWidth="48rem">
          <HStack gap={2} wrap="wrap">
            <Button label="Approve revision" aria-pressed={decision === "approved"} isDisabled={busy}
              variant={decision === "approved" ? "primary" : "secondary"} onClick={() => setDecision("approved")} />
            <Button label="Request changes" aria-pressed={decision === "changes_requested"} isDisabled={busy}
              variant={decision === "changes_requested" ? "primary" : "secondary"} onClick={() => setDecision("changes_requested")} />
          </HStack>
          {decision && <TextArea ref={reasonInput} label="Review reason" value={reason} onChange={setReason} isDisabled={busy} isRequired />}
          {decision === "approved" && (
            <>
              <DateInput label="Effective from" description="UTC, today or later. The earlier revision stays in force until this date."
                presentation="native" value={effectiveFrom} onChange={setEffectiveFrom} isRequired isDisabled={busy} />
              <DateInput label="Next review" description="UTC. Leave empty to use the policy review interval, if one is set."
                presentation="native" value={nextReviewOn} onChange={setNextReviewOn} isDisabled={busy} />
              {own && (
                <CheckboxInput label="Approve without an independent approver"
                  description="The revision is marked as approved by its author in every view and export."
                  value={singleOperator} onChange={setSingleOperator} isDisabled={busy} />
              )}
            </>
          )}
          {(validation || error) && <Text as="p" role="alert">{validation || error}</Text>}
          <HStack gap={2} wrap="wrap">
            {decision && <Button type="submit" label="Record review" variant="primary" isLoading={busy} />}
            <Button label="Cancel" variant="ghost" isDisabled={busy} onClick={onCancel} />
          </HStack>
        </VStack>
      </form>
    </VStack>
  );
}

export function PolicyPublishConfirmation({ revision, busy, error, onPublish, onCancel }: DecisionProps & { onPublish: () => void }) {
  const headingId = useId();
  const heading = useRef<HTMLHeadingElement>(null);
  useLayoutEffect(() => { heading.current?.focus(); }, []);

  return (
    <VStack as="section" aria-labelledby={headingId} gap={4}>
      <Heading level={3} id={headingId} ref={heading} tabIndex={-1}>Confirm policy schedule</Heading>
      <Text as="p" type="supporting">Revision {revision.revision} takes effect today (UTC) and replaces the revision in force.</Text>
      <PolicyRevisionView revision={revision} />
      {error && <Text as="p" role="alert">{error}</Text>}
      <HStack gap={2} wrap="wrap">
        <Button label="Put in force today" variant="primary" isLoading={busy} onClick={onPublish} />
        <Button label="Cancel" variant="ghost" isDisabled={busy} onClick={onCancel} />
      </HStack>
    </VStack>
  );
}
