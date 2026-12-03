import { Button } from "@astryxdesign/core/Button";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { VStack } from "@astryxdesign/core/VStack";
import { useId, useLayoutEffect, useRef, useState, type FormEvent } from "react";
import PolicyRevisionView from "./PolicyRevisionView";
import { normalizePolicyReason, type PolicyReview, type PolicyRevision } from "./transport";

type DecisionProps = { revision: PolicyRevision; busy: boolean; error: string; onCancel: () => void };

export function PolicyReviewForm({ revision, busy, error, onSave, onCancel }: DecisionProps & { onSave: (review: PolicyReview) => void }) {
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
    if (!normalized) setValidation("Enter a review reason of up to 2,000 characters.");
    else {
      setValidation("");
      onSave({ decision, reason: normalized });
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
      <Heading level={3} id={headingId} ref={heading} tabIndex={-1}>Confirm policy publication</Heading>
      <Text as="p" type="supporting">Revision {revision.revision} will become the latest published policy in this workspace.</Text>
      <PolicyRevisionView revision={revision} />
      {error && <Text as="p" role="alert">{error}</Text>}
      <HStack gap={2} wrap="wrap">
        <Button label="Confirm publication" variant="primary" isLoading={busy} onClick={onPublish} />
        <Button label="Cancel" variant="ghost" isDisabled={busy} onClick={onCancel} />
      </HStack>
    </VStack>
  );
}
