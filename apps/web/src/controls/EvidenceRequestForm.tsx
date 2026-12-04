import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import type { ISODateString } from "@astryxdesign/core/Calendar";
import { DateInput } from "@astryxdesign/core/DateInput";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { VStack } from "@astryxdesign/core/VStack";
import { useId, useLayoutEffect, useRef, useState, type FormEvent } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { AssignmentMemberSelector } from "../assignment-members/AssignmentMemberSelector";
import { trimProgramText } from "../program-scope/transport";
import type { RequestDraft } from "./evidenceRequestTransport";
import { isControlDate, type Control } from "./transport";

export default function EvidenceRequestForm({ access, control, busy, error, onCancel, onSend, onAuthFailure }: {
  access: WorkspaceAccess;
  control: Control;
  busy: boolean;
  error: string;
  onCancel: () => void;
  onSend: (draft: RequestDraft) => void;
  onAuthFailure: (error?: ApiError) => void;
}) {
  const headingId = useId();
  const heading = useRef<HTMLHeadingElement>(null);
  const [assigneeMemberId, setAssignee] = useState("");
  const [returned, setReturned] = useState<ReadonlySet<string>>(() => new Set());
  const [prompt, setPrompt] = useState("");
  const [dueOn, setDueOn] = useState<ISODateString>();
  const [validation, setValidation] = useState("");

  useLayoutEffect(() => { heading.current?.focus(); }, []);

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (busy) return;
    const text = trimProgramText(prompt);
    if (!returned.has(assigneeMemberId)) setValidation("Select an active operator.");
    else if (!text || text.includes("\0") || [...text].length > 2000) setValidation("Enter a request of up to 2,000 characters.");
    else if (!isControlDate(dueOn)) setValidation("Enter a valid UTC due date.");
    else {
      setValidation("");
      onSend({ assigneeMemberId, prompt: text, dueOn });
    }
  }

  return (
    <VStack as="section" aria-labelledby={headingId} gap={3}>
      <Heading level={4} id={headingId} ref={heading} tabIndex={-1}>Request evidence</Heading>
      <Text as="p" type="supporting">{control.title} · Revision {control.revision}</Text>
      <form noValidate onSubmit={submit}>
        <VStack gap={4} maxWidth="42rem">
          <AssignmentMemberSelector access={access} role="operator" label="Assignee" value={assigneeMemberId}
            onChange={setAssignee} onReturnedIdsChange={setReturned} onAuthFailure={onAuthFailure} isRequired isDisabled={busy} />
          <TextArea label="Evidence requested" value={prompt} onChange={setPrompt} isRequired isDisabled={busy} />
          <DateInput label="Due date (UTC)" presentation="native" value={dueOn} onChange={setDueOn} isRequired isDisabled={busy} />
          {(validation || error) && <Banner status="error" role="alert" title={validation || error} />}
          <HStack gap={2} wrap="wrap">
            <Button type="submit" label="Send request" variant="primary" isLoading={busy} />
            <Button type="button" label="Cancel" variant="ghost" isDisabled={busy} onClick={onCancel} />
          </HStack>
        </VStack>
      </form>
    </VStack>
  );
}
