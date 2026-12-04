import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import type { ISODateString } from "@astryxdesign/core/Calendar";
import { Code } from "@astryxdesign/core/Code";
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
import { fieldStatus, useServerError, type FieldProblem } from "../ui/feedback";
import type { ReviewDraft } from "./evidenceRequestTransport";
import ManualEvidenceDetails from "./ManualEvidenceDetails";
import type { ManualEvidence } from "./manualEvidenceTransport";
import { isControlDate } from "./transport";

export default function EvidenceRequestReviewForm({ access, evidence, busy, error, onCancel, onConfirm, onAuthFailure }: {
  access: WorkspaceAccess;
  evidence: ManualEvidence;
  busy: boolean;
  error: string;
  onCancel: () => void;
  onConfirm: (draft: ReviewDraft) => void;
  onAuthFailure: (error?: ApiError) => void;
}) {
  const headingId = useId();
  const heading = useRef<HTMLHeadingElement>(null);
  const reasonInput = useRef<HTMLTextAreaElement>(null);
  const [decision, setDecision] = useState<ReviewDraft["kind"]>();
  const [reason, setReason] = useState("");
  const [assigneeMemberId, setAssignee] = useState("");
  const [returned, setReturned] = useState<ReadonlySet<string>>(() => new Set());
  const [prompt, setPrompt] = useState("");
  const [dueOn, setDueOn] = useState<ISODateString>();
  const [problem, setProblem] = useState<FieldProblem<"reason" | "assignee" | "prompt" | "dueOn"> | null>(null);
  const serverError = useServerError(error, problem);

  useLayoutEffect(() => {
    (decision ? reasonInput.current : heading.current)?.focus();
  }, [decision]);

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!decision || busy) return;
    const normalizedReason = trimProgramText(reason);
    const normalizedPrompt = trimProgramText(prompt);
    if (!normalizedReason || normalizedReason.includes("\0") || [...normalizedReason].length > 2000) {
      setProblem({ field: "reason", message: "Enter a reason of up to 2,000 characters." });
    } else if (decision === "accepted") {
      setProblem(null);
      serverError.submitted();
      onConfirm({ kind: decision, reason: normalizedReason });
    } else if (!returned.has(assigneeMemberId)) setProblem({ field: "assignee", message: "Select an active operator." });
    else if (!normalizedPrompt || normalizedPrompt.includes("\0") || [...normalizedPrompt].length > 2000) {
      setProblem({ field: "prompt", message: "Enter a request of up to 2,000 characters." });
    } else if (!isControlDate(dueOn)) setProblem({ field: "dueOn", message: "Enter a valid UTC due date." });
    else {
      setProblem(null);
      serverError.submitted();
      onConfirm({ kind: decision, reason: normalizedReason, followUp: { assigneeMemberId, prompt: normalizedPrompt, dueOn } });
    }
  }

  return (
    <VStack as="section" aria-labelledby={headingId} gap={3}>
      <Heading level={4} id={headingId} ref={heading} tabIndex={-1}>Review submitted evidence</Heading>
      <VStack gap={1}>
        <Text as="p" weight="semibold">{evidence.title}</Text>
        <Text type="supporting">Custody record <Code>{evidence.id}</Code></Text>
        <ManualEvidenceDetails evidence={evidence} />
      </VStack>
      {!decision ? (
        <HStack gap={2} wrap="wrap">
          <Button label="Accept evidence" onClick={() => setDecision("accepted")} />
          <Button label="Request follow-up" onClick={() => setDecision("follow_up_requested")} />
          <Button label="Cancel" variant="ghost" onClick={onCancel} />
        </HStack>
      ) : (
        <form noValidate onSubmit={submit} onChange={serverError.edited}>
          <VStack gap={4} maxWidth="42rem">
            <TextArea ref={reasonInput} label="Review reason" value={reason} onChange={setReason} isRequired isDisabled={busy}
              status={fieldStatus(problem, "reason")} />
            {decision === "follow_up_requested" && (
              <VStack gap={4}>
                <AssignmentMemberSelector access={access} role="operator" label="Assignee" value={assigneeMemberId}
                  onChange={setAssignee} onReturnedIdsChange={setReturned} onAuthFailure={onAuthFailure} isRequired isDisabled={busy}
                  status={fieldStatus(problem, "assignee")} />
                <TextArea label="Evidence requested" value={prompt} onChange={setPrompt} isRequired isDisabled={busy}
                  status={fieldStatus(problem, "prompt")} />
                <DateInput label="Due date (UTC)" presentation="native" value={dueOn} onChange={setDueOn} isRequired isDisabled={busy}
                  status={fieldStatus(problem, "dueOn")} />
              </VStack>
            )}
            {serverError.shown && <Banner status="error" role="alert" title={serverError.shown} />}
            <HStack gap={2} wrap="wrap">
              <Button type="submit" label={decision === "accepted" ? "Record acceptance" : "Send follow-up"} variant="primary" isLoading={busy} />
              <Button label="Back to review options" variant="ghost" isDisabled={busy}
                onClick={() => { setProblem(null); setDecision(undefined); }} />
              <Button label="Cancel" variant="ghost" isDisabled={busy} onClick={onCancel} />
            </HStack>
          </VStack>
        </form>
      )}
    </VStack>
  );
}
