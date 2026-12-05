import type { ISODateString } from "@astryxdesign/core/Calendar";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { VStack } from "@astryxdesign/core/VStack";
import { useState } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { AssignmentMemberSelector } from "../assignment-members/AssignmentMemberSelector";
import { trimProgramText } from "../program-scope/transport";
import { DateField } from "../ui/DateField";
import { useServerError } from "../ui/feedback";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { firstProblem } from "./formProblems";
import { WrittenText } from "../ui/WrittenText";
import { RequestHistory, SubmittedBy } from "./EvidenceRequestFacts";
import type { EvidenceRequest, ReviewDraft } from "./evidenceRequestTransport";
import ManualEvidenceDetails from "./ManualEvidenceDetails";
import { isControlDate } from "./transport";

type Decision = ReviewDraft["kind"];

const OPENING_DECISION: Decision = "accepted";

export default function EvidenceRequestReviewForm({ access, request, busy, error, onCancel, onConfirm, onAuthFailure }: {
  access: WorkspaceAccess;
  request: EvidenceRequest;
  busy: boolean;
  error: string;
  onCancel: () => void;
  onConfirm: (draft: ReviewDraft) => void;
  onAuthFailure: (error?: ApiError) => void;
}) {
  const [decision, setDecision] = useState<Decision>(OPENING_DECISION);
  const [reason, setReason] = useState("");
  const [assigneeMemberId, setAssignee] = useState("");
  const [returned, setReturned] = useState<ReadonlySet<string>>(() => new Set());
  const [prompt, setPrompt] = useState("");
  const [dueOn, setDueOn] = useState<ISODateString>();
  const [problems, setProblems] = useState<Partial<Record<"reason" | "assignee" | "prompt" | "dueOn", string>>>({});
  const serverError = useServerError(error, firstProblem(problems));
  const submission = request.submission;
  if (!submission) return null;
  const { evidence } = submission;

  function submit() {
    const normalizedReason = trimProgramText(reason);
    const normalizedPrompt = trimProgramText(prompt);
    const next: typeof problems = {};
    if (!normalizedReason || normalizedReason.includes("\0") || [...normalizedReason].length > 2000) {
      next.reason = "Enter a reason of up to 2,000 characters.";
    }
    if (decision === "follow_up_requested") {
      if (!returned.has(assigneeMemberId)) next.assignee = "Select an active operator.";
      if (!normalizedPrompt || normalizedPrompt.includes("\0") || [...normalizedPrompt].length > 2000) {
        next.prompt = "Enter a request of up to 2,000 characters.";
      }
      if (!isControlDate(dueOn)) next.dueOn = "Enter a valid UTC due date.";
    }
    setProblems(next);
    if (Object.keys(next).length) return;
    serverError.submitted();
    if (decision === "follow_up_requested" && dueOn) {
      onConfirm({ kind: decision, reason: normalizedReason, followUp: { assigneeMemberId, prompt: normalizedPrompt, dueOn } });
    } else if (decision !== "follow_up_requested") onConfirm({ kind: decision, reason: normalizedReason });
  }

  const status = (key: keyof typeof problems) => problems[key] ? { type: "error" as const, message: problems[key] } : undefined;
  return (
    <FormDrawer title="Review evidence" subtitle={`${request.controlTitle} · Revision ${request.controlRevision}`}
      onClose={onCancel} onSubmit={submit} submitLabel="Record review" isSubmitting={busy}
      isDirty={decision !== OPENING_DECISION || Boolean(reason || prompt || assigneeMemberId || dueOn)} error={serverError.shown} onFormChange={serverError.edited}>
      <VStack gap={1}>
        <WrittenText as="p" type="supporting">{request.prompt}</WrittenText>
        <Text as="p" weight="semibold">{evidence.title}</Text>
        <SubmittedBy submission={submission} />
        <ManualEvidenceDetails evidence={evidence} file={submission.document} canDownload={access.role === "operator"} />
      </VStack>
      <RequestHistory request={request} canDownload={access.role === "operator"} />
      <RadioList label="Decision" value={decision} isDisabled={busy}
        onChange={(value) => { setDecision(value as Decision); setProblems({}); }}>
        <RadioListItem value="accepted" label="Accept evidence" />
        <RadioListItem value="returned" label="Return for changes" description="The assignee submits again; this submission stays in the history." />
        <RadioListItem value="rejected" label="Reject evidence" description="The request closes without evidence." />
        <RadioListItem value="follow_up_requested" label="Accept and request follow-up" />
      </RadioList>
      <TextArea label="Review reason" value={reason} onChange={setReason} status={status("reason")} isDisabled={busy} />
      {decision === "follow_up_requested" && (
        <>
          <AssignmentMemberSelector access={access} role="operator" label="Assignee" value={assigneeMemberId}
            onChange={setAssignee} onReturnedIdsChange={setReturned} onAuthFailure={onAuthFailure} status={status("assignee")}
            isDisabled={busy} width="100%" />
          <TextArea label="Evidence requested" value={prompt} onChange={setPrompt} status={status("prompt")} isDisabled={busy} />
          <DateField label="Due date (UTC)" value={dueOn} onChange={setDueOn} status={status("dueOn")} isDisabled={busy} />
        </>
      )}
    </FormDrawer>
  );
}
