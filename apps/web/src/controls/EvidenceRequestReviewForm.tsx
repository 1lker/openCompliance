import type { ISODateString } from "@astryxdesign/core/Calendar";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { useState } from "react";
import type { WorkspaceAccess } from "../api";
import type { ApiError } from "../shared/apiError";
import { isValidText, trimProgramText } from "../shared/decoders";
import { TEXT_MAX } from "../shared/limits";
import { DateField } from "../ui/DateField";
import { useServerError } from "../ui/feedback";
import { TightStack } from "../ui/layout";
import { ConfirmDialog } from "../ui/overlay/Dialogs";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { PersonPicker } from "../ui/pickers/PersonPicker";
import { WrittenText } from "../ui/WrittenText";
import { RequestHistory, SubmittedBy } from "./EvidenceRequestFacts";
import {
  ASSIGNABLE_OPERATOR_CAPABILITY,
  ASSIGNABLE_OPERATOR_REACH,
  ASSIGNABLE_ROLES,
} from "./evidenceRequestRoles";
import type { EvidenceRequest, ReviewDraft } from "./evidenceRequestTransport";
import { firstProblem } from "./formProblems";
import ManualEvidenceDetails from "./ManualEvidenceDetails";
import { isControlDate } from "./transport";

type Decision = ReviewDraft["kind"];

export default function EvidenceRequestReviewForm({ access, request, busy, error, onCancel, onConfirm, onAuthFailure }: {
  access: WorkspaceAccess;
  request: EvidenceRequest;
  busy: boolean;
  error: string;
  onCancel: () => void;
  onConfirm: (draft: ReviewDraft) => void;
  onAuthFailure: (error?: ApiError) => void;
}) {
  const [decision, setDecision] = useState<Decision | null>(null);
  const [pendingSelfAccept, setPendingSelfAccept] = useState<ReviewDraft | null>(null);
  const [reason, setReason] = useState("");
  const [assigneeMemberId, setAssignee] = useState("");
  const [returned, setReturned] = useState<ReadonlySet<string>>(() => new Set());
  const [prompt, setPrompt] = useState("");
  const [dueOn, setDueOn] = useState<ISODateString>();
  const [problems, setProblems] = useState<Partial<Record<"decision" | "reason" | "assignee" | "prompt" | "dueOn", string>>>({});
  const serverError = useServerError(error, firstProblem(problems));
  const submission = request.submission;
  if (!submission) return null;
  const { evidence } = submission;
  const isSelfReview = submission.submittedByMemberId === access.memberId;

  function submit() {
    const normalizedReason = trimProgramText(reason);
    const normalizedPrompt = trimProgramText(prompt);
    const next: typeof problems = {};
    if (!decision) {
      next.decision = "Choose a review decision.";
    }
    if (!isValidText(normalizedReason, TEXT_MAX)) {
      next.reason = `Enter a reason of up to ${TEXT_MAX.toLocaleString("en")} characters.`;
    }
    if (decision === "follow_up_requested") {
      if (!returned.has(assigneeMemberId)) next.assignee = "Select an active operator or participant.";
      if (!isValidText(normalizedPrompt, TEXT_MAX)) {
        next.prompt = `Enter a request of up to ${TEXT_MAX.toLocaleString("en")} characters.`;
      }
      if (!isControlDate(dueOn)) next.dueOn = "Enter a valid UTC due date.";
    }
    setProblems(next);
    if (Object.keys(next).length || !decision) return;
    serverError.submitted();
    const draft: ReviewDraft = decision === "follow_up_requested" && dueOn
      ? { kind: decision, reason: normalizedReason, followUp: { assigneeMemberId, prompt: normalizedPrompt, dueOn } }
      : { kind: decision as Exclude<Decision, "follow_up_requested">, reason: normalizedReason };
    if (isSelfReview && (decision === "accepted" || decision === "follow_up_requested")) {
      setPendingSelfAccept(draft);
      return;
    }
    onConfirm(draft);
  }

  const status = (key: keyof typeof problems) => problems[key] ? { type: "error" as const, message: problems[key] } : undefined;
  return (
    <>
      <FormDrawer title="Review evidence" subtitle={`${request.controlTitle} (Revision ${request.controlRevision})`} size="wide"
        onClose={onCancel} onSubmit={submit} submitLabel="Record review" isSubmitting={busy}
        isDirty={decision !== null || Boolean(reason || prompt || assigneeMemberId || dueOn)} error={serverError.shown} onFormChange={serverError.edited}>
        <TightStack>
          <WrittenText as="p" color="secondary">{request.prompt}</WrittenText>
          <Text as="p" weight="semibold">{evidence.title}</Text>
          <SubmittedBy submission={submission} />
          <ManualEvidenceDetails
            evidence={evidence}
            file={submission.document}
            canDownload={access.role === "operator"}
            showReceiptDetails
            hideControlRevision
          />
        </TightStack>
        <RequestHistory request={request} canDownload={access.role === "operator"} level={3} />
        <RadioList
          label="Decision"
          value={decision ?? ""}
          isRequired
          isDisabled={busy}
          status={status("decision")}
          onChange={(value) => { setDecision(value as Decision); setProblems({}); }}
        >
          <RadioListItem value="accepted" label="Accept evidence" />
          <RadioListItem value="returned" label="Return for changes" description="The assignee submits again; this submission stays in the history." />
          <RadioListItem value="rejected" label="Reject evidence" description="The request closes without evidence." />
          <RadioListItem value="follow_up_requested" label="Accept and request follow-up" />
        </RadioList>
        <TextArea label="Review reason" value={reason} onChange={setReason} status={status("reason")} isDisabled={busy} />
        {decision === "follow_up_requested" && (
          <>
            <PersonPicker access={access} roles={ASSIGNABLE_ROLES} capability={ASSIGNABLE_OPERATOR_CAPABILITY}
              reach={ASSIGNABLE_OPERATOR_REACH} label="Assignee" value={assigneeMemberId}
              onChange={setAssignee} onReturnedIdsChange={setReturned} onAuthFailure={onAuthFailure} status={status("assignee")}
              isDisabled={busy} />
            <TextArea label="Evidence requested" value={prompt} onChange={setPrompt} status={status("prompt")} isDisabled={busy} />
            <DateField label="Due date (UTC)" value={dueOn} onChange={setDueOn} status={status("dueOn")} isDisabled={busy} />
          </>
        )}
      </FormDrawer>
      <OverlayPresence value={pendingSelfAccept}>
        {(draft) => (
          <ConfirmDialog
            title="Accept your own evidence?"
            description="You submitted this evidence. Recording your own acceptance is flagged as not independent in the audit trail. Continue anyway?"
            actionLabel="Accept evidence"
            actionVariant="primary"
            isBusy={busy}
            onClose={() => setPendingSelfAccept(null)}
            onConfirm={() => {
              setPendingSelfAccept(null);
              onConfirm(draft);
            }}
          />
        )}
      </OverlayPresence>
    </>
  );
}
