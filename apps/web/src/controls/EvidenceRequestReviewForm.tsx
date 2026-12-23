import { useTranslation } from "react-i18next";
import { formatCount } from "../ui/format";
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
import { PrecheckNotes, useSubmissionPrecheck } from "../evidence-documents/PrecheckNote";
import { useServerError } from "../ui/feedback";
import { TightStack } from "../ui/layout";
import { ConfirmDialog } from "../ui/overlay/Dialogs";
import { FieldPair, FormSection } from "../ui/forms/FormSection";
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
import { reachesSection } from "../workspace-session/capabilities";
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
  const { t } = useTranslation("controls-frameworks");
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
  const precheck = useSubmissionPrecheck(access, request);
  if (!submission) return null;
  const { evidence } = submission;
  const isSelfReview = submission.submittedByMemberId === access.memberId;

  function submit() {
    const normalizedReason = trimProgramText(reason);
    const normalizedPrompt = trimProgramText(prompt);
    const next: typeof problems = {};
    if (!decision) {
      next.decision = t("chooseAReviewDecision");
    }
    if (!isValidText(normalizedReason, TEXT_MAX)) {
      next.reason = t("enterAReasonOfUpTo1Characters", { value: formatCount(TEXT_MAX) });
    }
    if (decision === "follow_up_requested") {
      if (!returned.has(assigneeMemberId)) next.assignee = t("selectAnActiveOperatorOrParticipant");
      if (!isValidText(normalizedPrompt, TEXT_MAX)) {
        next.prompt = t("enterARequestOfUpTo1Characters", { value: formatCount(TEXT_MAX) });
      }
      if (!isControlDate(dueOn)) next.dueOn = t("enterAValidUTCDueDate");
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
      <FormDrawer title={t("reviewEvidence")} subtitle={t("itemWithRevision", { value: request.controlTitle, second: request.controlRevision })} size="wide"
        onClose={onCancel} onSubmit={submit} submitLabel={t("recordReview")} isSubmitting={busy}
        isDirty={decision !== null || Boolean(reason || prompt || assigneeMemberId || dueOn)} error={serverError.shown} onFormChange={serverError.edited}>
        <FormSection title={t("submission")}>
        <TightStack>
          <WrittenText as="p" color="secondary">{request.prompt}</WrittenText>
          <Text as="p" weight="semibold">{evidence.title}</Text>
          <SubmittedBy submission={submission} />
          <ManualEvidenceDetails
            evidence={evidence}
            file={submission.document}
            canDownload={reachesSection(access, "evidenceDocuments")}
            showReceiptDetails
            hideControlRevision
          />
        </TightStack>
        <RequestHistory request={request} canDownload={reachesSection(access, "evidenceDocuments")} level={3} />
        </FormSection>
        {(precheck.notes.length > 0 || precheck.isFailed) && (
          <FormSection title={t("evidence-connectors:evidence.precheck.title")}>
            <PrecheckNotes {...precheck} isBrief />
          </FormSection>
        )}
        <FormSection title={t("review")}>
        <RadioList
          label={t("decision")}
          value={decision ?? ""}
          isRequired
          isDisabled={busy}
          status={status("decision")}
          onChange={(value) => { setDecision(value as Decision); setProblems({}); }}
        >
          <RadioListItem value="accepted" label={t("acceptEvidence")} />
          <RadioListItem value="returned" label={t("returnForChanges")} description={t("theAssigneeSubmitsAgainThisSubmissionStaysIn")} />
          <RadioListItem value="rejected" label={t("rejectEvidence")} description={t("theRequestClosesWithoutEvidence")} />
          <RadioListItem value="follow_up_requested" label={t("acceptAndRequestFollowUp")} />
        </RadioList>
        <TextArea label={t("reviewReason")} value={reason} onChange={setReason} status={status("reason")} isDisabled={busy} />
        </FormSection>
        {decision === "follow_up_requested" && (
          <FormSection title={t("followUpRequest")}>
            <TextArea label={t("evidenceRequested")} value={prompt} onChange={setPrompt} status={status("prompt")} isDisabled={busy} />
            <FieldPair>
            <PersonPicker access={access} roles={ASSIGNABLE_ROLES} capability={ASSIGNABLE_OPERATOR_CAPABILITY}
              reach={ASSIGNABLE_OPERATOR_REACH} label={t("assignee")} value={assigneeMemberId}
              onChange={setAssignee} onReturnedIdsChange={setReturned} onAuthFailure={onAuthFailure} status={status("assignee")}
              isDisabled={busy} />
            <DateField label={t("dueDateUTC")} value={dueOn} onChange={setDueOn} status={status("dueOn")} isDisabled={busy} />
            </FieldPair>
          </FormSection>
        )}
      </FormDrawer>
      <OverlayPresence value={pendingSelfAccept}>
        {(draft) => (
          <ConfirmDialog
            title={t("acceptYourOwnEvidence")}
            description={t("youSubmittedThisEvidenceRecordingYourOwnAcceptance")}
            actionLabel={t("acceptEvidence")}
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
