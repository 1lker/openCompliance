import { Button } from "@astryxdesign/core/Button";
import { HStack } from "@astryxdesign/core/HStack";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { TextArea } from "@astryxdesign/core/TextArea";
import { VStack } from "@astryxdesign/core/VStack";
import { useEffect, useMemo, useRef, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { useIsNarrow } from "../my-work/useIsNarrow";
import { useActionToast } from "../ui/feedback";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { Region } from "../ui/Region";
import { isAuthError, isNotFoundError, isValidFeedbackText, selectionKey } from "./helpers";
import { recordAuditEngagementFeedback } from "./transport";
import { EngagementApiError, type AuditSelection, type RecordedDisposition } from "./types";
import { useStableRequestId } from "./useStableRequestId";

type FeedbackDrawer = "disposition" | "follow_up" | null;

export function ReviewerFeedbackForms({
  access,
  engagementId,
  selection,
  headingLevel = 3,
  onCommitted,
  onEngagementMissing,
  onAuthFailure,
}: {
  access: WorkspaceAccess;
  engagementId: string;
  selection: AuditSelection;
  headingLevel?: 2 | 3;
  onCommitted: () => void;
  onEngagementMissing: () => void;
  onAuthFailure: (error?: ApiError) => void;
}) {
  const narrow = useIsNarrow();
  const toast = useActionToast();
  const [activeDrawer, setActiveDrawer] = useState<FeedbackDrawer>(null);

  const [disposition, setDisposition] = useState<RecordedDisposition>("accepted");
  const [rationale, setRationale] = useState("");
  const [dispositionBusy, setDispositionBusy] = useState(false);
  const [dispositionError, setDispositionError] = useState("");

  const [prompt, setPrompt] = useState("");
  const [followUpBusy, setFollowUpBusy] = useState(false);
  const [followUpError, setFollowUpError] = useState("");

  const controllerRef = useRef<AbortController | null>(null);
  const dispositionPending = useRef(false);
  const followUpPending = useRef(false);
  // The forms start over for another item, not when the engagement is read again after a commit.
  const item = selectionKey(selection);

  useEffect(() => {
    setActiveDrawer(null);
    setDisposition("accepted");
    setRationale("");
    setDispositionError("");
    setPrompt("");
    setFollowUpError("");
    const controller = new AbortController();
    controllerRef.current = controller;
    return () => controller.abort();
  }, [engagementId, item]);

  const dispositionKey = useMemo(
    () =>
      JSON.stringify({
        workspaceId: access.workspaceId,
        memberId: access.memberId,
        engagementId,
        action: "disposition",
        selection,
        disposition,
        rationale: rationale.trim(),
      }),
    [access.memberId, access.workspaceId, disposition, engagementId, rationale, selection],
  );
  const dispositionToken = useStableRequestId(dispositionKey);

  const followUpKey = useMemo(
    () =>
      JSON.stringify({
        workspaceId: access.workspaceId,
        memberId: access.memberId,
        engagementId,
        action: "follow_up",
        selection,
        prompt: prompt.trim(),
      }),
    [access.memberId, access.workspaceId, engagementId, prompt, selection],
  );
  const followUpToken = useStableRequestId(followUpKey);

  function closeDisposition() {
    setActiveDrawer(null);
    setDisposition("accepted");
    setRationale("");
    setDispositionError("");
  }

  function closeFollowUp() {
    setActiveDrawer(null);
    setPrompt("");
    setFollowUpError("");
  }

  async function submitDisposition() {
    const signal = controllerRef.current?.signal;
    if (!signal || signal.aborted || dispositionPending.current || !isValidFeedbackText(rationale)) return;

    dispositionPending.current = true;
    setDispositionBusy(true);
    setDispositionError("");
    const requestId = dispositionToken.getRequestId("disp");

    try {
      await recordAuditEngagementFeedback(
        engagementId,
        {
          workspaceId: access.workspaceId,
          memberId: access.memberId,
          requestId,
          action: "disposition",
          selection,
          disposition,
          rationale: rationale.trim(),
        },
        AbortSignal.any([signal, AbortSignal.timeout(10_000)]),
      );
      if (signal.aborted) return;
      // Retire committed form immediately before awaiting GET refresh.
      dispositionToken.rotateRequestId();
      closeDisposition();
      toast.done("Disposition recorded.");
      onCommitted();
    } catch (error: unknown) {
      if (signal.aborted) return;
      if (isAuthError(error)) {
        onAuthFailure(error);
        return;
      }
      if (isNotFoundError(error)) {
        onEngagementMissing();
        return;
      }
      if (error instanceof EngagementApiError && error.code === "request_id_reused") {
        dispositionToken.rotateRequestId();
        setDispositionError("This request ID conflicted with a prior submission. Submit again to retry.");
      } else {
        setDispositionError("Could not record disposition. Try again.");
      }
    } finally {
      dispositionPending.current = false;
      if (!signal.aborted) setDispositionBusy(false);
    }
  }

  async function submitFollowUp() {
    const signal = controllerRef.current?.signal;
    if (!signal || signal.aborted || followUpPending.current || !isValidFeedbackText(prompt)) return;

    followUpPending.current = true;
    setFollowUpBusy(true);
    setFollowUpError("");
    const requestId = followUpToken.getRequestId("fup");

    try {
      await recordAuditEngagementFeedback(
        engagementId,
        {
          workspaceId: access.workspaceId,
          memberId: access.memberId,
          requestId,
          action: "follow_up",
          selection,
          prompt: prompt.trim(),
        },
        AbortSignal.any([signal, AbortSignal.timeout(10_000)]),
      );
      if (signal.aborted) return;
      // Retire committed form immediately before awaiting GET refresh.
      followUpToken.rotateRequestId();
      closeFollowUp();
      toast.done("Follow-up opened.");
      onCommitted();
    } catch (error: unknown) {
      if (signal.aborted) return;
      if (isAuthError(error)) {
        onAuthFailure(error);
        return;
      }
      if (isNotFoundError(error)) {
        onEngagementMissing();
        return;
      }
      if (error instanceof EngagementApiError && error.code === "request_id_reused") {
        followUpToken.rotateRequestId();
        setFollowUpError("This request ID conflicted with a prior submission. Submit again to retry.");
      } else {
        setFollowUpError("Could not open follow-up. Try again.");
      }
    } finally {
      followUpPending.current = false;
      if (!signal.aborted) setFollowUpBusy(false);
    }
  }

  const recordButton = (
    <Button
      label="Record disposition"
      variant="secondary"
      width={narrow ? "100%" : undefined}
      onClick={() => {
        setDispositionError("");
        setActiveDrawer("disposition");
      }}
    />
  );
  const followUpButton = (
    <Button
      label="Open follow-up"
      variant="secondary"
      width={narrow ? "100%" : undefined}
      onClick={() => {
        setFollowUpError("");
        setActiveDrawer("follow_up");
      }}
    />
  );

  return (
    <Region
      title="Reviewer feedback"
      headingId="reviewer-feedback-heading"
      level={headingLevel}
      description="Record a disposition or open a follow-up question on the selected item."
      actions={!narrow ? (
        <HStack gap={2} wrap="wrap">
          {recordButton}
          {followUpButton}
        </HStack>
      ) : undefined}
    >
      {narrow && (
        <VStack gap={2}>
          {recordButton}
          {followUpButton}
        </VStack>
      )}

      <FormDrawer
        title="Record disposition"
        subtitle="Tracked separately from automated check outcomes and bound to this pinned revision."
        isOpen={activeDrawer === "disposition"}
        onClose={closeDisposition}
        onSubmit={() => void submitDisposition()}
        submitLabel="Record disposition"
        isSubmitting={dispositionBusy}
        isDirty={disposition !== "accepted" || rationale.trim().length > 0}
        disabledReason={!isValidFeedbackText(rationale) ? "Add a rationale before recording a disposition." : undefined}
        error={dispositionError || undefined}
      >
        <RadioList
          label="Disposition"
          value={disposition}
          onChange={(value) => {
            if (value === "accepted" || value === "follow_up_requested" || value === "exception_noted") {
              setDisposition(value);
            }
          }}
          isDisabled={dispositionBusy}
          isRequired
        >
          <RadioListItem label="Accepted" value="accepted" />
          <RadioListItem label="Follow-up requested" value="follow_up_requested" />
          <RadioListItem label="Exception noted" value="exception_noted" />
        </RadioList>
        <TextArea
          label="Disposition rationale"
          description="Up to 2,000 characters."
          value={rationale}
          onChange={setRationale}
          isRequired
          isDisabled={dispositionBusy}
          rows={4}
        />
      </FormDrawer>

      <FormDrawer
        title="Open follow-up question"
        subtitle="Ask the operator for clarification on this selected item."
        isOpen={activeDrawer === "follow_up"}
        onClose={closeFollowUp}
        onSubmit={() => void submitFollowUp()}
        submitLabel="Open follow-up"
        isSubmitting={followUpBusy}
        isDirty={prompt.trim().length > 0}
        disabledReason={!isValidFeedbackText(prompt) ? "Enter a question before opening a follow-up." : undefined}
        error={followUpError || undefined}
      >
        <TextArea
          label="Follow-up prompt"
          description="Request clarification from the operator on this selected item."
          value={prompt}
          onChange={setPrompt}
          isRequired
          isDisabled={followUpBusy}
          hasAutoFocus
          rows={4}
        />
      </FormDrawer>
    </Region>
  );
}
