import { Button } from "@astryxdesign/core/Button";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { TextArea } from "@astryxdesign/core/TextArea";
import { useQueryClient } from "@tanstack/react-query";
import { useEffect, useMemo, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { isAuthError, isNotFoundError, type ApiError } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import { useActionToast } from "../ui/feedback";
import { Actions } from "../ui/layout";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { Region } from "../ui/Region";
import { feedbackSelectionKey, isValidFeedbackText } from "./helpers";
import { invalidateIso27001ReadinessForEngagement } from "./queries";
import { recordAuditEngagementFeedback } from "./transport";
import { EngagementApiError, type DispositionSelection, type RecordedDisposition } from "./types";
import { useStableRequestId } from "./useStableRequestId";

type FeedbackDrawer = "disposition" | "follow_up" | null;

type SharedProps = {
  access: WorkspaceAccess;
  engagementId: string;
  selection: DispositionSelection;
  onCommitted: () => void;
  onEngagementMissing: () => void;
  onAuthFailure: (error?: ApiError) => void;
};

function useReviewerFeedbackController({
  access,
  engagementId,
  selection,
  onCommitted,
  onEngagementMissing,
  onAuthFailure,
}: SharedProps) {
  const toast = useActionToast();
  const queryClient = useQueryClient();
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
  const item = feedbackSelectionKey(selection);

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
        withRequestTimeout(signal),
      );
      if (signal.aborted) return;
      // Retire committed form immediately before awaiting GET refresh.
      dispositionToken.rotateRequestId();
      closeDisposition();
      toast.done("Disposition recorded.");
      void invalidateIso27001ReadinessForEngagement(queryClient, access);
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
        withRequestTimeout(signal),
      );
      if (signal.aborted) return;
      // Retire committed form immediately before awaiting GET refresh.
      followUpToken.rotateRequestId();
      closeFollowUp();
      toast.done("Follow-up opened.");
      void invalidateIso27001ReadinessForEngagement(queryClient, access);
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

  return {
    activeDrawer,
    setActiveDrawer,
    disposition,
    setDisposition,
    rationale,
    setRationale,
    dispositionBusy,
    dispositionError,
    setDispositionError,
    prompt,
    setPrompt,
    followUpBusy,
    followUpError,
    setFollowUpError,
    closeDisposition,
    closeFollowUp,
    submitDisposition,
    submitFollowUp,
  };
}

function ReviewerFeedbackDrawers({
  controller,
  dispositionSubtitle,
  followUpSubtitle,
}: {
  controller: ReturnType<typeof useReviewerFeedbackController>;
  dispositionSubtitle: string;
  followUpSubtitle: string;
}) {
  return (
    <>
      <FormDrawer
        title="Record disposition"
        subtitle={dispositionSubtitle}
        isOpen={controller.activeDrawer === "disposition"}
        onClose={controller.closeDisposition}
        onSubmit={() => void controller.submitDisposition()}
        submitLabel="Record disposition"
        isSubmitting={controller.dispositionBusy}
        isDirty={controller.disposition !== "accepted" || controller.rationale.trim().length > 0}
        disabledReason={!isValidFeedbackText(controller.rationale) ? "Add a rationale before recording a disposition." : undefined}
        error={controller.dispositionError || undefined}
      >
        <RadioList
          label="Disposition"
          value={controller.disposition}
          onChange={(value) => {
            if (value === "accepted" || value === "follow_up_requested" || value === "exception_noted") {
              controller.setDisposition(value);
            }
          }}
          isDisabled={controller.dispositionBusy}
          isRequired
        >
          <RadioListItem label="Accepted" value="accepted" />
          <RadioListItem label="Follow-up requested" value="follow_up_requested" />
          <RadioListItem label="Exception noted" value="exception_noted" />
        </RadioList>
        <TextArea
          label="Disposition rationale"
          description="Up to 2,000 characters."
          value={controller.rationale}
          onChange={controller.setRationale}
          isRequired
          isDisabled={controller.dispositionBusy}
          rows={4}
        />
      </FormDrawer>

      <FormDrawer
        title="Open follow-up question"
        subtitle={followUpSubtitle}
        isOpen={controller.activeDrawer === "follow_up"}
        onClose={controller.closeFollowUp}
        onSubmit={() => void controller.submitFollowUp()}
        submitLabel="Open follow-up"
        isSubmitting={controller.followUpBusy}
        isDirty={controller.prompt.trim().length > 0}
        disabledReason={!isValidFeedbackText(controller.prompt) ? "Enter a question before opening a follow-up." : undefined}
        error={controller.followUpError || undefined}
      >
        <TextArea
          label="Follow-up prompt"
          description="Request clarification from the operator on this selected item."
          value={controller.prompt}
          onChange={controller.setPrompt}
          isRequired
          isDisabled={controller.followUpBusy}
          hasAutoFocus
          rows={4}
        />
      </FormDrawer>
    </>
  );
}

/**
 * Inline reviewer disposition and follow-up controls + drawers for ISO 27001 Statement of Applicability
 * versions and frozen Risk Assessment Snapshots, without duplicating the page-level reviewer feedback heading.
 */
export function ReviewerFeedbackActions({
  subjectLabel,
  buttonVariant = "secondary",
  ...props
}: SharedProps & {
  subjectLabel?: string;
  buttonVariant?: "secondary" | "ghost";
}) {
  const controller = useReviewerFeedbackController(props);
  const dispositionSubtitle = subjectLabel
    ? `Tracked separately from organisational status for ${subjectLabel}.`
    : "Tracked separately from organisational status and bound to this selected record.";
  const followUpSubtitle = subjectLabel
    ? `Ask the operator for clarification on ${subjectLabel}.`
    : "Ask the operator for clarification on this selected item.";

  return (
    <>
      <Button
        label="Record disposition"
        aria-label={subjectLabel ? `Record disposition for ${subjectLabel}` : undefined}
        variant={buttonVariant}
        onClick={() => {
          controller.setDispositionError("");
          controller.setActiveDrawer("disposition");
        }}
      />
      <Button
        label="Open follow-up"
        aria-label={subjectLabel ? `Open follow-up for ${subjectLabel}` : undefined}
        variant={buttonVariant}
        onClick={() => {
          controller.setFollowUpError("");
          controller.setActiveDrawer("follow_up");
        }}
      />
      <ReviewerFeedbackDrawers
        controller={controller}
        dispositionSubtitle={dispositionSubtitle}
        followUpSubtitle={followUpSubtitle}
      />
    </>
  );
}

export function ReviewerFeedbackForms({
  headingLevel = 3,
  ...props
}: SharedProps & {
  headingLevel?: 2 | 3;
}) {
  const controller = useReviewerFeedbackController(props);

  const recordButton = (
    <Button
      label="Record disposition"
      variant="secondary"
      onClick={() => {
        controller.setDispositionError("");
        controller.setActiveDrawer("disposition");
      }}
    />
  );
  const followUpButton = (
    <Button
      label="Open follow-up"
      variant="secondary"
      onClick={() => {
        controller.setFollowUpError("");
        controller.setActiveDrawer("follow_up");
      }}
    />
  );

  return (
    <Region
      title="Reviewer feedback"
      headingId="reviewer-feedback-heading"
      level={headingLevel}
      description="Record a disposition or open a follow-up question on the selected item."
      actions={(
        <Actions stretchBelow="narrow">
          {recordButton}
          {followUpButton}
        </Actions>
      )}
    >
      <ReviewerFeedbackDrawers
        controller={controller}
        dispositionSubtitle="Tracked separately from automated check outcomes and bound to this pinned revision."
        followUpSubtitle="Ask the operator for clarification on this selected item."
      />
    </Region>
  );
}
