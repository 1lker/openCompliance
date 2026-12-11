import { Button } from "@astryxdesign/core/Button";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { TextArea } from "@astryxdesign/core/TextArea";
import { useQueryClient } from "@tanstack/react-query";
import { useEffect, useMemo, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { isAuthError, isNotFoundError, type ApiError } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import { useActionToast } from "../ui/feedback";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { feedbackSelectionKey, isValidFeedbackText } from "./helpers";
import { invalidateIso27001ReadinessForEngagement } from "./queries";
import { recordAuditEngagementFeedback } from "./transport";
import {
  EngagementApiError,
  type AuditSelection,
  type DispositionSelection,
  type RecordedDisposition,
} from "./types";
import { useStableRequestId } from "./useStableRequestId";

export type FeedbackDrawerKind = "disposition" | "follow_up" | null;

type SharedFeedbackProps = {
  access: WorkspaceAccess;
  engagementId: string;
  selection: DispositionSelection;
  onCommitted: (kind?: Exclude<FeedbackDrawerKind, null>, disposition?: RecordedDisposition) => void;
  onEngagementMissing: () => void;
  onAuthFailure: (error?: ApiError) => void;
};

/**
 * Controlled sibling `FormDrawer`s for recording a reviewer disposition or opening a follow-up
 * question on a pinned check, external report, policy version, dated acknowledgement roster,
 * ISO 27001 Statement of Applicability, or frozen risk assessment snapshot.
 */
export function ReviewerFeedbackDrawers({
  access,
  engagementId,
  selection,
  selectionLabel,
  activeDrawer,
  onClose,
  onCommitted,
  onEngagementMissing,
  onAuthFailure,
}: SharedFeedbackProps & {
  selectionLabel?: string;
  activeDrawer: FeedbackDrawerKind;
  onClose: () => void;
}) {
  const toast = useActionToast();
  const queryClient = useQueryClient();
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
    setDisposition("accepted");
    setRationale("");
    setDispositionError("");
    setPrompt("");
    setFollowUpError("");
    const controller = new AbortController();
    controllerRef.current = controller;
    return () => controller.abort();
  }, [engagementId, item]);

  useEffect(() => {
    if (activeDrawer === "disposition") setDispositionError("");
    if (activeDrawer === "follow_up") setFollowUpError("");
  }, [activeDrawer]);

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
    setDisposition("accepted");
    setRationale("");
    setDispositionError("");
    onClose();
  }

  function closeFollowUp() {
    setPrompt("");
    setFollowUpError("");
    onClose();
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
      onCommitted("disposition", disposition);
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
      onCommitted("follow_up");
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

  const isCheckOrReport = selection.kind === "check" || selection.kind === "report";
  const dispositionSubtitle = selectionLabel
    ? `Bound to ${selectionLabel}.`
    : isCheckOrReport
      ? "Tracked separately from automated check outcomes and bound to this pinned revision."
      : "Bound to this pinned evidence record.";
  const followUpSubtitle = selectionLabel
    ? `Ask the operator for clarification on ${selectionLabel}.`
    : "Ask the operator for clarification on this selected item.";

  return (
    <>
      <FormDrawer
        title="Record disposition"
        subtitle={dispositionSubtitle}
        size="wide"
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
        subtitle={followUpSubtitle}
        size="wide"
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
    </>
  );
}

/**
 * Inline reviewer disposition and follow-up controls + drawers for ISO 27001 Statement of Applicability
 * versions and frozen Risk Assessment Snapshots, without duplicating the page-level reviewer feedback heading.
 */
export function ReviewerFeedbackActions({
  access,
  engagementId,
  selection,
  subjectLabel,
  buttonVariant = "secondary",
  onCommitted,
  onEngagementMissing,
  onAuthFailure,
}: SharedFeedbackProps & {
  subjectLabel?: string;
  buttonVariant?: "secondary" | "ghost";
}) {
  const [activeDrawer, setActiveDrawer] = useState<FeedbackDrawerKind>(null);
  const item = feedbackSelectionKey(selection);

  useEffect(() => {
    setActiveDrawer(null);
  }, [engagementId, item]);

  return (
    <>
      <Button
        label="Record disposition"
        aria-label={subjectLabel ? `Record disposition for ${subjectLabel}` : undefined}
        variant={buttonVariant}
        onClick={() => setActiveDrawer("disposition")}
      />
      <Button
        label="Open follow-up"
        aria-label={subjectLabel ? `Open follow-up for ${subjectLabel}` : undefined}
        variant={buttonVariant}
        onClick={() => setActiveDrawer("follow_up")}
      />
      <ReviewerFeedbackDrawers
        access={access}
        engagementId={engagementId}
        selection={selection}
        selectionLabel={subjectLabel}
        activeDrawer={activeDrawer}
        onClose={() => setActiveDrawer(null)}
        onCommitted={onCommitted}
        onEngagementMissing={onEngagementMissing}
        onAuthFailure={onAuthFailure}
      />
    </>
  );
}

export function ReviewerFeedbackForms({
  access,
  engagementId,
  selection,
  selectionLabel,
  closeSignal,
  onOpenDrawer,
  onOpenMode,
  onCommitted,
  onEngagementMissing,
  onAuthFailure,
}: {
  access: WorkspaceAccess;
  engagementId: string;
  selection: AuditSelection;
  selectionLabel?: string;
  closeSignal?: number;
  onOpenDrawer?: () => void;
  onOpenMode?: (mode: Exclude<FeedbackDrawerKind, null>) => void;
  onCommitted: (kind?: Exclude<FeedbackDrawerKind, null>, disposition?: RecordedDisposition) => void;
  onEngagementMissing: () => void;
  onAuthFailure: (error?: ApiError) => void;
}) {
  const [activeDrawer, setActiveDrawer] = useState<FeedbackDrawerKind>(null);
  const item = feedbackSelectionKey(selection);

  useEffect(() => {
    setActiveDrawer(null);
  }, [engagementId, item]);

  useEffect(() => {
    if (closeSignal) setActiveDrawer(null);
  }, [closeSignal]);

  function openDrawer(kind: Exclude<FeedbackDrawerKind, null>) {
    if (onOpenMode) {
      onOpenMode(kind);
      return;
    }
    onOpenDrawer?.();
    setActiveDrawer(kind);
  }

  return (
    <>
      <Button
        label="Record disposition"
        variant="primary"
        onClick={() => openDrawer("disposition")}
      />
      <Button
        label="Open follow-up"
        variant="secondary"
        onClick={() => openDrawer("follow_up")}
      />
      {!onOpenMode && (
        <ReviewerFeedbackDrawers
          access={access}
          engagementId={engagementId}
          selection={selection}
          selectionLabel={selectionLabel}
          activeDrawer={activeDrawer}
          onClose={() => setActiveDrawer(null)}
          onCommitted={onCommitted}
          onEngagementMissing={onEngagementMissing}
          onAuthFailure={onAuthFailure}
        />
      )}
    </>
  );
}
