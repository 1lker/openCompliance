import { formatCount } from "../ui/format";
import { useTranslation } from "react-i18next";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { TextArea } from "@astryxdesign/core/TextArea";
import { useQueryClient } from "@tanstack/react-query";
import { useEffect, useMemo, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { isAuthError, isNotFoundError, isRecordLevelForbiddenError, type ApiError } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import { useActionToast } from "../ui/feedback";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { feedbackSelectionKey, isValidFeedbackText } from "./helpers";
import { invalidateIso27001ReadinessForEngagement } from "./queries";
import { recordAuditEngagementFeedback } from "./transport";
import {
  EngagementApiError,
  type DispositionSelection,
  type RecordedDisposition,
} from "./types";
import { useStableRequestId } from "./useStableRequestId";
import { TEXT_MAX } from "../shared/limits";
import { codePointLength } from "../shared/decoders";
import { useMissingInput } from "../ui/forms/useMissingInput";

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
 * ISO 27001 Statement of Applicability, or frozen risk assessment snapshot. A disposition reaches nobody on the
 * team, so "Follow-up requested" goes on to the follow-up form with the rationale as its question.
 */
export function ReviewerFeedbackDrawers({
  access,
  engagementId,
  selection,
  selectionLabel,
  activeDrawer,
  onClose,
  onAskFollowUp,
  onCommitted,
  onEngagementMissing,
  onAuthFailure,
}: SharedFeedbackProps & {
  selectionLabel?: string;
  activeDrawer: FeedbackDrawerKind;
  onClose: () => void;
  /** Shows the follow-up form for the same selection. */
  onAskFollowUp: () => void;
}) {
  const { t: auditT } = useTranslation("audit-engagements");
  const toast = useActionToast();
  const queryClient = useQueryClient();
  const [disposition, setDisposition] = useState<RecordedDisposition | null>(null);
  const [rationale, setRationale] = useState("");
  const [dispositionBusy, setDispositionBusy] = useState(false);
  const [dispositionError, setDispositionError] = useState("");

  const [prompt, setPrompt] = useState("");
  // The follow-up form opened by a recorded "Follow-up requested", which nobody on the team has seen yet.
  const [followsDisposition, setFollowsDisposition] = useState(false);
  const [followUpBusy, setFollowUpBusy] = useState(false);
  const [followUpError, setFollowUpError] = useState("");

  // The control on the page that opened the forms: the follow-up form that comes after a disposition gives focus back
  // to it, because the button that opened that one went with the first form.
  const pageOpenerRef = useRef<HTMLElement | null>(null);
  const shownDrawerRef = useRef<FeedbackDrawerKind>(null);
  if (activeDrawer !== null && shownDrawerRef.current === null) {
    pageOpenerRef.current = document.activeElement instanceof HTMLElement ? document.activeElement : null;
  }
  useEffect(() => {
    shownDrawerRef.current = activeDrawer;
  }, [activeDrawer]);

  const controllerRef = useRef<AbortController | null>(null);
  const dispositionPending = useRef(false);
  const followUpPending = useRef(false);
  // The forms start over for another item, not when the engagement is read again after a commit.
  const item = feedbackSelectionKey(selection);

  useEffect(() => {
    setDisposition(null);
    setRationale("");
    setDispositionError("");
    setPrompt("");
    setFollowsDisposition(false);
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
    setDisposition(null);
    setRationale("");
    setDispositionError("");
    onClose();
  }

  function closeFollowUp() {
    setPrompt("");
    setFollowsDisposition(false);
    setFollowUpError("");
    onClose();
  }

  async function submitDisposition() {
    const signal = controllerRef.current?.signal;
    if (!signal || signal.aborted || dispositionPending.current || disposition === null || !isValidFeedbackText(rationale)) return;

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
      if (disposition === "follow_up_requested") {
        setPrompt(rationale.trim());
        setFollowsDisposition(true);
        onAskFollowUp();
      } else {
        toast.done(auditT("dispositionRecorded"));
      }
      void invalidateIso27001ReadinessForEngagement(queryClient, access);
      onCommitted("disposition", disposition);
    } catch (error: unknown) {
      if (signal.aborted) return;
      if (isRecordLevelForbiddenError(error)) {
        setDispositionError(
          error.code === "audit_record_withdrawn"
            ? auditT("accessToThisRecordHasBeenWithdrawn")
            : auditT("thisEngagementRequiresARedactedCopyBeforeADisposition"),
        );
        return;
      }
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
        setDispositionError(auditT("thisRequestIDConflictedWithAPriorSubmissionSubmit"));
      } else {
        setDispositionError(auditT("couldNotRecordDispositionTryAgain"));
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
      toast.done(auditT("followUpOpened"));
      void invalidateIso27001ReadinessForEngagement(queryClient, access);
      onCommitted("follow_up");
    } catch (error: unknown) {
      if (signal.aborted) return;
      if (isRecordLevelForbiddenError(error)) {
        setFollowUpError(
          error.code === "audit_record_withdrawn"
            ? auditT("accessToThisRecordHasBeenWithdrawn")
            : auditT("thisEngagementRequiresARedactedCopyBeforeAFollow"),
        );
        return;
      }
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
        setFollowUpError(auditT("thisRequestIDConflictedWithAPriorSubmissionSubmit"));
      } else {
        setFollowUpError(auditT("couldNotOpenFollowUpTryAgain"));
      }
    } finally {
      followUpPending.current = false;
      if (!signal.aborted) setFollowUpBusy(false);
    }
  }

  const isCheckOrReport = selection.kind === "check" || selection.kind === "report";
  const dispositionSubtitle = selectionLabel
    ? auditT("boundToSelectionLabel", { selectionLabel })
    : isCheckOrReport
      ? auditT("trackedSeparatelyFromAutomatedCheckOutcomesAndBoundTo")
      : auditT("boundToThisPinnedEvidenceRecord");
  const followUpSubtitle = selectionLabel
    ? auditT("askTheOperatorForClarificationOnSelectionLabel", { selectionLabel })
    : auditT("requestClarificationFromTheOperatorOnThisSelectedItem");

  const { showMissing: showMissingPrompt, missingStatus: promptStatus } = useMissingInput(
    codePointLength(prompt.trim()) > TEXT_MAX ? ["prompt", auditT("upToLimitCharacters", { limit: formatCount(TEXT_MAX) })]
      : !isValidFeedbackText(prompt) ? ["prompt", auditT("enterAQuestionBeforeOpeningAFollowUp")] : null, activeDrawer);
  const { showMissing: showMissingDisposition, missingStatus } = useMissingInput(disposition === null ? ["disposition", auditT("chooseADisposition")]
    : codePointLength(rationale.trim()) > TEXT_MAX ? ["rationale", auditT("upToLimitCharacters", { limit: formatCount(TEXT_MAX) })]
      : !isValidFeedbackText(rationale) ? ["rationale", auditT("addARationaleBeforeRecordingADisposition")] : null, activeDrawer);
  return (
    <>
      <FormDrawer
        title={auditT("recordDisposition")}
        subtitle={selectionLabel ? dispositionSubtitle : undefined}
        size="wide"
        isOpen={activeDrawer === "disposition"}
        onClose={closeDisposition}
        onSubmit={() => void submitDisposition()}
        submitLabel={auditT("recordDisposition")}
        isSubmitting={dispositionBusy}
        isDirty={disposition !== null || rationale.trim().length > 0}
        onMissing={showMissingDisposition}
        error={dispositionError || undefined}
      >
        <RadioList
          label={auditT("disposition")} status={missingStatus("disposition")}
          labelTooltip={selectionLabel ? undefined : dispositionSubtitle}
          value={disposition ?? ""}
          onChange={(value) => {
            if (value === "accepted" || value === "follow_up_requested" || value === "exception_noted") {
              setDisposition(value);
            }
          }}
          isDisabled={dispositionBusy}
          isRequired
        >
          <RadioListItem label={auditT("accepted")} value="accepted" />
          <RadioListItem label={auditT("followUpRequested")} description={auditT("followUpRequestedNext")} value="follow_up_requested" />
          <RadioListItem label={auditT("exceptionNoted")} value="exception_noted" />
        </RadioList>
        <TextArea
          label={auditT("dispositionRationale")} status={missingStatus("rationale")}
          labelTooltip={auditT("upToLimitCharacters", { limit: formatCount(TEXT_MAX) })}
          value={rationale}
          onChange={setRationale}
          maxLength={TEXT_MAX}
          isRequired
          isDisabled={dispositionBusy}
          rows={4}
        />
      </FormDrawer>

      <FormDrawer
        title={auditT("openFollowUpQuestion")}
        subtitle={selectionLabel ? dispositionSubtitle : undefined}
        size="wide"
        isOpen={activeDrawer === "follow_up"}
        returnFocusFallbackRef={pageOpenerRef}
        onClose={closeFollowUp}
        onSubmit={() => void submitFollowUp()}
        submitLabel={auditT("openFollowUp")}
        isSubmitting={followUpBusy}
        isDirty={prompt.trim().length > 0}
        onMissing={showMissingPrompt}
        error={followUpError || undefined}
      >
        {followsDisposition && <Banner status="info" title={auditT("dispositionRecordedTeamNotTold")} />}
        <TextArea
          label={auditT("followUpPrompt")} status={promptStatus("prompt")}
          labelTooltip={followUpSubtitle}
          value={prompt}
          onChange={setPrompt}
          maxLength={TEXT_MAX}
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
  const { t: auditT } = useTranslation("audit-engagements");
  const [activeDrawer, setActiveDrawer] = useState<FeedbackDrawerKind>(null);
  const item = feedbackSelectionKey(selection);

  useEffect(() => {
    setActiveDrawer(null);
  }, [engagementId, item]);

  return (
    <>
      <Button
        label={auditT("recordDisposition")}
        aria-label={subjectLabel ? auditT("recordDispositionForSubjectLabel", { subjectLabel }) : undefined}
        variant={buttonVariant}
        onClick={() => setActiveDrawer("disposition")}
      />
      <Button
        label={auditT("openFollowUp")}
        aria-label={subjectLabel ? auditT("openFollowUpForSubjectLabel", { subjectLabel }) : undefined}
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
        onAskFollowUp={() => setActiveDrawer("follow_up")}
        onCommitted={onCommitted}
        onEngagementMissing={onEngagementMissing}
        onAuthFailure={onAuthFailure}
      />
    </>
  );
}

export function ReviewerFeedbackForms({
  onOpenMode,
}: {
  onOpenMode: (mode: Exclude<FeedbackDrawerKind, null>) => void;
}) {
  const { t: auditT } = useTranslation("audit-engagements");
  return (
    <>
      <Button
        label={auditT("recordDisposition")}
        variant="primary"
        onClick={() => onOpenMode("disposition")}
      />
      <Button
        label={auditT("openFollowUp")}
        variant="secondary"
        onClick={() => onOpenMode("follow_up")}
      />
    </>
  );
}
